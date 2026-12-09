use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
use windows::Win32::Foundation::UNICODE_STRING;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, FILETIME,
    HANDLE, HLOCAL, LocalFree, NO_ERROR, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetBestRoute2, GetExtendedTcpTable, GetExtendedUdpTable,
    GetIpForwardTable2, GetIpInterfaceTable, GetIpNetTable2, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_TABLE, MIB_IPNET_TABLE2,
    MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET, SOCKET_ADDRESS,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenIsAppContainer, TokenUser,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::Win32::System::SystemInformation::{GetSystemTimeAsFileTime, GetTickCount64};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

use crate::types::{
    Adapter, BootIdentity, Family, HostSnapshot, ImagePathSource, InterfaceMetric, KernelRoute,
    Neighbor, NeighborState, ProcessAccess, ProcessRecord, Route, TableFailure, TcpEndpoint,
    TcpState, UdpEndpoint, UnicastAddress, dos_path_from_device, format_physical_address,
};

const MAX_ATTEMPTS: usize = 8;
const ERROR_NOT_FOUND: u32 = 1168;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct AlignedBuffer(Vec<u64>);

impl AlignedBuffer {
    fn with_bytes(bytes: u32) -> Self {
        let words = usize::try_from(bytes)
            .unwrap_or(usize::MAX)
            .div_ceil(8)
            .max(1);
        Self(vec![0u64; words])
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }

    fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr().cast()
    }

    fn len_bytes(&self) -> usize {
        self.0.len() * 8
    }
}

fn read_rows<Header, Row: Copy>(buffer: &AlignedBuffer, rows_offset: usize) -> Vec<Row> {
    let total = buffer.len_bytes();
    if total < size_of::<u32>() {
        return Vec::new();
    }
    let count =
        usize::try_from(unsafe { buffer.as_ptr().cast::<u32>().read_unaligned() }).unwrap_or(0);
    let available = total.saturating_sub(rows_offset) / size_of::<Row>();
    let count = count.min(available);
    let _ = size_of::<Header>();
    (0..count)
        .map(|index| {
            let pointer = buffer
                .as_ptr()
                .wrapping_add(rows_offset + index * size_of::<Row>());
            unsafe { pointer.cast::<Row>().read_unaligned() }
        })
        .collect()
}

fn fetch_owner_table(
    table: &str,
    failures: &mut Vec<TableFailure>,
    call: impl Fn(*mut c_void, *mut u32) -> u32,
) -> Option<AlignedBuffer> {
    let mut size: u32 = 0;
    let mut status = call(core::ptr::null_mut(), &raw mut size);
    for _ in 0..MAX_ATTEMPTS {
        if status != ERROR_INSUFFICIENT_BUFFER.0 && status != NO_ERROR.0 {
            break;
        }
        let mut buffer = AlignedBuffer::with_bytes(size.saturating_add(4096));
        size = u32::try_from(buffer.len_bytes()).unwrap_or(u32::MAX);
        status = call(buffer.as_mut_ptr(), &raw mut size);
        if status == NO_ERROR.0 {
            return Some(buffer);
        }
    }
    failures.push(TableFailure {
        table: table.to_owned(),
        error_code: status,
    });
    None
}

fn port(raw: u32) -> u16 {
    u16::from_be(u16::try_from(raw & 0xffff).unwrap_or(0))
}

fn ipv4(raw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

fn scope(address: &IpAddr, scope_id: u32) -> Option<u32> {
    match address {
        IpAddr::V6(v6) if v6.is_unicast_link_local() && scope_id != 0 => Some(scope_id),
        _ => None,
    }
}

fn collect_tcp(failures: &mut Vec<TableFailure>) -> Vec<TcpEndpoint> {
    let mut endpoints = Vec::new();
    let v4 = fetch_owner_table("tcp4", failures, |pointer, size| unsafe {
        GetExtendedTcpTable(
            Some(pointer),
            size,
            false,
            u32::from(AF_INET.0),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    });
    if let Some(buffer) = v4 {
        let rows: Vec<MIB_TCPROW_OWNER_PID> = read_rows::<MIB_TCPTABLE_OWNER_PID, _>(
            &buffer,
            offset_of!(MIB_TCPTABLE_OWNER_PID, table),
        );
        endpoints.extend(rows.iter().map(|row| TcpEndpoint {
            family: Family::Ipv4,
            local_address: ipv4(row.dwLocalAddr),
            local_port: port(row.dwLocalPort),
            local_scope_id: None,
            remote_address: ipv4(row.dwRemoteAddr),
            remote_port: port(row.dwRemotePort),
            state: TcpState::from_mib(row.dwState),
            pid: row.dwOwningPid,
        }));
    }
    let v6 = fetch_owner_table("tcp6", failures, |pointer, size| unsafe {
        GetExtendedTcpTable(
            Some(pointer),
            size,
            false,
            u32::from(AF_INET6.0),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    });
    if let Some(buffer) = v6 {
        let rows: Vec<MIB_TCP6ROW_OWNER_PID> = read_rows::<MIB_TCP6TABLE_OWNER_PID, _>(
            &buffer,
            offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
        );
        endpoints.extend(rows.iter().map(|row| {
            let local_address = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
            TcpEndpoint {
                family: Family::Ipv6,
                local_scope_id: scope(&local_address, row.dwLocalScopeId),
                local_address,
                local_port: port(row.dwLocalPort),
                remote_address: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                remote_port: port(row.dwRemotePort),
                state: TcpState::from_mib(row.dwState),
                pid: row.dwOwningPid,
            }
        }));
    }
    endpoints.sort();
    endpoints
}

fn collect_udp(failures: &mut Vec<TableFailure>) -> Vec<UdpEndpoint> {
    let mut endpoints = Vec::new();
    let v4 = fetch_owner_table("udp4", failures, |pointer, size| unsafe {
        GetExtendedUdpTable(
            Some(pointer),
            size,
            false,
            u32::from(AF_INET.0),
            UDP_TABLE_OWNER_PID,
            0,
        )
    });
    if let Some(buffer) = v4 {
        let rows: Vec<MIB_UDPROW_OWNER_PID> = read_rows::<MIB_UDPTABLE_OWNER_PID, _>(
            &buffer,
            offset_of!(MIB_UDPTABLE_OWNER_PID, table),
        );
        endpoints.extend(rows.iter().map(|row| UdpEndpoint {
            family: Family::Ipv4,
            local_address: ipv4(row.dwLocalAddr),
            local_port: port(row.dwLocalPort),
            local_scope_id: None,
            pid: row.dwOwningPid,
        }));
    }
    let v6 = fetch_owner_table("udp6", failures, |pointer, size| unsafe {
        GetExtendedUdpTable(
            Some(pointer),
            size,
            false,
            u32::from(AF_INET6.0),
            UDP_TABLE_OWNER_PID,
            0,
        )
    });
    if let Some(buffer) = v6 {
        let rows: Vec<MIB_UDP6ROW_OWNER_PID> = read_rows::<MIB_UDP6TABLE_OWNER_PID, _>(
            &buffer,
            offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
        );
        endpoints.extend(rows.iter().map(|row| {
            let local_address = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
            UdpEndpoint {
                family: Family::Ipv6,
                local_scope_id: scope(&local_address, row.dwLocalScopeId),
                local_address,
                local_port: port(row.dwLocalPort),
                pid: row.dwOwningPid,
            }
        }));
    }
    endpoints.sort();
    endpoints
}

fn family_of(family: ADDRESS_FAMILY) -> Option<Family> {
    if family == AF_INET {
        Some(Family::Ipv4)
    } else if family == AF_INET6 {
        Some(Family::Ipv6)
    } else {
        None
    }
}

fn inet_address(address: &SOCKADDR_INET) -> Option<IpAddr> {
    let family = unsafe { address.si_family };
    if family == AF_INET {
        let raw = unsafe { address.Ipv4.sin_addr.S_un.S_addr };
        Some(ipv4(raw))
    } else if family == AF_INET6 {
        let bytes = unsafe { address.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

fn to_inet(address: &IpAddr) -> SOCKADDR_INET {
    let mut value = SOCKADDR_INET::default();
    match address {
        IpAddr::V4(v4) => {
            let mut ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                ..SOCKADDR_IN::default()
            };
            ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
            value.Ipv4 = ipv4;
        }
        IpAddr::V6(v6) => {
            let mut ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..SOCKADDR_IN6::default()
            };
            ipv6.sin6_addr.u.Byte = v6.octets();
            value.Ipv6 = ipv6;
        }
    }
    value
}

pub fn best_route(destination: &IpAddr) -> Result<KernelRoute, u32> {
    let target = to_inet(destination);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let status = unsafe {
        GetBestRoute2(
            None,
            0,
            None,
            &raw const target,
            0,
            &raw mut row,
            &raw mut source,
        )
    };
    if status != NO_ERROR {
        return Err(status.0);
    }
    let prefix = inet_address(&row.DestinationPrefix.Prefix).ok_or(ERROR_NOT_FOUND)?;
    let next_hop = inet_address(&row.NextHop).ok_or(ERROR_NOT_FOUND)?;
    Ok(KernelRoute {
        destination: prefix,
        prefix_length: row.DestinationPrefix.PrefixLength,
        if_index: row.InterfaceIndex,
        next_hop,
        metric: row.Metric,
        source_address: inet_address(&source),
    })
}

fn socket_address(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let pointer = address.lpSockaddr;
    let length = usize::try_from(address.iSockaddrLength).unwrap_or(0);
    if pointer.is_null() || length < size_of::<SOCKADDR>() {
        return None;
    }
    let family = unsafe { (*pointer).sa_family };
    if family == AF_INET && length >= size_of::<SOCKADDR_IN>() {
        let value = unsafe { pointer.cast::<SOCKADDR_IN>().read_unaligned() };
        let raw = unsafe { value.sin_addr.S_un.S_addr };
        Some(ipv4(raw))
    } else if family == AF_INET6 && length >= size_of::<SOCKADDR_IN6>() {
        let value = unsafe { pointer.cast::<SOCKADDR_IN6>().read_unaligned() };
        let bytes = unsafe { value.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

fn wide(pointer: PWSTR) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let slice = unsafe { pointer.as_wide() };
    String::from_utf16_lossy(slice)
}

fn collect_adapters(failures: &mut Vec<TableFailure>) -> Vec<Adapter> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 32 * 1024;
    let mut buffer = AlignedBuffer::with_bytes(size);
    let mut status = 0;
    for _ in 0..MAX_ATTEMPTS {
        size = u32::try_from(buffer.len_bytes()).unwrap_or(u32::MAX);
        status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(buffer.as_mut_ptr().cast()),
                &raw mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW.0 {
            buffer = AlignedBuffer::with_bytes(size.saturating_add(4096));
            continue;
        }
        break;
    }
    if status != NO_ERROR.0 {
        failures.push(TableFailure {
            table: "adapters".to_owned(),
            error_code: status,
        });
        return Vec::new();
    }
    let mut adapters = Vec::new();
    let mut current = buffer
        .as_mut_ptr()
        .cast::<IP_ADAPTER_ADDRESSES_LH>()
        .cast_const();
    while !current.is_null() {
        let adapter = unsafe { &*current };
        adapters.push(adapter_record(adapter));
        current = adapter.Next.cast_const();
    }
    adapters.sort_by_key(|adapter| adapter.if_index);
    adapters
}

fn adapter_record(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Adapter {
    let mut unicast = Vec::new();
    let mut node = adapter.FirstUnicastAddress.cast_const();
    while !node.is_null() {
        let entry = unsafe { &*node };
        if let Some(address) = socket_address(&entry.Address) {
            unicast.push(UnicastAddress {
                address,
                prefix_length: entry.OnLinkPrefixLength,
            });
        }
        node = entry.Next.cast_const();
    }
    let mut gateways = Vec::new();
    let mut node = adapter.FirstGatewayAddress.cast_const();
    while !node.is_null() {
        let entry = unsafe { &*node };
        gateways.extend(socket_address(&entry.Address));
        node = entry.Next.cast_const();
    }
    let mut dns_servers = Vec::new();
    let mut node = adapter.FirstDnsServerAddress.cast_const();
    while !node.is_null() {
        let entry = unsafe { &*node };
        dns_servers.extend(socket_address(&entry.Address));
        node = entry.Next.cast_const();
    }
    let physical_length = usize::try_from(adapter.PhysicalAddressLength)
        .unwrap_or(0)
        .min(adapter.PhysicalAddress.len());
    let adapter_name = if adapter.AdapterName.is_null() {
        String::new()
    } else {
        let bytes = unsafe { adapter.AdapterName.as_bytes() };
        String::from_utf8_lossy(bytes).into_owned()
    };
    let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
    let luid = unsafe { adapter.Luid.Value };
    Adapter {
        if_index,
        ipv6_if_index: adapter.Ipv6IfIndex,
        luid,
        adapter_name,
        friendly_name: wide(adapter.FriendlyName),
        description: wide(adapter.Description),
        dns_suffix: wide(adapter.DnsSuffix),
        if_type: adapter.IfType,
        tunnel_type: adapter.TunnelType.0,
        oper_status: adapter.OperStatus.0,
        mtu: adapter.Mtu,
        physical_address: format_physical_address(&adapter.PhysicalAddress[..physical_length]),
        unicast,
        gateways,
        dns_servers,
        dhcpv4_server: socket_address(&adapter.Dhcpv4Server),
        ipv4_metric: adapter.Ipv4Metric,
        ipv6_metric: adapter.Ipv6Metric,
        transmit_link_speed: adapter.TransmitLinkSpeed,
        receive_link_speed: adapter.ReceiveLinkSpeed,
    }
}

struct MibTable<T> {
    pointer: *mut T,
}

impl<T> Drop for MibTable<T> {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            unsafe { FreeMibTable(self.pointer.cast_const().cast()) };
        }
    }
}

fn mib_table<T>(
    table: &str,
    failures: &mut Vec<TableFailure>,
    call: impl FnOnce(*mut *mut T) -> WIN32_ERROR,
) -> Option<MibTable<T>> {
    let mut pointer: *mut T = core::ptr::null_mut();
    let status = call(&raw mut pointer);
    let owned = MibTable { pointer };
    if status == NO_ERROR && !owned.pointer.is_null() {
        Some(owned)
    } else if status.0 == ERROR_NOT_FOUND {
        None
    } else {
        failures.push(TableFailure {
            table: table.to_owned(),
            error_code: status.0,
        });
        None
    }
}

fn mib_rows<'table, Row>(count: u32, first: *const Row) -> &'table [Row] {
    let count = usize::try_from(count).unwrap_or(0);
    if count == 0 || first.is_null() {
        return &[];
    }
    unsafe { core::slice::from_raw_parts(first, count) }
}

fn collect_routes(failures: &mut Vec<TableFailure>) -> Vec<Route> {
    let Some(table) = mib_table::<MIB_IPFORWARD_TABLE2>("routes", failures, |pointer| unsafe {
        GetIpForwardTable2(AF_UNSPEC, pointer)
    }) else {
        return Vec::new();
    };
    let header = unsafe { &*table.pointer };
    let rows = mib_rows(header.NumEntries, header.Table.as_ptr());
    let mut routes: Vec<Route> = rows
        .iter()
        .filter_map(|row| {
            let destination = inet_address(&row.DestinationPrefix.Prefix)?;
            let next_hop = inet_address(&row.NextHop)?;
            let family = family_of(unsafe { row.DestinationPrefix.Prefix.si_family })?;
            Some(Route {
                family,
                if_index: row.InterfaceIndex,
                luid: unsafe { row.InterfaceLuid.Value },
                destination,
                prefix_length: row.DestinationPrefix.PrefixLength,
                next_hop,
                metric: row.Metric,
                protocol: row.Protocol.0,
                origin: row.Origin.0,
                loopback: row.Loopback != 0,
            })
        })
        .collect();
    routes.sort_by(|left, right| {
        (
            left.family,
            left.destination,
            left.prefix_length,
            left.if_index,
            left.metric,
        )
            .cmp(&(
                right.family,
                right.destination,
                right.prefix_length,
                right.if_index,
                right.metric,
            ))
    });
    routes
}

fn collect_interface_metrics(failures: &mut Vec<TableFailure>) -> Vec<InterfaceMetric> {
    let Some(table) =
        mib_table::<MIB_IPINTERFACE_TABLE>("interfaces", failures, |pointer| unsafe {
            GetIpInterfaceTable(AF_UNSPEC, pointer)
        })
    else {
        return Vec::new();
    };
    let header = unsafe { &*table.pointer };
    let rows = mib_rows(header.NumEntries, header.Table.as_ptr());
    let mut metrics: Vec<InterfaceMetric> = rows
        .iter()
        .filter_map(|row| {
            Some(InterfaceMetric {
                family: family_of(row.Family)?,
                if_index: row.InterfaceIndex,
                metric: row.Metric,
                automatic_metric: row.UseAutomaticMetric != 0,
                connected: row.Connected != 0,
                forwarding_enabled: row.ForwardingEnabled != 0,
                mtu: row.NlMtu,
            })
        })
        .collect();
    metrics.sort_by_key(|metric| (metric.if_index, metric.family));
    metrics
}

fn collect_neighbors(failures: &mut Vec<TableFailure>) -> Vec<Neighbor> {
    let Some(table) = mib_table::<MIB_IPNET_TABLE2>("neighbors", failures, |pointer| unsafe {
        GetIpNetTable2(AF_UNSPEC, pointer)
    }) else {
        return Vec::new();
    };
    let header = unsafe { &*table.pointer };
    let rows = mib_rows(header.NumEntries, header.Table.as_ptr());
    let mut neighbors: Vec<Neighbor> = rows
        .iter()
        .filter_map(|row| {
            let address = inet_address(&row.Address)?;
            let family = family_of(unsafe { row.Address.si_family })?;
            let length = usize::try_from(row.PhysicalAddressLength)
                .unwrap_or(0)
                .min(row.PhysicalAddress.len());
            let flags = unsafe { row.Anonymous.Flags };
            Some(Neighbor {
                family,
                if_index: row.InterfaceIndex,
                address,
                physical_address: format_physical_address(&row.PhysicalAddress[..length]),
                state: NeighborState::from_nl(row.State.0),
                is_router: flags & 1 != 0,
            })
        })
        .collect();
    neighbors.sort_by_key(|neighbor| (neighbor.if_index, neighbor.address));
    neighbors
}

fn filetime_value(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

fn process_entries() -> Vec<(u32, u32, String)> {
    let Ok(raw) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return Vec::new();
    };
    let snapshot = OwnedHandle(raw);
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..PROCESSENTRY32W::default()
    };
    let mut entries = Vec::new();
    let mut more = unsafe { Process32FirstW(snapshot.0, &raw mut entry) }.is_ok();
    while more {
        let length = entry
            .szExeFile
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(entry.szExeFile.len());
        entries.push((
            entry.th32ProcessID,
            entry.th32ParentProcessID,
            String::from_utf16_lossy(&entry.szExeFile[..length]),
        ));
        more = unsafe { Process32NextW(snapshot.0, &raw mut entry) }.is_ok();
    }
    entries
}

fn image_path(process: HANDLE) -> Result<String, String> {
    let mut buffer = vec![0u16; 32_768];
    let mut length = u32::try_from(buffer.len()).unwrap_or(0);
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &raw mut length,
        )
    }
    .map_err(|error| format!("image_path: {}", error.code()))?;
    let length = usize::try_from(length).unwrap_or(0).min(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..length]))
}

fn creation_time(process: HANDLE) -> Result<u64, String> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(
            process,
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        )
    }
    .map_err(|error| format!("creation_time: {}", error.code()))?;
    Ok(filetime_value(created))
}

fn token_identity(process: HANDLE) -> Result<(String, Option<bool>), String> {
    let mut token_raw = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token_raw) }
        .map_err(|error| format!("user_sid: {}", error.code()))?;
    let token = OwnedHandle(token_raw);
    let mut needed: u32 = 0;
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &raw mut needed) };
    let mut buffer = AlignedBuffer::with_bytes(needed.max(64));
    let capacity = u32::try_from(buffer.len_bytes()).unwrap_or(u32::MAX);
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buffer.as_mut_ptr()),
            capacity,
            &raw mut needed,
        )
    }
    .map_err(|error| format!("user_sid: {}", error.code()))?;
    let token_user = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read_unaligned() };
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(token_user.User.Sid, &raw mut text) }
        .map_err(|error| format!("user_sid: {}", error.code()))?;
    let sid = wide(text);
    let _ = unsafe { LocalFree(Some(HLOCAL(text.as_ptr().cast()))) };
    let mut is_app_container: u32 = 0;
    let size = u32::try_from(size_of::<u32>()).unwrap_or(4);
    let app_container = unsafe {
        GetTokenInformation(
            token.0,
            TokenIsAppContainer,
            Some((&raw mut is_app_container).cast()),
            size,
            &raw mut needed,
        )
    }
    .ok()
    .map(|()| is_app_container != 0);
    Ok((sid, app_container))
}

fn service_map() -> Option<BTreeMap<u32, Vec<String>>> {
    let manager =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) }
            .ok()?;
    let mut map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut resume: u32 = 0;
    let mut complete = false;
    for _ in 0..64 {
        let mut buffer = AlignedBuffer::with_bytes(256 * 1024);
        let length = buffer.len_bytes();
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), length) };
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        let result = unsafe {
            EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(bytes),
                &raw mut needed,
                &raw mut returned,
                Some(&raw mut resume),
                PCWSTR::null(),
            )
        };
        let count = usize::try_from(returned)
            .unwrap_or(0)
            .min(length / size_of::<ENUM_SERVICE_STATUS_PROCESSW>());
        for index in 0..count {
            let pointer = buffer
                .as_ptr()
                .wrapping_add(index * size_of::<ENUM_SERVICE_STATUS_PROCESSW>());
            let entry = unsafe {
                pointer
                    .cast::<ENUM_SERVICE_STATUS_PROCESSW>()
                    .read_unaligned()
            };
            let pid = entry.ServiceStatusProcess.dwProcessId;
            if pid != 0 {
                map.entry(pid).or_default().push(wide(entry.lpServiceName));
            }
        }
        match result {
            Ok(()) => {
                complete = true;
                break;
            }
            Err(error) if error.code() == ERROR_MORE_DATA.to_hresult() => {}
            Err(_) => break,
        }
    }
    let _ = unsafe { CloseServiceHandle(manager) };
    if !complete {
        return None;
    }
    for names in map.values_mut() {
        names.sort();
    }
    Some(map)
}

#[repr(C)]
struct ProcessIdInformation {
    process_id: HANDLE,
    image_name: UNICODE_STRING,
}

const SYSTEM_PROCESS_ID_INFORMATION: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(88);

fn kernel_image_path(pid: u32) -> Result<String, String> {
    let mut buffer = vec![0u16; 32_767];
    let mut information = ProcessIdInformation {
        process_id: HANDLE(core::ptr::without_provenance_mut(
            usize::try_from(pid).unwrap_or(0),
        )),
        image_name: UNICODE_STRING {
            Length: 0,
            MaximumLength: u16::try_from(buffer.len() * 2).unwrap_or(u16::MAX),
            Buffer: PWSTR(buffer.as_mut_ptr()),
        },
    };
    let size = u32::try_from(size_of::<ProcessIdInformation>()).unwrap_or(0);
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION,
            (&raw mut information).cast(),
            size,
            core::ptr::null_mut(),
        )
    };
    if status.is_err() {
        return Err(format!("kernel_image_path: {:#010x}", status.0));
    }
    let length = usize::from(information.image_name.Length / 2).min(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..length]))
}

fn device_map() -> Vec<(String, String)> {
    let mut devices = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", char::from(letter));
        let mut target = vec![0u16; 1024];
        let length = unsafe { QueryDosDeviceW(&HSTRING::from(drive.as_str()), Some(&mut target)) };
        if length == 0 {
            continue;
        }
        let end = target
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(target.len());
        devices.push((String::from_utf16_lossy(&target[..end]), drive));
    }
    devices
}

fn kernel_fallback(record: &mut ProcessRecord, devices: &[(String, String)]) {
    if record.image_path.is_some() || record.pid == 0 || record.pid == 4 {
        return;
    }
    match kernel_image_path(record.pid) {
        Ok(path) => match dos_path_from_device(&path, devices) {
            Some(converted) => {
                record.image_path = Some(converted);
                record.image_path_source = Some(ImagePathSource::KernelProcessTable);
            }
            None => record
                .access_failures
                .push(format!("kernel_image_path: unmapped device path {path}")),
        },
        Err(reason) => record.access_failures.push(reason),
    }
}

fn process_record(pid: u32, parent_pid: u32, executable_name: String) -> ProcessRecord {
    let mut record = ProcessRecord {
        pid,
        parent_pid,
        executable_name,
        image_path: None,
        image_path_source: None,
        creation_time_100ns: None,
        user_sid: None,
        app_container: None,
        services: None,
        access: ProcessAccess::Denied,
        access_failures: Vec::new(),
    };
    if pid == 0 || pid == 4 {
        record
            .access_failures
            .push("system_pseudo_process".to_owned());
        return record;
    }
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => OwnedHandle(handle),
        Err(error) => {
            record
                .access_failures
                .push(format!("open_process: {}", error.code()));
            return record;
        }
    };
    let mut successes = 0;
    match image_path(handle.0) {
        Ok(path) => {
            record.image_path = Some(path);
            record.image_path_source = Some(ImagePathSource::ProcessHandle);
            successes += 1;
        }
        Err(reason) => record.access_failures.push(reason),
    }
    match creation_time(handle.0) {
        Ok(time) => {
            record.creation_time_100ns = Some(time);
            successes += 1;
        }
        Err(reason) => record.access_failures.push(reason),
    }
    match token_identity(handle.0) {
        Ok((sid, app_container)) => {
            record.user_sid = Some(sid);
            record.app_container = app_container;
            successes += 1;
        }
        Err(reason) => record.access_failures.push(reason),
    }
    record.access = match successes {
        3 => ProcessAccess::Full,
        0 => ProcessAccess::Denied,
        _ => ProcessAccess::Partial,
    };
    record
}

fn collect_processes(referenced: &BTreeSet<u32>) -> Vec<ProcessRecord> {
    let entries = process_entries();
    let services = service_map();
    let devices = device_map();
    let mut records: Vec<ProcessRecord> = entries
        .into_iter()
        .map(|(pid, parent_pid, name)| {
            let mut record = process_record(pid, parent_pid, name);
            kernel_fallback(&mut record, &devices);
            record.services = services
                .as_ref()
                .map(|map| map.get(&pid).cloned().unwrap_or_default());
            record
        })
        .collect();
    for pid in referenced {
        if !records.iter().any(|record| record.pid == *pid) {
            records.push(ProcessRecord {
                pid: *pid,
                parent_pid: 0,
                executable_name: String::new(),
                image_path: None,
                image_path_source: None,
                creation_time_100ns: None,
                user_sid: None,
                app_container: None,
                services: None,
                access: ProcessAccess::Exited,
                access_failures: vec!["process_exited_during_scan".to_owned()],
            });
        }
    }
    records.sort_by_key(|record| record.pid);
    records
}

fn registry_dword(subkey: PCWSTR, value: PCWSTR) -> Option<u32> {
    let mut data: u32 = 0;
    let mut size = u32::try_from(size_of::<u32>()).unwrap_or(4);
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey,
            value,
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut data).cast()),
            Some(&raw mut size),
        )
    };
    (status == NO_ERROR).then_some(data)
}

fn registry_string(subkey: PCWSTR, value: PCWSTR) -> Option<String> {
    let mut buffer = vec![0u16; 256];
    let mut size = u32::try_from(buffer.len() * 2).unwrap_or(0);
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey,
            value,
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&raw mut size),
        )
    };
    if status != NO_ERROR {
        return None;
    }
    let units = (usize::try_from(size).unwrap_or(0) / 2).min(buffer.len());
    let end = buffer[..units]
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

pub fn boot_identity() -> BootIdentity {
    let uptime_ms = unsafe { GetTickCount64() };
    let realtime_100ns = filetime_value(unsafe { GetSystemTimeAsFileTime() });
    let boot_counter = registry_dword(
        w!(
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters"
        ),
        w!("BootId"),
    );
    let machine = registry_string(w!("SOFTWARE\\Microsoft\\Cryptography"), w!("MachineGuid"));
    let (source, material) = if let (Some(counter), Some(machine)) = (boot_counter, machine) {
        ("registry_boot_counter", format!("{machine}|{counter}"))
    } else {
        let boot_100ns = realtime_100ns.saturating_sub(uptime_ms.saturating_mul(10_000));
        let minute = boot_100ns / 600_000_000;
        ("derived_boot_minute", format!("boot_minute|{minute}"))
    };
    BootIdentity {
        boot_id_source: source.to_owned(),
        boot_id_material: blake3::hash(material.as_bytes()).to_hex().to_string(),
        uptime_ms,
        realtime_100ns,
    }
}

pub fn snapshot() -> HostSnapshot {
    let started = Instant::now();
    let mut failures = Vec::new();
    let boot = boot_identity();
    let adapters = collect_adapters(&mut failures);
    let routes = collect_routes(&mut failures);
    let interface_metrics = collect_interface_metrics(&mut failures);
    let neighbors = collect_neighbors(&mut failures);
    let tcp = collect_tcp(&mut failures);
    let udp = collect_udp(&mut failures);
    let referenced: BTreeSet<u32> = tcp
        .iter()
        .map(|endpoint| endpoint.pid)
        .chain(udp.iter().map(|endpoint| endpoint.pid))
        .collect();
    let processes = collect_processes(&referenced);
    HostSnapshot {
        collector_version: env!("CARGO_PKG_VERSION").to_owned(),
        boot,
        adapters,
        routes,
        interface_metrics,
        neighbors,
        tcp,
        udp,
        processes,
        failures,
        configuration: crate::ffi_config::configuration(),
        path_variables: crate::types::PATH_VARIABLES
            .iter()
            .filter_map(|name| {
                std::env::var(name)
                    .ok()
                    .map(|value| ((*name).to_owned(), value))
            })
            .collect(),
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

pub fn read_table(table: crate::changes::Table) -> (Vec<serde_json::Value>, Vec<TableFailure>) {
    use crate::changes::Table;
    fn values<T: serde::Serialize>(rows: &[T]) -> Vec<serde_json::Value> {
        rows.iter()
            .filter_map(|row| serde_json::to_value(row).ok())
            .collect()
    }
    let mut failures = Vec::new();
    let rows = match table {
        Table::FirewallRules | Table::FirewallProfiles | Table::InterfaceProfiles => {
            let state = crate::ffi_config::firewall();
            if let Some(error) = state
                .errors
                .iter()
                .find(|error| error.starts_with("policy:"))
            {
                failures.push(TableFailure {
                    table: format!("firewall {error}"),
                    error_code: 0,
                });
            }
            let configuration = crate::config::Configuration {
                firewall: state,
                ..crate::config::Configuration::default()
            };
            crate::changes::configuration_rows(&configuration, table)
        }
        Table::Resolver => values(&[crate::ffi_config::resolver()]),
        Table::Proxy => values(&[crate::ffi_config::proxy()]),
        Table::Hosts => {
            let hosts = crate::ffi_config::hosts();
            if let Some(error) = &hosts.error {
                failures.push(TableFailure {
                    table: format!("hosts: {error}"),
                    error_code: 0,
                });
            }
            crate::changes::hosts_rows(&hosts)
        }
        crate::changes::Table::Adapters => values(&collect_adapters(&mut failures)),
        crate::changes::Table::Routes => values(&collect_routes(&mut failures)),
        crate::changes::Table::InterfaceMetrics => {
            values(&collect_interface_metrics(&mut failures))
        }
        crate::changes::Table::Neighbors => values(&collect_neighbors(&mut failures)),
        crate::changes::Table::Tcp => values(&collect_tcp(&mut failures)),
        crate::changes::Table::Udp => values(&collect_udp(&mut failures)),
    };
    (rows, failures)
}

pub fn clock() -> (u64, u64) {
    let uptime_ms = unsafe { GetTickCount64() };
    let realtime_100ns = filetime_value(unsafe { GetSystemTimeAsFileTime() });
    (uptime_ms, realtime_100ns)
}
