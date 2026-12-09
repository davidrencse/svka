mod changes;
mod config;
mod etw_decode;
mod trust;
mod types;
mod wfp;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi_config;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi_wfp;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi_watch;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi_etw;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi_trust;

pub use trust::{
    ANCHOR_STORES, DISALLOWED_STORE, MAX_ANCHORS, TrustAnchor, TrustInventory, filetime_to_unix,
};

#[cfg(windows)]
#[must_use]
pub fn trust_inventory() -> TrustInventory {
    ffi_trust::inventory()
}

#[cfg(not(windows))]
#[must_use]
pub fn trust_inventory() -> TrustInventory {
    TrustInventory {
        errors: vec!["trust store enumeration is implemented for Windows only".to_owned()],
        ..TrustInventory::default()
    }
}

pub use changes::{
    ChangeKind, FoldError, IndexedRows, RowChange, Table, TableState, baseline, diff, index_rows,
    row_key, snapshot_rows,
};
pub use config::{
    Configuration, DohInterfaceServer, DohKnownServer, FirewallAction, FirewallProfile,
    FirewallProfileKind, FirewallRule, FirewallState, HostsEntry, HostsFile, InterfaceProfile,
    NrptRule, NrptSource, ProxyConfig, ResolverConfig, RuleDirection, RuleStore,
    is_indirect_string, parse_firewall_rule, parse_hosts,
};
pub use etw_decode::{
    ConnectionAction, ConnectionEvent, DNS_CLIENT_PROVIDER, DNS_QUERY_COMPLETED, DnsQueryEvent,
    FIREWALL_PROVIDER, FirewallChangeEvent, KERNEL_NETWORK_KEYWORD_IPV4,
    KERNEL_NETWORK_KEYWORD_IPV6, KERNEL_NETWORK_PROVIDER, KERNEL_PROCESS_KEYWORD_PROCESS,
    KERNEL_PROCESS_PROVIDER, MAX_PROPERTIES, PROCESS_START, PROCESS_STOP, ProcessStartEvent,
    ProcessStopEvent, TraceEvent, decode_dns_query, decode_firewall_change, decode_kernel_network,
    decode_kernel_process, kernel_network_action, render_property,
};
pub use types::{
    Adapter, BootIdentity, Family, HostSnapshot, ImagePathSource, InterfaceMetric, KernelRoute,
    Neighbor, NeighborState, PATH_VARIABLES, ProcessAccess, ProcessRecord, Route, TableFailure,
    TcpEndpoint, TcpState, UdpEndpoint, UnicastAddress, dos_path_from_device,
    expand_path_variables, format_physical_address,
};
pub use wfp::{
    DOCUMENTED_WINDOWS_WFP_PROVIDERS, WfpFilterRecord, WfpInventory, WfpProvider,
    WfpProviderRecord, WfpState, wfp_inventory,
};

pub const COLLECTOR_ID: &str = "C-WIN-IPHLP";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CollectError {
    PlatformUnavailable,
}

impl core::fmt::Display for CollectError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PlatformUnavailable => {
                formatter.write_str("the Windows collector runs only on Windows")
            }
        }
    }
}

impl std::error::Error for CollectError {}

#[cfg(windows)]
pub fn best_route(destination: &std::net::IpAddr) -> Result<KernelRoute, u32> {
    ffi::best_route(destination)
}

#[cfg(not(windows))]
pub fn best_route(_destination: &std::net::IpAddr) -> Result<KernelRoute, u32> {
    Err(50)
}

#[cfg(windows)]
pub fn wfp_filter_records() -> Result<Vec<WfpFilterRecord>, (String, u32)> {
    ffi_wfp::filter_records().map_err(|error| (error.stage.to_owned(), error.code))
}

#[cfg(not(windows))]
pub fn wfp_filter_records() -> Result<Vec<WfpFilterRecord>, (String, u32)> {
    Err(("platform".to_owned(), 50))
}

#[cfg(windows)]
pub fn snapshot() -> Result<HostSnapshot, CollectError> {
    Ok(ffi::snapshot())
}

#[cfg(not(windows))]
pub fn snapshot() -> Result<HostSnapshot, CollectError> {
    Err(CollectError::PlatformUnavailable)
}

pub struct ChangeWatcher {
    #[cfg(windows)]
    inner: ffi_watch::Watcher,
}

impl ChangeWatcher {
    #[cfg(windows)]
    pub fn start() -> Result<Self, (String, u32)> {
        ffi_watch::Watcher::start().map(|inner| Self { inner })
    }

    #[cfg(not(windows))]
    pub fn start() -> Result<Self, (String, u32)> {
        Err(("platform".to_owned(), 50))
    }

    #[cfg(windows)]
    #[must_use]
    pub fn wait(
        &self,
        timeout: std::time::Duration,
        settle: std::time::Duration,
    ) -> std::collections::BTreeSet<Table> {
        self.inner.wait(timeout, settle)
    }

    #[cfg(not(windows))]
    #[must_use]
    pub fn wait(
        &self,
        _timeout: std::time::Duration,
        _settle: std::time::Duration,
    ) -> std::collections::BTreeSet<Table> {
        std::collections::BTreeSet::new()
    }
}

#[cfg(windows)]
pub fn read_table(
    table: Table,
) -> Result<(Vec<serde_json::Value>, Vec<TableFailure>), CollectError> {
    Ok(ffi::read_table(table))
}

#[cfg(not(windows))]
pub fn read_table(
    _table: Table,
) -> Result<(Vec<serde_json::Value>, Vec<TableFailure>), CollectError> {
    Err(CollectError::PlatformUnavailable)
}

#[cfg(windows)]
pub fn boot_identity() -> Result<BootIdentity, CollectError> {
    Ok(ffi::boot_identity())
}

#[cfg(not(windows))]
pub fn boot_identity() -> Result<BootIdentity, CollectError> {
    Err(CollectError::PlatformUnavailable)
}

#[cfg(windows)]
pub fn clock() -> Result<(u64, u64), CollectError> {
    Ok(ffi::clock())
}

#[cfg(not(windows))]
pub fn clock() -> Result<(u64, u64), CollectError> {
    Err(CollectError::PlatformUnavailable)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceError {
    pub stage: String,
    pub code: u32,
    pub needs_elevation: bool,
}

pub struct EventTrace {
    #[cfg(windows)]
    _inner: ffi_etw::EventTrace,
    receiver: std::sync::mpsc::Receiver<TraceEvent>,
}

impl EventTrace {
    #[cfg(windows)]
    pub fn start() -> Result<Self, TraceError> {
        let (sender, receiver) = std::sync::mpsc::channel();
        ffi_etw::EventTrace::start(sender)
            .map(|inner| Self {
                _inner: inner,
                receiver,
            })
            .map_err(|error| TraceError {
                stage: error.stage.to_owned(),
                code: error.code,
                needs_elevation: error.denied(),
            })
    }

    #[cfg(not(windows))]
    pub fn start() -> Result<Self, TraceError> {
        Err(TraceError {
            stage: "platform".to_owned(),
            code: 50,
            needs_elevation: false,
        })
    }

    #[must_use]
    pub fn drain(&self) -> Vec<TraceEvent> {
        self.receiver.try_iter().collect()
    }
}
