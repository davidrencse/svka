use core::ffi::c_void;
use std::collections::BTreeSet;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET,
    REG_NOTIFY_CHANGE_NAME, RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW,
};
use windows::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};
use windows::core::HSTRING;

use crate::changes::Table;

type Context = Sender<Table>;

const FIREWALL: &[Table] = &[Table::FirewallRules, Table::FirewallProfiles];

const REGISTRY_WATCHES: [(bool, &str, &[Table]); 7] = [
    (
        true,
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy",
        FIREWALL,
    ),
    (
        true,
        r"SOFTWARE\Policies\Microsoft\WindowsFirewall",
        FIREWALL,
    ),
    (
        true,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList",
        &[Table::InterfaceProfiles],
    ),
    (
        true,
        r"SYSTEM\CurrentControlSet\Services\Dnscache",
        &[Table::Resolver],
    ),
    (
        true,
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        &[Table::Resolver],
    ),
    (
        true,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections",
        &[Table::Proxy],
    ),
    (
        false,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        &[Table::Proxy],
    ),
];

struct RegistryWatch {
    key: HKEY,
    event: HANDLE,
    tables: &'static [Table],
}

impl RegistryWatch {
    fn open(machine: bool, path: &str, tables: &'static [Table]) -> Option<Self> {
        let root = if machine {
            HKEY_LOCAL_MACHINE
        } else {
            HKEY_CURRENT_USER
        };
        let mut key = HKEY::default();
        let status =
            unsafe { RegOpenKeyExW(root, &HSTRING::from(path), None, KEY_NOTIFY, &raw mut key) };
        if status.0 != 0 {
            return None;
        }
        let Ok(event) = (unsafe { CreateEventW(None, false, false, None) }) else {
            let _ = unsafe { RegCloseKey(key) };
            return None;
        };
        let watch = Self { key, event, tables };
        watch.arm().then_some(watch)
    }

    fn arm(&self) -> bool {
        let status = unsafe {
            RegNotifyChangeKeyValue(
                self.key,
                true,
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                Some(self.event),
                true,
            )
        };
        status.0 == 0
    }
}

impl Drop for RegistryWatch {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.key) };
        let _ = unsafe { CloseHandle(self.event) };
    }
}

fn registry_loop(stop: usize, sender: &Sender<Table>) {
    let stop = HANDLE(std::ptr::with_exposed_provenance_mut(stop));
    let watches: Vec<RegistryWatch> = REGISTRY_WATCHES
        .iter()
        .filter_map(|(machine, path, tables)| RegistryWatch::open(*machine, path, tables))
        .collect();
    let mut handles = vec![stop];
    handles.extend(watches.iter().map(|watch| watch.event));
    loop {
        let result = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        let index = usize::try_from(result.0.wrapping_sub(WAIT_OBJECT_0.0)).unwrap_or(0);
        let Some(watch) = index.checked_sub(1).and_then(|slot| watches.get(slot)) else {
            break;
        };
        for table in watch.tables {
            let _ = sender.send(*table);
        }
        if !watch.arm() {
            break;
        }
    }
}

struct RegistryThread {
    stop: HANDLE,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RegistryThread {
    fn start(sender: Sender<Table>) -> Option<Self> {
        let stop = unsafe { CreateEventW(None, true, false, None) }.ok()?;
        let address = stop.0.expose_provenance();
        let thread = std::thread::Builder::new()
            .name("svka-registry-watch".to_owned())
            .spawn(move || registry_loop(address, &sender))
            .ok();
        Some(Self { stop, thread })
    }
}

impl Drop for RegistryThread {
    fn drop(&mut self) {
        let _ = unsafe { SetEvent(self.stop) };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = unsafe { CloseHandle(self.stop) };
    }
}

fn notify(context: *const c_void, tables: &[Table]) {
    if let Some(sender) = unsafe { context.cast::<Context>().as_ref() } {
        for table in tables {
            let _ = sender.send(*table);
        }
    }
}

unsafe extern "system" fn route_changed(
    context: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    notify(context, &[Table::Routes]);
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    notify(context, &[Table::Adapters]);
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    notify(context, &[Table::InterfaceMetrics, Table::Adapters]);
}

pub struct Watcher {
    handles: Vec<HANDLE>,
    receiver: Receiver<Table>,
    context: Box<Context>,
    registry: Option<RegistryThread>,
}

impl Watcher {
    pub fn start() -> Result<Self, (String, u32)> {
        let (sender, receiver) = channel();
        let mut watcher = Self {
            handles: Vec::new(),
            receiver,
            registry: RegistryThread::start(sender.clone()),
            context: Box::new(sender),
        };
        let context: *const c_void = (&raw const *watcher.context).cast();
        let mut handle = HANDLE::default();
        let status = unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, 0, &raw mut handle)
        };
        watcher.register("route", status.0, handle)?;
        let mut handle = HANDLE::default();
        let status = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(address_changed),
                Some(context),
                0,
                &raw mut handle,
            )
        };
        watcher.register("unicast_address", status.0, handle)?;
        let mut handle = HANDLE::default();
        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_changed),
                Some(context),
                0,
                &raw mut handle,
            )
        };
        watcher.register("interface", status.0, handle)?;
        Ok(watcher)
    }

    fn register(&mut self, name: &str, status: u32, handle: HANDLE) -> Result<(), (String, u32)> {
        if status == 0 {
            self.handles.push(handle);
            Ok(())
        } else {
            Err((name.to_owned(), status))
        }
    }

    pub fn wait(&self, timeout: Duration, settle: Duration) -> BTreeSet<Table> {
        let mut tables = BTreeSet::new();
        match self.receiver.recv_timeout(timeout) {
            Ok(table) => {
                tables.insert(table);
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return tables,
        }
        let deadline = Instant::now() + settle;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match self.receiver.recv_timeout(remaining) {
                Ok(table) => {
                    tables.insert(table);
                }
                Err(_) => break,
            }
        }
        tables
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            let _ = unsafe { CancelMibChangeNotify2(handle) };
        }
        self.registry.take();
    }
}
