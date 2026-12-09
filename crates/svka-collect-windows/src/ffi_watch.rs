use core::ffi::c_void;
use std::collections::BTreeSet;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;

use crate::changes::Table;

type Context = Sender<Table>;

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
}

impl Watcher {
    pub fn start() -> Result<Self, (String, u32)> {
        let (sender, receiver) = channel();
        let mut watcher = Self {
            handles: Vec::new(),
            receiver,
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
    }
}
