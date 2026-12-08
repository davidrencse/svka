mod types;

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi;

pub use types::{
    Adapter, BootIdentity, Family, HostSnapshot, InterfaceMetric, Neighbor, NeighborState,
    ProcessAccess, ProcessRecord, Route, TableFailure, TcpEndpoint, TcpState, UdpEndpoint,
    UnicastAddress, format_physical_address,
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
pub fn snapshot() -> Result<HostSnapshot, CollectError> {
    Ok(ffi::snapshot())
}

#[cfg(not(windows))]
pub fn snapshot() -> Result<HostSnapshot, CollectError> {
    Err(CollectError::PlatformUnavailable)
}
