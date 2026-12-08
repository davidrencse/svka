mod config;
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

pub use config::{
    Configuration, DohInterfaceServer, DohKnownServer, FirewallAction, FirewallProfile,
    FirewallProfileKind, FirewallRule, FirewallState, HostsEntry, HostsFile, InterfaceProfile,
    NrptRule, NrptSource, ProxyConfig, ResolverConfig, RuleDirection, RuleStore,
    is_indirect_string, parse_firewall_rule, parse_hosts,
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
