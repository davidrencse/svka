use core::ffi::c_void;
use core::ptr::null_mut;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER0, FWPM_PROVIDER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderCreateEnumHandle0,
    FwpmProviderDestroyEnumHandle0, FwpmProviderEnum0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, PCWSTR, PWSTR};

use crate::wfp::{WfpFilterRecord, WfpProviderRecord, WfpState, wfp_inventory};

const PAGE: u32 = 1024;
const FWP_E_ACCESS_DENIED: u32 = 0x8032_0006;

#[derive(Debug)]
pub struct WfpError {
    pub stage: &'static str,
    pub code: u32,
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Self, WfpError> {
        let mut handle = HANDLE::default();
        let status = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                None,
                &raw mut handle,
            )
        };
        if status == 0 {
            Ok(Self(handle))
        } else {
            Err(WfpError {
                stage: "engine_open",
                code: status,
            })
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = unsafe { FwpmEngineClose0(self.0) };
    }
}

pub fn format_guid(guid: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

fn wide(pointer: PWSTR) -> String {
    if pointer.is_null() {
        return String::new();
    }
    String::from_utf16_lossy(unsafe { pointer.as_wide() })
}

fn release<T>(entries: &mut *mut *mut T) {
    if !entries.is_null() {
        let mut raw: *mut c_void = (*entries).cast();
        unsafe { FwpmFreeMemory0(&raw mut raw) };
        *entries = null_mut();
    }
}

fn page<'a, T>(entries: *mut *mut T, returned: u32) -> Vec<&'a T> {
    if entries.is_null() {
        return Vec::new();
    }
    let count = usize::try_from(returned).unwrap_or(0);
    let pointers = unsafe { core::slice::from_raw_parts(entries, count) };
    pointers
        .iter()
        .filter(|pointer| !pointer.is_null())
        .filter_map(|pointer| unsafe { pointer.as_ref() })
        .collect()
}

fn filters(engine: &Engine) -> Result<Vec<WfpFilterRecord>, WfpError> {
    let mut handle = HANDLE::default();
    let status = unsafe { FwpmFilterCreateEnumHandle0(engine.0, None, &raw mut handle) };
    if status != 0 {
        return Err(WfpError {
            stage: "filter_enum_handle",
            code: status,
        });
    }
    let mut records = Vec::new();
    let mut outcome = Ok(());
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
        let mut returned = 0u32;
        let status =
            unsafe { FwpmFilterEnum0(engine.0, handle, PAGE, &raw mut entries, &raw mut returned) };
        if status != 0 {
            outcome = Err(WfpError {
                stage: "filter_enum",
                code: status,
            });
            break;
        }
        for filter in page(entries, returned) {
            let provider = unsafe { filter.providerKey.as_ref() }.map(format_guid);
            records.push(WfpFilterRecord {
                key: format_guid(&filter.filterKey),
                provider,
                layer: format_guid(&filter.layerKey),
                flags: filter.flags.0,
                name: wide(filter.displayData.name),
            });
        }
        release(&mut entries);
        if returned < PAGE {
            break;
        }
    }
    let _ = unsafe { FwpmFilterDestroyEnumHandle0(engine.0, handle) };
    outcome.map(|()| records)
}

fn providers(engine: &Engine) -> Result<Vec<WfpProviderRecord>, WfpError> {
    let mut handle = HANDLE::default();
    let status = unsafe { FwpmProviderCreateEnumHandle0(engine.0, None, &raw mut handle) };
    if status != 0 {
        return Err(WfpError {
            stage: "provider_enum_handle",
            code: status,
        });
    }
    let mut records = Vec::new();
    let mut outcome = Ok(());
    loop {
        let mut entries: *mut *mut FWPM_PROVIDER0 = null_mut();
        let mut returned = 0u32;
        let status = unsafe {
            FwpmProviderEnum0(engine.0, handle, PAGE, &raw mut entries, &raw mut returned)
        };
        if status != 0 {
            outcome = Err(WfpError {
                stage: "provider_enum",
                code: status,
            });
            break;
        }
        for provider in page(entries, returned) {
            records.push(WfpProviderRecord {
                key: format_guid(&provider.providerKey),
                name: wide(provider.displayData.name),
                service: wide(provider.serviceName),
            });
        }
        release(&mut entries);
        if returned < PAGE {
            break;
        }
    }
    let _ = unsafe { FwpmProviderDestroyEnumHandle0(engine.0, handle) };
    outcome.map(|()| records)
}

pub fn filter_records() -> Result<Vec<WfpFilterRecord>, WfpError> {
    let engine = Engine::open()?;
    filters(&engine)
}

fn denied(code: u32) -> bool {
    code == ERROR_ACCESS_DENIED.0 || code == FWP_E_ACCESS_DENIED
}

pub fn state() -> WfpState {
    let collected = Engine::open().and_then(|engine| {
        let filters = filters(&engine)?;
        let providers = providers(&engine)?;
        Ok(wfp_inventory(&filters, &providers))
    });
    match collected {
        Ok(inventory) => WfpState::Collected(inventory),
        Err(error) if denied(error.code) => WfpState::NeedsElevation,
        Err(error) => WfpState::Failed {
            stage: error.stage.to_owned(),
            code: error.code,
        },
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_PROVIDER_IKEEXT, FWPM_PROVIDER_IPSEC_DOSP_CONFIG, FWPM_PROVIDER_MPSSVC_APP_ISOLATION,
        FWPM_PROVIDER_MPSSVC_EDP, FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS,
        FWPM_PROVIDER_MPSSVC_WF, FWPM_PROVIDER_MPSSVC_WSH, FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD,
        FWPM_PROVIDER_TCP_TEMPLATES,
    };

    use super::format_guid;
    use crate::wfp::DOCUMENTED_WINDOWS_WFP_PROVIDERS;

    #[test]
    fn documented_provider_keys_equal_the_sdk_constants() {
        let sdk = [
            FWPM_PROVIDER_IKEEXT,
            FWPM_PROVIDER_IPSEC_DOSP_CONFIG,
            FWPM_PROVIDER_MPSSVC_APP_ISOLATION,
            FWPM_PROVIDER_MPSSVC_EDP,
            FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS,
            FWPM_PROVIDER_MPSSVC_WF,
            FWPM_PROVIDER_MPSSVC_WSH,
            FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD,
            FWPM_PROVIDER_TCP_TEMPLATES,
        ];
        let keys: Vec<String> = sdk.iter().map(format_guid).collect();
        let listed: Vec<String> = DOCUMENTED_WINDOWS_WFP_PROVIDERS
            .iter()
            .map(|(key, _)| (*key).to_owned())
            .collect();
        assert_eq!(keys, listed);
    }
}
