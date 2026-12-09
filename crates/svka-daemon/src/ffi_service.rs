#![allow(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_0, NetLocalGroupAddMembers, NetLocalGroupDelMembers,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONFIG_SERVICE_SID_INFO,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
    SERVICE_QUERY_STATUS, SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING, SERVICE_SID_INFO,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

const SERVICE_SID_TYPE_UNRESTRICTED: u32 = 1;
const SERVICE_SID_TYPE_RESTRICTED: u32 = 3;
const DELETE: u32 = 0x0001_0000;
const NERR_SUCCESS: u32 = 0;
const ERROR_MEMBER_IN_ALIAS: u32 = 1378;
const ERROR_MEMBER_NOT_IN_ALIAS: u32 = 1377;
const PERFORMANCE_LOG_USERS: &str = "S-1-5-32-559";

pub type Body = fn(&Arc<AtomicBool>) -> Result<(), String>;

static NAME: OnceLock<HSTRING> = OnceLock::new();
static BODY: OnceLock<Body> = OnceLock::new();
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
pub struct ServiceError {
    pub stage: &'static str,
    pub code: u32,
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} failed with Windows error {}",
            self.stage, self.code
        )
    }
}

fn failed(stage: &'static str, error: &windows::core::Error) -> ServiceError {
    let value = error.code().0.cast_unsigned();
    ServiceError {
        stage,
        code: if value & 0xFFFF_0000 == 0x8007_0000 {
            value & 0xFFFF
        } else {
            value
        },
    }
}

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn report(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32, wait_hint: u32) {
    let raw = STATUS_HANDLE.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    let handle = SERVICE_STATUS_HANDLE(raw as *mut core::ffi::c_void);
    let _ = unsafe { SetServiceStatus(handle, &raw const status) };
}

unsafe extern "system" fn control(
    code: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(stop) = STOP.get() {
                stop.store(true, Ordering::SeqCst);
            }
            report(SERVICE_STOP_PENDING, 0, 15_000);
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120,
    }
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut PWSTR) {
    let Some(name) = NAME.get() else {
        return;
    };
    let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerExW(name, Some(control), None) }) else {
        return;
    };
    STATUS_HANDLE.store(handle.0 as usize, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0, 10_000);
    let stop = STOP
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone();
    report(SERVICE_RUNNING, 0, 0);
    let outcome = BODY.get().map_or(Ok(()), |body| body(&stop));
    match outcome {
        Ok(()) => report(SERVICE_STOPPED, 0, 0),
        Err(reason) => {
            eprintln!("{reason}");
            report(SERVICE_STOPPED, 1064, 0);
        }
    }
}

pub fn run_as_service(name: &str, body: Body) -> Result<(), ServiceError> {
    let _ = NAME.set(HSTRING::from(name));
    let _ = BODY.set(body);
    let mut wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(wide.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .map_err(|error| failed("start_service_dispatcher", &error))
}

#[derive(Clone, Debug)]
pub struct InstallSpec<'a> {
    pub name: &'a str,
    pub display_name: &'a str,
    pub description: &'a str,
    pub binary: &'a str,
    pub account: Option<&'a str>,
    pub restricted_sid: bool,
    pub privileges: &'a [&'a str],
    pub automatic: bool,
    pub arguments: &'a [String],
}

fn manager(access: u32) -> Result<Handle, ServiceError> {
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(Handle)
        .map_err(|error| failed("open_service_manager", &error))
}

fn configure(service: &Handle, spec: &InstallSpec<'_>) -> Result<(), ServiceError> {
    let mut description: Vec<u16> = spec.description.encode_utf16().chain(Some(0)).collect();
    let info = SERVICE_DESCRIPTIONW {
        lpDescription: PWSTR(description.as_mut_ptr()),
    };
    unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            Some((&raw const info).cast()),
        )
    }
    .map_err(|error| failed("set_description", &error))?;
    let sid = SERVICE_SID_INFO {
        dwServiceSidType: if spec.restricted_sid {
            SERVICE_SID_TYPE_RESTRICTED
        } else {
            SERVICE_SID_TYPE_UNRESTRICTED
        },
    };
    unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            Some((&raw const sid).cast()),
        )
    }
    .map_err(|error| failed("set_service_sid_type", &error))?;
    if !spec.privileges.is_empty() {
        let mut list: Vec<u16> = Vec::new();
        for privilege in spec.privileges {
            list.extend(privilege.encode_utf16());
            list.push(0);
        }
        list.push(0);
        let info = SERVICE_REQUIRED_PRIVILEGES_INFOW {
            pmszRequiredPrivileges: PWSTR(list.as_mut_ptr()),
        };
        unsafe {
            ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
                Some((&raw const info).cast()),
            )
        }
        .map_err(|error| failed("set_required_privileges", &error))?;
    }
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 10_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 30_000,
        },
    ];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: 3,
        lpsaActions: actions.as_mut_ptr(),
    };
    unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some((&raw const failure).cast()),
        )
    }
    .map_err(|error| failed("set_failure_actions", &error))
}

pub fn install(spec: &InstallSpec<'_>) -> Result<(), ServiceError> {
    let scm = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let mut command = format!("\"{}\" service", spec.binary);
    for argument in spec.arguments {
        command.push_str(" \"");
        command.push_str(argument);
        command.push('"');
    }
    let account = spec.account.map(HSTRING::from);
    let service = unsafe {
        CreateServiceW(
            scm.0,
            &HSTRING::from(spec.name),
            &HSTRING::from(spec.display_name),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            if spec.automatic {
                SERVICE_AUTO_START
            } else {
                SERVICE_DEMAND_START
            },
            SERVICE_ERROR_NORMAL,
            &HSTRING::from(command),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            account
                .as_ref()
                .map_or(PCWSTR::null(), |name| PCWSTR(name.as_ptr())),
            PCWSTR::null(),
        )
    }
    .map(Handle)
    .map_err(|error| failed("create_service", &error))?;
    configure(&service, spec)
}

fn wait_stopped(service: &Handle, timeout: Duration) -> Result<(), ServiceError> {
    let started = Instant::now();
    loop {
        let mut status = SERVICE_STATUS::default();
        unsafe { QueryServiceStatus(service.0, &raw mut status) }
            .map_err(|error| failed("query_service_status", &error))?;
        if status.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(ServiceError {
                stage: "wait_service_stopped",
                code: 1053,
            });
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

pub fn uninstall(name: &str) -> Result<(), ServiceError> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let service = unsafe {
        OpenServiceW(
            scm.0,
            &HSTRING::from(name),
            DELETE | SERVICE_STOP | SERVICE_QUERY_STATUS,
        )
    }
    .map(Handle)
    .map_err(|error| failed("open_service", &error))?;
    let mut status = SERVICE_STATUS::default();
    if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &raw mut status) }.is_ok() {
        wait_stopped(&service, Duration::from_secs(30))?;
    }
    unsafe { DeleteService(service.0) }.map_err(|error| failed("delete_service", &error))
}

fn group_name(sid_text: &str) -> Result<String, ServiceError> {
    let mut sid = PSID::default();
    unsafe { ConvertStringSidToSidW(&HSTRING::from(sid_text), &raw mut sid) }
        .map_err(|error| failed("convert_group_sid", &error))?;
    let mut name = vec![0u16; 256];
    let mut domain = vec![0u16; 256];
    let mut name_length: u32 = 256;
    let mut domain_length: u32 = 256;
    let mut usage = SID_NAME_USE::default();
    let looked_up = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &raw mut name_length,
            Some(PWSTR(domain.as_mut_ptr())),
            &raw mut domain_length,
            &raw mut usage,
        )
    };
    let _ = unsafe { LocalFree(Some(HLOCAL(sid.0))) };
    looked_up.map_err(|error| failed("lookup_group_name", &error))?;
    let length = usize::try_from(name_length).unwrap_or(0).min(name.len());
    Ok(String::from_utf16_lossy(&name[..length]))
}

fn membership(member_sid: &str, add: bool) -> Result<(), ServiceError> {
    let group = group_name(PERFORMANCE_LOG_USERS)?;
    let mut sid = PSID::default();
    unsafe { ConvertStringSidToSidW(&HSTRING::from(member_sid), &raw mut sid) }
        .map_err(|error| failed("convert_member_sid", &error))?;
    let member = LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid: sid };
    let pointer = (&raw const member).cast::<u8>();
    let status = if add {
        unsafe { NetLocalGroupAddMembers(PCWSTR::null(), &HSTRING::from(&group), 0, pointer, 1) }
    } else {
        unsafe { NetLocalGroupDelMembers(PCWSTR::null(), &HSTRING::from(&group), 0, pointer, 1) }
    };
    let _ = unsafe { LocalFree(Some(HLOCAL(sid.0))) };
    if status == NERR_SUCCESS
        || (add && status == ERROR_MEMBER_IN_ALIAS)
        || (!add && status == ERROR_MEMBER_NOT_IN_ALIAS)
    {
        Ok(())
    } else {
        Err(ServiceError {
            stage: if add {
                "add_performance_log_users"
            } else {
                "remove_performance_log_users"
            },
            code: status,
        })
    }
}

pub fn add_to_performance_log_users(member_sid: &str) -> Result<(), ServiceError> {
    membership(member_sid, true)
}

pub fn remove_from_performance_log_users(member_sid: &str) -> Result<(), ServiceError> {
    membership(member_sid, false)
}

pub fn secure_directory(path: &str, sddl: &str) -> Result<(), ServiceError> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::core::BOOL;
    std::fs::create_dir_all(path).map_err(|error| ServiceError {
        stage: "create_journal_directory",
        code: u32::try_from(error.raw_os_error().unwrap_or(0)).unwrap_or(0),
    })?;
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &raw mut descriptor,
            None,
        )
    }
    .map_err(|error| failed("convert_journal_sddl", &error))?;
    let mut present = BOOL::default();
    let mut defaulted = BOOL::default();
    let mut dacl: *mut ACL = core::ptr::null_mut();
    let got = unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        )
    };
    let status = if got.is_ok() {
        unsafe {
            SetNamedSecurityInfoW(
                &HSTRING::from(path),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(dacl.cast_const()),
                None,
            )
        }
    } else {
        ERROR_SUCCESS
    };
    let _ = unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    got.map_err(|error| failed("journal_dacl", &error))?;
    if status != ERROR_SUCCESS {
        return Err(ServiceError {
            stage: "set_journal_dacl",
            code: status.0,
        });
    }
    Ok(())
}
