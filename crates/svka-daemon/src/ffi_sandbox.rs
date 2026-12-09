use std::fs::File;
use std::os::windows::io::FromRawHandle;

use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, HLOCAL, LocalFree,
    SetHandleInformation, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows::Win32::Security::{FreeSid, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::ffi_service::ServiceError;

fn failed(stage: &'static str, error: &windows::core::Error) -> ServiceError {
    ServiceError {
        stage,
        code: u32::from_ne_bytes(error.code().0.to_ne_bytes()),
    }
}

struct Sid(PSID, bool);

impl Drop for Sid {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            if self.1 {
                let _ = unsafe { FreeSid(self.0) };
            } else {
                let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
            }
        }
    }
}

fn profile(name: &str) -> Result<Sid, ServiceError> {
    let wide = HSTRING::from(name);
    match unsafe { CreateAppContainerProfile(&wide, &wide, &wide, None) } {
        Ok(sid) => Ok(Sid(sid, true)),
        Err(_) => unsafe { DeriveAppContainerSidFromAppContainerName(&wide) }
            .map(|sid| Sid(sid, true))
            .map_err(|error| failed("derive_appcontainer_sid", &error)),
    }
}

fn sid_text(sid: &Sid) -> Result<String, ServiceError> {
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid.0, &raw mut text) }
        .map_err(|error| failed("convert_appcontainer_sid", &error))?;
    let value = unsafe { text.to_string() }.unwrap_or_default();
    let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    Ok(value)
}

pub fn appcontainer_sid(name: &str) -> Result<String, ServiceError> {
    sid_text(&profile(name)?)
}

pub fn delete_appcontainer(name: &str) -> Result<(), ServiceError> {
    unsafe { DeleteAppContainerProfile(&HSTRING::from(name)) }
        .map_err(|error| failed("delete_appcontainer", &error))
}

pub struct Sandboxed {
    process: HANDLE,
    pub stdin: Option<File>,
    pub stdout: File,
    pub container_sid: String,
}

unsafe impl Send for Sandboxed {}

impl Sandboxed {
    pub fn wait(&mut self) -> Result<u32, ServiceError> {
        self.stdin = None;
        let waited = unsafe { WaitForSingleObject(self.process, INFINITE) };
        if waited != WAIT_OBJECT_0 {
            return Err(ServiceError {
                stage: "wait_sandboxed",
                code: waited.0,
            });
        }
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(self.process, &raw mut code) }
            .map_err(|error| failed("sandboxed_exit_code", &error))?;
        Ok(code)
    }
}

impl Drop for Sandboxed {
    fn drop(&mut self) {
        let _ = unsafe { TerminateProcess(self.process, 1) };
        let _ = unsafe { CloseHandle(self.process) };
    }
}

fn pipe() -> Result<(HANDLE, HANDLE), ServiceError> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: core::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let mut read = HANDLE::default();
    let mut write = HANDLE::default();
    unsafe {
        CreatePipe(
            &raw mut read,
            &raw mut write,
            Some(&raw const attributes),
            0,
        )
    }
    .map_err(|error| failed("create_pipe", &error))?;
    Ok((read, write))
}

fn keep_private(handle: HANDLE) -> Result<(), ServiceError> {
    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS::default()) }
        .map_err(|error| failed("pipe_inheritance", &error))
}

struct Attributes(Vec<u8>);

impl Attributes {
    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.0.as_mut_ptr().cast())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        let list = self.list();
        unsafe { DeleteProcThreadAttributeList(list) };
    }
}

fn attributes() -> Result<Attributes, ServiceError> {
    let mut size = 0usize;
    let _ = unsafe { InitializeProcThreadAttributeList(None, 2, None, &raw mut size) };
    let mut buffer = Attributes(vec![0u8; size]);
    let list = buffer.list();
    unsafe { InitializeProcThreadAttributeList(Some(list), 2, None, &raw mut size) }
        .map_err(|error| failed("attribute_list", &error))?;
    Ok(buffer)
}

pub fn spawn_sandboxed(
    name: &str,
    executable: &str,
    arguments: &[&str],
) -> Result<Sandboxed, ServiceError> {
    let sid = profile(name)?;
    let container_sid = sid_text(&sid)?;
    let (child_in, parent_in) = pipe()?;
    let (parent_out, child_out) = pipe()?;
    keep_private(parent_in)?;
    keep_private(parent_out)?;
    let mut capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        ..SECURITY_CAPABILITIES::default()
    };
    let inherited = [child_in, child_out];
    let mut list = attributes()?;
    let attribute_list = list.list();
    unsafe {
        UpdateProcThreadAttribute(
            attribute_list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            Some((&raw mut capabilities).cast_const().cast()),
            core::mem::size_of::<SECURITY_CAPABILITIES>(),
            None,
            None,
        )
    }
    .map_err(|error| failed("security_capabilities", &error))?;
    unsafe {
        UpdateProcThreadAttribute(
            attribute_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(inherited.as_ptr().cast()),
            core::mem::size_of_val(&inherited),
            None,
            None,
        )
    }
    .map_err(|error| failed("handle_list", &error))?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = u32::try_from(core::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = child_in;
    startup.StartupInfo.hStdOutput = child_out;
    startup.StartupInfo.hStdError = child_out;
    startup.lpAttributeList = attribute_list;
    let mut command = format!("\"{executable}\"");
    for argument in arguments {
        command.push_str(" \"");
        command.push_str(argument);
        command.push('"');
    }
    let mut command: Vec<u16> = command.encode_utf16().chain(Some(0)).collect();
    let mut information = PROCESS_INFORMATION::default();
    let created = unsafe {
        CreateProcessW(
            &HSTRING::from(executable),
            Some(PWSTR(command.as_mut_ptr())),
            None,
            None,
            true,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            (&raw const startup).cast(),
            &raw mut information,
        )
    };
    let _ = unsafe { CloseHandle(child_in) };
    let _ = unsafe { CloseHandle(child_out) };
    if let Err(error) = created {
        let _ = unsafe { CloseHandle(parent_in) };
        let _ = unsafe { CloseHandle(parent_out) };
        return Err(failed("create_sandboxed_process", &error));
    }
    let _ = unsafe { CloseHandle(information.hThread) };
    let stdin = unsafe { File::from_raw_handle(parent_in.0) };
    let stdout = unsafe { File::from_raw_handle(parent_out.0) };
    Ok(Sandboxed {
        process: information.hProcess,
        stdin: Some(stdin),
        stdout,
        container_sid,
    })
}
