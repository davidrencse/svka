#![allow(unsafe_code)]

use std::fmt;
use std::io::{self, Read, Write};
use std::time::Duration;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, LookupAccountNameW,
    PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
    SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken,
    OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

const BUFFER_BYTES: u32 = 65_536;
const PIPE_STAGE_LIMIT: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeError {
    pub stage: &'static str,
    pub code: u32,
}

impl PipeError {
    fn new(stage: &'static str, error: &windows::core::Error) -> Self {
        Self {
            stage,
            code: win32_code(error),
        }
    }

    #[must_use]
    pub const fn is_access_denied(&self) -> bool {
        self.code == 5
    }
}

impl fmt::Display for PipeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} failed with Windows error {}",
            self.stage, self.code
        )
    }
}

impl std::error::Error for PipeError {}

fn win32_code(error: &windows::core::Error) -> u32 {
    let value = error.code().0.cast_unsigned();
    if value & 0xFFFF_0000 == 0x8007_0000 {
        value & 0xFFFF
    } else {
        value
    }
}

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

fn event() -> Result<Owned, PipeError> {
    unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map(Owned)
        .map_err(|error| PipeError::new("create_event", &error))
}

fn millis(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1)
}

fn token_sid(process: HANDLE) -> Result<String, PipeError> {
    let mut token_raw = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token_raw) }
        .map_err(|error| PipeError::new("open_process_token", &error))?;
    let token = Owned(token_raw);
    let mut needed: u32 = 0;
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &raw mut needed) };
    let words = usize::try_from(needed).unwrap_or(0).div_ceil(8).max(8);
    let mut buffer = vec![0u64; words];
    let capacity = u32::try_from(words * 8).unwrap_or(u32::MAX);
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            capacity,
            &raw mut needed,
        )
    }
    .map_err(|error| PipeError::new("get_token_information", &error))?;
    let user = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read() };
    sid_text(user.User.Sid)
}

fn sid_text(sid: PSID) -> Result<String, PipeError> {
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &raw mut text) }
        .map_err(|error| PipeError::new("convert_sid", &error))?;
    let result = unsafe { text.to_string() }.map_err(|_| PipeError {
        stage: "convert_sid",
        code: 0,
    });
    let _ = unsafe { LocalFree(Some(HLOCAL(text.as_ptr().cast()))) };
    result
}

fn process_sid(pid: u32) -> Result<String, PipeError> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map(Owned)
        .map_err(|error| PipeError::new("open_process", &error))?;
    token_sid(process.0)
}

pub fn current_user_sid() -> Result<String, PipeError> {
    token_sid(unsafe { GetCurrentProcess() })
}

pub fn account_sid(account: &str) -> Result<String, PipeError> {
    let name = HSTRING::from(account);
    let mut sid_bytes: u32 = 0;
    let mut domain_chars: u32 = 0;
    let mut usage = SID_NAME_USE::default();
    let _ = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            &name,
            None,
            &raw mut sid_bytes,
            None,
            &raw mut domain_chars,
            &raw mut usage,
        )
    };
    if sid_bytes == 0 {
        return Err(PipeError {
            stage: "lookup_account_name",
            code: 1332,
        });
    }
    let words = usize::try_from(sid_bytes).unwrap_or(0).div_ceil(8).max(1);
    let mut sid = vec![0u64; words];
    let mut domain = vec![0u16; usize::try_from(domain_chars).unwrap_or(0).max(1)];
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            &name,
            Some(PSID(sid.as_mut_ptr().cast())),
            &raw mut sid_bytes,
            Some(PWSTR(domain.as_mut_ptr())),
            &raw mut domain_chars,
            &raw mut usage,
        )
    }
    .map_err(|error| PipeError::new("lookup_account_name", &error))?;
    sid_text(PSID(sid.as_mut_ptr().cast()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerCheck {
    Any,
    Sids(Vec<String>),
    Service(String),
}

impl PeerCheck {
    fn admits(&self, stream: &PipeStream) -> bool {
        match self {
            Self::Any => true,
            Self::Sids(allowed) => stream
                .peer_sid
                .as_ref()
                .is_some_and(|sid| allowed.iter().any(|candidate| candidate == sid)),
            Self::Service(name) => service_pid(name).is_ok_and(|pid| pid == stream.peer_pid),
        }
    }
}

pub fn service_pid(name: &str) -> Result<u32, PipeError> {
    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|error| PipeError::new("open_service_manager", &error))?;
    let manager = Scm(manager);
    let service = unsafe { OpenServiceW(manager.0, &HSTRING::from(name), SERVICE_QUERY_STATUS) }
        .map_err(|error| PipeError::new("open_service", &error))?;
    let service = Scm(service);
    let mut buffer = vec![0u8; size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed: u32 = 0;
    unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            Some(&mut buffer),
            &raw mut needed,
        )
    }
    .map_err(|error| PipeError::new("query_service_status", &error))?;
    let status = unsafe {
        buffer
            .as_ptr()
            .cast::<SERVICE_STATUS_PROCESS>()
            .read_unaligned()
    };
    if status.dwProcessId == 0 {
        return Err(PipeError {
            stage: "service_not_running",
            code: 1062,
        });
    }
    Ok(status.dwProcessId)
}

struct Scm(SC_HANDLE);

impl Drop for Scm {
    fn drop(&mut self) {
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

pub struct PipeStream {
    handle: Owned,
    read_event: Owned,
    write_event: Owned,
    server: bool,
    peer_pid: u32,
    peer_sid: Option<String>,
}

unsafe impl Send for PipeStream {}

impl PipeStream {
    fn wrap(handle: Owned, server: bool) -> Result<Self, PipeError> {
        let mut pid: u32 = 0;
        if server {
            unsafe { GetNamedPipeClientProcessId(handle.0, &raw mut pid) }
                .map_err(|error| PipeError::new("client_process_id", &error))?;
        } else {
            unsafe { GetNamedPipeServerProcessId(handle.0, &raw mut pid) }
                .map_err(|error| PipeError::new("server_process_id", &error))?;
        }
        let peer_sid = process_sid(pid).ok();
        Ok(Self {
            handle,
            read_event: event()?,
            write_event: event()?,
            server,
            peer_pid: pid,
            peer_sid,
        })
    }

    #[must_use]
    pub const fn peer_pid(&self) -> u32 {
        self.peer_pid
    }

    #[must_use]
    pub fn peer_sid(&self) -> Option<&str> {
        self.peer_sid.as_deref()
    }

    pub fn peer_is_administrator(&self) -> Result<bool, PipeError> {
        if !self.server {
            return Err(PipeError {
                stage: "peer_membership",
                code: 0,
            });
        }
        let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        let administrators = PSID(sid.as_mut_ptr().cast());
        unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                None,
                Some(administrators),
                &raw mut size,
            )
        }
        .map_err(|error| PipeError::new("administrators_sid", &error))?;
        unsafe { ImpersonateNamedPipeClient(self.handle.0) }
            .map_err(|error| PipeError::new("impersonate_client", &error))?;
        let mut token = HANDLE::default();
        let thread = unsafe { GetCurrentThread() };
        let opened = unsafe { OpenThreadToken(thread, TOKEN_QUERY, true, &raw mut token) };
        let reverted = unsafe { RevertToSelf() };
        if reverted.is_err() {
            std::process::abort();
        }
        opened.map_err(|error| PipeError::new("client_token", &error))?;
        let token = Owned(token);
        let mut member = windows::core::BOOL::default();
        unsafe { CheckTokenMembership(Some(token.0), administrators, &raw mut member) }
            .map_err(|error| PipeError::new("token_membership", &error))?;
        Ok(member.as_bool())
    }

    fn transfer(&self, read: bool, buffer: *mut u8, length: usize) -> io::Result<usize> {
        let event = if read {
            &self.read_event
        } else {
            &self.write_event
        };
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..OVERLAPPED::default()
        };
        let started = if read {
            let slice = unsafe { std::slice::from_raw_parts_mut(buffer, length) };
            unsafe { ReadFile(self.handle.0, Some(slice), None, Some(&raw mut overlapped)) }
        } else {
            let slice = unsafe { std::slice::from_raw_parts(buffer.cast_const(), length) };
            unsafe { WriteFile(self.handle.0, Some(slice), None, Some(&raw mut overlapped)) }
        };
        if let Err(error) = started
            && win32_code(&error) != ERROR_IO_PENDING.0
        {
            return Err(pipe_io(win32_code(&error)));
        }
        let mut transferred: u32 = 0;
        unsafe {
            GetOverlappedResult(
                self.handle.0,
                &raw const overlapped,
                &raw mut transferred,
                true,
            )
        }
        .map_err(|error| pipe_io(win32_code(&error)))?;
        Ok(usize::try_from(transferred).unwrap_or(0))
    }
}

fn pipe_io(code: u32) -> io::Error {
    if code == ERROR_BROKEN_PIPE.0 || code == ERROR_NO_DATA.0 || code == ERROR_PIPE_NOT_CONNECTED.0
    {
        io::Error::new(io::ErrorKind::BrokenPipe, format!("pipe closed ({code})"))
    } else if code == ERROR_OPERATION_ABORTED.0 {
        io::Error::new(io::ErrorKind::Interrupted, "pipe i/o cancelled")
    } else {
        io::Error::other(format!("pipe i/o failed with Windows error {code}"))
    }
}

impl Read for PipeStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let length = buffer
            .len()
            .min(usize::try_from(BUFFER_BYTES).unwrap_or(65_536));
        match self.transfer(true, buffer.as_mut_ptr(), length) {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
            other => other,
        }
    }
}

impl Write for PipeStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let length = buffer
            .len()
            .min(usize::try_from(BUFFER_BYTES).unwrap_or(65_536));
        self.transfer(false, buffer.as_ptr().cast_mut(), length)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        if self.server {
            let _ = unsafe { DisconnectNamedPipe(self.handle.0) };
        }
    }
}

pub struct PipeListener {
    name: HSTRING,
    sddl: HSTRING,
    peers: PeerCheck,
    pending: Option<(Owned, Owned, Box<OVERLAPPED>)>,
    first: bool,
    pub rejected: u64,
}

impl PipeListener {
    pub fn new(name: &str, sddl: &str, peers: PeerCheck) -> Result<Self, PipeError> {
        let mut listener = Self {
            name: HSTRING::from(name),
            sddl: HSTRING::from(sddl),
            peers,
            pending: None,
            first: true,
            rejected: 0,
        };
        listener.arm()?;
        Ok(listener)
    }

    fn instance(&mut self) -> Result<Owned, PipeError> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &self.sddl,
                SDDL_REVISION_1,
                &raw mut descriptor,
                None,
            )
        }
        .map_err(|error| PipeError::new("security_descriptor", &error))?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if self.first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let handle = unsafe {
            CreateNamedPipeW(
                &self.name,
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER_BYTES,
                BUFFER_BYTES,
                0,
                Some(&raw const attributes),
            )
        };
        let _ = unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
        if handle == INVALID_HANDLE_VALUE {
            let error = windows::core::Error::from_thread();
            return Err(PipeError::new("create_named_pipe", &error));
        }
        self.first = false;
        Ok(Owned(handle))
    }

    fn arm(&mut self) -> Result<(), PipeError> {
        let handle = self.instance()?;
        let signal = event()?;
        let mut overlapped = Box::new(OVERLAPPED {
            hEvent: signal.0,
            ..OVERLAPPED::default()
        });
        let started = unsafe { ConnectNamedPipe(handle.0, Some(&raw mut *overlapped)) };
        if let Err(error) = started {
            let code = win32_code(&error);
            if code == ERROR_PIPE_CONNECTED.0 {
                let _ = unsafe { windows::Win32::System::Threading::SetEvent(signal.0) };
            } else if code != ERROR_IO_PENDING.0 {
                return Err(PipeError::new("connect_named_pipe", &error));
            }
        }
        self.pending = Some((handle, signal, overlapped));
        Ok(())
    }

    pub fn accept(&mut self, timeout: Duration) -> Result<Option<PipeStream>, PipeError> {
        let Some((_, signal, _)) = self.pending.as_ref() else {
            self.arm()?;
            return Ok(None);
        };
        let waited = unsafe { WaitForSingleObject(signal.0, millis(timeout)) };
        if waited == WAIT_TIMEOUT {
            return Ok(None);
        }
        if waited != WAIT_OBJECT_0 {
            let error = windows::core::Error::from_thread();
            return Err(PipeError::new("wait_connect", &error));
        }
        let Some((handle, _signal, _overlapped)) = self.pending.take() else {
            return Ok(None);
        };
        self.arm()?;
        match PipeStream::wrap(handle, true) {
            Ok(stream) if self.peers.admits(&stream) => Ok(Some(stream)),
            Ok(_) | Err(_) => {
                self.rejected = self.rejected.saturating_add(1);
                Ok(None)
            }
        }
    }
}

impl Drop for PipeListener {
    fn drop(&mut self) {
        if let Some((handle, _signal, overlapped)) = self.pending.take() {
            let _ = unsafe { CancelIoEx(handle.0, Some(&raw const *overlapped)) };
            let mut transferred: u32 = 0;
            let _ = unsafe {
                GetOverlappedResult(handle.0, &raw const *overlapped, &raw mut transferred, true)
            };
        }
    }
}

pub fn connect(name: &str, timeout: Duration, server: &PeerCheck) -> Result<PipeStream, PipeError> {
    let path = HSTRING::from(name);
    let flags: FILE_FLAGS_AND_ATTRIBUTES =
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    let mut attempts = 0usize;
    loop {
        attempts += 1;
        match unsafe {
            CreateFileW(
                &path,
                (GENERIC_READ | GENERIC_WRITE).0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        } {
            Ok(handle) => {
                let stream = PipeStream::wrap(Owned(handle), false)?;
                if !server.admits(&stream) {
                    return Err(PipeError {
                        stage: "server_identity",
                        code: 5,
                    });
                }
                return Ok(stream);
            }
            Err(error)
                if win32_code(&error) == ERROR_PIPE_BUSY.0 && attempts < PIPE_STAGE_LIMIT =>
            {
                if !unsafe { WaitNamedPipeW(&path, millis(timeout)) }.as_bool() {
                    let error = windows::core::Error::from_thread();
                    return Err(PipeError::new("wait_named_pipe", &error));
                }
            }
            Err(error) => return Err(PipeError::new("open_pipe", &error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pipe_round_trips_frames_between_threads_of_this_process() {
        if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
            return;
        }
        let name = format!(r"\\.\pipe\svka-test-{}", std::process::id());
        let me = current_user_sid().expect("own sid");
        let sddl = format!("D:P(A;;GA;;;{me})");
        let mut listener =
            PipeListener::new(&name, &sddl, PeerCheck::Sids(vec![me.clone()])).expect("listen");
        let client_name = name.clone();
        let expected = PeerCheck::Sids(vec![me.clone()]);
        let client = std::thread::spawn(move || {
            let mut stream =
                connect(&client_name, Duration::from_secs(5), &expected).expect("connect");
            crate::write_frame(
                &mut stream,
                &crate::Message::Request {
                    method: "status".to_owned(),
                },
            )
            .expect("write");
            crate::read_frame(&mut stream).expect("reply")
        });
        let mut accepted = None;
        for _ in 0..50 {
            if let Some(stream) = listener.accept(Duration::from_millis(100)).expect("accept") {
                accepted = Some(stream);
                break;
            }
        }
        let mut server = accepted.expect("client arrived");
        assert_eq!(server.peer_sid(), Some(me.as_str()));
        assert_eq!(server.peer_pid(), std::process::id());
        let request = crate::read_frame(&mut server).expect("request");
        assert_eq!(
            request,
            crate::Message::Request {
                method: "status".to_owned()
            }
        );
        let big = "x".repeat(300_000);
        crate::write_frame(
            &mut server,
            &crate::Message::Response {
                ok: true,
                body: serde_json::Value::String(big.clone()),
            },
        )
        .expect("respond");
        let reply = client.join().expect("client thread");
        assert_eq!(
            reply,
            crate::Message::Response {
                ok: true,
                body: serde_json::Value::String(big)
            }
        );
    }

    #[test]
    fn a_second_first_instance_and_an_unlisted_peer_are_refused() {
        if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
            return;
        }
        let name = format!(r"\\.\pipe\svka-test-squat-{}", std::process::id());
        let me = current_user_sid().expect("own sid");
        let sddl = format!("D:P(A;;GA;;;{me})");
        let _listener =
            PipeListener::new(&name, &sddl, PeerCheck::Sids(vec![me.clone()])).expect("listen");
        assert!(PipeListener::new(&name, &sddl, PeerCheck::Any).is_err());
        let refused = connect(
            &name,
            Duration::from_secs(1),
            &PeerCheck::Sids(vec!["S-1-5-18".to_owned()]),
        );
        assert!(refused.is_err_and(|error| error.stage == "server_identity"));
    }
}
