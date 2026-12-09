use std::ffi::{CStr, CString, c_char, c_int, c_void};

use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::core::{HSTRING, PCSTR};

use crate::stream::StreamPacket;

const ERRBUF: usize = 256;

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: u32,
}

#[repr(C)]
struct Timeval {
    seconds: i32,
    microseconds: i32,
}

#[repr(C)]
struct PacketHeader {
    timestamp: Timeval,
    captured: u32,
    length: u32,
}

type FindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type OpenLive =
    unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut c_void;
type NextEx = unsafe extern "C" fn(*mut c_void, *mut *mut PacketHeader, *mut *const u8) -> c_int;
type Datalink = unsafe extern "C" fn(*mut c_void) -> c_int;
type Close = unsafe extern "C" fn(*mut c_void);
type LibVersion = unsafe extern "C" fn() -> *const c_char;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Device {
    pub name: String,
    pub description: String,
}

pub struct Wpcap {
    module: HMODULE,
    find_all: FindAllDevs,
    free_all: FreeAllDevs,
    open_live: OpenLive,
    next_ex: NextEx,
    datalink: Datalink,
    close: Close,
    version: LibVersion,
}

impl Drop for Wpcap {
    fn drop(&mut self) {
        let _ = unsafe { FreeLibrary(self.module) };
    }
}

fn library_path() -> Option<String> {
    let mut buffer = vec![0u16; 260];
    let length = usize::try_from(unsafe { GetSystemDirectoryW(Some(&mut buffer)) }).ok()?;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    Some(format!(
        "{}\\Npcap\\wpcap.dll",
        String::from_utf16_lossy(&buffer[..length])
    ))
}

fn symbol<T: Copy>(module: HMODULE, name: &'static [u8]) -> Result<T, String> {
    let address = unsafe { GetProcAddress(module, PCSTR(name.as_ptr())) }.ok_or_else(|| {
        format!(
            "wpcap.dll lacks {}",
            String::from_utf8_lossy(&name[..name.len().saturating_sub(1)])
        )
    })?;
    Ok(unsafe { core::mem::transmute_copy::<_, T>(&address) })
}

fn text(pointer: *const c_char) -> String {
    if pointer.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(pointer) }
        .to_string_lossy()
        .into_owned()
}

pub struct Session<'a> {
    library: &'a Wpcap,
    handle: *mut c_void,
    pub link_type: u32,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        unsafe { (self.library.close)(self.handle) };
    }
}

impl Session<'_> {
    pub fn next_packet(&mut self) -> Result<Option<StreamPacket>, String> {
        let mut header: *mut PacketHeader = core::ptr::null_mut();
        let mut data: *const u8 = core::ptr::null();
        let status = unsafe { (self.library.next_ex)(self.handle, &raw mut header, &raw mut data) };
        match status {
            1 => {}
            0 => return Ok(None),
            other => return Err(format!("pcap_next_ex returned {other}")),
        }
        let Some(header) = (unsafe { header.as_ref() }) else {
            return Ok(None);
        };
        let captured = usize::try_from(header.captured)
            .unwrap_or(0)
            .min(crate::MAX_PACKET);
        let bytes = if data.is_null() || captured == 0 {
            Vec::new()
        } else {
            unsafe { core::slice::from_raw_parts(data, captured) }.to_vec()
        };
        let seconds = u64::try_from(header.timestamp.seconds).unwrap_or(0);
        let micros = u64::try_from(header.timestamp.microseconds).unwrap_or(0);
        Ok(Some(StreamPacket {
            timestamp_ns: seconds * 1_000_000_000 + micros * 1_000,
            link_type: self.link_type,
            data: bytes,
        }))
    }
}

impl Wpcap {
    pub fn load() -> Result<Self, String> {
        let path = library_path().ok_or("the system directory could not be read")?;
        if !std::path::Path::new(&path).exists() {
            return Err("Npcap is not installed".to_owned());
        }
        let module = unsafe {
            LoadLibraryExW(
                &HSTRING::from(path.as_str()),
                None,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map_err(|error| format!("{path} could not be loaded: {error}"))?;
        let loaded = (|| {
            Ok::<_, String>(Self {
                module,
                find_all: symbol(module, b"pcap_findalldevs\0")?,
                free_all: symbol(module, b"pcap_freealldevs\0")?,
                open_live: symbol(module, b"pcap_open_live\0")?,
                next_ex: symbol(module, b"pcap_next_ex\0")?,
                datalink: symbol(module, b"pcap_datalink\0")?,
                close: symbol(module, b"pcap_close\0")?,
                version: symbol(module, b"pcap_lib_version\0")?,
            })
        })();
        if loaded.is_err() {
            let _ = unsafe { FreeLibrary(module) };
        }
        loaded
    }

    #[must_use]
    pub fn version(&self) -> String {
        text(unsafe { (self.version)() })
    }

    pub fn devices(&self) -> Result<Vec<Device>, String> {
        let mut errors = [0 as c_char; ERRBUF];
        let mut first: *mut PcapIf = core::ptr::null_mut();
        if unsafe { (self.find_all)(&raw mut first, errors.as_mut_ptr()) } != 0 {
            return Err(text(errors.as_ptr()));
        }
        let mut devices = Vec::new();
        let mut current = first;
        while let Some(device) = unsafe { current.as_ref() } {
            devices.push(Device {
                name: text(device.name),
                description: text(device.description),
            });
            current = device.next;
            if devices.len() >= 256 {
                break;
            }
        }
        if !first.is_null() {
            unsafe { (self.free_all)(first) };
        }
        Ok(devices)
    }

    pub fn open(
        &self,
        device: &str,
        snap_length: u32,
        timeout_ms: u32,
    ) -> Result<Session<'_>, String> {
        let name =
            CString::new(device).map_err(|_| "device name contains a NUL byte".to_owned())?;
        let mut errors = [0 as c_char; ERRBUF];
        let handle = unsafe {
            (self.open_live)(
                name.as_ptr(),
                c_int::try_from(snap_length).unwrap_or(c_int::MAX),
                0,
                c_int::try_from(timeout_ms).unwrap_or(1_000),
                errors.as_mut_ptr(),
            )
        };
        if handle.is_null() {
            return Err(text(errors.as_ptr()));
        }
        let link_type = u32::try_from(unsafe { (self.datalink)(handle) }).unwrap_or(0);
        Ok(Session {
            library: self,
            handle,
            link_type,
        })
    }
}
