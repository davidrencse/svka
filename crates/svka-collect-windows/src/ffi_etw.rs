use core::ffi::c_void;
use core::mem::size_of;
use std::sync::mpsc::Sender;
use std::thread::JoinHandle;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_PROPERTY_INFO, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
    PROPERTY_DATA_DESCRIPTOR, ProcessTrace, PropertyStruct, StartTraceW, TRACE_EVENT_INFO,
    TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize, WNODE_FLAG_TRACED_GUID,
};
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

use crate::etw_decode::{
    DNS_CLIENT_PROVIDER, FIREWALL_PROVIDER, KERNEL_NETWORK_KEYWORD_IPV4,
    KERNEL_NETWORK_KEYWORD_IPV6, KERNEL_NETWORK_PROVIDER, KERNEL_PROCESS_KEYWORD_PROCESS,
    KERNEL_PROCESS_PROVIDER, MAX_PROPERTIES, TraceEvent, decode_dns_query, decode_firewall_change,
    decode_kernel_network, decode_kernel_process,
};

const SESSION_NAME: &str = "svka-monitor-kernel-network";
const TRACE_LEVEL_INFORMATION: u8 = 4;
const CLIENT_CONTEXT_SYSTEM_TIME: u32 = 2;
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;
const MAX_PROPERTY_BYTES: u32 = 65_536;

fn property(record: &EVENT_RECORD, name: &str) -> Option<Vec<u8>> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let descriptor = [PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    }];
    let mut size = 0u32;
    let status = unsafe { TdhGetPropertySize(record, None, &descriptor, &raw mut size) };
    if status != 0 || size == 0 || size > MAX_PROPERTY_BYTES {
        return None;
    }
    let mut buffer = vec![0u8; usize::try_from(size).ok()?];
    let status = unsafe { TdhGetProperty(record, None, &descriptor, &mut buffer) };
    (status == 0).then_some(buffer)
}

type Context = Sender<TraceEvent>;

#[derive(Debug)]
pub struct EtwError {
    pub stage: &'static str,
    pub code: u32,
}

impl EtwError {
    pub fn denied(&self) -> bool {
        self.code == ERROR_ACCESS_DENIED.0
    }
}

struct Properties(Vec<u64>);

impl Properties {
    fn new() -> Self {
        let name_bytes = (SESSION_NAME.len() + 1) * 2;
        let total = size_of::<EVENT_TRACE_PROPERTIES>() + name_bytes;
        let mut buffer = vec![0u64; total.div_ceil(8)];
        let properties = buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        if let Some(properties) = unsafe { properties.as_mut() } {
            properties.Wnode.BufferSize = u32::try_from(total).unwrap_or(u32::MAX);
            properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            properties.Wnode.ClientContext = CLIENT_CONTEXT_SYSTEM_TIME;
            properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            properties.FlushTimer = 1;
            properties.LoggerNameOffset =
                u32::try_from(size_of::<EVENT_TRACE_PROPERTIES>()).unwrap_or(u32::MAX);
        }
        Self(buffer)
    }

    fn pointer(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.0.as_mut_ptr().cast()
    }
}

const MAX_EVENT_INFO_BYTES: u32 = 262_144;

fn all_properties(record: &EVENT_RECORD) -> Vec<(String, u16, Vec<u8>)> {
    let mut size: u32 = 0;
    let _ = unsafe { TdhGetEventInformation(record, None, None, &raw mut size) };
    if size == 0 || size > MAX_EVENT_INFO_BYTES {
        return Vec::new();
    }
    let words = usize::try_from(size).unwrap_or(0).div_ceil(8);
    let mut buffer = vec![0u64; words];
    let info = buffer.as_mut_ptr().cast::<TRACE_EVENT_INFO>();
    if unsafe { TdhGetEventInformation(record, None, Some(info), &raw mut size) } != 0 {
        return Vec::new();
    }
    let raw: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
    let read_u32 = |offset: usize| {
        raw.get(offset..offset + 4)
            .and_then(|slice| slice.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let count = read_u32(core::mem::offset_of!(
        TRACE_EVENT_INFO,
        TopLevelPropertyCount
    ))
    .and_then(|value| usize::try_from(value).ok())
    .unwrap_or(0)
    .min(MAX_PROPERTIES);
    let array = core::mem::offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
    let entry_size = size_of::<EVENT_PROPERTY_INFO>();
    let mut properties = Vec::new();
    for index in 0..count {
        let start = array + index * entry_size;
        let Some(slice) = raw.get(start..start + entry_size) else {
            break;
        };
        let entry =
            unsafe { core::ptr::read_unaligned(slice.as_ptr().cast::<EVENT_PROPERTY_INFO>()) };
        if entry.Flags.0 & PropertyStruct.0 != 0 {
            continue;
        }
        let in_type = unsafe { entry.Anonymous1.nonStructType }.InType;
        let name_start = usize::try_from(entry.NameOffset).unwrap_or(usize::MAX);
        let Some(tail) = raw.get(name_start..) else {
            continue;
        };
        let units: Vec<u16> = tail
            .chunks_exact(2)
            .take(256)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        let name = String::from_utf16_lossy(&units);
        if let Some(value) = property(record, &name) {
            properties.push((name, in_type, value));
        }
    }
    properties
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    let Some(record) = (unsafe { record.as_ref() }) else {
        return;
    };
    let length = usize::from(record.UserDataLength);
    if record.UserData.is_null() || length == 0 {
        return;
    }
    let data = unsafe { core::slice::from_raw_parts(record.UserData.cast::<u8>(), length) };
    let header = &record.EventHeader;
    let id = header.EventDescriptor.Id;
    let event = if header.ProviderId == GUID::from_u128(KERNEL_NETWORK_PROVIDER) {
        decode_kernel_network(id, data, header.TimeStamp).map(TraceEvent::Connection)
    } else if header.ProviderId == GUID::from_u128(KERNEL_PROCESS_PROVIDER) {
        decode_kernel_process(id, &|name| property(record, name), header.TimeStamp)
    } else if header.ProviderId == GUID::from_u128(FIREWALL_PROVIDER) {
        Some(decode_firewall_change(
            id,
            header.ProcessId,
            &all_properties(record),
            header.TimeStamp,
        ))
    } else if header.ProviderId == GUID::from_u128(DNS_CLIENT_PROVIDER) {
        decode_dns_query(id, header.ProcessId, data, header.TimeStamp).map(TraceEvent::DnsQuery)
    } else {
        None
    };
    let Some(event) = event else {
        return;
    };
    if let Some(sender) = unsafe { record.UserContext.cast::<Context>().as_ref() } {
        let _ = sender.send(event);
    }
}

fn stop_existing() {
    let mut properties = Properties::new();
    let _ = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            &HSTRING::from(SESSION_NAME),
            properties.pointer(),
            EVENT_TRACE_CONTROL_STOP,
        )
    };
}

fn start_session() -> Result<CONTROLTRACE_HANDLE, EtwError> {
    let mut retried = false;
    loop {
        let mut properties = Properties::new();
        let mut control = CONTROLTRACE_HANDLE::default();
        let status = unsafe {
            StartTraceW(
                &raw mut control,
                &HSTRING::from(SESSION_NAME),
                properties.pointer(),
            )
        };
        if status.0 == 0 {
            return Ok(control);
        }
        if status == ERROR_ALREADY_EXISTS && !retried {
            stop_existing();
            retried = true;
            continue;
        }
        return Err(EtwError {
            stage: "start_trace",
            code: status.0,
        });
    }
}

fn enable(control: CONTROLTRACE_HANDLE, provider: u128, keywords: u64) -> u32 {
    let provider = GUID::from_u128(provider);
    let status = unsafe {
        EnableTraceEx2(
            control,
            &raw const provider,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION,
            keywords,
            0,
            0,
            None,
        )
    };
    status.0
}

pub struct EventTrace {
    control: CONTROLTRACE_HANDLE,
    trace: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    context: Box<Context>,
    name: Vec<u16>,
}

impl EventTrace {
    pub fn start(sender: Sender<TraceEvent>) -> Result<Self, EtwError> {
        let control = start_session()?;
        let status = enable(
            control,
            KERNEL_NETWORK_PROVIDER,
            KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6,
        );
        let dns_status = enable(control, DNS_CLIENT_PROVIDER, u64::MAX);
        let process_status = enable(
            control,
            KERNEL_PROCESS_PROVIDER,
            KERNEL_PROCESS_KEYWORD_PROCESS,
        );
        let _ = enable(control, FIREWALL_PROVIDER, u64::MAX);
        let mut trace = Self {
            control,
            trace: PROCESSTRACE_HANDLE {
                Value: INVALID_PROCESSTRACE_HANDLE,
            },
            thread: None,
            context: Box::new(sender),
            name: SESSION_NAME.encode_utf16().chain(Some(0)).collect(),
        };
        if status != 0 {
            return Err(EtwError {
                stage: "enable_kernel_network",
                code: status,
            });
        }
        if dns_status != 0 {
            return Err(EtwError {
                stage: "enable_dns_client",
                code: dns_status,
            });
        }
        if process_status != 0 {
            return Err(EtwError {
                stage: "enable_kernel_process",
                code: process_status,
            });
        }
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(trace.name.as_mut_ptr()),
            ..EVENT_TRACE_LOGFILEW::default()
        };
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        logfile.Context = (&raw const *trace.context).cast_mut().cast::<c_void>();
        trace.trace = unsafe { OpenTraceW(&raw mut logfile) };
        if trace.trace.Value == INVALID_PROCESSTRACE_HANDLE {
            return Err(EtwError {
                stage: "open_trace",
                code: unsafe { windows::Win32::Foundation::GetLastError() }.0,
            });
        }
        let handle = trace.trace;
        trace.thread = std::thread::Builder::new()
            .name("svka-etw".to_owned())
            .spawn(move || {
                let _ = unsafe { ProcessTrace(&[handle], None, None) };
            })
            .ok();
        Ok(trace)
    }
}

impl Drop for EventTrace {
    fn drop(&mut self) {
        let mut properties = Properties::new();
        let _ = unsafe {
            ControlTraceW(
                self.control,
                PCWSTR::null(),
                properties.pointer(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        if self.trace.Value != INVALID_PROCESSTRACE_HANDLE {
            let _ = unsafe { CloseTrace(self.trace) };
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
