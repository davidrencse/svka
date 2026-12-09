use core::ffi::c_void;
use core::mem::ManuallyDrop;
use std::collections::BTreeMap;

use windows::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, GlobalFree, HGLOBAL, NO_ERROR, VARIANT_BOOL,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NET_FW_ACTION, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
    NET_FW_PROFILE_TYPE2, NetFwPolicy2,
};
use windows::Win32::Networking::NetworkListManager::{
    INetworkConnection, INetworkListManager, NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED,
    NLM_NETWORK_CATEGORY_PRIVATE, NLM_NETWORK_CATEGORY_PUBLIC, NetworkListManager,
};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_PROXY_INFO, WinHttpGetDefaultProxyConfiguration,
    WinHttpGetIEProxyConfigForCurrentUser,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_MULTI_SZ,
    RRF_RT_REG_QWORD, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegGetValueW,
    RegOpenKeyExW,
};
use windows::Win32::System::Variant::{VARIANT, VT_DISPATCH};
use windows::Win32::UI::Shell::SHLoadIndirectString;
use windows::core::{HSTRING, Interface, PCWSTR, PWSTR};

use crate::config::{
    Configuration, DohInterfaceServer, DohKnownServer, FirewallAction, FirewallProfile,
    FirewallProfileKind, FirewallRule, FirewallState, HostsFile, InterfaceProfile, NrptRule,
    NrptSource, ProxyConfig, ResolverConfig, RuleStore, is_indirect_string, parse_firewall_rule,
    parse_hosts,
};

const DNSCACHE: &str = "SYSTEM\\CurrentControlSet\\Services\\Dnscache";
const NRPT_POLICY: &str = "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";
const NRPT_LOCAL: &str =
    "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
const DNS_POLICY: &str = "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient";
const FIREWALL_RULES_LOCAL: &str =
    "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
const FIREWALL_RULES_POLICY: &str = "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\FirewallRules";

struct ComApartment {
    initialized: bool,
}

impl ComApartment {
    fn enter() -> Self {
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self {
            initialized: result.is_ok(),
        }
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.initialized {
            unsafe { CoUninitialize() };
        }
    }
}

fn flag(value: windows::core::Result<VARIANT_BOOL>) -> bool {
    value.is_ok_and(VARIANT_BOOL::as_bool)
}

fn action(value: windows::core::Result<NET_FW_ACTION>) -> FirewallAction {
    match value.ok() {
        Some(NET_FW_ACTION_ALLOW) => FirewallAction::Allow,
        Some(NET_FW_ACTION_BLOCK) => FirewallAction::Block,
        _ => FirewallAction::Unknown,
    }
}

fn com_rule_count(policy: &INetFwPolicy2) -> Option<u32> {
    let enumerator = unsafe { policy.Rules() }
        .and_then(|rules| unsafe { rules._NewEnum() })
        .and_then(|unknown| unknown.cast::<IEnumVARIANT>())
        .ok()?;
    let mut count: u32 = 0;
    loop {
        let mut batch = [VARIANT::default()];
        let mut fetched: u32 = 0;
        let status = unsafe { enumerator.Next(&mut batch, &raw mut fetched) };
        if status.is_err() || fetched == 0 {
            break;
        }
        if is_rule(&batch[0]) {
            count += 1;
        }
    }
    Some(count)
}

fn is_rule(variant: &VARIANT) -> bool {
    let inner = unsafe { &variant.Anonymous.Anonymous };
    if inner.vt != VT_DISPATCH {
        return false;
    }
    let dispatch: &ManuallyDrop<Option<windows::Win32::System::Com::IDispatch>> =
        unsafe { &inner.Anonymous.pdispVal };
    dispatch
        .as_ref()
        .is_some_and(|dispatch| dispatch.cast::<INetFwRule>().is_ok())
}

fn registry_rules(path: &str, store: RuleStore) -> Vec<FirewallRule> {
    let Some(key) = RegistryKey::open(HKEY_LOCAL_MACHINE, path) else {
        return Vec::new();
    };
    key.string_values()
        .into_iter()
        .map(|(id, text)| parse_firewall_rule(&id, store, &text))
        .collect()
}

fn interface_profiles(errors: &mut Vec<String>) -> Vec<InterfaceProfile> {
    let manager: INetworkListManager =
        match unsafe { CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL) } {
            Ok(manager) => manager,
            Err(error) => {
                errors.push(format!("network_list: {}", error.code()));
                return Vec::new();
            }
        };
    let connections = match unsafe { manager.GetNetworkConnections() } {
        Ok(connections) => connections,
        Err(error) => {
            errors.push(format!("network_connections: {}", error.code()));
            return Vec::new();
        }
    };
    let mut output = Vec::new();
    loop {
        let mut slot: [Option<INetworkConnection>; 1] = [None];
        let mut fetched: u32 = 0;
        let status = unsafe { connections.Next(&mut slot, Some(&raw mut fetched)) };
        if status.is_err() || fetched == 0 {
            break;
        }
        let Some(connection) = slot[0].take() else {
            break;
        };
        let Ok(adapter) = (unsafe { connection.GetAdapterId() }) else {
            continue;
        };
        let Ok(network) = (unsafe { connection.GetNetwork() }) else {
            continue;
        };
        let profile = match unsafe { network.GetCategory() } {
            Ok(NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED) => FirewallProfileKind::Domain,
            Ok(NLM_NETWORK_CATEGORY_PRIVATE) => FirewallProfileKind::Private,
            Ok(NLM_NETWORK_CATEGORY_PUBLIC) => FirewallProfileKind::Public,
            _ => continue,
        };
        let network_name = unsafe { network.GetName() }
            .map(|name| String::from_utf16_lossy(&name))
            .unwrap_or_default();
        output.push(InterfaceProfile {
            adapter_id: format!("{{{adapter:?}}}"),
            network_name,
            profile,
        });
    }
    output
}

fn load_indirect(value: &str) -> Option<String> {
    let source = HSTRING::from(value);
    let mut buffer = vec![0u16; 2048];
    unsafe { SHLoadIndirectString(&source, &mut buffer, None) }.ok()?;
    let length = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    let text = String::from_utf16_lossy(&buffer[..length]);
    (!text.is_empty() && text != value).then_some(text)
}

fn resolve_names(rules: &mut [FirewallRule], errors: &mut Vec<String>) {
    let mut cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut resolve = |value: &str| -> Option<Option<String>> {
        if !is_indirect_string(value) {
            return None;
        }
        Some(
            cache
                .entry(value.to_owned())
                .or_insert_with(|| load_indirect(value))
                .clone(),
        )
    };
    let mut unresolved = 0usize;
    for rule in rules.iter_mut() {
        match resolve(&rule.name) {
            Some(Some(text)) => rule.display_name = text,
            Some(None) => unresolved += 1,
            None => {}
        }
        if let Some(Some(text)) = resolve(&rule.grouping) {
            rule.display_grouping = text;
        }
    }
    if unresolved > 0 {
        errors.push(format!(
            "names: {unresolved} rules have indirect names that Windows could not resolve, shown as stored"
        ));
    }
}

pub fn firewall() -> FirewallState {
    let _apartment = ComApartment::enter();
    let mut state = FirewallState::default();
    let policy: INetFwPolicy2 =
        match unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) } {
            Ok(policy) => policy,
            Err(error) => {
                state.errors.push(format!("policy: {}", error.code()));
                return state;
            }
        };
    state.current_profiles = unsafe { policy.CurrentProfileTypes() }.unwrap_or(0);
    for kind in FirewallProfileKind::ALL {
        let profile = NET_FW_PROFILE_TYPE2(kind.mask());
        state.profiles.push(FirewallProfile {
            profile: kind,
            active: state.current_profiles & kind.mask() != 0,
            enabled: flag(unsafe { policy.get_FirewallEnabled(profile) }),
            block_all_inbound: flag(unsafe { policy.get_BlockAllInboundTraffic(profile) }),
            default_inbound: action(unsafe { policy.get_DefaultInboundAction(profile) }),
            default_outbound: action(unsafe { policy.get_DefaultOutboundAction(profile) }),
        });
    }
    state.interface_profiles = interface_profiles(&mut state.errors);
    state.com_rule_count = com_rule_count(&policy);
    let mut rules = registry_rules(FIREWALL_RULES_LOCAL, RuleStore::Local);
    rules.extend(registry_rules(
        FIREWALL_RULES_POLICY,
        RuleStore::GroupPolicy,
    ));
    rules.sort_by(|left, right| left.id.cmp(&right.id));
    resolve_names(&mut rules, &mut state.errors);
    if let Some(count) = state.com_rule_count
        && usize::try_from(count).ok() != Some(rules.len())
    {
        state.errors.push(format!(
            "rule_count_mismatch: firewall service reports {count} rules, registry stores hold {}",
            rules.len()
        ));
    }
    state.rules = rules;
    state.wfp = crate::ffi_wfp::state();
    state
}

struct RegistryKey(HKEY);

impl RegistryKey {
    fn open(parent: HKEY, path: &str) -> Option<Self> {
        let mut key = HKEY::default();
        let path = HSTRING::from(path);
        let status = unsafe { RegOpenKeyExW(parent, &path, None, KEY_READ, &raw mut key) };
        (status == NO_ERROR).then_some(Self(key))
    }

    fn subkeys(&self) -> Vec<String> {
        let mut names = Vec::new();
        for index in 0.. {
            let mut buffer = vec![0u16; 512];
            let mut length = u32::try_from(buffer.len()).unwrap_or(0);
            let status = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    Some(PWSTR(buffer.as_mut_ptr())),
                    &raw mut length,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if status == ERROR_NO_MORE_ITEMS || (status != NO_ERROR && status != ERROR_MORE_DATA) {
                break;
            }
            if status == NO_ERROR {
                let length = usize::try_from(length).unwrap_or(0).min(buffer.len());
                names.push(String::from_utf16_lossy(&buffer[..length]));
            }
        }
        names
    }

    fn string_values(&self) -> Vec<(String, String)> {
        let mut values = Vec::new();
        let mut name = vec![0u16; 16_384];
        let mut data = vec![0u8; 65_536];
        let mut index: u32 = 0;
        loop {
            let mut name_length = u32::try_from(name.len()).unwrap_or(0);
            let mut data_length = u32::try_from(data.len()).unwrap_or(0);
            let mut kind: u32 = 0;
            let status = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    Some(PWSTR(name.as_mut_ptr())),
                    &raw mut name_length,
                    None,
                    Some(&raw mut kind),
                    Some(data.as_mut_ptr()),
                    Some(&raw mut data_length),
                )
            };
            if status == ERROR_MORE_DATA {
                data = vec![
                    0u8;
                    usize::try_from(data_length)
                        .unwrap_or(0)
                        .max(data.len() * 2)
                ];
                continue;
            }
            if status != NO_ERROR {
                break;
            }
            index += 1;
            if kind != REG_SZ.0 {
                continue;
            }
            let name_end = usize::try_from(name_length).unwrap_or(0).min(name.len());
            let data_end = usize::try_from(data_length).unwrap_or(0).min(data.len());
            let units: Vec<u16> = data[..data_end]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|&unit| unit != 0)
                .collect();
            values.push((
                String::from_utf16_lossy(&name[..name_end]),
                String::from_utf16_lossy(&units),
            ));
        }
        values
    }

    fn raw_value(
        &self,
        name: &str,
        kind: windows::Win32::System::Registry::REG_ROUTINE_FLAGS,
    ) -> Option<Vec<u8>> {
        let name = HSTRING::from(name);
        let mut size: u32 = 0;
        let status = unsafe {
            RegGetValueW(
                self.0,
                PCWSTR::null(),
                &name,
                kind,
                None,
                None,
                Some(&raw mut size),
            )
        };
        if status != NO_ERROR || size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; usize::try_from(size).unwrap_or(0)];
        let status = unsafe {
            RegGetValueW(
                self.0,
                PCWSTR::null(),
                &name,
                kind,
                None,
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                Some(&raw mut size),
            )
        };
        if status != NO_ERROR {
            return None;
        }
        buffer.truncate(usize::try_from(size).unwrap_or(0));
        Some(buffer)
    }

    fn string(&self, name: &str) -> Option<String> {
        self.multi_string_kind(name, RRF_RT_REG_SZ)
            .map(|mut items| items.swap_remove(0))
    }

    fn multi_string(&self, name: &str) -> Option<Vec<String>> {
        self.multi_string_kind(name, RRF_RT_REG_MULTI_SZ)
    }

    fn multi_string_kind(
        &self,
        name: &str,
        kind: windows::Win32::System::Registry::REG_ROUTINE_FLAGS,
    ) -> Option<Vec<String>> {
        let bytes = self.raw_value(name, kind)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let items: Vec<String> = units
            .split(|&unit| unit == 0)
            .filter(|item| !item.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        if items.is_empty() {
            Some(vec![String::new()])
        } else {
            Some(items)
        }
    }

    fn dword(&self, name: &str) -> Option<u32> {
        let bytes = self.raw_value(name, RRF_RT_REG_DWORD)?;
        Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
    }

    fn qword(&self, name: &str) -> Option<u64> {
        let bytes = self.raw_value(name, RRF_RT_REG_QWORD)?;
        Some(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?))
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn nrpt_rules(path: &str, source: NrptSource) -> Vec<NrptRule> {
    let Some(root) = RegistryKey::open(HKEY_LOCAL_MACHINE, path) else {
        return Vec::new();
    };
    root.subkeys()
        .into_iter()
        .filter_map(|name| {
            let key = RegistryKey::open(root.0, &name)?;
            Some(NrptRule {
                source,
                namespaces: key.multi_string("Name").unwrap_or_default(),
                servers: key.string("GenericDNSServers").unwrap_or_default(),
                config_options: key.dword("ConfigOptions"),
                key: name,
            })
        })
        .collect()
}

fn doh_interface_servers() -> Vec<DohInterfaceServer> {
    let mut servers = Vec::new();
    let Some(root) = RegistryKey::open(
        HKEY_LOCAL_MACHINE,
        &format!("{DNSCACHE}\\InterfaceSpecificParameters"),
    ) else {
        return servers;
    };
    for interface in root.subkeys() {
        for family in ["Doh", "Doh6"] {
            let path = format!("{interface}\\DohInterfaceSettings\\{family}");
            let Some(settings) = RegistryKey::open(root.0, &path) else {
                continue;
            };
            for server in settings.subkeys() {
                let Some(entry) = RegistryKey::open(settings.0, &server) else {
                    continue;
                };
                servers.push(DohInterfaceServer {
                    interface_guid: interface.clone(),
                    flags: entry.qword("DohFlags"),
                    template: entry.string("DohTemplate"),
                    server,
                });
            }
        }
    }
    servers
}

fn doh_known_servers() -> Vec<DohKnownServer> {
    let Some(root) = RegistryKey::open(
        HKEY_LOCAL_MACHINE,
        &format!("{DNSCACHE}\\Parameters\\DohWellKnownServers"),
    ) else {
        return Vec::new();
    };
    root.subkeys()
        .into_iter()
        .map(|server| DohKnownServer {
            template: RegistryKey::open(root.0, &server).and_then(|key| key.string("Template")),
            server,
        })
        .collect()
}

pub fn resolver() -> ResolverConfig {
    let mut nrpt = nrpt_rules(NRPT_POLICY, NrptSource::GroupPolicy);
    nrpt.extend(nrpt_rules(NRPT_LOCAL, NrptSource::Local));
    ResolverConfig {
        nrpt_rules: nrpt,
        doh_interface_servers: doh_interface_servers(),
        doh_known_servers: doh_known_servers(),
        doh_policy: RegistryKey::open(HKEY_LOCAL_MACHINE, DNS_POLICY)
            .and_then(|key| key.dword("DoHPolicy")),
    }
}

fn take_global_string(pointer: PWSTR) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let value = String::from_utf16_lossy(unsafe { pointer.as_wide() });
    let _ = unsafe { GlobalFree(Some(HGLOBAL(pointer.as_ptr().cast()))) };
    value
}

pub fn proxy() -> ProxyConfig {
    let mut config = ProxyConfig::default();
    let mut machine = WINHTTP_PROXY_INFO::default();
    match unsafe { WinHttpGetDefaultProxyConfiguration(&raw mut machine) } {
        Ok(()) => {
            config.winhttp_access_type = Some(machine.dwAccessType.0);
            config.winhttp_proxy = take_global_string(machine.lpszProxy);
            config.winhttp_bypass = take_global_string(machine.lpszProxyBypass);
        }
        Err(error) => config
            .errors
            .push(format!("winhttp_default: {}", error.code())),
    }
    let mut user = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
    match unsafe { WinHttpGetIEProxyConfigForCurrentUser(&raw mut user) } {
        Ok(()) => {
            config.user_auto_detect = user.fAutoDetect.as_bool();
            config.user_auto_config_url = take_global_string(user.lpszAutoConfigUrl);
            config.user_proxy = take_global_string(user.lpszProxy);
            config.user_bypass = take_global_string(user.lpszProxyBypass);
        }
        Err(error) => config.errors.push(format!("user_proxy: {}", error.code())),
    }
    config
}

pub fn hosts() -> HostsFile {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
    let path = format!("{root}\\System32\\drivers\\etc\\hosts");
    match std::fs::read(&path) {
        Ok(bytes) => HostsFile {
            content_hash: Some(blake3::hash(&bytes).to_hex().to_string()),
            entries: parse_hosts(&String::from_utf8_lossy(&bytes)),
            error: None,
            path,
        },
        Err(error) => HostsFile {
            error: Some(error.to_string()),
            path,
            ..HostsFile::default()
        },
    }
}

pub fn configuration() -> Configuration {
    Configuration {
        firewall: firewall(),
        resolver: resolver(),
        proxy: proxy(),
        hosts: hosts(),
    }
}
