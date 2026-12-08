use serde::{Deserialize, Serialize};

use crate::wfp::WfpState;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProfileKind {
    Domain,
    Private,
    Public,
}

impl FirewallProfileKind {
    pub const ALL: [Self; 3] = [Self::Domain, Self::Private, Self::Public];

    #[must_use]
    pub const fn mask(self) -> i32 {
        match self {
            Self::Domain => 1,
            Self::Private => 2,
            Self::Public => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    Allow,
    Block,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirection {
    Inbound,
    Outbound,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallProfile {
    pub profile: FirewallProfileKind,
    pub active: bool,
    pub enabled: bool,
    pub block_all_inbound: bool,
    pub default_inbound: FirewallAction,
    pub default_outbound: FirewallAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStore {
    Local,
    GroupPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub id: String,
    pub store: RuleStore,
    pub version: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub grouping: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_grouping: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub application: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    pub protocol: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_addresses_v4: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_addresses_v6: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_addresses_v4: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_addresses_v6: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_address_keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    pub direction: RuleDirection,
    pub action: FirewallAction,
    pub enabled: bool,
    pub profiles: i32,
    pub edge_traversal: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_package: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_family: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_user_owner: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_user_authorized: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_user_authorized: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_machine_authorized: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmodeled_fields: Vec<String>,
}

const INFORMATIONAL_FIELDS: [&str; 8] = [
    "Name",
    "Desc",
    "EmbedCtxt",
    "Platform",
    "Platform2",
    "Defer",
    "ICMP4",
    "ICMP6",
];

fn profile_mask(value: &str) -> i32 {
    match value.to_ascii_lowercase().as_str() {
        "domain" => 1,
        "private" => 2,
        "public" => 4,
        _ => 0,
    }
}

#[must_use]
pub fn parse_firewall_rule(id: &str, store: RuleStore, text: &str) -> FirewallRule {
    let mut segments = text.split('|').filter(|segment| !segment.is_empty());
    let version = segments.next().unwrap_or_default().to_owned();
    let mut rule = FirewallRule {
        id: id.to_owned(),
        store,
        version,
        name: String::new(),
        display_name: String::new(),
        grouping: String::new(),
        display_grouping: String::new(),
        application: String::new(),
        service: String::new(),
        protocol: 256,
        local_ports: Vec::new(),
        remote_ports: Vec::new(),
        local_addresses_v4: Vec::new(),
        local_addresses_v6: Vec::new(),
        remote_addresses_v4: Vec::new(),
        remote_addresses_v6: Vec::new(),
        remote_address_keywords: Vec::new(),
        interface_types: Vec::new(),
        interfaces: Vec::new(),
        direction: RuleDirection::Unknown,
        action: FirewallAction::Unknown,
        enabled: false,
        profiles: 0,
        edge_traversal: false,
        app_package: String::new(),
        package_family: String::new(),
        local_user_owner: String::new(),
        local_user_authorized: String::new(),
        remote_user_authorized: String::new(),
        remote_machine_authorized: String::new(),
        unmodeled_fields: Vec::new(),
    };
    for segment in segments {
        let Some((key, value)) = segment.split_once('=') else {
            rule.unmodeled_fields.push(segment.to_owned());
            continue;
        };
        let owned = value.to_owned();
        let lower = key.to_ascii_lowercase();
        match lower.as_str() {
            "action" => {
                rule.action = match value.to_ascii_lowercase().as_str() {
                    "allow" => FirewallAction::Allow,
                    "block" => FirewallAction::Block,
                    _ => FirewallAction::Unknown,
                };
            }
            "active" => rule.enabled = value.eq_ignore_ascii_case("TRUE"),
            "dir" => {
                rule.direction = match value.to_ascii_lowercase().as_str() {
                    "in" => RuleDirection::Inbound,
                    "out" => RuleDirection::Outbound,
                    _ => RuleDirection::Unknown,
                };
            }
            "protocol" => rule.protocol = value.parse().unwrap_or(-1),
            "profile" => match profile_mask(value) {
                0 => {
                    if !rule.unmodeled_fields.iter().any(|field| field == "Profile") {
                        rule.unmodeled_fields.push("Profile".to_owned());
                    }
                }
                mask => rule.profiles |= mask,
            },
            "name" => rule.name = owned,
            "embedctxt" => rule.grouping = owned,
            "app" => rule.application = owned,
            "svc" => rule.service = owned,
            "la4" => rule.local_addresses_v4.push(owned),
            "la6" => rule.local_addresses_v6.push(owned),
            "ra4" => rule.remote_addresses_v4.push(owned),
            "ra6" => rule.remote_addresses_v6.push(owned),
            "ra42" | "ra62" => rule.remote_address_keywords.push(owned),
            "iftype" => rule.interface_types.push(owned),
            "if" => rule.interfaces.push(owned),
            "edge" => rule.edge_traversal = value.eq_ignore_ascii_case("TRUE"),
            "apppkgid" => rule.app_package = owned,
            "pfn" => rule.package_family = owned,
            "luown" => rule.local_user_owner = owned,
            "luauth" => rule.local_user_authorized = owned,
            "ruauth" => rule.remote_user_authorized = owned,
            "rmauth" => rule.remote_machine_authorized = owned,
            _ if lower == "lport" || lower.starts_with("lport2_") => rule.local_ports.push(owned),
            _ if lower == "rport" || lower.starts_with("rport2_") => rule.remote_ports.push(owned),
            _ if INFORMATIONAL_FIELDS
                .iter()
                .any(|field| field.eq_ignore_ascii_case(key)) => {}
            _ => rule.unmodeled_fields.push(key.to_owned()),
        }
    }
    if rule.profiles == 0 {
        rule.profiles = 0x7fff_ffff;
    }
    rule
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceProfile {
    pub adapter_id: String,
    pub network_name: String,
    pub profile: FirewallProfileKind,
}

impl InterfaceProfile {
    #[must_use]
    pub fn is_adapter(&self, adapter_name: &str) -> bool {
        let strip = |value: &str| {
            value
                .trim_matches(|c| c == '{' || c == '}')
                .to_ascii_lowercase()
        };
        strip(&self.adapter_id) == strip(adapter_name)
    }
}

impl FirewallRule {
    #[must_use]
    pub fn label(&self) -> &str {
        if self.display_name.is_empty() {
            &self.name
        } else {
            &self.display_name
        }
    }

    #[must_use]
    pub fn group_label(&self) -> &str {
        if self.display_grouping.is_empty() {
            &self.grouping
        } else {
            &self.display_grouping
        }
    }
}

#[must_use]
pub fn is_indirect_string(value: &str) -> bool {
    value.starts_with('@')
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallState {
    pub current_profiles: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub com_rule_count: Option<u32>,
    pub profiles: Vec<FirewallProfile>,
    #[serde(default)]
    pub interface_profiles: Vec<InterfaceProfile>,
    pub rules: Vec<FirewallRule>,
    #[serde(default, skip_serializing_if = "WfpState::is_not_collected")]
    pub wfp: WfpState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NrptSource {
    GroupPolicy,
    Local,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NrptRule {
    pub source: NrptSource,
    pub key: String,
    pub namespaces: Vec<String>,
    pub servers: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_options: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DohInterfaceServer {
    pub interface_guid: String,
    pub server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DohKnownServer {
    pub server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolverConfig {
    pub nrpt_rules: Vec<NrptRule>,
    pub doh_interface_servers: Vec<DohInterfaceServer>,
    pub doh_known_servers: Vec<DohKnownServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh_policy: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winhttp_access_type: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub winhttp_proxy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub winhttp_bypass: String,
    pub user_auto_detect: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_auto_config_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_proxy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_bypass: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostsEntry {
    pub line: u32,
    pub address: String,
    pub names: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostsFile {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    pub entries: Vec<HostsEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub firewall: FirewallState,
    pub resolver: ResolverConfig,
    pub proxy: ProxyConfig,
    pub hosts: HostsFile,
}

#[must_use]
pub fn parse_hosts(text: &str) -> Vec<HostsEntry> {
    let mut entries = Vec::new();
    for (number, raw) in text.lines().enumerate() {
        let content = raw.split('#').next().unwrap_or_default();
        let mut fields = content.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        let names: Vec<String> = fields.map(str::to_owned).collect();
        if names.is_empty() {
            continue;
        }
        entries.push(HostsEntry {
            line: u32::try_from(number + 1).unwrap_or(u32::MAX),
            address: address.to_owned(),
            names,
        });
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_parser_skips_hash_lines_and_keeps_aliases() {
        let text =
            "\u{23} sample\n127.0.0.1 localhost\n\n10.0.0.5 nas nas.lan \u{23} trailing\n::1\n";
        let entries = parse_hosts(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].line, 4);
        assert_eq!(
            entries[1].names,
            vec!["nas".to_owned(), "nas.lan".to_owned()]
        );
    }

    #[test]
    fn labels_prefer_resolved_names_and_fall_back_to_stored_ones() {
        let text = "v2.33|Action=Allow|Active=TRUE|Dir=In|Name=@FirewallAPI.dll,-28775|EmbedCtxt=@FirewallAPI.dll,-28752|";
        let mut rule = parse_firewall_rule("id-names", RuleStore::Local, text);
        assert!(is_indirect_string(&rule.name));
        assert_eq!(rule.label(), "@FirewallAPI.dll,-28775");
        assert_eq!(rule.group_label(), "@FirewallAPI.dll,-28752");
        rule.display_name = "Remote Desktop - User Mode (TCP-In)".to_owned();
        rule.display_grouping = "Remote Desktop".to_owned();
        assert_eq!(rule.label(), "Remote Desktop - User Mode (TCP-In)");
        assert_eq!(rule.group_label(), "Remote Desktop");
        assert!(!is_indirect_string(rule.label()));
    }

    #[test]
    fn parses_registry_rule_strings() {
        let text = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=22|RA4=198.0.0.0/255.192.0.0|RA4=203.0.113.0/255.255.255.0|Name=sshd (lab)|";
        let rule = parse_firewall_rule("id-1", RuleStore::Local, text);
        assert_eq!(rule.version, "v2.33");
        assert_eq!(rule.action, FirewallAction::Allow);
        assert_eq!(rule.direction, RuleDirection::Inbound);
        assert!(rule.enabled);
        assert_eq!(rule.protocol, 6);
        assert_eq!(rule.local_ports, vec!["22".to_owned()]);
        assert_eq!(rule.remote_addresses_v4.len(), 2);
        assert!(rule.remote_addresses_v6.is_empty());
        assert_eq!(rule.profiles, 0x7fff_ffff);
        assert!(rule.unmodeled_fields.is_empty());
    }

    #[test]
    fn package_family_and_profiles_are_captured() {
        let text = "v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Domain|Profile=Private|Name=x|PFN=Microsoft.BingWeather_8wekyb3d8bbwe|LUOwn=S-1-5-21-1|Platform=2:6:2|Platform2=GTEQ|";
        let rule = parse_firewall_rule("id-2", RuleStore::Local, text);
        assert_eq!(rule.profiles, 3);
        assert_eq!(rule.protocol, 256);
        assert_eq!(rule.package_family, "Microsoft.BingWeather_8wekyb3d8bbwe");
        assert!(rule.unmodeled_fields.is_empty());
    }

    #[test]
    fn unknown_fields_are_kept_not_dropped() {
        let rule = parse_firewall_rule(
            "id-3",
            RuleStore::GroupPolicy,
            "v2.40|Action=Block|Dir=In|Active=TRUE|NewThing=1|LPort2_10=RPC|",
        );
        assert_eq!(rule.unmodeled_fields, vec!["NewThing".to_owned()]);
        assert_eq!(rule.local_ports, vec!["RPC".to_owned()]);
    }

    #[test]
    fn unrecognized_profile_is_unmodeled_instead_of_all_profiles() {
        let rule = parse_firewall_rule(
            "r",
            RuleStore::Local,
            "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=445|Profile=Lab|Name=x|",
        );
        assert!(rule.unmodeled_fields.iter().any(|field| field == "Profile"));
        let mixed = parse_firewall_rule(
            "r",
            RuleStore::Local,
            "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|Profile=Public|Profile=Lab|Name=x|",
        );
        assert_eq!(mixed.profiles, 4);
        assert!(
            mixed
                .unmodeled_fields
                .iter()
                .any(|field| field == "Profile")
        );
        let absent = parse_firewall_rule(
            "r",
            RuleStore::Local,
            "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|Name=x|",
        );
        assert_eq!(absent.profiles, 0x7fff_ffff);
        assert!(absent.unmodeled_fields.is_empty());
    }

    #[test]
    fn trust_tuple_keywords_make_a_rule_unmodeled() {
        let rule = parse_firewall_rule(
            "WiFiDirect-KM-Driver-In-TCP",
            RuleStore::Local,
            "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=System|Name=@wlansvc.dll,-37378|Desc=@wlansvc.dll,-37890|EmbedCtxt=@wlansvc.dll,-36865|TTK2_27=WFDKmDriver|",
        );
        assert_eq!(rule.unmodeled_fields, vec!["TTK2_27".to_owned()]);
        let legacy = parse_firewall_rule(
            "r",
            RuleStore::Local,
            "v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=17|TTK=IPTLSIn|Name=x|",
        );
        assert_eq!(legacy.unmodeled_fields, vec!["TTK".to_owned()]);
    }

    #[test]
    fn field_names_and_values_are_case_insensitive() {
        let rule = parse_firewall_rule(
            "hns",
            RuleStore::Local,
            "v2.27|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=53|IF={E34EECA8-072B-4D09-B6B9-9EE332764555}|Name=HNS DNS|Desc=HNS DNS|",
        );
        assert_eq!(
            rule.interfaces,
            vec!["{E34EECA8-072B-4D09-B6B9-9EE332764555}".to_owned()]
        );
        assert!(rule.unmodeled_fields.is_empty());
        let shouting = parse_firewall_rule(
            "x",
            RuleStore::Local,
            "v2.33|ACTION=block|ACTIVE=true|DIR=in|PROTOCOL=6|LPORT=80|lport2_10=81|PROFILE=public|NAME=x|",
        );
        assert_eq!(shouting.action, FirewallAction::Block);
        assert!(shouting.enabled);
        assert_eq!(shouting.direction, RuleDirection::Inbound);
        assert_eq!(shouting.local_ports, vec!["80".to_owned(), "81".to_owned()]);
        assert_eq!(shouting.profiles, 4);
        assert!(shouting.unmodeled_fields.is_empty());
    }
}
