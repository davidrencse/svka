use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    #[must_use]
    pub const fn protocol_number(self) -> i32 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    pub transport: Transport,
    pub address: IpAddr,
    pub port: u16,
    pub image_path: Option<String>,
    pub executable_name: Option<String>,
    pub services: Option<Vec<String>>,
    pub app_container: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Block,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressSet {
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    pub keywords: Vec<String>,
}

impl AddressSet {
    fn is_any(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty() && self.keywords.is_empty()
    }

    fn for_family(&self, address: &IpAddr) -> Vec<String> {
        let family = if address.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        family.iter().chain(self.keywords.iter()).cloned().collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundRule {
    pub name: String,
    pub action: RuleAction,
    pub profiles: i32,
    pub protocol: i32,
    pub local_ports: Vec<String>,
    pub local_addresses: AddressSet,
    pub remote_addresses: AddressSet,
    pub interface_types: Vec<String>,
    pub interfaces: Vec<String>,
    pub application: String,
    pub service: String,
    pub app_package: String,
    pub package_family: String,
    pub local_user_authorized: String,
    pub remote_authorized: String,
    pub unmodeled_fields: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Lan,
    Wireless,
    RemoteAccess,
}

impl InterfaceKind {
    fn named(self, value: &str) -> bool {
        let value = value.trim().to_ascii_lowercase();
        match self {
            Self::Lan => value == "lan" || value == "wired",
            Self::Wireless => value == "wireless",
            Self::RemoteAccess => value == "remoteaccess" || value == "ras",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressInterface {
    pub id: Option<String>,
    pub kind: Option<InterfaceKind>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePolicy {
    pub name: String,
    pub mask: i32,
    pub enabled: bool,
    pub block_all_inbound: bool,
    pub default_inbound_allow: bool,
    #[serde(default)]
    pub interface: IngressInterface,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    Yes,
    No,
    Unknown,
}

impl Match {
    const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Yes, Self::Yes) => Self::Yes,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Reachability {
    ThisPcOnly,
    FirewallDisabled,
    BlockAllInbound,
    BlockedByRule {
        rule: String,
    },
    AllowedFromAnywhere {
        rules: Vec<String>,
    },
    AllowedFromSome {
        rules: Vec<String>,
        scopes: Vec<String>,
    },
    AllowedByDefault,
    BlockedByDefault,
    Unknown {
        reasons: Vec<String>,
    },
}

fn name_list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [only] => only.clone(),
        [first, rest @ ..] => format!("{first} and {} more", rest.len()),
    }
}

impl Reachability {
    #[must_use]
    pub const fn is_open(&self) -> bool {
        matches!(
            self,
            Self::FirewallDisabled
                | Self::AllowedFromAnywhere { .. }
                | Self::AllowedFromSome { .. }
                | Self::AllowedByDefault
        )
    }

    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::ThisPcOnly => "this pc only".to_owned(),
            Self::FirewallDisabled => "open, firewall off".to_owned(),
            Self::BlockAllInbound => "blocked, all inbound blocked".to_owned(),
            Self::BlockedByRule { rule } => format!("blocked by rule {rule}"),
            Self::AllowedFromAnywhere { rules } => {
                format!("open to any address, rule {}", name_list(rules))
            }
            Self::AllowedFromSome { rules, scopes } => {
                format!("open to {}, rule {}", scopes.join("; "), name_list(rules))
            }
            Self::AllowedByDefault => "open, default allow".to_owned(),
            Self::BlockedByDefault => "blocked, no allow rule".to_owned(),
            Self::Unknown { reasons } => format!("unknown, {}", reasons.join("; ")),
        }
    }
}

fn is_any(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed == "*"
}

fn port_item_match(item: &str, port: u16) -> Match {
    let item = item.trim();
    if item == "*" {
        return Match::Yes;
    }
    if let Some((low, high)) = item.split_once('-') {
        return match (low.trim().parse::<u16>(), high.trim().parse::<u16>()) {
            (Ok(low), Ok(high)) if (low..=high).contains(&port) => Match::Yes,
            (Ok(_), Ok(_)) => Match::No,
            _ => Match::Unknown,
        };
    }
    match item.parse::<u16>() {
        Ok(value) if value == port => Match::Yes,
        Ok(_) => Match::No,
        Err(_) => Match::Unknown,
    }
}

fn port_match(spec: &[String], port: u16) -> Match {
    let items: Vec<&str> = spec
        .iter()
        .flat_map(|entry| entry.split(','))
        .filter(|item| !item.trim().is_empty())
        .collect();
    if items.is_empty() {
        return Match::Yes;
    }
    let mut unknown = false;
    for item in items {
        match port_item_match(item, port) {
            Match::Yes => return Match::Yes,
            Match::Unknown => unknown = true,
            Match::No => {}
        }
    }
    if unknown { Match::Unknown } else { Match::No }
}

fn protocol_match(protocol: i32, transport: Transport) -> Match {
    if !(0..=256).contains(&protocol) {
        Match::Unknown
    } else if protocol == 256 || protocol == transport.protocol_number() {
        Match::Yes
    } else {
        Match::No
    }
}

fn normalize_path(path: &str) -> String {
    path.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn file_name(path: &str) -> String {
    let normalized = normalize_path(path);
    normalized
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn application_match(rule: &str, listener: &Listener) -> Match {
    if is_any(rule) {
        return Match::Yes;
    }
    if rule.eq_ignore_ascii_case("system") {
        return match &listener.executable_name {
            Some(name) if name.eq_ignore_ascii_case("system") => Match::Yes,
            Some(_) => Match::No,
            None => Match::Unknown,
        };
    }
    if let Some(path) = &listener.image_path
        && !rule.contains('%')
    {
        return if normalize_path(path) == normalize_path(rule) {
            Match::Yes
        } else {
            Match::No
        };
    }
    match &listener.executable_name {
        Some(name) if !name.is_empty() && file_name(rule) != name.to_ascii_lowercase() => Match::No,
        _ => Match::Unknown,
    }
}

fn service_match(rule: &str, listener: &Listener) -> Match {
    let rule = rule.trim();
    if rule.is_empty() {
        return Match::Yes;
    }
    match &listener.services {
        None => Match::Unknown,
        Some(services) if rule == "*" => {
            if services.is_empty() {
                Match::No
            } else {
                Match::Yes
            }
        }
        Some(services) => {
            if services
                .iter()
                .any(|service| service.eq_ignore_ascii_case(rule))
            {
                Match::Yes
            } else {
                Match::No
            }
        }
    }
}

fn package_match(rule: &InboundRule, listener: &Listener) -> Match {
    if rule.app_package.trim().is_empty() && rule.package_family.trim().is_empty() {
        return Match::Yes;
    }
    match listener.app_container {
        Some(false) => Match::No,
        _ => Match::Unknown,
    }
}

fn family_match(set: &AddressSet, address: &IpAddr) -> Match {
    if set.is_any() || !set.for_family(address).is_empty() {
        Match::Yes
    } else {
        Match::No
    }
}

fn prefix_bits(address: &IpAddr) -> u32 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn as_bits(address: &IpAddr) -> u128 {
    match address {
        IpAddr::V4(value) => u128::from(u32::from(*value)),
        IpAddr::V6(value) => u128::from(*value),
    }
}

fn network_mask(text: &str, address: &IpAddr) -> Option<u128> {
    let width = prefix_bits(address);
    let length = match text.parse::<u32>() {
        Ok(length) if length <= width => length,
        Ok(_) => return None,
        Err(_) => {
            let mask = text.parse::<IpAddr>().ok()?;
            if mask.is_ipv4() != address.is_ipv4() {
                return None;
            }
            let bits = as_bits(&mask);
            let length = bits.count_ones();
            let expected = if length == 0 {
                0
            } else {
                (u128::MAX >> (128 - width)) & !((1u128 << (width - length)) - 1)
            };
            if bits != expected {
                return None;
            }
            length
        }
    };
    let all = u128::MAX >> (128 - width);
    Some(if length == 0 {
        0
    } else {
        all & !((1u128 << (width - length)) - 1)
    })
}

fn address_item_match(item: &str, address: &IpAddr) -> Match {
    let item = item.trim();
    if item == "*" {
        return Match::Yes;
    }
    if let Some((base, mask)) = item.split_once('/') {
        return match (base.parse::<IpAddr>(), network_mask(mask, address)) {
            (Ok(base), Some(mask)) if base.is_ipv4() == address.is_ipv4() => {
                if as_bits(&base) & mask == as_bits(address) & mask {
                    Match::Yes
                } else {
                    Match::No
                }
            }
            (Ok(base), _) if base.is_ipv4() != address.is_ipv4() => Match::No,
            _ => Match::Unknown,
        };
    }
    if let Some((low, high)) = item.split_once('-')
        && let (Ok(low), Ok(high)) = (low.parse::<IpAddr>(), high.parse::<IpAddr>())
    {
        if low.is_ipv4() != address.is_ipv4() {
            return Match::No;
        }
        let value = as_bits(address);
        return if as_bits(&low) <= value && value <= as_bits(&high) {
            Match::Yes
        } else {
            Match::No
        };
    }
    match item.parse::<IpAddr>() {
        Ok(value) if value == *address => Match::Yes,
        Ok(_) => Match::No,
        Err(_) => Match::Unknown,
    }
}

fn address_match(set: &AddressSet, address: &IpAddr) -> Match {
    if set.is_any() {
        return Match::Yes;
    }
    let mut unknown = false;
    for item in set.for_family(address) {
        match address_item_match(&item, address) {
            Match::Yes => return Match::Yes,
            Match::Unknown => unknown = true,
            Match::No => {}
        }
    }
    if unknown { Match::Unknown } else { Match::No }
}

fn plain_match(value: &str) -> Match {
    if value.trim().is_empty() {
        Match::Yes
    } else {
        Match::Unknown
    }
}

fn rule_match(
    rule: &InboundRule,
    listener: &Listener,
    local: &IpAddr,
    profile: &ProfilePolicy,
) -> Match {
    let profile_unmodeled = rule.unmodeled_fields.iter().any(|field| field == "Profile");
    if rule.profiles & profile.mask == 0 && !profile_unmodeled {
        return Match::No;
    }
    let modeled = if rule.unmodeled_fields.is_empty() {
        Match::Yes
    } else {
        Match::Unknown
    };
    protocol_match(rule.protocol, listener.transport)
        .and(port_match(&rule.local_ports, listener.port))
        .and(application_match(&rule.application, listener))
        .and(service_match(&rule.service, listener))
        .and(package_match(rule, listener))
        .and(plain_match(&rule.local_user_authorized))
        .and(family_match(&rule.remote_addresses, local))
        .and(address_match(&rule.local_addresses, local))
        .and(interface_match(rule, &profile.interface))
        .and(modeled)
}

fn interface_match(rule: &InboundRule, ingress: &IngressInterface) -> Match {
    let by_id = if rule.interfaces.is_empty() {
        Match::Yes
    } else {
        match &ingress.id {
            Some(id)
                if rule
                    .interfaces
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(id)) =>
            {
                Match::Yes
            }
            Some(_) => Match::No,
            None => Match::Unknown,
        }
    };
    let kinds: Vec<&str> = rule
        .interface_types
        .iter()
        .flat_map(|item| item.split(','))
        .map(str::trim)
        .filter(|item| !item.is_empty() && !item.eq_ignore_ascii_case("all"))
        .collect();
    let by_kind = if kinds.is_empty() {
        Match::Yes
    } else {
        match ingress.kind {
            Some(kind) if kinds.iter().any(|item| kind.named(item)) => Match::Yes,
            Some(_) => Match::No,
            None => Match::Unknown,
        }
    };
    by_id.and(by_kind)
}

fn scope_of(rule: &InboundRule, local: &IpAddr) -> Option<String> {
    let mut limits = Vec::new();
    if !rule.remote_addresses.is_any() {
        limits.push(rule.remote_addresses.for_family(local).join(", "));
    }
    if !rule.remote_authorized.trim().is_empty() {
        limits.push("authenticated peers only".to_owned());
    }
    (!limits.is_empty()).then(|| limits.join(" "))
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names.dedup();
    names
}

#[must_use]
pub fn evaluate(
    listener: &Listener,
    local: &IpAddr,
    profile: &ProfilePolicy,
    rules: &[InboundRule],
) -> Reachability {
    if listener.address.is_loopback() || local.is_loopback() {
        return Reachability::ThisPcOnly;
    }
    if !profile.enabled {
        return Reachability::FirewallDisabled;
    }
    if profile.block_all_inbound {
        return Reachability::BlockAllInbound;
    }
    let mut uncertain_blocks = Vec::new();
    for rule in rules.iter().filter(|rule| rule.action == RuleAction::Block) {
        match rule_match(rule, listener, local, profile) {
            Match::Yes if scope_of(rule, local).is_none() => {
                return Reachability::BlockedByRule {
                    rule: rule.name.clone(),
                };
            }
            Match::Yes | Match::Unknown => uncertain_blocks.push(rule.name.clone()),
            Match::No => {}
        }
    }
    let mut allowing = Vec::new();
    let mut scopes = Vec::new();
    let mut anywhere = false;
    let mut uncertain_allows = Vec::new();
    for rule in rules.iter().filter(|rule| rule.action == RuleAction::Allow) {
        match rule_match(rule, listener, local, profile) {
            Match::Yes => {
                allowing.push(rule.name.clone());
                match scope_of(rule, local) {
                    Some(scope) => scopes.push(scope),
                    None => anywhere = true,
                }
            }
            Match::Unknown => uncertain_allows.push(rule.name.clone()),
            Match::No => {}
        }
    }
    if !uncertain_blocks.is_empty() && (!allowing.is_empty() || profile.default_inbound_allow) {
        return Reachability::Unknown {
            reasons: vec![format!(
                "block rules may apply: {}",
                name_list(&sorted(uncertain_blocks))
            )],
        };
    }
    if !allowing.is_empty() {
        if anywhere {
            return Reachability::AllowedFromAnywhere {
                rules: sorted(allowing),
            };
        }
        return Reachability::AllowedFromSome {
            rules: sorted(allowing),
            scopes: sorted(scopes),
        };
    }
    if profile.default_inbound_allow {
        return Reachability::AllowedByDefault;
    }
    if !uncertain_allows.is_empty() {
        return Reachability::Unknown {
            reasons: vec![format!(
                "allow rules may apply: {}",
                name_list(&sorted(uncertain_allows))
            )],
        };
    }
    Reachability::BlockedByDefault
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(port: u16) -> Listener {
        Listener {
            transport: Transport::Tcp,
            address: "0.0.0.0".parse().expect("address"),
            port,
            image_path: Some(r"C:\Windows\System32\OpenSSH\sshd.exe".to_owned()),
            executable_name: Some("sshd.exe".to_owned()),
            services: Some(vec!["sshd".to_owned()]),
            app_container: Some(false),
        }
    }

    fn local_of(listener: &Listener) -> IpAddr {
        if listener.address.is_ipv4() {
            "192.168.1.20".parse().expect("address")
        } else {
            "fd00::20".parse().expect("address")
        }
    }

    fn profile() -> ProfilePolicy {
        ProfilePolicy {
            name: "private".to_owned(),
            mask: 2,
            enabled: true,
            block_all_inbound: false,
            default_inbound_allow: false,
            interface: IngressInterface::default(),
        }
    }

    fn rule(name: &str, action: RuleAction, ports: &str) -> InboundRule {
        InboundRule {
            name: name.to_owned(),
            action,
            profiles: 0x7fff_ffff,
            protocol: 6,
            local_ports: if ports.is_empty() {
                Vec::new()
            } else {
                vec![ports.to_owned()]
            },
            local_addresses: AddressSet::default(),
            remote_addresses: AddressSet::default(),
            interface_types: Vec::new(),
            interfaces: Vec::new(),
            application: String::new(),
            service: String::new(),
            app_package: String::new(),
            package_family: String::new(),
            local_user_authorized: String::new(),
            remote_authorized: String::new(),
            unmodeled_fields: Vec::new(),
        }
    }

    #[test]
    fn loopback_is_never_exposed() {
        let mut local = listener(22);
        local.address = "127.0.0.1".parse().expect("address");
        assert_eq!(
            evaluate(&local, &local_of(&local), &profile(), &[]),
            Reachability::ThisPcOnly
        );
    }

    #[test]
    fn default_block_without_rules() {
        assert_eq!(
            evaluate(&listener(22), &local_of(&listener(22)), &profile(), &[]),
            Reachability::BlockedByDefault
        );
    }

    #[test]
    fn allow_rule_with_remote_scope_is_partial() {
        let mut scoped = rule("sshd", RuleAction::Allow, "22");
        scoped.remote_addresses.v4 = vec!["192.168.1.0/255.255.255.0".to_owned()];
        let verdict = evaluate(
            &listener(22),
            &local_of(&listener(22)),
            &profile(),
            &[scoped],
        );
        assert!(
            matches!(verdict, Reachability::AllowedFromSome { .. }),
            "{verdict:?}"
        );
        assert!(verdict.is_open());
    }

    #[test]
    fn ipv4_only_scope_does_not_match_ipv6_listeners() {
        let mut scoped = rule("sshd", RuleAction::Allow, "22");
        scoped.remote_addresses.v4 = vec!["192.168.1.0/255.255.255.0".to_owned()];
        let mut v6 = listener(22);
        v6.address = "::".parse().expect("address");
        assert_eq!(
            evaluate(&v6, &local_of(&v6), &profile(), &[scoped]),
            Reachability::BlockedByDefault
        );
    }

    #[test]
    fn unscoped_block_wins_over_allow() {
        let rules = [
            rule("allow", RuleAction::Allow, "22"),
            rule("deny", RuleAction::Block, "20-25"),
        ];
        assert_eq!(
            evaluate(&listener(22), &local_of(&listener(22)), &profile(), &rules),
            Reachability::BlockedByRule {
                rule: "deny".to_owned()
            }
        );
    }

    #[test]
    fn scoped_block_makes_an_allow_uncertain() {
        let mut deny = rule("deny some", RuleAction::Block, "22");
        deny.remote_addresses.v4 = vec!["10.0.0.0/255.0.0.0".to_owned()];
        let rules = [rule("allow", RuleAction::Allow, "22"), deny];
        assert!(matches!(
            evaluate(&listener(22), &local_of(&listener(22)), &profile(), &rules),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn rules_for_other_profiles_ports_or_programs_do_not_apply() {
        let mut public_only = rule("public", RuleAction::Allow, "22");
        public_only.profiles = 4;
        let other_port = rule("web", RuleAction::Allow, "80,443");
        let mut other_program = rule("other", RuleAction::Allow, "");
        other_program.application = r"C:\Program Files\Other\other.exe".to_owned();
        let verdict = evaluate(
            &listener(22),
            &local_of(&listener(22)),
            &profile(),
            &[public_only, other_port, other_program],
        );
        assert_eq!(verdict, Reachability::BlockedByDefault);
    }

    #[test]
    fn program_rule_matches_case_insensitively() {
        let mut program = rule("sshd program", RuleAction::Allow, "");
        program.application = r"c:\windows\system32\openssh\SSHD.EXE".to_owned();
        let verdict = evaluate(
            &listener(22),
            &local_of(&listener(22)),
            &profile(),
            &[program],
        );
        assert!(
            matches!(verdict, Reachability::AllowedFromAnywhere { .. }),
            "{verdict:?}"
        );
    }

    #[test]
    fn keyword_ports_and_unknown_images_are_reported_as_unknown() {
        let keyword = rule("rpc", RuleAction::Allow, "RPC");
        let verdict = evaluate(
            &listener(135),
            &local_of(&listener(135)),
            &profile(),
            &[keyword],
        );
        assert!(
            matches!(verdict, Reachability::Unknown { .. }),
            "{verdict:?}"
        );
        let mut hidden = listener(22);
        hidden.image_path = None;
        hidden.executable_name = None;
        let mut program = rule("program", RuleAction::Allow, "");
        program.application = r"C:\x.exe".to_owned();
        assert!(matches!(
            evaluate(&hidden, &local_of(&hidden), &profile(), &[program]),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn disabled_firewall_and_block_all_dominate() {
        let mut off = profile();
        off.enabled = false;
        assert_eq!(
            evaluate(&listener(22), &local_of(&listener(22)), &off, &[]),
            Reachability::FirewallDisabled
        );
        let mut shields = profile();
        shields.block_all_inbound = true;
        let rules = [rule("allow", RuleAction::Allow, "22")];
        assert_eq!(
            evaluate(&listener(22), &local_of(&listener(22)), &shields, &rules),
            Reachability::BlockAllInbound
        );
    }

    #[test]
    fn port_lists_and_ranges() {
        let spec = |text: &str| vec![text.to_owned()];
        assert_eq!(port_match(&spec("80, 443, 8000-8100"), 8080), Match::Yes);
        assert_eq!(port_match(&spec("80,443"), 22), Match::No);
        assert_eq!(port_match(&spec("RPC-EPMap"), 135), Match::Unknown);
        assert_eq!(port_match(&[], 1), Match::Yes);
        assert_eq!(
            port_match(&["135".to_owned(), "RPC".to_owned()], 135),
            Match::Yes
        );
    }

    #[test]
    fn package_rules_skip_desktop_programs() {
        let mut package = rule("store app", RuleAction::Allow, "");
        package.package_family = "Microsoft.BingWeather_8wekyb3d8bbwe".to_owned();
        assert_eq!(
            evaluate(
                &listener(22),
                &local_of(&listener(22)),
                &profile(),
                std::slice::from_ref(&package)
            ),
            Reachability::BlockedByDefault
        );
        let mut unknown = listener(22);
        unknown.app_container = None;
        assert!(matches!(
            evaluate(&unknown, &local_of(&unknown), &profile(), &[package]),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn executable_name_rules_out_other_programs_when_path_is_hidden() {
        let mut hidden = listener(22);
        hidden.image_path = None;
        let mut other = rule("code", RuleAction::Block, "");
        other.application = r"C:\Program Files\Code\Code.exe".to_owned();
        let mut same = rule("ssh", RuleAction::Allow, "22");
        same.application = r"%SystemRoot%\System32\OpenSSH\sshd.exe".to_owned();
        assert_eq!(
            evaluate(
                &hidden,
                &local_of(&hidden),
                &profile(),
                std::slice::from_ref(&other)
            ),
            Reachability::BlockedByDefault
        );
        assert!(matches!(
            evaluate(&hidden, &local_of(&hidden), &profile(), &[other, same]),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn service_rules_match_hosted_services_exactly() {
        let mut host = listener(135);
        host.executable_name = Some("svchost.exe".to_owned());
        host.image_path = None;
        host.services = Some(vec!["RpcSs".to_owned(), "RpcEptMapper".to_owned()]);
        let mut rpc = rule("rpc", RuleAction::Allow, "135");
        rpc.service = "rpcss".to_owned();
        let mut other = rule("other", RuleAction::Allow, "135");
        other.service = "Spooler".to_owned();
        assert_eq!(service_match("*", &host), Match::Yes);
        assert!(matches!(
            evaluate(&host, &local_of(&host), &profile(), &[other]),
            Reachability::BlockedByDefault
        ));
        assert!(matches!(
            evaluate(&host, &local_of(&host), &profile(), &[rpc]),
            Reachability::AllowedFromAnywhere { .. }
        ));
    }

    #[test]
    fn kernel_listeners_match_system_rules() {
        let mut kernel = listener(445);
        kernel.executable_name = Some("System".to_owned());
        kernel.image_path = None;
        kernel.services = Some(Vec::new());
        let mut smb = rule("smb", RuleAction::Allow, "445");
        smb.application = "System".to_owned();
        smb.remote_addresses.keywords = vec!["LocalSubnet".to_owned()];
        let verdict = evaluate(&kernel, &local_of(&kernel), &profile(), &[smb]);
        assert!(
            matches!(verdict, Reachability::AllowedFromSome { .. }),
            "{verdict:?}"
        );
    }

    #[test]
    fn unmodeled_fields_make_a_rule_uncertain() {
        let mut odd = rule("future", RuleAction::Allow, "22");
        odd.unmodeled_fields = vec!["NewThing".to_owned()];
        assert!(matches!(
            evaluate(&listener(22), &local_of(&listener(22)), &profile(), &[odd]),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn local_address_rules_match_only_their_address() {
        let mut tailnet = rule("tailnet", RuleAction::Allow, "");
        tailnet.local_addresses.v4 = vec!["198.51.100.21".to_owned()];
        let rules = [tailnet];
        let on_tailnet: IpAddr = "198.51.100.21".parse().expect("address");
        let on_lan: IpAddr = "192.168.1.20".parse().expect("address");
        assert!(matches!(
            evaluate(&listener(22), &on_tailnet, &profile(), &rules),
            Reachability::AllowedFromAnywhere { .. }
        ));
        assert_eq!(
            evaluate(&listener(22), &on_lan, &profile(), &rules),
            Reachability::BlockedByDefault
        );
    }

    #[test]
    fn address_items_cover_masks_prefixes_and_ranges() {
        let v4: IpAddr = "198.51.100.21".parse().expect("address");
        let v6: IpAddr = "2001:db8:a1e0::1".parse().expect("address");
        assert_eq!(address_item_match("198.0.0.0/255.192.0.0", &v4), Match::Yes);
        assert_eq!(
            address_item_match("203.0.113.0/255.255.255.0", &v4),
            Match::No
        );
        assert_eq!(address_item_match("198.0.0.0/10", &v4), Match::Yes);
        assert_eq!(
            address_item_match("198.51.100.1-198.51.100.30", &v4),
            Match::Yes
        );
        assert_eq!(address_item_match("2001:db8:a1e0::/48", &v6), Match::Yes);
        assert_eq!(address_item_match("LocalSubnet", &v4), Match::Unknown);
        assert_eq!(
            address_item_match("10.0.0.0/255.0.255.0", &v4),
            Match::Unknown
        );
    }

    #[test]
    fn invalid_protocol_or_profile_never_silently_excludes_a_rule() {
        let mut garbled = rule("garbled block", RuleAction::Block, "22");
        garbled.protocol = -1;
        garbled.unmodeled_fields = vec!["Protocol".to_owned()];
        let allow = rule("allow", RuleAction::Allow, "22");
        assert!(matches!(
            evaluate(
                &listener(22),
                &local_of(&listener(22)),
                &profile(),
                &[garbled, allow.clone()]
            ),
            Reachability::Unknown { .. }
        ));
        let mut no_profile = rule("no profile block", RuleAction::Block, "22");
        no_profile.profiles = 0;
        no_profile.unmodeled_fields = vec!["Profile".to_owned()];
        assert!(matches!(
            evaluate(
                &listener(22),
                &local_of(&listener(22)),
                &profile(),
                &[no_profile, allow]
            ),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn interface_scoped_rules_apply_only_on_their_interface() {
        let mut container = rule("hns dns", RuleAction::Allow, "22");
        container.interfaces = vec!["{E34EECA8-072B-4D09-B6B9-9EE332764555}".to_owned()];
        let rules = [container];
        let local = local_of(&listener(22));
        let mut nat = profile();
        nat.interface = IngressInterface {
            id: Some("{e34eeca8-072b-4d09-b6b9-9ee332764555}".to_owned()),
            kind: Some(InterfaceKind::Lan),
        };
        let mut ethernet = profile();
        ethernet.interface = IngressInterface {
            id: Some("{66E26F5C-5071-4A4B-BE8D-65A9F1E782F3}".to_owned()),
            kind: Some(InterfaceKind::Lan),
        };
        assert!(matches!(
            evaluate(&listener(22), &local, &nat, &rules),
            Reachability::AllowedFromAnywhere { .. }
        ));
        assert_eq!(
            evaluate(&listener(22), &local, &ethernet, &rules),
            Reachability::BlockedByDefault
        );
        assert!(matches!(
            evaluate(&listener(22), &local, &profile(), &rules),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn interface_type_rules_match_the_ingress_kind() {
        let mut wireless_only = rule("wifi", RuleAction::Allow, "22");
        wireless_only.interface_types = vec!["Wireless".to_owned()];
        let rules = [wireless_only];
        let local = local_of(&listener(22));
        let mut wired = profile();
        wired.interface = IngressInterface {
            id: Some("{A}".to_owned()),
            kind: Some(InterfaceKind::Lan),
        };
        let mut wifi = profile();
        wifi.interface = IngressInterface {
            id: Some("{B}".to_owned()),
            kind: Some(InterfaceKind::Wireless),
        };
        let mut tunnel = profile();
        tunnel.interface = IngressInterface {
            id: Some("{C}".to_owned()),
            kind: None,
        };
        assert_eq!(
            evaluate(&listener(22), &local, &wired, &rules),
            Reachability::BlockedByDefault
        );
        assert!(matches!(
            evaluate(&listener(22), &local, &wifi, &rules),
            Reachability::AllowedFromAnywhere { .. }
        ));
        assert!(matches!(
            evaluate(&listener(22), &local, &tunnel, &rules),
            Reachability::Unknown { .. }
        ));
    }
}
