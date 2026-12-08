use std::collections::BTreeMap;
use std::net::IpAddr;

use svka_analyze::surface::{
    AddressSet, InboundRule, IngressInterface, InterfaceKind, Listener, ProfilePolicy,
    Reachability, RuleAction, Transport, evaluate,
};
use svka_collect_windows::{
    FirewallAction, FirewallProfileKind, HostSnapshot, ProcessRecord, RuleDirection, TcpState,
};

pub struct ListenerExposure {
    pub transport: Transport,
    pub listener: Listener,
    pub pid: u32,
    pub verdicts: Vec<(String, Reachability)>,
}

fn expand_environment(value: &str) -> String {
    let mut output = String::new();
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            break;
        };
        let name = &after[..end];
        match std::env::vars().find(|(key, _)| key.eq_ignore_ascii_case(name)) {
            Some((_, expansion)) => {
                output.push_str(&rest[..start]);
                output.push_str(&expansion);
            }
            None => output.push_str(&rest[..start + end + 2]),
        }
        rest = &after[end + 1..];
    }
    output.push_str(rest);
    output
}

fn inbound_rules(snapshot: &HostSnapshot) -> Vec<InboundRule> {
    snapshot
        .configuration
        .firewall
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.direction == RuleDirection::Inbound)
        .filter_map(|rule| {
            let action = match rule.action {
                FirewallAction::Allow => RuleAction::Allow,
                FirewallAction::Block => RuleAction::Block,
                FirewallAction::Unknown => return None,
            };
            Some(InboundRule {
                name: rule.name.clone(),
                action,
                profiles: rule.profiles,
                protocol: rule.protocol,
                local_ports: rule.local_ports.clone(),
                local_addresses: AddressSet {
                    v4: rule.local_addresses_v4.clone(),
                    v6: rule.local_addresses_v6.clone(),
                    keywords: Vec::new(),
                },
                remote_addresses: AddressSet {
                    v4: rule.remote_addresses_v4.clone(),
                    v6: rule.remote_addresses_v6.clone(),
                    keywords: rule.remote_address_keywords.clone(),
                },
                interface_types: rule.interface_types.clone(),
                interfaces: rule.interfaces.clone(),
                application: expand_environment(&rule.application),
                service: rule.service.clone(),
                app_package: rule.app_package.clone(),
                package_family: rule.package_family.clone(),
                unmodeled_fields: rule.unmodeled_fields.clone(),
                local_user_authorized: rule.local_user_authorized.clone(),
                remote_authorized: format!(
                    "{}{}",
                    rule.remote_user_authorized, rule.remote_machine_authorized
                ),
            })
        })
        .collect()
}

fn profile_policy(snapshot: &HostSnapshot, kind: FirewallProfileKind) -> Option<ProfilePolicy> {
    snapshot
        .configuration
        .firewall
        .profiles
        .iter()
        .find(|profile| profile.profile == kind)
        .map(|profile| ProfilePolicy {
            name: format!("{kind:?}").to_lowercase(),
            mask: kind.mask(),
            enabled: profile.enabled,
            block_all_inbound: profile.block_all_inbound,
            default_inbound_allow: profile.default_inbound == FirewallAction::Allow,
            interface: IngressInterface::default(),
        })
}

const IF_TYPE_ETHERNET: u32 = 6;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_WIRELESS: u32 = 71;

const fn interface_kind(if_type: u32) -> Option<InterfaceKind> {
    match if_type {
        IF_TYPE_ETHERNET => Some(InterfaceKind::Lan),
        IF_TYPE_WIRELESS => Some(InterfaceKind::Wireless),
        IF_TYPE_PPP => Some(InterfaceKind::RemoteAccess),
        _ => None,
    }
}

pub struct Ingress {
    pub label: String,
    pub profile: Option<ProfilePolicy>,
    pub addresses: Vec<IpAddr>,
}

const SOFTWARE_LOOPBACK: u32 = 24;
const OPERATIONAL_UP: i32 = 1;

pub fn ingress_points(snapshot: &HostSnapshot) -> Vec<Ingress> {
    snapshot
        .adapters
        .iter()
        .filter(|adapter| {
            adapter.oper_status == OPERATIONAL_UP && adapter.if_type != SOFTWARE_LOOPBACK
        })
        .filter_map(|adapter| {
            let addresses: Vec<IpAddr> = adapter
                .unicast
                .iter()
                .map(|unicast| unicast.address)
                .filter(|address| !address.is_loopback())
                .collect();
            if addresses.is_empty() {
                return None;
            }
            let kind = snapshot
                .configuration
                .firewall
                .interface_profiles
                .iter()
                .find(|profile| profile.is_adapter(&adapter.adapter_name))
                .map(|profile| profile.profile);
            let profile = kind
                .and_then(|kind| profile_policy(snapshot, kind))
                .map(|mut policy| {
                    policy.interface = IngressInterface {
                        id: Some(adapter.adapter_name.clone()),
                        kind: interface_kind(adapter.if_type),
                    };
                    policy
                });
            let label = match &profile {
                Some(profile) => format!("{} ({})", adapter.friendly_name, profile.name),
                None => format!("{} (no network profile)", adapter.friendly_name),
            };
            Some(Ingress {
                label,
                profile,
                addresses,
            })
        })
        .collect()
}

fn reachable_addresses(listener: &Listener, ingress: &Ingress) -> Vec<IpAddr> {
    if listener.address.is_unspecified() {
        ingress
            .addresses
            .iter()
            .filter(|address| address.is_ipv4() == listener.address.is_ipv4())
            .copied()
            .collect()
    } else if ingress.addresses.contains(&listener.address) {
        vec![listener.address]
    } else {
        Vec::new()
    }
}

fn verdicts_for(
    listener: &Listener,
    ingress: &[Ingress],
    rules: &[InboundRule],
) -> Vec<(String, Reachability)> {
    if listener.address.is_loopback() {
        return vec![("this pc".to_owned(), Reachability::ThisPcOnly)];
    }
    let mut output = Vec::new();
    for point in ingress {
        let addresses = reachable_addresses(listener, point);
        let results: Vec<(IpAddr, Reachability)> = addresses
            .into_iter()
            .map(|local| {
                let verdict = match &point.profile {
                    Some(profile) => evaluate(listener, &local, profile, rules),
                    None => Reachability::Unknown {
                        reasons: vec!["interface has no firewall network profile".to_owned()],
                    },
                };
                (local, verdict)
            })
            .collect();
        match results.as_slice() {
            [] => {}
            [(_, first), rest @ ..] if rest.iter().all(|(_, verdict)| verdict == first) => {
                output.push((point.label.clone(), first.clone()));
            }
            _ => output.extend(
                results
                    .into_iter()
                    .map(|(local, verdict)| (format!("{} {local}", point.label), verdict)),
            ),
        }
    }
    if output.is_empty() {
        output.push((
            "no interface".to_owned(),
            Reachability::Unknown {
                reasons: vec!["bound address is not on a connected interface".to_owned()],
            },
        ));
    }
    output
}

fn container_state(record: &ProcessRecord) -> Option<bool> {
    let hosts_services = record
        .services
        .as_ref()
        .is_some_and(|services| !services.is_empty());
    if hosts_services || record.pid == 4 {
        return Some(false);
    }
    record.app_container
}

pub fn listeners(snapshot: &HostSnapshot) -> Vec<ListenerExposure> {
    let processes: BTreeMap<u32, &ProcessRecord> = snapshot
        .processes
        .iter()
        .map(|record| (record.pid, record))
        .collect();
    let rules = inbound_rules(snapshot);
    let ingress = ingress_points(snapshot);
    let describe = |transport: Transport, address, port, pid: u32| {
        let record = processes.get(&pid);
        let listener = Listener {
            transport,
            address,
            port,
            image_path: record.and_then(|record| record.image_path.clone()),
            executable_name: record
                .map(|record| record.executable_name.clone())
                .filter(|name| !name.is_empty()),
            services: record.and_then(|record| record.services.clone()),
            app_container: record.and_then(|record| container_state(record)),
        };
        let verdicts = verdicts_for(&listener, &ingress, &rules);
        ListenerExposure {
            transport,
            listener,
            pid,
            verdicts,
        }
    };
    let mut output: Vec<ListenerExposure> = snapshot
        .tcp
        .iter()
        .filter(|entry| entry.state == TcpState::Listen)
        .map(|entry| {
            describe(
                Transport::Tcp,
                entry.local_address,
                entry.local_port,
                entry.pid,
            )
        })
        .collect();
    output.extend(snapshot.udp.iter().map(|entry| {
        describe(
            Transport::Udp,
            entry.local_address,
            entry.local_port,
            entry.pid,
        )
    }));
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_known_variables_and_keeps_unknown_ones() {
        let root = std::env::var("SystemRoot").unwrap_or_default();
        if !root.is_empty() {
            assert_eq!(
                expand_environment(r"%SystemRoot%\system32\svchost.exe"),
                format!(r"{root}\system32\svchost.exe")
            );
        }
        assert_eq!(
            expand_environment(r"%SVKA_NOT_SET_9%\a.exe"),
            r"%SVKA_NOT_SET_9%\a.exe"
        );
        assert_eq!(expand_environment(r"C:\plain.exe"), r"C:\plain.exe");
    }
}
