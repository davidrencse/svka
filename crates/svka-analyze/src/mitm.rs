use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use svka_parse::{Application, DnsMessage, Frame, Icmpv4, Icmpv6, Network, RecordData, Transport};

use crate::arp::{ArpConfig, ArpFinding, ArpWatch, BindingSource};
use crate::dhcp::{DhcpFinding, DhcpWatch};
use crate::dns::{DnsFinding, DnsWatch};
use crate::gateway::{
    GatewayFinding, GatewayIdentity, GatewayWatch, RedirectFinding, RedirectWatch,
};
use crate::ndp::{NdpFinding, NdpWatch};
use crate::proxy::{ProxyFinding, ProxyWatch};
use crate::resolver::{Protocol, ResolverContact, ResolverFinding, ResolverWatch};
use crate::route::{RouteFinding, RouteWatch};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmCounters {
    pub frames: u64,
    pub arp: u64,
    pub dhcp: u64,
    pub ndp: u64,
    pub redirects: u64,
    #[serde(default)]
    pub dns: u64,
    pub ignored: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmReport {
    pub arp: Vec<ArpFinding>,
    pub dhcp: Vec<DhcpFinding>,
    pub ndp: Vec<NdpFinding>,
    pub gateway: Vec<GatewayFinding>,
    pub redirects: Vec<RedirectFinding>,
    #[serde(default)]
    pub routes: Vec<RouteFinding>,
    #[serde(default)]
    pub dns: Vec<DnsFinding>,
    #[serde(default)]
    pub proxies: Vec<ProxyFinding>,
    #[serde(default)]
    pub resolvers: Vec<ResolverFinding>,
    pub counters: MitmCounters,
}

impl MitmReport {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.arp.is_empty()
            && self.dhcp.is_empty()
            && self.ndp.is_empty()
            && self.gateway.is_empty()
            && self.redirects.is_empty()
            && self.routes.is_empty()
            && self.dns.is_empty()
            && self.proxies.is_empty()
            && self.resolvers.is_empty()
    }
}

pub struct MitmEngine {
    pub arp: ArpWatch,
    pub dhcp: DhcpWatch,
    pub ndp: NdpWatch,
    pub gateway: GatewayWatch,
    pub redirects: RedirectWatch,
    pub routes: RouteWatch,
    pub dns: DnsWatch,
    pub proxy: ProxyWatch,
    pub resolvers: ResolverWatch,
    counters: MitmCounters,
}

fn resolver_contact(frame: &Frame, at_ms: u64) -> Option<ResolverContact> {
    let (remote, transport) = match &frame.network {
        Network::Ipv4 { header, transport } => (IpAddr::V4(header.destination), transport),
        Network::Ipv6 { header, transport } => (IpAddr::V6(header.destination), transport),
        _ => return None,
    };
    let (protocol, remote_port) = match transport {
        Transport::Udp {
            destination_port,
            application,
            ..
        } => {
            let query = matches!(application.as_deref(), Some(Application::Dns(message)) if !message.response);
            if !(query && *destination_port == 53 || *destination_port == 853) {
                return None;
            }
            (Protocol::Udp, *destination_port)
        }
        Transport::Tcp {
            destination_port,
            flags,
            ..
        } if flags & 0x12 == 0x02 => (Protocol::Tcp, *destination_port),
        _ => return None,
    };
    Some(ResolverContact {
        pid: None,
        remote,
        remote_port,
        protocol,
        at_ms,
    })
}

fn dns(frame: &Frame) -> Option<(IpAddr, IpAddr, u16, u16, &DnsMessage)> {
    let (source, destination, transport) = match &frame.network {
        Network::Ipv4 { header, transport } => (
            IpAddr::V4(header.source),
            IpAddr::V4(header.destination),
            transport,
        ),
        Network::Ipv6 { header, transport } => (
            IpAddr::V6(header.source),
            IpAddr::V6(header.destination),
            transport,
        ),
        _ => return None,
    };
    let Transport::Udp {
        source_port,
        destination_port,
        application: Some(application),
        ..
    } = transport
    else {
        return None;
    };
    let Application::Dns(message) = application.as_ref() else {
        return None;
    };
    Some((
        source,
        destination,
        *source_port,
        *destination_port,
        message,
    ))
}

impl Default for MitmEngine {
    fn default() -> Self {
        Self::new(ArpConfig::default())
    }
}

impl MitmEngine {
    #[must_use]
    pub fn new(config: ArpConfig) -> Self {
        Self {
            arp: ArpWatch::new(config),
            dhcp: DhcpWatch::new(),
            ndp: NdpWatch::new(),
            gateway: GatewayWatch::new(),
            redirects: RedirectWatch::new(),
            routes: RouteWatch::default(),
            dns: DnsWatch::new(),
            proxy: ProxyWatch::new(),
            resolvers: ResolverWatch::new(),
            counters: MitmCounters::default(),
        }
    }

    fn note_answers(&mut self, message: &DnsMessage) {
        if !message.response {
            return;
        }
        let Some(question) = message.questions.first() else {
            return;
        };
        let addresses: Vec<IpAddr> = message
            .answers
            .iter()
            .filter_map(|record| match record.data {
                RecordData::A { address } => Some(IpAddr::V4(address)),
                RecordData::Aaaa { address } => Some(IpAddr::V6(address)),
                _ => None,
            })
            .collect();
        self.resolvers.note_resolution(&question.name, &addresses);
    }

    pub fn observe_frame(&mut self, interface: u32, profile: &str, frame: &Frame, at_ms: u64) {
        self.counters.frames += 1;
        if let Some(contact) = resolver_contact(frame, at_ms) {
            self.resolvers.observe(&contact);
        }
        if let Some((source, destination, source_port, destination_port, message)) = dns(frame) {
            self.counters.dns += 1;
            self.note_answers(message);
            self.dns.observe_message(
                source,
                destination,
                source_port,
                destination_port,
                message,
                at_ms,
            );
            return;
        }
        match &frame.network {
            Network::Arp(arp) => {
                self.counters.arp += 1;
                if !self.arp.observe_packet(interface, arp, at_ms).is_empty() {
                    self.gateway.note_mitm_indicator(interface, at_ms);
                }
            }
            Network::Ipv4 { header, transport } => match transport {
                Transport::Udp {
                    application: Some(application),
                    ..
                } => match application.as_ref() {
                    Application::Dhcpv4(message) => {
                        self.counters.dhcp += 1;
                        if message.message_type == Some(5) {
                            for router in &message.routers {
                                self.arp.protect(interface, *router);
                            }
                        }
                        let flagged = self.dhcp.findings().len();
                        self.dhcp.observe(profile, frame.source_mac, message, at_ms);
                        if message.message_type == Some(5) && self.dhcp.findings().len() == flagged
                        {
                            let servers: Vec<IpAddr> = message
                                .dns_servers
                                .iter()
                                .copied()
                                .map(IpAddr::V4)
                                .collect();
                            self.resolvers.add_configured(interface, &servers);
                        }
                    }
                    _ => self.counters.ignored += 1,
                },
                Transport::Icmpv4(Icmpv4::Redirect {
                    gateway,
                    original_destination,
                    ..
                }) => {
                    self.counters.redirects += 1;
                    self.redirects.observe(
                        interface,
                        IpAddr::V4(header.source),
                        IpAddr::V4(*gateway),
                        original_destination.map(IpAddr::V4),
                        at_ms,
                    );
                }
                _ => self.counters.ignored += 1,
            },
            Network::Ipv6 { header, transport } => match transport {
                Transport::Icmpv6(Icmpv6::Redirect {
                    target,
                    destination,
                    ..
                }) => {
                    self.counters.redirects += 1;
                    self.redirects.observe(
                        interface,
                        IpAddr::V6(header.source),
                        IpAddr::V6(*target),
                        Some(IpAddr::V6(*destination)),
                        at_ms,
                    );
                }
                Transport::Icmpv6(message) => {
                    self.counters.ndp += 1;
                    let raised = self.ndp.observe(
                        profile,
                        header.source,
                        header.hop_limit,
                        frame.source_mac,
                        message,
                        at_ms,
                    );
                    if !raised.is_empty() {
                        self.gateway.note_mitm_indicator(interface, at_ms);
                    }
                }
                _ => self.counters.ignored += 1,
            },
            Network::Other { .. } => self.counters.ignored += 1,
        }
    }

    pub fn observe_neighbor(
        &mut self,
        interface: u32,
        ip: IpAddr,
        mac: svka_parse::Mac,
        profile: &str,
        at_ms: u64,
    ) {
        let raised = match ip {
            IpAddr::V4(address) => !self
                .arp
                .observe(interface, address, mac, BindingSource::NeighborTable, at_ms)
                .is_empty(),
            IpAddr::V6(address) => !self.ndp.neighbor(profile, address, mac, at_ms).is_empty(),
        };
        if raised {
            self.gateway.note_mitm_indicator(interface, at_ms);
        }
    }

    pub fn observe_gateway(&mut self, profile: &str, identity: GatewayIdentity, at_ms: u64) {
        if let IpAddr::V4(address) = identity.gateway {
            self.arp.protect(identity.interface, address);
        }
        self.gateway.observe(profile, identity, at_ms);
    }

    #[must_use]
    pub fn report(&self) -> MitmReport {
        MitmReport {
            arp: self.arp.findings(),
            dhcp: self.dhcp.findings(),
            ndp: self.ndp.findings(),
            gateway: self.gateway.findings(),
            redirects: self.redirects.findings(),
            routes: self.routes.findings(),
            dns: self.dns.findings(),
            proxies: self.proxy.findings(),
            resolvers: self.resolvers.findings(),
            counters: self.counters.clone(),
        }
    }
}
