use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::classes::{Confidence, EvidenceClass, L4Protocol};
use crate::ids::{
    AssertionId, AssumptionId, ContentHash, EntityId, FlowId, IdError, IpPrefix, SchemaVersion,
};
use crate::time::{BootId, Timestamp, Validity};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pub boot_id: BootId,
    pub pid: u32,
    pub start_time_ticks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pub entity_id: EntityId,
    pub identity: ProcessIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ProcessIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_hash: Option<ContentHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exited_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Physical,
    Wireless,
    Loopback,
    Bridge,
    Veth,
    Vlan,
    Tun,
    Tap,
    Wireguard,
    Ppp,
    IpsecVti,
    Gre,
    Vxlan,
    Macvlan,
    Dummy,
    VirtualOther,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperState {
    Up,
    Down,
    Dormant,
    LowerLayerDown,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    pub entity_id: EntityId,
    pub netns_id: u64,
    pub ifindex: u32,
    pub name: String,
    pub kind: InterfaceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    pub oper_state: OperState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_ifindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<IpPrefix>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowKey {
    pub netns_id: u64,
    pub protocol: L4Protocol,
    pub local_address: IpAddr,
    pub local_port: u16,
    pub remote_address: IpAddr,
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_cookie: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionMethod {
    EbpfKernelContext,
    ProcfsScan,
    PlatformApi,
    ProxyLink,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribution {
    pub candidates: Vec<ProcessIdentity>,
    pub method: AttributionMethod,
    pub evidence_class: EvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outbound,
    Inbound,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecryptLaterRisk {
    Plaintext,
    Weak,
    Classical,
    PostQuantumHybrid,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentStatus {
    NotCaptured,
    CapturedEncryptedUnknown,
    CapturedDecrypted,
    CapturedPlaintext,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkFlow {
    pub flow_id: FlowId,
    pub key: FlowKey,
    pub direction: Direction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_connection: Option<bool>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ifindex: Option<u32>,
    pub attribution: Attribution,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypt_later_risk: Option<DecryptLaterRisk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_status: Option<ContentStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protection_layers: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Link,
    Address,
    Route,
    Rule,
    Neighbor,
    Socket,
    SocketLifecycle,
    ProcessExec,
    ProcessExit,
    Dns,
    TlsHello,
    Arp,
    Ndp,
    Dhcp,
    IcmpRedirect,
    NftRuleset,
    Xfrm,
    Conntrack,
    ResolverConfig,
    ProxyConfig,
    TrustAnchor,
    Wifi,
    FirewallRuleset,
    WfpFilters,
    PacketSample,
    ResyncRequired,
    DropReport,
    ConfigChange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventOperation {
    Snapshot,
    Add,
    Change,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEvent {
    pub schema_version: SchemaVersion,
    pub sequence: u64,
    pub collector_id: String,
    pub collector_version: SchemaVersion,
    pub time: Timestamp,
    pub kind: EventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<EventOperation>,
    pub payload: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEntity {
    pub entity_id: EntityId,
    pub kind: String,
    pub identity_attributes: Map<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_zone_ids: Vec<String>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentClass {
    LocallyVerified,
    ActivelyMeasured,
    InferredUpstream,
    TheoreticallyPossible,
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardingDecision {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_priority: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_prefix: Option<IpPrefix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ifindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encapsulation: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathSegment {
    pub index: u32,
    pub entity: EntityId,
    pub segment_class: SegmentClass,
    pub evidence_class: EvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<ForwardingDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_tuple: Option<FlowKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PathSubject {
    Flow(FlowKey),
    Hypothetical(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPath {
    pub path_id: String,
    pub subject: PathSubject,
    pub segments: Vec<PathSegment>,
    pub computed_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_divergence: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustEdge {
    pub edge_id: String,
    pub kind: String,
    pub source: EntityId,
    pub target: EntityId,
    pub evidence_class: EvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    pub validity: Validity,
    pub assertion_ids: Vec<AssertionId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumption_ids: Vec<AssumptionId>,
    pub rule_id: String,
    pub rule_version: SchemaVersion,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Map<String, Value>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModificationCapability {
    Drop,
    Delay,
    Modify,
    Inject,
    Redirect,
    TerminateTls,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ObserverClassId(String);

impl ObserverClassId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ObserverClassId {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let body = value
            .strip_prefix("O-")
            .ok_or(IdError::MissingPrefix("O-"))?;
        if !body.is_empty()
            && body
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte == b'-')
        {
            Ok(Self(value))
        } else {
            Err(IdError::InvalidBody)
        }
    }
}

impl From<ObserverClassId> for String {
    fn from(value: ObserverClassId) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ObserverRef {
    Entity(EntityId),
    Class(ObserverClassId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasisEvidenceClass {
    Observed,
    Inferred,
    FormallyVerified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureRow {
    pub flow_id: FlowId,
    pub observer: ObserverRef,
    pub position: u32,
    pub readable_attributes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inferable_attributes: Vec<String>,
    pub modification_capabilities: Vec<ModificationCapability>,
    pub covering_layers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumption_ids: Vec<AssumptionId>,
    pub basis_evidence_class: BasisEvidenceClass,
    pub unknown_attributes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_resolution: Option<bool>,
    pub decrypt_later_risk: DecryptLaterRisk,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Linux,
    Windows,
    Macos,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationSnapshot {
    pub snapshot_id: ContentHash,
    pub taken_at: Timestamp,
    pub platform: Platform,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    pub interfaces: Vec<Interface>,
    pub routes: Vec<Map<String, Value>>,
    pub rules: Vec<Map<String, Value>>,
    pub firewall: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xfrm: Option<Map<String, Value>>,
    pub resolvers: Vec<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxies: Vec<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sysctl: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unparsed_constructs: Vec<String>,
}
