mod classes;
mod evidence;
mod factory;
mod ids;
mod network;
mod policy;
mod time;
mod verification;

pub use classes::{Confidence, EvidenceClass, L4Protocol, Severity};
pub use evidence::{
    Assertion, DetectionCategory, Evidence, Finding, FindingStatus, KnownLimitation,
    LimitationReason, VisibilityLimitation,
};
pub use factory::{GateResult, GateStatus, VerificationEvidence, VerificationProfile};
pub use ids::{
    AssertionId, AssumptionId, ContentHash, EntityId, EvidenceId, FindingId, FlowId, IdError,
    IpPrefix, SchemaVersion, base32_lower,
};
pub use network::{
    Attribution, AttributionMethod, BasisEvidenceClass, ConfigurationSnapshot, ContentStatus,
    DecryptLaterRisk, Direction, EventKind, EventOperation, ExposureRow, FlowKey,
    ForwardingDecision, Interface, InterfaceKind, ModificationCapability, NetworkEntity,
    NetworkEvent, NetworkFlow, NetworkPath, ObserverClassId, ObserverRef, OperState, PathSegment,
    PathSubject, Platform, Process, ProcessIdentity, SegmentClass, TrustEdge,
};
pub use policy::{
    LanguageVersion, PolicyIr, PolicyMode, PolicyRule, PolicySet, RuleKind, SourceSpan,
};
pub use time::{BootId, SourceClock, Timestamp, Validity};
pub use verification::{
    Counterexample, CounterexampleKind, Coverage, RemediationProposal, RequiresAuthorization,
    TraceStep, UnknownReason, VerificationBackend, VerificationOutcome, VerificationResult,
};

pub const SCHEMA_VERSION: SchemaVersion = SchemaVersion::new(0, 1, 0);
