use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use svka_parse::Mac;

use crate::dhcp::{OptionSet, ServerIdentity};
use crate::ndp::Router;

pub type NameHash = std::sync::Arc<dyn Fn(&str) -> String + Send + Sync>;

pub const BASELINE_VERSION: u32 = 1;
pub const MAX_BASELINE_PROFILES: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileBaseline {
    pub gateways: BTreeSet<(IpAddr, Option<Mac>)>,
    pub dhcp_servers: BTreeSet<ServerIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_options: Option<OptionSet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_routers: Vec<Router>,
}

impl ProfileBaseline {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.gateways.is_empty()
            && self.dhcp_servers.is_empty()
            && self.dhcp_options.is_none()
            && self.ipv6_routers.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkBaselines {
    pub version: u32,
    pub profiles: BTreeMap<String, ProfileBaseline>,
}

impl Default for NetworkBaselines {
    fn default() -> Self {
        Self {
            version: BASELINE_VERSION,
            profiles: BTreeMap::new(),
        }
    }
}
