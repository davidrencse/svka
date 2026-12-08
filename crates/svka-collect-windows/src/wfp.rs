use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const DOCUMENTED_WINDOWS_WFP_PROVIDERS: [(&str, &str); 9] = [
    (
        "10ad9216-ccde-456c-8b16-e9f04e60a90b",
        "FWPM_PROVIDER_IKEEXT",
    ),
    (
        "3c6c05a9-c05c-4bb9-8338-2327814ce8bf",
        "FWPM_PROVIDER_IPSEC_DOSP_CONFIG",
    ),
    (
        "3cc2631f-2d5d-43a0-b174-614837d863a1",
        "FWPM_PROVIDER_MPSSVC_APP_ISOLATION",
    ),
    (
        "a90296f7-46b8-4457-8f84-b05e05d3c622",
        "FWPM_PROVIDER_MPSSVC_EDP",
    ),
    (
        "d0718ff9-44da-4f50-9dc2-c963a4247613",
        "FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS",
    ),
    (
        "decc16ca-3f33-4346-be1e-8fb4ae0f3d62",
        "FWPM_PROVIDER_MPSSVC_WF",
    ),
    (
        "4b153735-1049-4480-aab4-d1b9bdc03710",
        "FWPM_PROVIDER_MPSSVC_WSH",
    ),
    (
        "896aa19e-9a34-4bcb-ae79-beb9127c84b9",
        "FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD",
    ),
    (
        "76cfcd30-3394-432d-bed3-441ae50e63c3",
        "FWPM_PROVIDER_TCP_TEMPLATES",
    ),
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WfpProvider {
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    pub filters: u32,
}

impl WfpProvider {
    #[must_use]
    pub fn documented_windows_provider(&self) -> Option<&'static str> {
        DOCUMENTED_WINDOWS_WFP_PROVIDERS
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(&self.key))
            .map(|(_, name)| *name)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WfpInventory {
    pub filters: u32,
    pub unattributed_filters: u32,
    pub providers: Vec<WfpProvider>,
}

impl WfpInventory {
    pub fn other_providers(&self) -> impl Iterator<Item = &WfpProvider> {
        self.providers
            .iter()
            .filter(|provider| provider.documented_windows_provider().is_none())
    }

    #[must_use]
    pub fn other_provider_filters(&self) -> u32 {
        self.other_providers()
            .map(|provider| provider.filters)
            .fold(0, u32::saturating_add)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum WfpState {
    #[default]
    NotCollected,
    Collected(WfpInventory),
    NeedsElevation,
    Failed {
        stage: String,
        code: u32,
    },
}

impl WfpState {
    #[must_use]
    pub fn is_not_collected(&self) -> bool {
        matches!(self, Self::NotCollected)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WfpFilterRecord {
    pub key: String,
    pub provider: Option<String>,
    pub layer: String,
    pub flags: u32,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WfpProviderRecord {
    pub key: String,
    pub name: String,
    pub service: String,
}

#[must_use]
pub fn wfp_inventory(filters: &[WfpFilterRecord], providers: &[WfpProviderRecord]) -> WfpInventory {
    let mut by_key: BTreeMap<String, WfpProvider> = providers
        .iter()
        .map(|provider| {
            let key = provider.key.to_ascii_lowercase();
            (
                key.clone(),
                WfpProvider {
                    key,
                    name: provider.name.clone(),
                    service: provider.service.clone(),
                    filters: 0,
                },
            )
        })
        .collect();
    let mut inventory = WfpInventory::default();
    for filter in filters {
        inventory.filters = inventory.filters.saturating_add(1);
        let Some(provider) = &filter.provider else {
            inventory.unattributed_filters = inventory.unattributed_filters.saturating_add(1);
            continue;
        };
        let key = provider.to_ascii_lowercase();
        let entry = by_key.entry(key.clone()).or_insert_with(|| WfpProvider {
            key,
            name: String::new(),
            service: String::new(),
            filters: 0,
        });
        entry.filters = entry.filters.saturating_add(1);
    }
    inventory.providers = by_key.into_values().collect();
    inventory
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(key: &str, provider: Option<&str>) -> WfpFilterRecord {
        WfpFilterRecord {
            key: key.to_owned(),
            provider: provider.map(str::to_owned),
            layer: String::new(),
            flags: 0,
            name: String::new(),
        }
    }

    #[test]
    fn counts_filters_per_provider_and_keeps_unlisted_providers() {
        let providers = [
            WfpProviderRecord {
                key: "DECC16CA-3F33-4346-BE1E-8FB4AE0F3D62".to_owned(),
                name: "Windows Firewall".to_owned(),
                service: "mpssvc".to_owned(),
            },
            WfpProviderRecord {
                key: "11111111-2222-3333-4444-555555555555".to_owned(),
                name: "Idle".to_owned(),
                service: String::new(),
            },
        ];
        let filters = [
            filter("a", Some("decc16ca-3f33-4346-be1e-8fb4ae0f3d62")),
            filter("b", Some("DECC16CA-3F33-4346-BE1E-8FB4AE0F3D62")),
            filter("c", None),
            filter("d", Some("99999999-0000-0000-0000-000000000000")),
        ];
        let inventory = wfp_inventory(&filters, &providers);
        assert_eq!(inventory.filters, 4);
        assert_eq!(inventory.unattributed_filters, 1);
        let keys: Vec<(&str, u32)> = inventory
            .providers
            .iter()
            .map(|provider| (provider.key.as_str(), provider.filters))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("11111111-2222-3333-4444-555555555555", 0),
                ("99999999-0000-0000-0000-000000000000", 1),
                ("decc16ca-3f33-4346-be1e-8fb4ae0f3d62", 2),
            ]
        );
        assert_eq!(
            inventory.providers[2].documented_windows_provider(),
            Some("FWPM_PROVIDER_MPSSVC_WF")
        );
        assert_eq!(inventory.other_providers().count(), 2);
        assert_eq!(inventory.other_provider_filters(), 1);
    }

    #[test]
    fn state_round_trips_with_a_status_tag() {
        let states = [
            WfpState::NotCollected,
            WfpState::NeedsElevation,
            WfpState::Failed {
                stage: "filter_enum".to_owned(),
                code: 87,
            },
            WfpState::Collected(WfpInventory {
                filters: 2,
                unattributed_filters: 1,
                providers: vec![WfpProvider {
                    key: "decc16ca-3f33-4346-be1e-8fb4ae0f3d62".to_owned(),
                    name: "Windows Firewall".to_owned(),
                    service: String::new(),
                    filters: 1,
                }],
            }),
        ];
        for state in states {
            let text = serde_json::to_string(&state).expect("serializes");
            let back: WfpState = serde_json::from_str(&text).expect("parses");
            assert_eq!(back, state, "{text}");
        }
        let tagged = serde_json::to_value(WfpState::NeedsElevation).expect("serializes");
        assert_eq!(tagged["status"], "needs_elevation");
    }
}
