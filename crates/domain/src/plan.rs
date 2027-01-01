// SPDX-License-Identifier: GPL-3.0-or-later
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Copy, Default)]
#[serde(transparent)]
pub struct ScanGeneration(pub u32);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Copy, Default)]
#[serde(transparent)]
pub struct PlanVersion(pub u32);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(transparent)]
pub struct CandidateId(pub String);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Copy)]
#[serde(rename_all = "camelCase")]
pub enum ModuleKind {
    Clean,
    Uninstall,
    Disk,
    Monitor,
    Startup,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Copy)]
#[serde(rename_all = "camelCase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Protected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Reversibility {
    Quarantine,
    RegistryBackup,
    InteractiveUninstaller,
    ReadOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SizeMetrics {
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub reclaimable_bytes: u64,
    pub hard_link_count: u32,
    pub is_cloud_placeholder: bool,
    pub is_reparse_point: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CandidateItem {
    pub id: CandidateId,
    pub module: ModuleKind,
    pub display_name: String,
    pub display_path: String,
    pub size: SizeMetrics,
    pub risk: RiskLevel,
    pub reversibility: Reversibility,
    #[serde(skip_deserializing)]
    pub selected: bool,
    pub requires_admin: bool,
    pub protected_reason: Option<String>,
    pub evidence: Vec<String>,
    pub rule_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionDecision {
    pub allowed: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DraftPlan {
    pub generation: ScanGeneration,
    pub version: PlanVersion,
    pub items: Vec<CandidateItem>,
}

/// Only a validated draft may become an executable plan. Never deserialize this type.
/// ```compile_fail
/// use kleno_domain::{ConfirmedPlan, PlanVersion, ScanGeneration};
/// let plan = ConfirmedPlan {
///     generation: ScanGeneration(1), version: PlanVersion(1), items: vec![],
/// };
/// ```
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmedPlan {
    #[serde(skip)]
    kind: ConfirmedKind,
    generation: ScanGeneration,
    version: PlanVersion,
    items: Vec<CandidateItem>,
}

#[derive(Debug)]
enum ConfirmedKind {
    Regular,
    HighRisk,
}

macro_rules! history_plan {
    ($name:ident) => {
        #[doc = concat!("\n```compile_fail\nuse kleno_domain::*;\nlet _ = ", stringify!($name),
            " { generation: ScanGeneration(1), version: PlanVersion(1), items: vec![] };\n```")]
        #[doc = concat!("\n```compile_fail\nlet _ = serde_json::from_str::<kleno_domain::",
            stringify!($name), ">(\"{}\");\n```")]
        #[derive(Debug)]
        pub struct $name {
            generation: ScanGeneration,
            version: PlanVersion,
            items: Vec<CandidateId>,
        }

        impl $name {
            /// The backend must verify every item against its history.
            pub fn issue(
                generation: ScanGeneration,
                version: PlanVersion,
                items: Vec<CandidateId>,
                verified: impl FnOnce(&[CandidateId]) -> bool,
            ) -> Result<Self, &'static str> {
                if items.is_empty() {
                    return Err("empty history plan");
                }
                let mut seen = HashSet::new();
                if items.iter().any(|id| !seen.insert(id)) {
                    return Err("duplicate history plan item");
                }
                if !verified(&items) {
                    return Err("history plan verification failed");
                }
                Ok(Self { generation, version, items })
            }
            pub fn generation(&self) -> ScanGeneration { self.generation }
            pub fn version(&self) -> PlanVersion { self.version }
            pub fn ids(&self) -> &[CandidateId] { &self.items }
        }
    };
}

history_plan!(RestorePlan);
history_plan!(PurgePlan);
history_plan!(RollbackPlan);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineEntry {
    pub id: CandidateId,
    pub original_path: String,
    pub quarantine_path: String,
    pub created_at_ms: u64,
    pub size: SizeMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryBackupEntry {
    pub id: CandidateId,
    pub key_path: String,
    pub value_name: String,
    pub value_type: u32,
    pub value_data: Vec<u8>,
    pub created_at_ms: u64,
}

impl SizeMetrics {
    /// Conservative estimate for one file. Multiple links need a separate identity check.
    pub fn new(logical: u64, allocated: u64, links: u32, cloud: bool, reparse: bool) -> Self {
        Self {
            logical_bytes: logical,
            allocated_bytes: allocated,
            reclaimable_bytes: if links == 1 && !cloud && !reparse {
                allocated
            } else {
                0
            },
            hard_link_count: links,
            is_cloud_placeholder: cloud,
            is_reparse_point: reparse,
        }
    }
}

impl CandidateItem {
    pub fn new(id: CandidateId, module: ModuleKind, display_name: String) -> Self {
        Self {
            id,
            module,
            display_name,
            display_path: String::new(),
            size: SizeMetrics::default(),
            risk: RiskLevel::Protected,
            reversibility: Reversibility::ReadOnly,
            selected: false,
            requires_admin: false,
            protected_reason: None,
            evidence: Vec::new(),
            rule_version: String::new(),
        }
    }

    pub fn can_plan(&self) -> bool {
        self.eligible() && matches!(self.risk, RiskLevel::Low | RiskLevel::Medium)
    }

    fn eligible(&self) -> bool {
        self.protected_reason.is_none() && self.reversibility != Reversibility::ReadOnly
    }
}

/// Backend-only second confirmation is scoped to one item in one scan and plan.
#[derive(Clone, Copy)]
pub enum Confirmation<'a> {
    Regular(PlanVersion),
    HighRisk {
        generation: ScanGeneration,
        version: PlanVersion,
        id: &'a CandidateId,
    },
}

impl From<PlanVersion> for Confirmation<'_> {
    fn from(version: PlanVersion) -> Self {
        Self::Regular(version)
    }
}

impl Confirmation<'_> {
    pub fn allows(self, item: &CandidateItem) -> bool {
        match self {
            Self::Regular(_) => item.can_plan(),
            Self::HighRisk { id, .. } => {
                item.eligible() && item.risk == RiskLevel::High && *id == item.id
            }
        }
    }
}

impl DraftPlan {
    pub fn confirm<'a>(
        self,
        confirmation: impl Into<Confirmation<'a>>,
    ) -> Result<ConfirmedPlan, &'static str> {
        let confirmation = confirmation.into();
        let expected = match confirmation {
            Confirmation::Regular(version) => version,
            Confirmation::HighRisk {
                generation,
                version,
                ..
            } => {
                if generation != self.generation || self.items.len() != 1 {
                    return Err("high risk requires a separate current selection");
                }
                version
            }
        };
        if expected != self.version {
            return Err("stale plan");
        }
        if self.items.is_empty() {
            return Err("empty plan");
        }
        let mut seen = HashSet::new();
        for item in &self.items {
            if !item.selected
                || !confirmation.allows(item)
                || item.id.0.is_empty()
                || !seen.insert(&item.id)
            {
                return Err("ineligible or duplicate candidate");
            }
        }
        Ok(ConfirmedPlan {
            kind: match confirmation {
                Confirmation::Regular(_) => ConfirmedKind::Regular,
                Confirmation::HighRisk { .. } => ConfirmedKind::HighRisk,
            },
            generation: self.generation,
            version: self.version,
            items: self.items,
        })
    }
}

impl ConfirmedPlan {
    pub fn allows_item(&self, item: &CandidateItem) -> bool {
        match self.kind {
            ConfirmedKind::Regular => item.can_plan() && self.items.contains(item),
            ConfirmedKind::HighRisk => {
                item.risk == RiskLevel::High
                    && item.eligible()
                    && self.items.as_slice() == std::slice::from_ref(item)
            }
        }
    }

    pub fn generation(&self) -> ScanGeneration {
        self.generation
    }

    pub fn version(&self) -> PlanVersion {
        self.version
    }

    pub fn items(&self) -> &[CandidateItem] {
        &self.items
    }
}
