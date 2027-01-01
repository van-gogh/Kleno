// SPDX-License-Identifier: GPL-3.0-or-later
#[cfg(all(feature = "readonly-host", feature = "full-write"))]
compile_error!("readonly-host and full-write are mutually exclusive");

pub mod elevated_gate;
pub mod quarantine;
pub mod registry_backup;
pub mod uninstall_runner;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ReadOnlyHostBlocked")]
    ReadOnlyHostBlocked,
    #[error("isolated acceptance pending")]
    AcceptanceLocked,
    #[error("policy denied")]
    Denied,
    #[error("identity, version or state changed")]
    Conflict,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[cfg(all(windows, feature = "full-write"))]
    #[error(transparent)]
    Windows(#[from] windows::core::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

use kleno_domain::{CandidateId, ConfirmedPlan, PlanVersion, Reversibility, ScanGeneration};

/// Supplied by the trusted backend, never deserialized from IPC.
pub struct Request<'a> {
    pub plan: &'a ConfirmedPlan,
    pub current: (ScanGeneration, PlanVersion),
    pub id: &'a CandidateId,
    pub account_sid: &'a [u8],
    /// Re-evaluate live protection context in the owning backend.
    pub revalidate: fn(&kleno_domain::CandidateItem) -> kleno_domain::ProtectionDecision,
}
impl Request<'_> {
    fn check(&self, kind: Reversibility) -> Result<&str> {
        gate()?;
        if self.current != (self.plan.generation(), self.plan.version()) {
            return Err(Error::Conflict);
        }
        let item = self
            .plan
            .items()
            .iter()
            .find(|i| {
                i.id == *self.id
                    && i.selected
                    && i.can_plan()
                    && i.reversibility == kind
                    && !i.rule_version.is_empty()
            })
            .ok_or(Error::Denied)?;
        if !(self.revalidate)(item).allowed {
            return Err(Error::Denied);
        }
        #[cfg(all(windows, feature = "full-write"))]
        {
            let (sid, elevated) = elevated_gate::account()?;
            if sid != self.account_sid || elevated != item.requires_admin {
                return Err(Error::Denied);
            }
        }
        Ok(&item.display_path)
    }
}
fn gate() -> Result<()> {
    // Release only after isolated Windows acceptance, never by an environment flag.
    const ISOLATED_ACCEPTANCE_PASSED: bool = false;
    if !cfg!(all(
        windows,
        feature = "full-write",
        not(feature = "readonly-host")
    )) {
        Err(Error::ReadOnlyHostBlocked)
    } else if !ISOLATED_ACCEPTANCE_PASSED {
        Err(Error::AcceptanceLocked)
    } else {
        Ok(())
    }
}

#[cfg(all(test, windows, feature = "full-write"))]
fn require_guest() -> std::path::PathBuf {
    for (key, expected) in [
        ("KLENO_ALLOW_GUEST_NTFS_TESTS", "1"),
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("RUNNER_OS", "Windows"),
        ("GITHUB_JOB", "guest"),
    ] {
        assert_eq!(std::env::var(key).as_deref(), Ok(expected), "{key}");
    }
    assert!(matches!(gate(), Err(Error::AcceptanceLocked)));
    let root = std::env::var("RUNNER_TEMP").expect("runner scratch directory");
    assert!(std::path::Path::new(&root).is_absolute());
    let root = std::fs::canonicalize(root).unwrap();
    let name = format!(
        "KlenoCiSandbox-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let sandbox = root.join(name);
    std::fs::create_dir(&sandbox).unwrap();
    sandbox
}

#[cfg(all(test, windows, feature = "full-write"))]
#[test]
fn full_write_requires_isolated_acceptance() {
    assert!(matches!(gate(), Err(Error::AcceptanceLocked)));
}

#[cfg(all(test, not(feature = "full-write")))]
#[test]
fn readonly_before_any_io() {
    use kleno_domain::*;
    let mut i = CandidateItem::new(CandidateId("x".into()), ModuleKind::Clean, String::new());
    i.risk = RiskLevel::Low;
    i.selected = true;
    i.reversibility = Reversibility::Quarantine;
    let plan = DraftPlan {
        generation: ScanGeneration(1),
        version: PlanVersion(1),
        items: vec![i],
    }
    .confirm(PlanVersion(1))
    .unwrap();
    let req = Request {
        plan: &plan,
        current: (plan.generation(), plan.version()),
        id: &plan.items()[0].id,
        account_sid: &[],
        revalidate: |_| panic!(),
    };
    for result in [
        elevated_gate::authorize(&plan),
        uninstall_runner::run(&req, &uninstall_runner::Template::Msi { product: "" }).map(drop),
        registry_backup::rollback(
            &req,
            &registry_backup::Target {
                sid: vec![],
                view: 0,
                name: String::new(),
            },
            &[],
        ),
        quarantine::execute(
            &req,
            &quarantine::Ticket {
                original: String::new(),
                parent_id: [0; 16],
                vault: String::new(),
                vault_id: [0; 16],
                expected: quarantine::Identity {
                    volume: 0,
                    id: [0; 16],
                    bytes: 0,
                    modified: 0,
                },
            },
            quarantine::Action::Isolate,
            None,
        ),
        req.check(Reversibility::Quarantine).map(drop),
        gate(),
    ] {
        assert!(matches!(result, Err(Error::ReadOnlyHostBlocked)));
    }
}
