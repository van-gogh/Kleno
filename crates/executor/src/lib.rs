// SPDX-License-Identifier: GPL-3.0-or-later
#[cfg(all(feature = "readonly-host", feature = "full-write"))]
compile_error!("readonly-host and full-write are mutually exclusive");

pub mod elevated_gate;
pub mod permit;
pub use permit::{SessionPermit, reviewed_actions};
pub mod quarantine;
pub mod registry_backup;
#[cfg(all(windows, feature = "full-write"))]
pub mod reveal;
pub mod startup;
pub mod store;
pub mod uninstall_runner;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ReadOnlyHostBlocked")]
    ReadOnlyHostBlocked,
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
    pub permit: &'a permit::SessionPermit,
    /// Re-evaluate live protection context in the owning backend.
    pub revalidate: &'a dyn Fn(&kleno_domain::CandidateItem) -> kleno_domain::ProtectionDecision,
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
                    && self.plan.allows_item(i)
                    && !i.requires_admin
                    && i.reversibility == kind
                    && !i.rule_version.is_empty()
            })
            .ok_or(Error::Denied)?;
        if !(self.revalidate)(item).allowed {
            return Err(Error::Denied);
        }
        use kleno_domain::ActionKind::*;
        let action = match item.rule_version.as_str() {
            "startup/v1/link" => StartupLinkToggle,
            "startup/v1/run" => StartupRunToggle,
            "startup/v1/task" => StartupTaskToggle,
            "uninstall/v1" => UninstallInteractive,
            "uninstall/v1/residual-file" => QuarantineIsolate,
            "clean/v1/temp"
            | "clean/v1/installer"
            | "clean/v1/privacy"
            | "clean/v1/bytecode"
            | "clean/v1/dependency"
            | "clean/v1/build"
            | "clean/v1/browser"
            | "clean/v1/editor"
            | "clean/v1/app"
            | "clean/v1/packages"
            | "clean/v1/browser-runtime" => QuarantineIsolate,
            _ => return Err(Error::Denied),
        };
        self.permit.check(action)?;
        Ok(&item.display_path)
    }
}
fn gate() -> Result<()> {
    if !cfg!(all(
        windows,
        feature = "full-write",
        not(feature = "readonly-host")
    )) {
        Err(Error::ReadOnlyHostBlocked)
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
    assert!(!elevated_gate::account().unwrap().1);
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
    assert!(!permit::reviewed_actions().contains(&kleno_domain::ActionKind::UninstallInteractive));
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
        permit: &permit::blocked(),
        revalidate: &|_| panic!(),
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
        req.check(Reversibility::Quarantine).map(drop),
        gate(),
    ] {
        assert!(matches!(result, Err(Error::ReadOnlyHostBlocked)));
    }
}

#[cfg(all(test, windows, feature = "full-write"))]
mod guest;
