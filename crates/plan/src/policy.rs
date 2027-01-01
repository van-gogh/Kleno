// SPDX-License-Identifier: GPL-3.0-or-later
use crate::protection::{evaluate_for, hard};
use kleno_domain::*;

pub struct Evidence<'a> {
    pub file: &'a FileProof,
    /// Verified installation and executable identities, including associated applications.
    pub apps: &'a [String],
    pub context_safe: bool,
    pub wsl_complete: bool,
}

fn normalize(s: &str) -> String {
    s.replace('/', "\\").to_lowercase()
}
fn under(path: &str, root: &str) -> bool {
    let r = normalize(root);
    path == r
        || path
            .strip_prefix(r.trim_end_matches('\\'))
            .is_some_and(|s| s.starts_with('\\'))
}
fn in_roots(path: &str, roots: &[std::path::PathBuf]) -> bool {
    roots
        .iter()
        .any(|r| r.to_str().is_none_or(|r| under(path, r)))
}
pub fn protected(policy: &PolicySnapshot, e: &Evidence) -> bool {
    let f = e.file;
    let Some(path) = f.final_path.to_str().map(normalize) else {
        return true;
    };
    let hex = f
        .file_id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    in_roots(&path, &policy.protected_roots)
        || policy.protection.paths.iter().any(|r| {
            r.canonical_path.is_empty()
                || r.file_id.is_empty()
                || r.volume_guid.is_empty()
                || normalize(&r.canonical_path) == path
                || (r.kind == ProtectedPathKind::Directory && under(&path, &r.canonical_path))
                || (r.volume_guid.eq_ignore_ascii_case(&f.volume_guid)
                    && (r.file_id.eq_ignore_ascii_case(&hex)
                        || r.file_id.eq_ignore_ascii_case(&format!(
                            "{:032x}",
                            u128::from_le_bytes(f.file_id)
                        ))))
        })
        || policy.protection.apps.iter().any(|a| {
            a.identity.is_empty()
                || a.verified_roots.iter().any(|r| under(&path, r))
                || e.apps.iter().any(|i| {
                    i.eq_ignore_ascii_case(&a.identity)
                        || a.exe_identity
                            .as_ref()
                            .is_some_and(|x| x.eq_ignore_ascii_case(i))
                })
        })
}

pub fn evaluate(
    policy: &PolicySnapshot,
    item: &CandidateItem,
    e: &Evidence,
    confirmation: Confirmation,
) -> ProtectionDecision {
    use ActionKind::*;
    let deny = |reason: &str| ProtectionDecision {
        allowed: false,
        reason: Some(reason.into()),
    };
    let f = e.file;
    let Some(path) = f.final_path.to_str().map(normalize) else {
        return deny("HardDeny");
    };
    if hard(&path) || !e.wsl_complete || in_roots(&path, &policy.wsl_roots) {
        return deny("HardDeny");
    }
    if protected(policy, e) {
        return deny("UserProtected");
    }
    let action = match item.rule_version.as_str() {
        "startup/v1/run" => StartupRunToggle,
        "startup/v1/task" => StartupTaskToggle,
        "startup/v1/link" => StartupLinkToggle,
        "uninstall/v1" => UninstallInteractive,
        _ => QuarantineIsolate,
    };
    if !e.context_safe
        || policy.mode != WriteMode::FullWriteUser
        || policy.revision == 0
        || policy.rule_set.is_empty()
        || !policy.allowed_actions.contains(&action)
        || f.file_id == [0; 16]
        || f.parent_id == [0; 16]
        || f.volume_guid.is_empty()
        || f.link_count != 1
        || f.attributes & 0x00441c00 != 0
        || !policy
            .known_roots
            .iter()
            .filter_map(|r| r.to_str())
            .any(|r| r.len() > 3 && under(&path, r))
        || (matches!(action, QuarantineIsolate | StartupLinkToggle)
            && normalize(&item.display_path) != path)
    {
        return deny("ProtectedContext");
    }
    if item.rule_version == "clean/v1/temp"
        && !f
            .modified_filetime
            .checked_sub(116444736000000000)
            .zip(policy.temp_cutoff_ms)
            .is_some_and(|(t, c)| t / 10000 < c)
    {
        return deny("AgeUnknown");
    }
    evaluate_for(item, Some(confirmation))
}

#[test]
fn component_boundary() {
    assert!(under(r"c:\foo\bar", r"C:\Foo"));
    assert!(!under(r"c:\foobar", r"C:\Foo"));
}

#[test]
fn shared_protection_precedes_activity_and_risk() {
    let mut policy = PolicySnapshot {
        revision: 1,
        mode: WriteMode::FullWriteUser,
        allowed_actions: [ActionKind::QuarantineIsolate].into(),
        rule_set: "v1".into(),
        known_roots: vec![r"D:\cache".into()],
        protected_roots: vec![],
        protection: Default::default(),
        wsl_roots: vec![],
        temp_cutoff_ms: Some(2),
        vaults: vec![],
        quota_bytes: 1,
    };
    let f = FileProof {
        volume_guid: "vol".into(),
        volume_serial: 1,
        file_id: [1; 16],
        parent_id: [2; 16],
        final_path: r"D:\cache\a.tmp".into(),
        logical_bytes: 1,
        allocated_bytes: 1,
        modified_filetime: 116444736000010000,
        link_count: 1,
        attributes: 0,
    };
    let apps = ["app".into()];
    let e = Evidence {
        file: &f,
        apps: &apps,
        context_safe: true,
        wsl_complete: true,
    };
    let mut i = CandidateItem::new(CandidateId("i".into()), ModuleKind::Clean, "temp".into());
    i.rule_version = "clean/v1/temp".into();
    i.size = SizeMetrics::new(1, 1, 1, false, false);
    i.risk = RiskLevel::Low;
    i.reversibility = Reversibility::Quarantine;
    i.display_path = r"D:\cache\a.tmp".into();
    let check = |p: &PolicySnapshot, item: &CandidateItem| {
        evaluate(p, item, &e, Confirmation::Regular(PlanVersion(1)))
    };
    assert!(check(&policy, &i).allowed);
    policy.temp_cutoff_ms = Some(1);
    assert!(!check(&policy, &i).allowed);
    policy.protection.paths.push(ProtectedPathRecord {
        id: CandidateId("p".into()),
        kind: ProtectedPathKind::File,
        canonical_path: r"D:\other".into(),
        file_id: "01".repeat(16),
        volume_guid: "VOL".into(),
    });
    for module in [
        ModuleKind::Clean,
        ModuleKind::Startup,
        ModuleKind::Uninstall,
        ModuleKind::Disk,
    ] {
        i.module = module;
        assert_eq!(check(&policy, &i).reason.as_deref(), Some("UserProtected"));
    }
    policy.protection.paths.clear();
    policy.protection.apps.push(ProtectedAppRecord {
        id: CandidateId("app".into()),
        source: AppInstallSource::Msi,
        identity: "APP".into(),
        scope: "user".into(),
        verified_roots: vec![],
        exe_identity: None,
    });
    assert!(protected(&policy, &e));
    policy.wsl_roots.push(r"D:\Cache".into());
    assert_eq!(check(&policy, &i).reason.as_deref(), Some("HardDeny"));
}
