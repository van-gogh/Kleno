// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use kleno_fixtures::{InMemoryFs, InMemoryRegistry};

fn add(reg: &mut InMemoryRegistry, key: &str, pairs: &[(&str, &str)]) {
    reg.keys
        .entry(key.into())
        .or_default()
        .extend(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
}

fn sample(status: &str) -> (InMemoryFs, InMemoryRegistry) {
    let mut reg = InMemoryRegistry::default();
    let mut fs = InMemoryFs::default();
    add(
        &mut reg,
        "@folders",
        &[("LocalAppData", r"Z:\Data"), ("ProgramFiles", r"Z:\Apps")],
    );
    add(
        &mut reg,
        "@apps",
        &[
            ("0:Key", "HKLM64\\widget"),
            ("0:DisplayName", "Widget"),
            ("0:InstallLocation", r"Z:\Apps\Widget"),
            ("0:Publisher", "Acme"),
            ("0:Status", status),
        ],
    );
    for p in [r"Z:\Apps\Widget\run.exe", r"Z:\Data\Widget Notes\data"] {
        fs.files
            .insert(p.into(), SizeMetrics::new(9, 9, 1, false, false));
    }
    (fs, reg)
}

#[test]
fn machine_and_name_clues_never_authorize_actions() {
    for status in ["missing", "verified", "unknown"] {
        let (fs, reg) = sample(status);
        let out = scan(ScanGeneration(7), &fs, &reg);
        assert_eq!(out.leftovers.len(), if status == "missing" { 3 } else { 2 });
        let app = &out.apps[0];
        assert!(app.requires_admin);
        let body = &out.leftovers[0].candidate;
        assert_eq!(body.id, app.id);
        assert_eq!(body.rule_version, "uninstall/v1");
        assert!(out.leftovers.iter().all(|l| !l.candidate.selected
            && !l.candidate.can_plan()
            && l.candidate.reversibility == Reversibility::ReadOnly));
        for item in &out.leftovers[1..] {
            assert_eq!(item.candidate.rule_version, "uninstall/v1/residual-file");
            assert!(item.candidate.evidence[0].contains("归属未确认"));
            assert!(fs.files.contains_key(&item.candidate.display_path));
        }
    }
}

#[test]
fn unique_current_user_and_post_uninstall_ownership_are_independent() {
    use crate::clean::protection::fixture;
    let (mut fs, mut reg) = sample("msi");
    let dir = r"Z:\Data\Widget";
    let path = r"Z:\Data\Widget Notes\cache".to_owned();
    fs.files
        .insert(path.clone(), SizeMetrics::new(1, 4, 1, false, false));
    add(
        &mut reg,
        "@apps",
        &[
            ("0:Key", r"HKCU\test"),
            ("0:Source", "Msi"),
            ("0:Scope", "user"),
            ("0:Sid", "S-1-5-21-1-2-3-1000"),
            ("0:Complete", "true"),
            ("0:UserMsi", "true"),
            ("0:InstallLocation", dir),
            ("0:ProductCode", "{12345678-0000-1234-ABCD-123456789012}"),
        ],
    );
    let read = |path: &str| {
        let mut p = fixture(path)?;
        if path == dir {
            p.attributes = 16
        }
        Ok(p)
    };
    let input = ScanFs {
        fs: &fs,
        registry: &reg,
        proof: &read,
    };
    let mut policy = default_policy();
    policy.mode = WriteMode::FullWriteUser;
    policy
        .allowed_actions
        .insert(ActionKind::UninstallInteractive);
    let report = scan_catalog(ScanGeneration(8), &input, &policy);
    let mut out = report.snapshot;
    assert!(out.leftovers[0].candidate.can_plan());
    let residual = out
        .leftovers
        .iter_mut()
        .find(|l| l.candidate.display_path == path)
        .unwrap();
    let app = out.apps.iter().find(|a| a.id == residual.app_id).unwrap();
    assert_eq!(app.source, AppInstallSource::Msi);
    let p = read(&path).unwrap();
    let other = out.apps.iter().find(|a| a.id != residual.app_id).unwrap();
    assert!(!evidence::confirm_owner(
        residual,
        &other.id,
        &p,
        &report.residuals,
        true
    ));
    assert!(!evidence::confirm_owner(
        residual,
        &app.id,
        &p,
        &report.residuals,
        false
    ));
    assert!(evidence::confirm_owner(
        residual,
        &app.id,
        &p,
        &report.residuals,
        true
    ));
    assert!(!residual.candidate.can_plan());
    assert_eq!(residual.candidate.evidence[0], "归属确认到此应用");
}

#[test]
fn dedup_sources_and_sort() {
    let (fs, mut reg) = sample("missing");
    let id = "{12345678-0000-1234-ABCD-123456789012}";
    add(
        &mut reg,
        "@apps",
        &[
            ("0:ProductCode", id),
            ("1:Key", "HKCU\\x"),
            ("1:ProductCode", id),
            ("1:DisplayName", "Widget"),
            ("1:Source", "Msi"),
            ("1:Status", "msi"),
            ("1:Bytes", "512"),
            ("2:Key", "HKLM32\\x"),
            ("2:DisplayName", "Widget"),
            ("2:InstallLocation", "z:/APPS/widget/"),
            ("3:Key", "Pack_1"),
            ("3:DisplayName", "Pack"),
            ("3:Source", "StoreMsix"),
            ("3:Bytes", "1024"),
            ("4:Key", "pack_1"),
            ("4:DisplayName", "Pack"),
            ("4:Source", "StoreMsix"),
        ],
    );
    let report = scan_catalog(
        Default::default(),
        &ScanFs {
            fs: &fs,
            registry: &reg,
            proof: &unavailable,
        },
        &default_policy(),
    );
    let result = report.snapshot;
    assert_eq!(report.sources[&result.apps[1].id].len(), 3);
    assert_eq!(result.apps.len(), 2);
    assert_eq!(result.apps[0].source, AppInstallSource::StoreMsix);
    assert_eq!(result.apps[1].source, AppInstallSource::Msi);
    assert!(result.apps[1].requires_admin);
    assert!(
        result
            .leftovers
            .iter()
            .all(|l| l.candidate.risk != RiskLevel::High)
    );
}

#[test]
fn protects_distros_features_orphans_and_drivers() {
    let (mut fs, mut reg) = sample("missing");
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss";
    add(&mut reg, &format!(r"{key}\*"), &[("a", "")]);
    add(
        &mut reg,
        &format!(r"{key}\a"),
        &[("DistributionName", "Ubuntu"), ("BasePath", r"Z:\Linux")],
    );
    add(
        &mut reg,
        "@apps",
        &[
            ("1:Key", "HKLM\\WSL"),
            ("1:DisplayName", "Windows Subsystem for Linux"),
            ("2:Key", "HKLM\\driver"),
            ("2:DisplayName", "Audio Driver"),
        ],
    );
    add(&mut reg, "@folders", &[("Programs", r"Z:\Menu")]);
    add(
        &mut reg,
        r"@link:Z:\Menu\WSL.lnk",
        &[("missing", r"Z:\WSL\wsl.exe")],
    );
    for p in [r"Z:\Menu\WSL.lnk", r"Z:\Apps\Widget\ext4.VHDX"] {
        fs.files.insert(p.into(), Default::default());
    }
    let result = scan(Default::default(), &fs, &reg);
    assert_eq!(result.apps.len(), 5);
    for kind in [
        WslClassification::Feature,
        WslClassification::OrphanedShortcut,
        WslClassification::DistroData,
    ] {
        assert!(result.apps.iter().any(|a| a.wsl == kind));
    }
    assert!(result.leftovers.iter().all(
        |l| l.candidate.risk == RiskLevel::Protected && l.candidate.protected_reason.is_some()
    ));
}

#[test]
fn component_in_vendor_folder_blocks_normal_uninstall() {
    for file in ["disk.vhdx", "filter.sys"] {
        let (mut fs, mut reg) = sample("verified");
        add(&mut reg, "@apps", &[("0:DisplayName", "Widget Pro")]);
        fs.files
            .insert(format!(r"Z:\Apps\Widget\{file}"), Default::default());
        let out = scan(Default::default(), &fs, &reg);
        assert!(out.apps[0].protected_reason.is_some());
        assert!(
            out.leftovers
                .iter()
                .all(|v| v.candidate.risk == RiskLevel::Protected)
        );
    }
}

#[test]
fn incomplete_or_shared_registration_cannot_force_cleanup() {
    let (fs, mut reg) = sample("missing");
    reg.keys.get_mut("@apps").unwrap().remove("0:Status");
    let out = scan(Default::default(), &fs, &reg);
    assert!(out.leftovers.iter().all(|v| !v.candidate.can_plan()));
    add(
        &mut reg,
        "@apps",
        &[
            ("0:Status", "missing"),
            ("1:Key", "HKCU\\other"),
            ("1:DisplayName", "Widget"),
        ],
    );
    let out = scan(Default::default(), &fs, &reg);
    assert!(out.leftovers.iter().all(|v| !v.candidate.can_plan()));
}
