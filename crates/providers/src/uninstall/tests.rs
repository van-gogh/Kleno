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
fn confidence_and_force_gate() {
    for (status, action) in [
        ("missing", Reversibility::Quarantine),
        ("verified", Reversibility::InteractiveUninstaller),
        ("unknown", Reversibility::ReadOnly),
    ] {
        let (fs, mut reg) = sample(status);
        let scan_result = scan(ScanGeneration(7), &fs, &reg);
        let items = scan_result.leftovers;
        assert_eq!(items.len(), if status == "verified" { 3 } else { 2 });
        assert!(items.iter().all(|l| !l.candidate.selected));
        assert_eq!(items[0].candidate.reversibility, action);
        assert_eq!(
            items[0].candidate.risk == RiskLevel::High,
            status == "missing"
        );
        assert!(!items.last().unwrap().candidate.can_plan());
        reg.keys.get_mut("@apps").unwrap().remove("0:Publisher");
        let weak = scan(ScanGeneration(7), &fs, &reg);
        assert!(
            weak.leftovers
                .iter()
                .all(|l| l.candidate.risk != RiskLevel::High)
        );
    }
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
    let result = scan(Default::default(), &fs, &reg);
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
