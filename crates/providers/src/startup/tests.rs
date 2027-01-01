// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use kleno_fixtures::{InMemoryFs, InMemoryRegistry};

#[test]
fn run_folders_tasks_and_restrictions() {
    let mut reg = InMemoryRegistry::default();
    let mut fs = InMemoryFs::default();
    let mut add = |key: &str, name: &str, value: &str| {
        reg.keys
            .entry(key.into())
            .or_default()
            .insert(name.into(), value.into());
    };
    for (hive, key, name) in [
        ("HKCU", "Run", "Widget"),
        ("HKLM", "Run", "Shared"),
        ("HKLM32", "Run", "Defender"),
        ("HKCU", "RunOnce", "Setup"),
        ("HKLM", r"Policies\Explorer\Run", "Policy"),
    ] {
        add(
            &format!(r"{hive}\SOFTWARE\Microsoft\Windows\CurrentVersion\{key}"),
            name,
            r"Z:\Tools\widget.exe",
        );
    }
    for (key, name, state) in [
        ("Startup", "User", "present"),
        ("CommonStartup", "Public", "missing"),
    ] {
        let folder = format!(r"Z:\{key}");
        let path = format!(r"{folder}\{name}.lnk");
        fs.files.insert(path.clone(), Default::default());
        add("@folders", key, &folder);
        add(&format!("@link:{path}"), state, r"Z:\other.exe");
    }
    add("@tasks", r"\Microsoft\Example", "true\tSystem");
    add("@tasks", r"\Vendor", "false\tTool");
    add("@store-startup", "package", "Store");
    let result = scan(Default::default(), &fs, &reg);
    assert_eq!(result.items.len(), 10);
    for item in &result.items {
        assert!(!controllable(item));
        assert!(item.protected_reason.is_some());
        assert_eq!(
            item.requires_admin,
            matches!(
                item.name.as_str(),
                "Shared"
                    | "Defender"
                    | "Policy"
                    | "Public.lnk"
                    | r"\Vendor"
                    | r"\Microsoft\Example"
            )
        );
    }
    assert_eq!(result.suggestions.len(), 2);
    assert!(result.suggestions.iter().all(|s| !s.evidence.is_empty()));
}

#[test]
fn empty_scan_has_only_dns_advice() {
    let out = scan(
        Default::default(),
        &InMemoryFs::default(),
        &InMemoryRegistry::default(),
    );
    assert!(out.items.is_empty());
    assert_eq!(out.suggestions.len(), 1);
    assert!(out.suggestions[0].title.contains("DNS"));
}

#[test]
fn proven_sources_and_precise_same_generation_advice() {
    use crate::clean::protection::fixture;
    use StartupControlState::*;
    let mut reg = InMemoryRegistry::default();
    let mut fs = InMemoryFs::default();
    let mut add = |key: &str, name: &str, value: &str| {
        reg.keys
            .entry(key.into())
            .or_default()
            .insert(name.into(), value.into());
    };
    let exe = r"D:\Local\Vendor\Widget.exe";
    add("@folders", "LocalAppData", r"D:\Local");
    add(
        "@folders",
        "Startup",
        r"D:\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
    );
    let run = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    for (name, target) in [
        ("Widget", exe),
        ("Widget2", exe),
        ("Host", r"D:\Local\wsl.exe"),
        ("Script", r"D:\Local\cmd.exe"),
        ("Args", r"D:\Local\App.exe /x"),
    ] {
        add(run, name, target);
        add("@run-proofs", name, target);
    }
    fs.files.insert(
        r"D:\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Valid.lnk".into(),
        Default::default(),
    );
    add(
        r"@link:D:\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Valid.lnk",
        "present",
        r"D:\Local\Other.exe",
    );
    for (name, enabled, user) in [
        (r"\Task", true, true),
        (r"\Disabled", false, true),
        (r"\High", true, false),
        (r"\Microsoft\System", true, true),
    ] {
        add(
            "@startup-tasks",
            name,
            &format!("{enabled}\t{user}\tD:\\Local\\Task.exe"),
        );
    }
    let read = |p: &str| {
        let mut proof = fixture(p)?;
        proof.file_id[0] = p.rsplit('\\').next().unwrap().as_bytes()[0];
        Ok(proof)
    };
    let input = ScanFs {
        fs: &fs,
        registry: &reg,
        proof: &read,
    };
    let mut p = default_policy();
    p.mode = WriteMode::FullWriteUser;
    p.allowed_actions.extend([
        ActionKind::StartupRunToggle,
        ActionKind::StartupLinkToggle,
        ActionKind::StartupTaskToggle,
    ]);
    let history = Disabled {
        backup: RegistryBackupView {
            id: CandidateId("b1".into()),
            kind: StartupProofKind::Run,
            label: "Saved".into(),
            created_at_ms: 1,
            can_rollback: true,
            blocked_reason: None,
        },
        key: "Saved".into(),
        target: read(exe).unwrap(),
    };
    let g = ScanGeneration(44);
    let report = scan_catalog(g, &input, &p, &[history]);
    let out = report.snapshot;
    let item = |name: &str| out.items.iter().find(|v| v.name == name).unwrap();
    for row in &out.items {
        assert_eq!(
            row.can_toggle,
            matches!(
                row.name.as_str(),
                "Widget" | "Widget2" | "Valid.lnk" | r"\Task" | "Saved"
            ),
            "{}",
            row.name
        );
        assert_eq!(row.can_toggle, row.protected_reason.is_none());
    }
    assert_eq!(item("Widget").control_state, Configured);
    assert_eq!(item(r"\Task").control_state, TaskEnabled);
    assert_eq!(item(r"\Disabled").control_state, TaskDisabled);
    assert_eq!(item("Saved").control_state, DisabledByKleno);
    assert_eq!(item("Saved").backup_id.as_deref(), Some("b1"));
    assert_eq!(out.suggestions.len(), 2);
    assert_eq!(
        out.suggestions[0].target_ids,
        [item("Widget").id.clone(), item("Widget2").id.clone()]
    );
    assert!(out.suggestions[1].target_ids.is_empty());
    p.mode = WriteMode::ReadOnlyPreference;
    assert!(
        scan_catalog(g, &input, &p, &[])
            .snapshot
            .items
            .iter()
            .all(|i| !i.can_toggle)
    );
}
