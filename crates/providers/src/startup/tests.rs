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
        assert_eq!(
            controllable(item),
            matches!(item.name.as_str(), "Widget" | "Shared" | "User.lnk")
        );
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
    assert_eq!(result.suggestions.len(), 3);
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
