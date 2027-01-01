// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use std::collections::BTreeSet;

#[test]
fn inventories_and_scope_match() {
    let ts = include_str!("../../../../ui/src/lib/ipc.ts")
        .split("export const ipc = {")
        .nth(1)
        .unwrap();
    let mut names = vec![];
    let mut reads = 0;
    for line in ts.lines() {
        if line.contains("=> read")
            || line.contains("=> native")
            || line.trim_start().starts_with("native<")
        {
            if line.contains("=> read") {
                reads += 1
            }
            names.push(line.split('"').nth(1).unwrap());
        }
    }
    assert_eq!((reads, names.len()), (13, 28));
    let manifest: Vec<_> = include_str!("../../build.rs")
        .lines()
        .filter_map(|l| l.trim().strip_prefix('"')?.strip_suffix("\","))
        .collect();
    assert_eq!(names, manifest);
    let cap: Value = serde_json::from_str(include_str!("../../capabilities/main.json")).unwrap();
    assert_eq!(cap["windows"], json!(["main"]));
    assert_eq!(cap["local"], true);
    assert!(cap.get("remote").is_none() && cap.get("webviews").is_none());
    let mut perms: Vec<_> = names
        .iter()
        .map(|s| format!("allow-{}", s.replace('_', "-")))
        .collect();
    perms.extend([
        "core:window:allow-minimize".into(),
        "core:window:allow-close".into(),
    ]);
    assert_eq!(cap["permissions"], json!(perms));
    let cfg: Value = serde_json::from_str(include_str!("../../tauri.conf.json")).unwrap();
    assert_eq!(
        cfg["app"]["security"]["capabilities"],
        json!(["main-local"])
    );
    let code = include_str!("mod.rs");
    fn handlers(src: &str) -> BTreeSet<&str> {
        src.lines()
            .filter_map(|l| {
                let l = l.trim();
                if !l.contains("=>") {
                    return None;
                }
                l.strip_prefix('"')?.split('"').next()
            })
            .collect::<BTreeSet<_>>()
    }
    let (read, write) = code.split_once("fn native(").unwrap();
    assert_eq!(handlers(read), names[..reads].iter().copied().collect());
    assert_eq!(handlers(write), names[reads..].iter().copied().collect());
}
#[test]
fn mode_never_upgrades() {
    use WriteMode::*;
    for mask in 0..32 {
        let flag = |i| mask & (1 << i) != 0;
        let expected = [
            ReadOnlyBuild,
            ReadOnlyCli,
            ReadOnlyDev,
            ReadOnlyCorrupt,
            ReadOnlyPreference,
            FullWriteUser,
        ][(mask as u32).trailing_zeros().min(5) as usize];
        assert_eq!(mode(flag(0), flag(1), flag(2), flag(3), flag(4)), expected);
    }
    assert!(!local("main", "other", "http://tauri.localhost"));
    assert!(!local("main", "main", "http://tauri.localhost.example"));
    assert!(!local("other", "main", "http://tauri.localhost"));
}
#[test]
fn strict_arguments() {
    let r = json!({"id":"item","generation":1});
    assert!(parse::<ItemRef>(json!({"request":r})).is_ok());
    assert!(parse::<ItemRef>(json!({"request":r,"path":"x"})).is_err());
    assert!(parse::<ItemRef>(json!({"request":{"id":"i","generation":1,"risk":"low"}})).is_err());
    assert!(parse::<ItemRef>(json!({"request":{"id":"a".repeat(129),"generation":1}})).is_err());
    assert!(output(1u64 << 53).is_err());
}
#[test]
fn locks_only_resolve_the_latest_backend_scan() {
    let h = Host::new(true);
    let mut s = h.lock().unwrap();
    let a = s.begin("clean").unwrap();
    let b = s.begin("clean").unwrap();
    assert!(s.current("clean", a).is_err());
    assert!(s.current("clean", b).is_ok());
    drop(s);
    assert_eq!(
        h.dispatch("query_file_locks", json!({"id":"C:\\x"})),
        Err(Stale)
    );
    assert_eq!(h.dispatch("execute_plan", json!({})), Err(ReadOnly));
}
#[cfg(windows)]
#[test]
#[ignore = "manual Windows read-only discovery"]
fn readonly_smoke() {
    let h = Host::new(true);
    for (cmd, field) in [
        ("scan_clean", "candidates"),
        ("scan_uninstall", "apps"),
        ("scan_startup", "items"),
        ("scan_disk", "nodes"),
        ("get_monitor_snapshot", "samples"),
    ] {
        let v = h.dispatch(cmd, json!({})).unwrap();
        assert!(!v[field].as_array().unwrap().is_empty());
    }
}
#[cfg(feature = "full-write")]
#[test]
fn reviewed_set_excludes_uninstall() {
    assert_eq!(ex::reviewed_actions().len(), 8);
    assert!(!ex::reviewed_actions().contains(&ActionKind::UninstallInteractive))
}
