// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

#[test]
fn locks_only_resolve_the_latest_backend_scan() {
    let mut catalog = Catalog::default();
    let id = CandidateId("clean:1:0".into());
    let mut item = CandidateItem::new(id.clone(), ModuleKind::Clean, "test".into());
    item.display_path = r"C:\fixture.tmp".into();
    let first = CleanScanSnapshot {
        generation: ScanGeneration(1),
        candidates: vec![item],
        ..Default::default()
    };
    catalog.replace(&first);
    assert_eq!(catalog.files[&id], r"C:\fixture.tmp");
    assert!(query_file_locks(CandidateId(r"C:\fixture.tmp".into())).is_err());
    catalog.replace(&CleanScanSnapshot {
        generation: ScanGeneration(2),
        ..Default::default()
    });
    catalog.replace(&first);
    assert!(catalog.files.is_empty());
}

#[cfg(windows)]
#[test]
#[ignore = "manual Windows read-only discovery, aggregate counts only"]
fn readonly_smoke() {
    use std::time::Instant;
    fn report(name: &str, start: Instant, count: usize, protected: usize) {
        println!(
            "smoke {name} ms={} items={count} protected={protected}",
            start.elapsed().as_millis()
        );
        assert!(count > 0, "{name} empty");
    }
    assert!(get_app_info().read_only);
    let start = Instant::now();
    let c = scan_clean();
    assert!(c.candidates.iter().all(|i| !i.selected));
    report(
        "clean",
        start,
        c.candidates.len(),
        c.candidates
            .iter()
            .filter(|i| i.protected_reason.is_some())
            .count(),
    );
    println!("smoke clean categories={}", c.categories.len());

    let start = Instant::now();
    let u = scan_uninstall();
    report(
        "uninstall",
        start,
        u.apps.len(),
        u.apps
            .iter()
            .filter(|i| i.protected_reason.is_some())
            .count(),
    );
    println!(
        "smoke leftovers={} protected={}",
        u.leftovers.len(),
        u.leftovers
            .iter()
            .filter(|i| i.candidate.protected_reason.is_some())
            .count()
    );

    let start = Instant::now();
    let d = scan_disk();
    assert!(d.nodes.iter().any(|n| !n.is_directory));
    report(
        "disk",
        start,
        d.nodes.len(),
        d.nodes
            .iter()
            .filter(|n| n.size.is_cloud_placeholder || n.size.is_reparse_point)
            .count(),
    );

    let start = Instant::now();
    let m = get_monitor_snapshot();
    assert!(!m.samples.is_empty());
    report("monitor", start, m.processes.len(), 0);
    println!("smoke samples={}", m.samples.len());

    let start = Instant::now();
    let s = scan_startup();
    report(
        "startup",
        start,
        s.items.len(),
        s.items.iter().filter(|i| !startup::controllable(i)).count(),
    );
    println!("smoke suggestions={}", s.suggestions.len());
}
