// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use kleno_fixtures::InMemoryFs;

fn size(bytes: u64) -> SizeMetrics {
    SizeMetrics::new(bytes, bytes, 1, false, false)
}

#[test]
fn aggregates_listing_once_preserving_links_cloud_and_readonly_estimates() {
    let mut fs = InMemoryFs::default();
    let mut readonly = size(8);
    readonly.reclaimable_bytes = 0;
    for (path, value) in [
        (r"C:\a\first", SizeMetrics::new(100, 4096, 2, false, false)),
        (r"C:\b\second", SizeMetrics::new(100, 0, 2, false, false)),
        (r"C:\a\offline", SizeMetrics::new(200, 100, 1, true, true)),
        (r"C:\a\readonly", readonly),
        (r"C:\b\single", size(7)),
    ] {
        fs.files.insert(path.into(), value);
    }
    let result = scan_root(ScanGeneration(4), &fs, "C:\\", 2);
    assert_eq!(result.snapshot.generation, ScanGeneration(4));
    let root = &result.snapshot.nodes[0].size;
    assert_eq!(root.logical_bytes, 415);
    assert_eq!(root.allocated_bytes, 4111);
    assert_eq!(root.reclaimable_bytes, 7);
    let a = result
        .snapshot
        .nodes
        .iter()
        .find(|n| n.name == "a")
        .unwrap();
    assert_eq!(a.size.logical_bytes, 308);
    assert_eq!(a.size.allocated_bytes, 4104);
    assert_eq!(result.top_files.len(), 2);
    assert_eq!(result.top_files[0].name, "offline");
    assert_eq!(result.top_files[1].name, "first");
}

#[test]
fn rejects_nested_paths_before_asking_for_metrics() {
    struct Trap;
    impl VirtualFs for Trap {
        fn list(&self, _: &str) -> io::Result<Vec<String>> {
            Ok([
                r"C:\jump\child",
                r"C:\jump\",
                r"C:\denied",
                r"C:\denied\file",
                r"C:\..\escape",
                r"D:\outside",
                r"C:\ok",
                r"C:\ok",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect())
        }

        fn metrics(&self, path: &str) -> io::Result<SizeMetrics> {
            match path {
                r"C:\jump\" => Ok(SizeMetrics::new(10, 10, 1, false, true)),
                r"C:\denied" => Err(io::ErrorKind::PermissionDenied.into()),
                r"C:\ok" => Ok(size(5)),
                _ => panic!("unexpected traversal: {path}"),
            }
        }
    }
    let result = scan_root(ScanGeneration(5), &Trap, "C:\\", 0);
    assert_eq!((result.permission_skips, result.reparse_skips), (1, 1));
    assert_eq!(result.snapshot.nodes[0].size.logical_bytes, 5);
    assert_eq!(result.snapshot.nodes.len(), 2);
    assert!(result.top_files.is_empty());
}

#[test]
fn other_is_expandable_and_rectangles_cover_one_layer() {
    let mut fs = InMemoryFs::default();
    fs.files.insert(r"C:\big.ZIP".into(), size(10000));
    for i in 0..300 {
        fs.files.insert(format!(r"C:\{i}.txt"), size(1));
    }
    let snapshot = scan_root(ScanGeneration(6), &fs, "C:\\", 5).snapshot;
    let bucket = snapshot.nodes.iter().find(|n| n.name == "其他").unwrap();
    assert_eq!(bucket.size.allocated_bytes, 300);
    assert_eq!(
        snapshot
            .nodes
            .iter()
            .filter(|n| n.parent_id.as_ref() == Some(&bucket.id))
            .count(),
        300
    );
    assert_eq!(snapshot.nodes[0].size.allocated_bytes, 10300);
    assert_eq!(snapshot.rects.len(), 2);
    let area: f64 = snapshot.rects.iter().map(|r| r.width * r.height).sum();
    assert!((area - 1.).abs() < 1e-10);
    let other = snapshot.rects.iter().find(|r| r.id == bucket.id).unwrap();
    assert!((other.width * other.height - 300. / 10300.).abs() < 1e-10);
}

#[test]
fn catalog_contains_only_proven_non_synthetic_nodes() {
    use crate::clean::protection::*;
    let mut fs = InMemoryFs::default();
    for p in [
        r"C:\x",
        r"C:\nested\ok",
        r"C:\deny\a",
        r"C:\Orca\b",
        r"C:\unknown",
        r"C:\offline",
    ] {
        fs.files.insert(
            p.into(),
            SizeMetrics::new(1, 4, 1, p.ends_with("offline"), false),
        );
    }
    let reg = kleno_fixtures::InMemoryRegistry::default();
    let proof = |p: &str| {
        if p.ends_with("unknown") {
            unavailable(p)
        } else {
            fixture(p)
        }
    };
    let input = ScanFs {
        fs: &fs,
        registry: &reg,
        proof: &proof,
    };
    let mut policy = default_policy();
    policy.protected_roots.push(r"C:\deny".into());
    let report = scan_catalog(ScanGeneration(9), &input, r"C:\", 10, &policy);
    assert_eq!(report.catalog.len(), 2);
    for n in &report.snapshot.nodes {
        assert_eq!(n.can_reveal, matches!(n.name.as_str(), "x" | "ok"));
        assert_eq!(n.can_reveal, report.catalog.contains_key(&n.id));
    }
}
