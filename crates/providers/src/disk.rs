// SPDX-License-Identifier: GPL-3.0-or-later
use crate::clean::{ScanFs, protection::Protection};
use kleno_domain::{
    CandidateId, DiskNode, DiskScanSnapshot, FileProof, PolicySnapshot, ScanGeneration,
    SizeMetrics, VirtualFs,
};
use std::{collections::HashMap, io};

#[cfg(test)]
mod tests;
mod treemap;

/// Extra backend results that the current IPC snapshot cannot carry.
#[derive(Default)]
pub struct ScanReport {
    pub snapshot: DiskScanSnapshot,
    pub catalog: HashMap<CandidateId, FileProof>,
    pub top_files: Vec<DiskNode>,
    pub permission_skips: usize,
    pub reparse_skips: usize,
}

pub fn scan(generation: ScanGeneration, fs: &dyn VirtualFs) -> DiskScanSnapshot {
    scan_report(generation, fs).snapshot
}

pub fn scan_report(generation: ScanGeneration, fs: &dyn VirtualFs) -> ScanReport {
    if let Ok(profile) = std::env::var("USERPROFILE")
        && profile.as_bytes().get(1..3) == Some(b":\\")
        && profile.as_bytes()[0].is_ascii_alphabetic()
        && profile.trim_end_matches(['\\', '/']).len() > 2
    {
        return scan_root(generation, fs, &profile, 20);
    }
    ScanReport {
        snapshot: DiskScanSnapshot {
            generation,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn add(total: &mut SizeMetrics, value: &SizeMetrics) {
    total.logical_bytes = total.logical_bytes.saturating_add(value.logical_bytes);
    total.allocated_bytes = total.allocated_bytes.saturating_add(value.allocated_bytes);
    total.reclaimable_bytes = total
        .reclaimable_bytes
        .saturating_add(value.reclaimable_bytes);
}

fn id(generation: ScanGeneration, index: usize) -> CandidateId {
    CandidateId(format!("disk-{}-{index}", generation.0))
}

/// VirtualFs supplies descendants in one listing. An explicit directory may end
/// with a separator. Missing intermediate directories are inferred from paths.
pub fn scan_root(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    root: &str,
    top_n: usize,
) -> ScanReport {
    build(generation, fs, root, top_n, None)
}

/// The caller retains the catalog under snapshot.generation. Only snapshot crosses IPC.
pub fn scan_catalog(
    generation: ScanGeneration,
    fs: &ScanFs<'_>,
    root: &str,
    top_n: usize,
    policy: &PolicySnapshot,
) -> ScanReport {
    build(
        generation,
        fs.fs,
        root,
        top_n,
        Some(&Protection::new(fs, policy)),
    )
}

fn build(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    root: &str,
    top_n: usize,
    guard: Option<&Protection<'_>>,
) -> ScanReport {
    let mut report = ScanReport::default();
    report.snapshot.generation = generation;
    let drive =
        root.len() == 3 && root.ends_with(":\\") && root.as_bytes()[0].is_ascii_alphabetic();
    if !(drive || crate::clean::rules::valid(root.trim_end_matches('\\'))) {
        return report;
    }
    let mut paths = match fs.list(root) {
        Ok(paths) => paths,
        Err(e) => {
            report.permission_skips = usize::from(e.kind() == io::ErrorKind::PermissionDenied);
            return report;
        }
    };
    let root = root.replace('/', "\\");
    let prefix = format!("{}\\", root.trim_end_matches('\\'));
    let nodes = &mut report.snapshot.nodes;
    nodes.push(DiskNode {
        can_reveal: false,
        id: id(generation, 0),
        parent_id: None,
        name: root.clone(),
        path: root,
        is_directory: true,
        size: SizeMetrics::default(),
    });
    let mut parents = vec![0];
    // None blocks the whole subtree before even requesting descendant metrics.
    let mut indices: HashMap<String, Option<usize>> = HashMap::new();
    paths.sort_unstable_by(|a, b| {
        a.trim_end_matches(['\\', '/'])
            .cmp(b.trim_end_matches(['\\', '/']))
    });
    'entry: for path in paths {
        let normalized = path.replace('/', "\\");
        let Some(relative) = normalized.strip_prefix(&prefix) else {
            continue;
        };
        let relative = relative.trim_end_matches('\\');
        if relative
            .split('\\')
            .any(|s| matches!(s, "" | "." | "..") || s.contains([':', '\0']))
        {
            continue;
        }
        let mut parts = relative.split('\\').peekable();
        let mut parent = 0;
        let mut full = prefix.clone();
        while let Some(name) = parts.next() {
            full.push_str(name);
            let leaf = parts.peek().is_none();
            let index = match indices.get(&full) {
                Some(None) => continue 'entry,
                Some(Some(i)) => {
                    if !leaf && !nodes[*i].is_directory {
                        nodes[*i].can_reveal = false;
                        report.catalog.remove(&nodes[*i].id);
                        nodes[*i].is_directory = true;
                    }
                    *i
                }
                None => {
                    let mut size = if leaf {
                        match fs.metrics(&path) {
                            Ok(size) => size,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => break 'entry,
                            Err(e) => {
                                report.permission_skips +=
                                    usize::from(e.kind() == io::ErrorKind::PermissionDenied);
                                indices.insert(full, None);
                                continue 'entry;
                            }
                        }
                    } else {
                        SizeMetrics::default()
                    };
                    let reparse = size.is_reparse_point;
                    if reparse {
                        report.reparse_skips += 1;
                        if !size.is_cloud_placeholder {
                            indices.insert(full, None);
                            continue 'entry;
                        }
                    }
                    let directory = !leaf || normalized.ends_with('\\');
                    if size.is_cloud_placeholder || directory {
                        size.allocated_bytes = 0;
                    }
                    // The listing owns (volume, file ID) deduplication. Never infer
                    // identity from equal sizes. Respect a zero read-only estimate.
                    size.reclaimable_bytes = if size.hard_link_count == 1 {
                        size.reclaimable_bytes.min(size.allocated_bytes)
                    } else {
                        0
                    };
                    let i = nodes.len();
                    parents.push(parent);
                    let mut ancestor = parent;
                    loop {
                        add(&mut nodes[ancestor].size, &size);
                        if ancestor == 0 {
                            break;
                        }
                        ancestor = parents[ancestor];
                    }
                    indices.insert(
                        full.clone(),
                        (!reparse && !size.is_cloud_placeholder).then_some(i),
                    );
                    let can_reveal = leaf
                        && !reparse
                        && !size.is_cloud_placeholder
                        && guard
                            .and_then(|g| g.check(&full, directory).ok())
                            .is_some_and(|proof| {
                                if !directory
                                    && (size.logical_bytes != proof.logical_bytes
                                        || proof.link_count != size.hard_link_count)
                                {
                                    return false;
                                }
                                report.catalog.insert(id(generation, i), proof);
                                true
                            });
                    nodes.push(DiskNode {
                        can_reveal,
                        id: id(generation, i),
                        parent_id: Some(nodes[parent].id.clone()),
                        name: name.into(),
                        path: full.clone(),
                        is_directory: directory,
                        size,
                    });
                    i
                }
            };
            parent = index;
            full.push('\\');
        }
    }
    report.snapshot.rects = treemap::layout(generation, nodes);
    let mut files: Vec<_> = nodes.iter().filter(|n| !n.is_directory).collect();
    let largest = |a: &&DiskNode, b: &&DiskNode| {
        b.size
            .logical_bytes
            .cmp(&a.size.logical_bytes)
            .then_with(|| a.path.cmp(&b.path))
    };
    if top_n < files.len() {
        files.select_nth_unstable_by(top_n, largest);
        files.truncate(top_n);
    }
    files.sort_unstable_by(largest);
    report.top_files = files.into_iter().cloned().collect();
    report
}
