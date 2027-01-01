// SPDX-License-Identifier: GPL-3.0-or-later
use super::{protection::*, *};
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

const DAY: u64 = 86_400_000;

pub fn temp_cutoff(now_ms: u64, days: u16) -> Option<u64> {
    if !(1..=365).contains(&days) {
        return None;
    }
    now_ms.checked_sub(u64::from(days) * DAY)
}

pub struct CleanReport {
    pub snapshot: CleanScanSnapshot,
    pub proofs: HashMap<CandidateId, FileProof>,
}

pub(super) fn known_roots(
    folder: impl Fn(&str) -> std::io::Result<std::path::PathBuf>,
) -> Vec<(Scope, String)> {
    use Scope::*;
    let mut roots = vec![];
    for (name, children) in [
        ("Windows", &[(SystemTemp, "Temp")][..]),
        ("Profile", &[(Bun, r".bun\install\cache")]),
        ("Downloads", &[(Downloads, "")]),
        ("Recent", &[(Recent, "")]),
        (
            "LocalAppData",
            &[
                (Temp, "Temp"),
                (Local, r"Google\Chrome\User Data"),
                (Local, r"Microsoft\Edge\User Data"),
                (Local, r"Mozilla\Firefox\Profiles"),
                (Local, r"Netease\CloudMusic"),
                (Local, "DingTalk"),
                (Local, "Orca"),
                (Local, "Notion"),
                (Pip, r"pip\Cache"),
                (Uv, r"uv\cache"),
                (Npm, r"npm-cache\_cacache"),
                (Home, "ms-playwright"),
            ],
        ),
        (
            "RoamingAppData",
            &[
                (Roaming, "Code"),
                (Roaming, "Notion"),
                (Roaming, "Orca"),
                (Roaming, "DingTalk"),
                (Roaming, r"Netease\CloudMusic"),
            ],
        ),
    ] {
        let Ok(base) = folder(name) else { continue };
        for &(scope, child) in children {
            if let Ok(path) = (if child.is_empty() {
                base.clone()
            } else {
                base.join(child)
            })
            .into_os_string()
            .into_string()
            {
                roots.push((scope, path));
            }
        }
    }
    roots
}

pub fn scan(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    folder: impl Fn(&str) -> io::Result<std::path::PathBuf>,
) -> CleanScanSnapshot {
    struct Folders(Vec<(String, String)>);
    impl VirtualRegistry for Folders {
        fn values(&self, k: &str) -> io::Result<Vec<(String, String)>> {
            if k == "@folders" {
                Ok(self.0.clone())
            } else {
                Err(io::ErrorKind::Unsupported.into())
            }
        }
    }
    let registry = Folders(
        [
            "Profile",
            "Windows",
            "LocalAppData",
            "RoamingAppData",
            "Downloads",
            "Recent",
        ]
        .into_iter()
        .filter_map(|k| {
            Some((
                k.into(),
                folder(k).ok()?.into_os_string().into_string().ok()?,
            ))
        })
        .collect(),
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_millis().try_into().ok())
        .unwrap_or(0);
    let mut policy = default_policy();
    policy.temp_cutoff_ms = temp_cutoff(now, DEFAULT_TEMP_AGE_DAYS);
    scan_with_policy(
        generation,
        &ScanFs {
            fs,
            registry: &registry,
            proof: &unavailable,
        },
        &policy,
        now,
    )
}

pub fn scan_with_policy(
    generation: ScanGeneration,
    fs: &ScanFs<'_>,
    policy: &PolicySnapshot,
    now_ms: u64,
) -> CleanScanSnapshot {
    scan_catalog(generation, fs, policy, now_ms).snapshot
}

pub fn scan_catalog(
    generation: ScanGeneration,
    fs: &ScanFs<'_>,
    policy: &PolicySnapshot,
    now_ms: u64,
) -> CleanReport {
    let folders: HashMap<_, _> = fs
        .registry
        .values("@folders")
        .unwrap_or_default()
        .into_iter()
        .collect();
    let roots = known_roots(|k| {
        folders
            .get(k)
            .map(Into::into)
            .ok_or(io::ErrorKind::NotFound.into())
    });
    let guard = Protection::new(fs, policy);
    let cutoff = policy.temp_cutoff_ms.filter(|c| {
        now_ms
            .checked_sub(*c)
            .is_some_and(|age| (DAY..=365 * DAY).contains(&age))
    });
    let mut proofs = HashMap::new();
    let mut facts = HashMap::new();
    let snapshot = collect(generation, fs.fs, &roots, cutoff, |path, root, size, id| {
        facts.remove(id);
        let mut info = CandidateEvidence::default();
        let validated = guard.check(path, false).and_then(|file| {
            if !policy
                .known_roots
                .iter()
                .any(|p| p.to_str().is_some_and(|r| below(root, r)))
            {
                return Err("未验证当前用户扫描根目录");
            }
            if file.link_count != 1
                || file.attributes & 7 != 0
                || file.logical_bytes != size.logical_bytes
                || file.allocated_bytes != size.allocated_bytes
            {
                return Err("文件属性受限或扫描期间身份、大小发生变化");
            }
            info.modified_ms = file
                .modified_filetime
                .checked_sub(116_444_736_000_000_000)
                .map(|t| t / 10_000);
            if policy.mode != WriteMode::FullWriteUser
                || !policy
                    .allowed_actions
                    .contains(&ActionKind::QuarantineIsolate)
            {
                return Err("当前模式或版本仅供查看");
            }
            facts.insert(id.clone(), file);
            Ok(())
        });
        (info, validated.err())
    });
    for item in &snapshot.candidates {
        if item.protected_reason.is_none()
            && let Some(p) = facts.remove(&item.id)
        {
            proofs.insert(item.id.clone(), p);
        }
    }
    CleanReport { snapshot, proofs }
}
