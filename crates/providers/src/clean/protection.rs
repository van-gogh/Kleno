// SPDX-License-Identifier: GPL-3.0-or-later
use super::{rules, wsl::Wsl};
use kleno_domain::*;
use std::{io, path::PathBuf};

pub type ProofReader<'a> = dyn Fn(&str) -> io::Result<FileProof> + 'a;

/// All inputs originate in the backend. Use WindowsFs::scan_proof for ancestor, sentinel and local NTFS checks.
pub struct ScanFs<'a> {
    pub fs: &'a dyn VirtualFs,
    pub registry: &'a dyn VirtualRegistry,
    pub proof: &'a ProofReader<'a>,
}

pub fn below(path: &str, base: &str) -> bool {
    let norm = |s: &str| {
        s.strip_prefix(r"\\?\")
            .unwrap_or(s)
            .trim_end_matches('\\')
            .to_lowercase()
    };
    let base = norm(base);
    let path = norm(path);
    !base.is_empty()
        && (path == base
            || path
                .strip_prefix(&base)
                .is_some_and(|v| v.starts_with('\\')))
}

pub fn default_policy() -> PolicySnapshot {
    PolicySnapshot {
        revision: 0,
        mode: WriteMode::ReadOnlyBuild,
        allowed_actions: Default::default(),
        rule_set: "v1".into(),
        known_roots: vec![],
        protected_roots: vec![],
        protection: Default::default(),
        wsl_roots: vec![],
        temp_cutoff_ms: None,
        vaults: vec![],
        quota_bytes: 0,
    }
}

pub struct Protection<'a> {
    pub policy: &'a PolicySnapshot,
    pub wsl: Wsl,
    pub reader: &'a ProofReader<'a>,
}

fn under(path: &str, roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| {
        r.to_str()
            .is_none_or(|root| root.is_empty() || below(path, root))
    })
}

pub fn file_id(id: &[u8; 16]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(32);
    for b in id {
        write!(s, "{b:02x}").expect("writing to String")
    }
    s
}

impl<'a> Protection<'a> {
    pub fn new(scan: &ScanFs<'a>, policy: &'a PolicySnapshot) -> Self {
        Self {
            policy,
            wsl: Wsl::read(scan.registry),
            reader: scan.proof,
        }
    }
    pub fn reason(&self, path: &str) -> Option<&'static str> {
        let p = self.policy;
        let key = path.to_lowercase();
        if !rules::valid(path) {
            Some("非本地或路径不规范")
        } else if self.wsl.associated(path) || under(path, &p.wsl_roots) {
            Some("WSL 发行版、组件或虚拟磁盘")
        } else if rules::sensitive(&key) || under(path, &p.protected_roots) {
            Some("内置保护目录、项目或敏感数据")
        } else if self.wsl.incomplete {
            Some("WSL 登记读取不完整，无法排除关联")
        } else if p
            .protection
            .paths
            .iter()
            .any(|r| r.canonical_path.is_empty() || below(path, &r.canonical_path))
            || p.protection.apps.iter().any(|a| {
                a.verified_roots
                    .iter()
                    .any(|r| r.is_empty() || below(path, r))
            })
        {
            Some("用户保护名单中的路径或应用")
        } else {
            None
        }
    }

    fn protected_id(&self, proof: &FileProof) -> bool {
        let id = file_id(&proof.file_id);
        let guid = proof.volume_guid.trim_end_matches('\\');
        self.policy.protection.paths.iter().any(|p| {
            p.volume_guid
                .trim_end_matches('\\')
                .eq_ignore_ascii_case(guid)
                && p.file_id.eq_ignore_ascii_case(&id)
        }) || self
            .policy
            .protection
            .apps
            .iter()
            .filter_map(|a| a.exe_identity.as_ref())
            .any(|v| v.eq_ignore_ascii_case(&id) || v.eq_ignore_ascii_case(&format!("{guid}:{id}")))
    }

    pub fn check(&self, path: &str, directory: bool) -> Result<FileProof, &'static str> {
        if let Some(reason) = self.reason(path) {
            return Err(reason);
        }
        let proof = (self.reader)(path).map_err(|_| "本地 NTFS 文件身份未验证")?;
        if proof
            .final_path
            .to_str()
            .is_none_or(|s| s.to_lowercase() != path.to_lowercase())
            || proof.volume_guid.is_empty()
            || proof.volume_serial == 0
            || proof.file_id == [0; 16]
            || proof.parent_id == [0; 16]
            || proof.link_count == 0
            || proof.modified_filetime == 0
            || proof.attributes == 0
            || (proof.attributes & 0x10 != 0) != directory
            || proof.attributes & (0x400 | 0x1000 | 0x40000 | 0x400000) != 0
        {
            return Err("文件身份、路径或属性不完整");
        }
        if self.protected_id(&proof) {
            return Err("用户保护名单中的文件或应用身份");
        }
        if self
            .policy
            .protection
            .paths
            .iter()
            .any(|v| v.kind == ProtectedPathKind::Directory)
        {
            let mut parent = path;
            while let Some((dir, _)) = parent.rsplit_once('\\') {
                if dir.len() <= 2 {
                    break;
                }
                let p = (self.reader)(dir).map_err(|_| "无法核对保护目录身份")?;
                if self.protected_id(&p) {
                    return Err("用户保护名单中的父目录身份");
                }
                parent = dir;
            }
        }
        Ok(proof)
    }
}

pub(crate) fn unavailable(_: &str) -> io::Result<FileProof> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
pub(crate) fn fixture(path: &str) -> io::Result<FileProof> {
    Ok(FileProof {
        volume_guid: "vol".into(),
        volume_serial: 1,
        file_id: [1; 16],
        parent_id: [2; 16],
        final_path: path.into(),
        logical_bytes: 1,
        allocated_bytes: 4,
        modified_filetime: 116444736000000000 + 10000,
        link_count: 1,
        attributes: 32,
    })
}
