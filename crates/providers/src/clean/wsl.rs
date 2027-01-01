// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::VirtualRegistry;
use std::{collections::HashMap, io};

const LXSS: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss";

#[derive(Default)]
pub struct Wsl {
    pub distros: Vec<(String, String)>,
    packages: Vec<String>,
    pub incomplete: bool,
}

impl Wsl {
    pub fn read(reg: &dyn VirtualRegistry) -> Self {
        let mut out = Self::default();
        let keys = match reg.values(&format!(r"{LXSS}\*")) {
            Ok(v) => v,
            Err(e) => {
                out.incomplete = e.kind() != io::ErrorKind::NotFound;
                return out;
            }
        };
        for (key, _) in keys {
            if key.is_empty() || key.contains(['\\', '/', '\0']) {
                out.incomplete = true;
                continue;
            }
            let Ok(values) = reg.values(&format!(r"{LXSS}\{key}")) else {
                out.incomplete = true;
                continue;
            };
            let mut data: HashMap<_, _> = values
                .into_iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v))
                .collect();
            let name = data.remove("distributionname").unwrap_or(key);
            let base = data.remove("basepath").unwrap_or_default();
            let path = base
                .strip_prefix(r"\\?\")
                .or_else(|| base.strip_prefix(r"\??\"))
                .unwrap_or(&base)
                .trim_end_matches('\\');
            if !super::rules::valid(path) || path.contains('%') {
                out.incomplete = true
            } else {
                let lower = path.to_lowercase();
                if let Some((_, tail)) = lower.split_once(r"\packages\")
                    && let Some((pkg, _)) = tail.split_once('\\')
                {
                    out.packages.push(pkg.to_owned())
                }
                out.distros.push((name, path.to_owned()))
            }
            if let Some(pkg) = data.remove("packagefamilyname") {
                if pkg.is_empty() || pkg.contains(['\\', '/']) {
                    out.incomplete = true
                } else {
                    out.packages.push(pkg.to_lowercase())
                }
            }
        }
        out
    }
    pub fn associated(&self, s: &str) -> bool {
        let key = s.to_lowercase().replace('/', "\\");
        self.distros.iter().any(|(name, root)| {
            super::protection::below(&key, root)
                || key
                    .rsplit('\\')
                    .next()
                    .is_some_and(|leaf| leaf == format!("{}.exe", name.to_lowercase()))
        }) || self.packages.iter().any(|pkg| {
            key.contains(pkg)
                || pkg.rsplit_once('_').is_some_and(|(name, publisher)| {
                    key.starts_with(&format!("{name}_")) && key.ends_with(publisher)
                })
        }) || is_wsl(&key)
    }
}

pub fn is_wsl(key: &str) -> bool {
    key.contains(r"\\wsl")
        || key.contains(".vhd")
        || key.contains("windows subsystem for linux")
        || key.contains("windowssubsystemforlinux")
        || key.contains("适用于 linux 的 windows 子系统")
        || key.split(|c: char| !c.is_alphanumeric()).any(|s| {
            matches!(
                s,
                "wsl"
                    | "lxss"
                    | "wslhost"
                    | "wslservice"
                    | "wslconfig"
                    | "wslg"
                    | "bash"
                    | "vmmemwsl"
                    | "lxrun"
                    | "wsldeps"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Read(io::ErrorKind, bool);
    impl VirtualRegistry for Read {
        fn values(&self, key: &str) -> io::Result<Vec<(String, String)>> {
            if key.ends_with('*') && self.1 {
                return Ok(vec![
                    ("a".into(), String::new()),
                    ("b".into(), String::new()),
                ]);
            }
            if key.ends_with('a') {
                return Ok(vec![
                    ("basePath".into(), r"\\?\D:\Linux".into()),
                    ("PackageFamilyName".into(), "Acme.Distro_abc".into()),
                ]);
            }
            Err(self.0.into())
        }
    }
    #[test]
    fn absence_denial_and_partial_are_distinct() {
        assert!(!Wsl::read(&Read(io::ErrorKind::NotFound, false)).incomplete);
        assert!(Wsl::read(&Read(io::ErrorKind::PermissionDenied, false)).incomplete);
        let partial = Wsl::read(&Read(io::ErrorKind::NotFound, true));
        assert!(partial.incomplete);
        for path in [
            r"D:\Linux\x",
            r"C:\Packages\Acme.Distro_abc\LocalState\cache",
            "Acme.Distro_1_x64__abc",
            "WSL.exe",
            "x.VHDX",
            r"\\wsl.localhost\Ubuntu",
        ] {
            assert!(partial.associated(path))
        }
        assert!(!partial.associated(r"D:\LinuxOld\x"))
    }
}
