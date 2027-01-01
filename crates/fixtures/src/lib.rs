// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use kleno_domain::{SizeMetrics, VirtualFs, VirtualRegistry};
use std::collections::BTreeMap;
use std::io;

#[derive(Debug, Clone, Default)]
pub struct InMemoryFs {
    pub files: BTreeMap<String, SizeMetrics>,
}

impl VirtualFs for InMemoryFs {
    fn list(&self, root: &str) -> io::Result<Vec<String>> {
        let prefix = format!("{}\\", root.trim_end_matches('\\'));
        Ok(self
            .files
            .keys()
            .filter(|p| p.starts_with(&prefix))
            .cloned()
            .collect())
    }

    fn metrics(&self, path: &str) -> io::Result<SizeMetrics> {
        self.files
            .get(path)
            .cloned()
            .ok_or(io::ErrorKind::NotFound.into())
    }
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryRegistry {
    pub keys: BTreeMap<String, BTreeMap<String, String>>,
}

impl VirtualRegistry for InMemoryRegistry {
    fn values(&self, key: &str) -> io::Result<Vec<(String, String)>> {
        Ok(self
            .keys
            .get(key)
            .into_iter()
            .flatten()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_respects_root_boundaries_and_missing_data_stays_off_host() {
        let mut fs = InMemoryFs::default();
        for path in [r"D:\cache\item", r"D:\cache-old\item"] {
            fs.files.insert(path.into(), SizeMetrics::default());
        }
        assert_eq!(fs.list(r"D:\cache\").unwrap(), [r"D:\cache\item"]);
        assert_eq!(
            fs.metrics(r"D:\cache\missing").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(
            InMemoryRegistry::default()
                .values("@apps")
                .unwrap()
                .is_empty()
        );
    }
}
