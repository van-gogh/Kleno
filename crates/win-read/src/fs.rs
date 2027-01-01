// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{SizeMetrics, VirtualFs};
use std::io;

pub struct WindowsFs;

impl VirtualFs for WindowsFs {
    fn list(&self, _root: &str) -> io::Result<Vec<String>> {
        // SAFETY: Future directory handles must be owned and reparse points skipped.
        Err(io::ErrorKind::Unsupported.into())
    }

    fn metrics(&self, _path: &str) -> io::Result<SizeMetrics> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
