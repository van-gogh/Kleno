// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::VirtualRegistry;
use std::io;

pub struct WindowsRegistry;

impl VirtualRegistry for WindowsRegistry {
    fn values(&self, _key: &str) -> io::Result<Vec<(String, String)>> {
        // SAFETY: Future registry handles must use query-only access and bounded buffers.
        Err(io::ErrorKind::Unsupported.into())
    }
}
