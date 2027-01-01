// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::InstalledApp;
use std::io;

pub fn installed_apps() -> io::Result<Vec<InstalledApp>> {
    // SAFETY: Copy valid enumeration results within their owner's lifetime.
    Err(io::ErrorKind::Unsupported.into())
}
