// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{MonitorSnapshot, TelemetrySource};
use std::io;

pub struct PdhSource;

impl TelemetrySource for PdhSource {
    fn snapshot(&self) -> io::Result<MonitorSnapshot> {
        // SAFETY: Tie native counter lifetimes to the owning query handle.
        Err(io::ErrorKind::Unsupported.into())
    }
}
