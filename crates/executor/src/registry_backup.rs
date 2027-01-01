// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{ConfirmedPlan, RegistryBackupEntry};
use std::io;

pub fn backup(_plan: &ConfirmedPlan) -> io::Result<Vec<RegistryBackupEntry>> {
    Err(io::ErrorKind::Unsupported.into())
}
