// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{ConfirmedPlan, QuarantineEntry};
use std::io;

pub fn quarantine(_plan: &ConfirmedPlan) -> io::Result<Vec<QuarantineEntry>> {
    Err(io::ErrorKind::Unsupported.into())
}
