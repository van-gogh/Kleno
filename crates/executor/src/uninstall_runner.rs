// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{ConfirmedPlan, ExecutionResultItem};
use std::io;

pub fn run(_plan: &ConfirmedPlan) -> io::Result<Vec<ExecutionResultItem>> {
    Err(io::ErrorKind::Unsupported.into())
}
