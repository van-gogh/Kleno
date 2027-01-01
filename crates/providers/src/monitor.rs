// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{CandidateId, FileLockHolder, MonitorSnapshot, TelemetrySource};

pub fn snapshot(_source: &dyn TelemetrySource) -> MonitorSnapshot {
    MonitorSnapshot::default()
}

pub fn query_file_locks(_id: &CandidateId) -> Vec<FileLockHolder> {
    Vec::new()
}
