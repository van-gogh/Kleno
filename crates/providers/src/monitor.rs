// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{CandidateId, FileLockHolder, MonitorSnapshot, TelemetrySource};

pub fn snapshot(source: &dyn TelemetrySource) -> MonitorSnapshot {
    let mut snapshot = source.snapshot().unwrap_or_default();
    // The newest sample doubles as the current reading in the IPC contract.
    if let Some(last) = snapshot.samples.last() {
        let now = last.timestamp_ms;
        snapshot
            .samples
            .retain(|p| p.timestamp_ms <= now && now - p.timestamp_ms < 120_000);
        snapshot
            .samples
            .drain(..snapshot.samples.len().saturating_sub(120));
    }
    snapshot
}

pub fn query_file_locks(_id: &CandidateId) -> Vec<FileLockHolder> {
    // No backend candidate catalog is bound in readonly-host. Never parse an ID as a path.
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kleno_domain::TelemetryPoint;
    use std::io;

    struct Fake(bool);

    impl TelemetrySource for Fake {
        fn snapshot(&self) -> io::Result<MonitorSnapshot> {
            if !self.0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(MonitorSnapshot {
                samples: (0..=150)
                    .map(|i| TelemetryPoint {
                        timestamp_ms: 1000 * i,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            })
        }
    }

    #[test]
    fn latest_window_and_unavailable_source() {
        let points = snapshot(&Fake(true)).samples;
        assert_eq!(points.len(), 120);
        assert_eq!(points[0].timestamp_ms, 31_000);
        assert_eq!(points[119].timestamp_ms, 150_000);
        assert!(snapshot(&Fake(false)).samples.is_empty());
    }

    #[test]
    fn opaque_id_never_registers_a_path() {
        assert!(query_file_locks(&CandidateId(r"C:\unmapped.txt".into())).is_empty());
    }
}
