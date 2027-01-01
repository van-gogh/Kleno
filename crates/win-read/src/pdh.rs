// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{MonitorSnapshot, ProcessItem, TelemetryPoint, TelemetrySource};
use std::{
    collections::{HashSet, VecDeque},
    io,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use sysinfo::{Networks, ProcessRefreshKind, ProcessesToUpdate, System};

pub struct PdhSource;

#[cfg(windows)]
mod disk {
    use windows::{
        Win32::System::Performance::*,
        core::{PCWSTR, w},
    };

    pub struct Query {
        handle: isize,
        read: isize,
        write: isize,
        ready: bool,
    }

    impl Drop for Query {
        fn drop(&mut self) {
            // SAFETY: We own this successful open and its counters. No handles escape.
            unsafe { PdhCloseQuery(self.handle) };
        }
    }

    impl Query {
        pub fn open() -> Option<Self> {
            let mut handle = 0;
            // SAFETY: Null selects the real-time source. The output lives through the call.
            if unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut handle) } != 0 {
                return None;
            }
            let mut query = Self {
                handle,
                read: 0,
                write: 0,
                ready: false,
            };
            for (path, counter) in [
                (
                    w!("\\PhysicalDisk(_Total)\\Disk Read Bytes/sec"),
                    &mut query.read,
                ),
                (
                    w!("\\PhysicalDisk(_Total)\\Disk Write Bytes/sec"),
                    &mut query.write,
                ),
            ] {
                // SAFETY: The query is live, the path static and the output exclusive.
                if unsafe { PdhAddEnglishCounterW(handle, path, 0, counter) } != 0 {
                    return None;
                }
            }
            Some(query)
        }

        pub fn sample(&mut self) -> (u64, u64) {
            // SAFETY: The sampler mutex serializes access to our live query.
            let ok = unsafe { PdhCollectQueryData(self.handle) } == 0;
            if !std::mem::replace(&mut self.ready, ok) || !ok {
                return (0, 0);
            }
            let value = |counter| {
                let mut v = PDH_FMT_COUNTERVALUE::default();
                // SAFETY: Both counters belong to self and v is a writable output.
                let status =
                    unsafe { PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, None, &mut v) };
                if status != 0
                    || !matches!(v.CStatus, PDH_CSTATUS_VALID_DATA | PDH_CSTATUS_NEW_DATA)
                {
                    return 0;
                }
                // SAFETY: PDH_FMT_DOUBLE selected this union field and both statuses are valid.
                let n = unsafe { v.Anonymous.doubleValue };
                if n.is_finite() && n > 0.0 {
                    n as u64
                } else {
                    0
                }
            };
            (value(self.read), value(self.write))
        }
    }
}

#[derive(Default)]
struct Sampler {
    system: System,
    networks: Networks,
    previous: HashSet<(u32, u64)>,
    last: Option<Instant>,
    history: VecDeque<TelemetryPoint>,
    processes: Vec<ProcessItem>,
    #[cfg(windows)]
    query: Option<disk::Query>,
}

fn process_cpu(previous: &HashSet<(u32, u64)>, key: (u32, u64), cpu: f32, cores: usize) -> f64 {
    if key.1 == 0 || !previous.contains(&key) || !cpu.is_finite() {
        return 0.0;
    }
    (f64::from(cpu) / cores.max(1) as f64).clamp(0.0, 100.0)
}

fn record(history: &mut VecDeque<TelemetryPoint>, point: TelemetryPoint) {
    if history
        .back()
        .is_some_and(|p| p.timestamp_ms >= point.timestamp_ms)
    {
        history.clear();
    }
    while history.len() >= 120
        || history
            .front()
            .is_some_and(|p| point.timestamp_ms.saturating_sub(p.timestamp_ms) >= 120_000)
    {
        history.pop_front();
    }
    history.push_back(point);
}

impl Sampler {
    fn refresh(&mut self) {
        let now = Instant::now();
        let elapsed = self.last.map(|last| now.duration_since(last));
        if elapsed.is_some_and(|d| d < Duration::from_secs(1)) {
            return;
        }
        self.last = Some(now);
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );
        self.networks.refresh(true);
        let (rx, tx) = self.networks.iter().fold((0u64, 0u64), |(rx, tx), (_, n)| {
            (
                rx.saturating_add(n.received()),
                tx.saturating_add(n.transmitted()),
            )
        });
        let rate = |bytes: u64| elapsed.map_or(0, |d| (bytes as f64 / d.as_secs_f64()) as u64);
        #[cfg(windows)]
        let (read, write) = {
            if self.query.is_none() {
                self.query = disk::Query::open();
            }
            self.query.as_mut().map_or((0, 0), disk::Query::sample)
        };
        #[cfg(not(windows))]
        let (read, write) = (0, 0);

        let point = TelemetryPoint {
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            cpu_percent: if elapsed.is_some() {
                f64::from(self.system.global_cpu_usage()).clamp(0., 100.)
            } else {
                0.
            },
            memory_used_bytes: self.system.used_memory(),
            memory_total_bytes: self.system.total_memory(),
            disk_read_bytes_per_sec: read,
            disk_write_bytes_per_sec: write,
            network_rx_bytes_per_sec: rate(rx),
            network_tx_bytes_per_sec: rate(tx),
        };
        record(&mut self.history, point);

        let mut current = HashSet::new();
        self.processes.clear();
        for (pid, process) in self.system.processes() {
            let key = (pid.as_u32(), process.start_time());
            if key.0 == 0 {
                continue;
            }
            current.insert(key);
            self.processes.push(ProcessItem {
                pid: key.0,
                name: process.name().to_string_lossy().into_owned(),
                cpu_percent: process_cpu(
                    &self.previous,
                    key,
                    process.cpu_usage(),
                    self.system.cpus().len(),
                ),
                memory_bytes: process.memory(),
                executable_path: process.exe().and_then(|p| p.to_str()).map(str::to_owned),
            });
        }
        self.previous = current;
        self.processes.sort_unstable_by(|a, b| {
            b.cpu_percent
                .total_cmp(&a.cpu_percent)
                .then(b.memory_bytes.cmp(&a.memory_bytes))
                .then(a.pid.cmp(&b.pid))
        });
        self.processes.truncate(20);
    }
}

impl TelemetrySource for PdhSource {
    fn snapshot(&self) -> io::Result<MonitorSnapshot> {
        static STATE: LazyLock<Mutex<Sampler>> = LazyLock::new(Default::default);
        let mut state = STATE
            .lock()
            .map_err(|_| io::Error::other("sampler unavailable"))?;
        state.refresh();
        Ok(MonitorSnapshot {
            samples: state.history.iter().cloned().collect(),
            processes: state.processes.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_handles_gaps_and_clock_reset() {
        let mut history = VecDeque::new();
        for i in (0..=140).chain([300, 1]) {
            record(
                &mut history,
                TelemetryPoint {
                    timestamp_ms: i * 1000,
                    ..Default::default()
                },
            );
            if i == 140 {
                assert_eq!(history.len(), 120);
                assert_eq!(history[0].timestamp_ms, 21_000);
            }
            if i == 300 {
                assert_eq!(history.len(), 1);
            }
        }
        assert_eq!(history.len(), 1);
    }

    #[test]
    fn cpu_requires_same_process_lifetime() {
        let previous = HashSet::from([(12, 40)]);
        assert_eq!(process_cpu(&previous, (12, 40), 200., 8), 25.);
        assert_eq!(process_cpu(&previous, (12, 41), 200., 8), 0.);
    }
}
