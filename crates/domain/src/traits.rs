// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{ConfirmedPlan, ExecutionResultItem, MonitorSnapshot, SizeMetrics};
use std::io;

pub trait VirtualFs {
    /// Descendants under a backend-selected root, without following reparse points.
    fn list(&self, root: &str) -> io::Result<Vec<String>>;
    fn metrics(&self, path: &str) -> io::Result<SizeMetrics>;
}

pub trait VirtualRegistry {
    fn values(&self, key: &str) -> io::Result<Vec<(String, String)>>;
}

pub trait TelemetrySource {
    fn snapshot(&self) -> io::Result<MonitorSnapshot>;
}

pub trait PlanExecutor {
    fn execute(&mut self, plan: ConfirmedPlan) -> io::Result<Vec<ExecutionResultItem>>;
}
