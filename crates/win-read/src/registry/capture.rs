// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::uninstall::{AppProof, inventory};
use std::{cell::RefCell, collections::HashMap};
use task_proof::{TaskProof, task_proofs};

/// One instance per scan. Consume after scanning to bind exact evidence to opaque IDs.
#[derive(Default)]
pub struct ScanRegistry {
    pub apps: RefCell<Vec<AppProof>>,
    pub tasks: RefCell<Vec<TaskProof>>,
    pub run: RefCell<Vec<RunValue>>,
    pub links: RefCell<HashMap<String, LinkProof>>,
}

impl VirtualRegistry for ScanRegistry {
    fn values(&self, key: &str) -> io::Result<Rows> {
        match key {
            "@apps" => {
                let apps = inventory();
                let rows = crate::uninstall::rows(&apps);
                self.apps.replace(apps);
                Ok(rows)
            }
            "@startup-tasks" => {
                let tasks = task_proofs()?;
                let rows = task_proof::rows(&tasks, true)?;
                self.tasks.replace(tasks);
                Ok(rows)
            }
            "@run-proofs" => {
                let run = run_values()?;
                let rows = run
                    .iter()
                    .filter_map(|v| Some((v.name.clone(), v.command()?)))
                    .collect();
                self.run.replace(run);
                Ok(rows)
            }
            _ if key.starts_with("@link:") => {
                let path = &key[6..];
                let link = read_link(path)?;
                let rows = native::shortcut(&link);
                self.links.borrow_mut().insert(path.into(), link);
                Ok(rows)
            }
            _ => WindowsRegistry.values(key),
        }
    }
}
