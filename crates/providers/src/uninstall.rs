// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{ScanGeneration, UninstallScanSnapshot, VirtualFs, VirtualRegistry};

pub fn scan(
    generation: ScanGeneration,
    _fs: &dyn VirtualFs,
    _registry: &dyn VirtualRegistry,
) -> UninstallScanSnapshot {
    UninstallScanSnapshot {
        generation,
        ..Default::default()
    }
}
