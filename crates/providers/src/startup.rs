// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{ScanGeneration, StartupScanSnapshot, VirtualFs, VirtualRegistry};

pub fn scan(
    generation: ScanGeneration,
    _fs: &dyn VirtualFs,
    _registry: &dyn VirtualRegistry,
) -> StartupScanSnapshot {
    StartupScanSnapshot {
        generation,
        ..Default::default()
    }
}
