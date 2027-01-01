// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{CleanScanSnapshot, ScanGeneration, VirtualFs};

pub fn scan(generation: ScanGeneration, _fs: &dyn VirtualFs) -> CleanScanSnapshot {
    CleanScanSnapshot {
        generation,
        ..Default::default()
    }
}
