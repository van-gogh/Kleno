// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{DiskScanSnapshot, ScanGeneration, VirtualFs};

pub fn scan(generation: ScanGeneration, _fs: &dyn VirtualFs) -> DiskScanSnapshot {
    DiskScanSnapshot {
        generation,
        ..Default::default()
    }
}
