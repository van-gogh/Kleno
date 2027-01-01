// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

#[test]
fn volume_and_index_are_scoped_to_listing() {
    let mut listing = Listing::default();
    for (vol, path, expected) in [(1, "a", 4096), (1, "b", 0), (2, "b", 4096), (1, "a", 4096)] {
        let mut size = SizeMetrics::new(1, 4096, 2, false, false);
        listing.charge((vol, 7), path, &mut size);
        assert_eq!(size.allocated_bytes, expected);
        assert_eq!(size.reclaimable_bytes, 0);
    }
}

#[test]
fn cancelled_before_any_io() {
    let fs = WindowsFs::bounded(Arc::new(AtomicBool::new(true)), 10, 2);
    assert_eq!(fs.list("").unwrap_err().kind(), io::ErrorKind::Interrupted);
}
