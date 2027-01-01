// SPDX-License-Identifier: GPL-3.0-or-later
use std::{io, path::PathBuf};

pub fn local_app_data() -> io::Result<PathBuf> {
    // SAFETY: Copy a successful known-folder result before freeing the COM buffer.
    Err(io::ErrorKind::Unsupported.into())
}
