// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{CandidateId, FileLockHolder};
use std::io;

pub fn query_file_locks(_id: &CandidateId) -> io::Result<Vec<FileLockHolder>> {
    // SAFETY: Resolve the ID from backend state and scope the session to this query.
    Err(io::ErrorKind::Unsupported.into())
}
