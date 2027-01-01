// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::ConfirmedPlan;
use std::io;

/// Reserved for the native system-items dialog. No elevation or write is implemented.
pub fn authorize(_plan: &ConfirmedPlan) -> io::Result<()> {
    Err(io::ErrorKind::PermissionDenied.into())
}
