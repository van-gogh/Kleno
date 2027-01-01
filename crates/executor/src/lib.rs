// SPDX-License-Identifier: GPL-3.0-or-later
#[cfg(all(feature = "readonly-host", feature = "full-write"))]
compile_error!("readonly-host and full-write are mutually exclusive");

#[cfg(all(feature = "full-write", not(feature = "readonly-host")))]
pub mod elevated_gate;

#[cfg(all(feature = "full-write", not(feature = "readonly-host")))]
pub mod quarantine;
#[cfg(all(feature = "full-write", not(feature = "readonly-host")))]
pub mod registry_backup;
#[cfg(all(feature = "full-write", not(feature = "readonly-host")))]
pub mod uninstall_runner;
