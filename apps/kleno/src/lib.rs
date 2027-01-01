// SPDX-License-Identifier: GPL-3.0-or-later
#[cfg(all(feature = "readonly-host", feature = "full-write"))]
compile_error!("readonly-host and full-write are mutually exclusive");
#[cfg(not(any(feature = "readonly-host", feature = "full-write")))]
compile_error!("Select readonly-host or full-write");

mod commands;

#[cfg(feature = "full-write")]
mod native;
pub use commands::Host;
