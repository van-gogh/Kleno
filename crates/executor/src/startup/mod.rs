// SPDX-License-Identifier: GPL-3.0-or-later
#[cfg(all(windows, feature = "full-write"))]
mod backup;
#[cfg(all(windows, feature = "full-write"))]
pub mod link;
#[cfg(all(windows, feature = "full-write"))]
pub mod run;
#[cfg(all(windows, feature = "full-write"))]
pub mod task;
#[cfg(all(windows, feature = "full-write"))]
pub use backup::*;
#[cfg(all(test, windows, feature = "full-write"))]
mod guest;

#[cfg(all(windows, feature = "full-write"))]
pub(crate) fn now() -> crate::Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| crate::Error::Denied)?
        .as_millis()
        .try_into()
        .map_err(|_| crate::Error::Denied)
}

#[cfg(any(test, all(windows, feature = "full-write")))]
fn conditional<T: PartialEq>(
    expected: &T,
    read: impl Fn() -> crate::Result<T>,
    backup: impl FnOnce() -> crate::Result<()>,
    write: impl FnOnce() -> crate::Result<()>,
    after: &T,
) -> crate::Result<()> {
    if read()? != *expected {
        return Err(crate::Error::Conflict);
    }
    backup()?;
    if read()? != *expected {
        return Err(crate::Error::Conflict);
    }
    write()?;
    if read()? != *after {
        return Err(crate::Error::Conflict);
    }
    Ok(())
}

#[test]
fn backup_failure_and_drift_never_write() {
    use std::cell::Cell;
    let v = Cell::new(Some(1));
    for fail in [true, false] {
        assert!(
            conditional(
                &Some(1),
                || Ok(v.get()),
                || {
                    if fail {
                        return Err(crate::Error::Denied);
                    }
                    v.set(Some(2));
                    Ok(())
                },
                || panic!(),
                &None
            )
            .is_err()
        );
    }
    assert!(conditional(&None, || Ok(v.get()), || Ok(()), || panic!(), &Some(1)).is_err())
}
