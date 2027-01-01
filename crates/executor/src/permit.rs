// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Result, gate};
use kleno_domain::*;

/// Upper bound. The host must intersect this with guest-certified actions for this build.
pub fn reviewed_actions() -> AllowedActionSet {
    use ActionKind::*;
    [
        QuarantineIsolate,
        QuarantineRestore,
        QuarantinePurge,
        StartupRunToggle,
        StartupLinkToggle,
        StartupTaskToggle,
        SettingsSave,
        RevealInExplorer,
    ]
    .into()
}
pub struct SessionPermit {
    pub(crate) sid: Vec<u8>,
    action: ActionKind,
    revision: u32,
    quota: u64,
}
impl SessionPermit {
    pub fn issue(sid: &[u8], policy: &PolicySnapshot, action: ActionKind) -> Result<Self> {
        gate()?;
        if policy.mode != WriteMode::FullWriteUser
            || policy.revision == 0
            || policy.rule_set.trim().is_empty()
            || !policy.allowed_actions.contains(&action)
        {
            return Err(Error::Denied);
        }
        let p = Self {
            sid: sid.to_vec(),
            action,
            revision: policy.revision,
            quota: policy.quota_bytes,
        };
        p.check(action)?;
        Ok(p)
    }
    pub fn revision(&self) -> u32 {
        self.revision
    }
    pub fn quota(&self) -> u64 {
        self.quota
    }
    pub(crate) fn check(&self, action: ActionKind) -> Result<()> {
        gate()?;
        if self.sid.is_empty() || self.action != action || !reviewed_actions().contains(&action) {
            return Err(Error::Denied);
        }
        #[cfg(all(windows, feature = "full-write"))]
        if crate::elevated_gate::account()? != (self.sid.clone(), false) {
            return Err(Error::Denied);
        }
        #[cfg(all(windows, feature = "full-write", not(test)))]
        {
            use crate::store::{Profile, native::local};
            let root = local()?;
            if root.try_exists()? {
                let (settings, _) = Profile::open()?.load().map_err(|_| Error::Denied)?;
                if settings.revision != self.revision
                    || settings.general.read_only
                    || matches!(
                        action,
                        ActionKind::QuarantineIsolate | ActionKind::StartupLinkToggle
                    ) && self.quota != u64::from(settings.quarantine.limit_mib) << 20
                {
                    return Err(Error::Denied);
                }
            } else if !matches!(
                action,
                ActionKind::SettingsSave | ActionKind::RevealInExplorer
            ) || self.revision != 1
            {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }
}
#[cfg(all(test, not(feature = "full-write")))]
pub(crate) fn blocked() -> SessionPermit {
    SessionPermit {
        sid: vec![],
        action: ActionKind::SettingsSave,
        revision: 0,
        quota: 0,
    }
}
