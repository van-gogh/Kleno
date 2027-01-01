// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{CandidateItem, ProtectionDecision};

pub fn evaluate(item: &CandidateItem) -> ProtectionDecision {
    if item.can_plan() {
        ProtectionDecision {
            allowed: true,
            reason: None,
        }
    } else {
        ProtectionDecision {
            allowed: false,
            reason: Some(
                item.protected_reason
                    .clone()
                    .unwrap_or_else(|| "Protected or read-only".into()),
            ),
        }
    }
}
