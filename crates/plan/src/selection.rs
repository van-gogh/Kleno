// SPDX-License-Identifier: GPL-3.0-or-later
use crate::protection::evaluate;
use kleno_domain::{CandidateId, CandidateItem, DraftPlan, PlanVersion, ScanGeneration};
use std::collections::{HashMap, HashSet};

/// Resolve the selection against one backend-owned generation, across all pages.
pub fn draft(
    generation: ScanGeneration,
    version: PlanVersion,
    catalog: &[CandidateItem],
    selected: &[CandidateId],
) -> Result<DraftPlan, &'static str> {
    let mut index = HashMap::new();
    for item in catalog {
        if index.insert(&item.id, item).is_some() {
            return Err("ambiguous candidate");
        }
    }
    let mut seen = HashSet::new();
    let mut items = Vec::new();
    for id in selected {
        if seen.insert(id) {
            let mut item = (*index.get(id).ok_or("unknown candidate")?).clone();
            if !evaluate(&item).allowed {
                return Err("protected candidate");
            }
            item.selected = true;
            items.push(item);
        }
    }
    Ok(DraftPlan {
        generation,
        version,
        items,
    })
}
