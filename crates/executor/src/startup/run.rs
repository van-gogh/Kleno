// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::{Error, Request, Result, permit::SessionPermit, reveal::pin, store::native::*};
use kleno_domain::*;
use serde_json::{Value, json};
use winreg::{RegKey, RegValue, enums::*};
pub(super) const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
fn open(name: &str) -> Result<RegKey> {
    if name.trim().is_empty() || name.contains('\0') || name.len() > 512 {
        return Err(Error::Denied);
    }
    Ok(RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(KEY, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY)?)
}
fn read_value(k: &RegKey, name: &str) -> Result<Option<Value>> {
    match k.get_raw_value(name) {
        Ok(v) if matches!(v.vtype, REG_SZ | REG_EXPAND_SZ) && v.bytes.len() <= 65536 => Ok(Some(
            json!({"name":name,"key":KEY,"view":64,"type":v.vtype as u32,"bytes":v.bytes}),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(Error::Conflict),
    }
}
fn validate(v: &Value, f: &FileProof) -> Result<RegValue> {
    let bytes: Vec<u8> = serde_json::from_value(v["bytes"].clone())?;
    let path = text(&f.final_path)?;
    if ![format!("\"{path}\"\0"), format!("{path}\0")]
        .iter()
        .any(|s| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .eq(bytes.iter().copied())
        })
        || v["view"] != 64
        || v["key"] != KEY
    {
        return Err(Error::Denied);
    }
    Ok(RegValue {
        bytes,
        vtype: match v["type"].as_u64() {
            Some(1) => REG_SZ,
            Some(2) => REG_EXPAND_SZ,
            _ => return Err(Error::Denied),
        },
    })
}
pub(super) fn absent(before: &Value) -> Result<String> {
    let name = before["name"].as_str().ok_or(Error::Conflict)?;
    let k = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(KEY, KEY_QUERY_VALUE | KEY_WOW64_64KEY)?;
    if read_value(&k, name)?.is_some() {
        return Err(Error::Conflict);
    }
    Ok(name.into())
}
pub fn disable(
    req: &Request,
    b: &Backups,
    name: &str,
    f: &FileProof,
    expected: &[u8],
    ty: u32,
) -> Result<CandidateId> {
    req.permit.check(ActionKind::StartupRunToggle)?;
    req.check(Reversibility::RegistryBackup)?;
    let _lock = lock(&b.root)?;
    let _pins = pin(f, false)?;
    let k = open(name)?;
    let before = read_value(&k, name)?.ok_or(Error::Conflict)?;
    if before["bytes"] != json!(expected) || before["type"] != ty {
        return Err(Error::Conflict);
    }
    validate(&before, f)?;
    let id = random()?;
    conditional(
        &Some(before.clone()),
        || read_value(&k, name),
        || b.save(&id, StartupProofKind::Run, &before, f),
        || Ok(k.delete_value(name)?),
        &None,
    )?;
    b.mark(&id, "applied")?;
    Ok(CandidateId(id))
}
pub fn restore(
    p: &SessionPermit,
    b: &Backups,
    plan: RollbackPlan,
    f: &FileProof,
    live: impl FnOnce(&FileProof) -> bool,
) -> Result<()> {
    p.check(ActionKind::StartupRunToggle)?;
    let _lock = lock(&b.root)?;
    let _pins = pin(f, false)?;
    let v = b.rollback(&plan, StartupProofKind::Run, f)?;
    let id = &plan.ids()[0].0;
    let before = &v["before"];
    let name = before["name"].as_str().ok_or(Error::Denied)?;
    let raw = validate(before, f)?;
    if !live(f) {
        return Err(Error::Denied);
    }
    let k = open(name)?;
    conditional(
        &None,
        || read_value(&k, name),
        || b.mark(id, "restoring"),
        || Ok(k.set_raw_value(name, &raw)?),
        &Some(before.clone()),
    )?;
    b.mark(id, "restored")
}
