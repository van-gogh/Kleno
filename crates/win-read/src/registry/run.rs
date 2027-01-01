// SPDX-License-Identifier: GPL-3.0-or-later
use std::{
    io,
    os::windows::io::{FromRawHandle, OwnedHandle},
};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        Security::{Authorization::ConvertSidToStringSidW, *},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
    core::PWSTR,
};
use winreg::{RegKey, enums::*};

pub fn current_sid() -> io::Result<String> {
    let mut token = HANDLE::default();
    let mut storage = [0usize; 128];
    let mut bytes = 0;
    let mut text = PWSTR::null();
    // SAFETY: Query-only process token, uniquely owned until drop. Aligned TOKEN_USER
    // storage backs the SID through conversion. LocalFree releases its one allocation.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let _token = OwnedHandle::from_raw_handle(token.0);
        GetTokenInformation(
            token,
            TokenUser,
            Some(storage.as_mut_ptr().cast()),
            size_of_val(&storage) as u32,
            &mut bytes,
        )?;
        let user = &*storage.as_ptr().cast::<TOKEN_USER>();
        ConvertSidToStringSidW(user.User.Sid, &mut text)?;
        let result = text.to_string().map_err(io::Error::other);
        let _ = LocalFree(HLOCAL(text.0.cast()));
        result
    }
}

pub struct RunValue {
    pub sid: String,
    pub key: &'static str,
    pub view: u32,
    pub name: String,
    pub value_type: u32,
    pub bytes: Vec<u8>,
}

impl RunValue {
    pub fn command(&self) -> Option<String> {
        if self.name.trim().is_empty()
            || self.name.contains('\0')
            || !matches!(self.value_type, 1 | 2)
        {
            return None;
        }
        super::string_value(&self.bytes).filter(|value| !value.is_empty())
    }
}

pub fn run_values() -> io::Result<Vec<RunValue>> {
    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    let sid = current_sid()?;
    let view = KEY_WOW64_64KEY;
    let key =
        RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(KEY, KEY_QUERY_VALUE | view)?;
    let mut values = Vec::new();
    for item in key.enum_values() {
        let (name, raw) = item?;
        if matches!(raw.vtype, REG_SZ | REG_EXPAND_SZ) {
            values.push(RunValue {
                sid: sid.clone(),
                key: KEY,
                view,
                name,
                value_type: raw.vtype as u32,
                bytes: raw.bytes,
            });
        }
    }
    Ok(values)
}

#[test]
fn exact_terminated_strings_only() {
    let mut value = RunValue {
        sid: String::new(),
        key: "",
        view: KEY_WOW64_64KEY,
        name: "x".into(),
        value_type: 2,
        bytes: vec![65, 0, 0, 0],
    };
    assert_eq!(value.command().as_deref(), Some("A"));
    value.bytes.extend([0, 0]);
    assert_eq!(value.command(), None);
    value.bytes.pop();
    assert_eq!(value.command(), None);
    assert!(current_sid().unwrap().starts_with("S-1-"));
}
