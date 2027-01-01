// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

const SID: &str = "S-1-5-21-1-2-3-1001";
const OTHER: &str = "S-1-5-21-1-2-3-1002";

fn owned(sddl: &str) -> bool {
    User::new(SID)
        .unwrap()
        .verify_acl(r"\Example", sddl)
        .is_ok()
}

#[test]
fn accepts_group_and_inherited_readers_but_only_root_managed_owners() {
    for owner in [SID, "SY", "BA"] {
        let acl = format!(
            "O:{owner}G:BAD:AI(A;;FRFW;;;{SID})(A;;FA;;;SY)(A;;FA;;;BA)\
             (A;ID;FR;;;AU)(A;ID;FX;;;LS)(A;ID;0x1200a9;;;BU)(A;ID;0x120089;;;NS)\
             (A;ID;GRGX;;;S-1-5-80-1-2-3-4-5)"
        );
        assert!(owned(&acl));
        assert_eq!(
            User::new(SID)
                .unwrap()
                .verify_acl(r"\Sub\Example", &acl)
                .is_ok(),
            owner == SID
        );
    }
    for mask in ["GA", "FA", "GRGW", "0x1301bf"] {
        assert!(owned(&format!("O:{SID}D:P(A;;{mask};;;{SID})")));
    }
    assert!(owned(&format!("O:{SID}D:(A;;FR;;;{SID})(A;ID;FW;;;{SID})")));
}

#[test]
fn refuses_unknown_owners_readers_and_any_foreign_mutation() {
    assert!(!owned(&format!("O:{OTHER}D:(A;;FA;;;{SID})")));
    let base = format!("O:{SID}D:(A;;FA;;;{SID})");
    for who in ["WD", OTHER, "AN", "S-1-5-80-1"] {
        assert!(!owned(&format!("{base}(A;ID;FR;;;{who})")));
    }
    for mask in [
        "FA",
        "GW",
        "GA",
        "FW",
        "WD",
        "WO",
        "SD",
        "0x2",
        "0x4",
        "0x10",
        "0x40",
        "0x100",
        "0x1000000",
    ] {
        assert!(!owned(&format!("{base}(A;ID;{mask};;;AU)")));
    }
    for bad in [
        "(A;;FR;;;BU)",
        "(A;ID;FW;;;S-1-5-80-1-2-3-4-5)",
        "(D;;FR;;;SY)",
    ] {
        assert!(!owned(&format!("{base}{bad}")));
    }
}

#[test]
fn requires_present_dacl_and_effective_user_read_write() {
    for bad in [
        format!("O:{SID}"),
        format!("O:{SID}D:"),
        format!("O:{SID}D:NO_ACCESS_CONTROL"),
        format!("D:(A;;FA;;;{SID})"),
        format!("O:{SID}D:(A;;FA;;;SY)"),
        format!("O:{SID}D:(A;IO;FA;;;{SID})"),
        format!("O:{SID}D:(A;;FR;;;{SID})"),
        format!("O:{SID}D:(A;;FW;;;{SID})"),
        format!("O:{SID}D:(A;;FA;;;{SID})\0invalid"),
    ] {
        assert!(!owned(&bad));
    }
    let user = User::new(SID).unwrap();
    assert!(user.matches(SID));
    assert!(!user.matches(OTHER));
    assert!(!user.matches(""));
    assert!(!user.matches("name\0suffix"));
}

#[test]
fn acl_failures_report_only_fixed_stages() {
    let user = User::new(SID).unwrap();
    let base = format!("O:{SID}D:(A;;FA;;;{SID})");
    for (acl, stage) in [
        (format!("O:{OTHER}D:(A;;FA;;;{SID})"), "proof_acl_owner"),
        (format!("O:{SID}D:"), "proof_acl_empty"),
        (format!("{base}(D;;FR;;;SY)"), "proof_acl_ace"),
        (format!("{base}(A;ID;FW;;;AU)"), "proof_acl_access"),
        (format!("{base}(A;ID;FR;;;WD)"), "proof_acl_trustee"),
        (format!("O:{SID}D:(A;;FR;;;{SID})"), "proof_acl_user"),
    ] {
        assert_eq!(user.verify_acl(r"\Test", &acl), Err(stage));
    }
}

#[test]
fn definition_normalizes_only_the_task_switch_and_line_endings() {
    let xml = "<Triggers><Enabled>true</Enabled></Triggers>\r\n<Settings>\r\n  <Enabled>true</Enabled>\r\n  <Hidden>false</Hidden>\r\n</Settings><Command>App.exe</Command>";
    let expected = definition(xml).unwrap();
    let off = xml
        .replace("  <Enabled>true</Enabled>", "  <ENABLED>False</ENABLED>")
        .replace("Settings>", "settings>")
        .replace("\r\n", "\n");
    assert_eq!(definition(&off).unwrap(), expected);
    assert_eq!(
        definition(&xml.replace("  <Enabled>true</Enabled>\r\n", "")).unwrap(),
        expected
    );
    for drift in [
        xml.replacen("true", "false", 1),
        xml.replace("App", "app"),
        xml.replace("false", "true"),
    ] {
        assert_ne!(definition(&drift).unwrap(), expected);
    }
    for bad in [
        "<Enabled>maybe</Enabled>",
        "<Enabled>true</Enabled><Enabled>false</Enabled>",
        "<Nested><Enabled>true</Enabled></Nested>",
        "<!--comment-->",
        "<![CDATA[x]]>",
    ] {
        assert!(definition(&format!("<Settings>{bad}</Settings>")).is_none());
    }
}
