// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use std::{fs, process::Command};

#[test]
#[ignore = "only on the disposable GitHub-hosted Windows guest"]
fn guest_ntfs() -> Result<()> {
    let root = crate::require_guest();
    let root = Path::new(root.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
    let source = root.join("source");
    let vault = root.join(r"Kleno\Quarantine");
    crate::store::native::mkdir(&source)?;
    fs::create_dir_all(&vault)?;
    // A new ACL prevents inherited runner permissions from masking a failed private-vault check.
    let status = Command::new("pwsh")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $ErrorActionPreference = 'Stop'
            $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, 'FullControl', 'ObjectInherit,ContainerInherit', 'None', 'Allow'))
            Set-Acl -LiteralPath '.\Kleno\Quarantine' -AclObject $acl
        "#,
        ])
        .current_dir(root)
        .output()?
        .status;
    assert!(status.success());
    let original = source.join("sample.tmp");
    fs::write(&original, b"original")?;
    let identity = |p: &Path, dir| -> Result<Identity> {
        Ok(snapshot(&open(p.to_str().unwrap(), dir, false)?)?.identity)
    };
    let mut ticket = Ticket {
        entry: 123,
        original: original.to_str().unwrap().into(),
        parent_id: identity(&source, true)?.id,
        vault: vault.to_str().unwrap().into(),
        vault_id: identity(&vault, true)?.id,
        expected: identity(&original, false)?,
    };
    assert_ne!(ticket.expected.id, [0; 16]);
    let link = root.join("alias.tmp");
    fs::hard_link(&original, &link)?;
    assert!(matches!(
        Pinned::new(&ticket, Action::Isolate),
        Err(Error::Conflict)
    ));
    assert_eq!(fs::read(&link)?, b"original");
    fs::remove_file(link)?;

    let status = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J", "junction", "source"])
        .current_dir(root)
        .output()?
        .status;
    assert!(status.success());
    ticket.original = root.join(r"junction\sample.tmp").to_str().unwrap().into();
    assert!(matches!(
        Pinned::new(&ticket, Action::Isolate),
        Err(Error::Conflict)
    ));
    ticket.original = original.to_str().unwrap().into();
    fs::remove_dir(root.join("junction"))?;

    // Swap after the scan. Match size and time so the file ID alone distinguishes the replacement.
    let saved = root.join("saved.tmp");
    fs::rename(&original, &saved)?;
    fs::write(&original, b"impostor")?;
    OpenOptions::new()
        .write(true)
        .open(&original)?
        .set_modified(fs::metadata(&saved)?.modified()?)?;
    let replacement = identity(&original, false)?;
    assert_ne!(replacement.id, ticket.expected.id);
    assert_eq!(replacement.modified, ticket.expected.modified);
    assert_eq!(replacement.bytes, ticket.expected.bytes);
    assert!(matches!(
        Pinned::new(&ticket, Action::Isolate),
        Err(Error::Conflict)
    ));
    assert_eq!(fs::read(&original)?, b"impostor");
    fs::remove_file(&original)?;
    fs::rename(&saved, &original)?;
    ticket.expected = identity(&original, false)?;
    assert!(fs::read_dir(&vault)?.next().is_none());

    for action in [Action::Isolate, Action::Restore] {
        let (from, to) = ticket.paths(action);
        let to = to.unwrap();
        let mut file = Pinned::new(&ticket, action)?;
        assert!(fs::rename(&from, &saved).is_err());
        apply(&mut file, &ticket, action, None)?;
        let moved = file.inspect()?;
        assert_eq!(moved.identity, ticket.expected);
        assert_eq!(moved.path, to);
        drop(file);
        assert!(!Path::new(&from).try_exists()?);
        assert_eq!(identity(Path::new(&to), false)?, ticket.expected);
        assert_eq!(fs::read(&to)?, b"original");
    }
    Ok(())
}
