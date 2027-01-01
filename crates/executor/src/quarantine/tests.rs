// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
struct Memory {
    s: Snapshot,
    occupied: bool,
    wal: Vec<Value>,
    crash: bool,
    changes: usize,
}
impl Anchored for Memory {
    fn inspect(&self) -> Result<Snapshot> {
        Ok(Snapshot {
            identity: self.s.identity.clone(),
            path: self.s.path.clone(),
            ..self.s
        })
    }
    fn vacant(&self, _: &str) -> Result<bool> {
        Ok(!self.occupied)
    }
    fn flush_record(&mut self, r: Value) -> Result<()> {
        if self.crash && r["phase"] == "applied" {
            return Err(Error::Conflict);
        }
        self.wal.push(r);
        Ok(())
    }
    fn change(&mut self, path: Option<&str>) -> Result<()> {
        assert_eq!(self.wal.last().unwrap()["phase"], "intent");
        self.changes += 1;
        self.s.path = path.unwrap_or_default().into();
        Ok(())
    }
}
fn setup() -> (Memory, Ticket) {
    let t = Ticket {
        entry: 123,
        original: r"D:\Cache\a.tmp".into(),
        parent_id: [1; 16],
        vault: r"D:\Kleno\Quarantine".into(),
        vault_id: [2; 16],
        expected: Identity {
            volume: 9,
            id: [3; 16],
            bytes: 10,
            modified: 5,
        },
    };
    (
        Memory {
            s: Snapshot {
                identity: t.expected.clone(),
                path: t.original.clone(),
                links: 1,
                cloud: false,
                reparse: false,
            },
            occupied: false,
            wal: vec![],
            crash: false,
            changes: 0,
        },
        t,
    )
}
#[test]
fn reject_before_wal() {
    for mutate in [
        (|s: &mut Snapshot| s.identity.id[15] += 1) as fn(&mut Snapshot),
        |s| s.identity.volume += 1,
        |s| s.identity.modified += 1,
        |s| s.identity.bytes += 1,
        |s| s.path.push('x'),
        |s| s.links = 2,
        |s| s.cloud = true,
        |s| s.reparse = true,
    ] {
        let (mut fs, t) = setup();
        mutate(&mut fs.s);
        assert!(apply(&mut fs, &t, Action::Isolate, None).is_err());
        assert_eq!(fs.changes, 0);
        assert!(fs.wal.is_empty());
    }
}
#[test]
fn crash_restore_and_purge() {
    let (mut fs, t) = setup();
    fs.crash = true;
    assert!(apply(&mut fs, &t, Action::Isolate, None).is_err());
    assert_eq!(fs.wal.len(), 1);
    let wal = format!("{}\n", fs.wal[0]);
    assert_eq!(
        recover_log(
            &t,
            Action::Isolate,
            wal.as_bytes(),
            None,
            Some(&fs.s.identity)
        )
        .unwrap(),
        Recovery::Committed
    );
    assert!(
        recover_log(
            &t,
            Action::Restore,
            wal.as_bytes(),
            None,
            Some(&fs.s.identity)
        )
        .is_err()
    );
    assert_eq!(
        reconcile(&t, Action::Isolate, None, Some(&fs.s.identity)),
        Recovery::Committed
    );
    assert_eq!(
        reconcile(&t, Action::Restore, Some(&fs.s.identity), None),
        Recovery::Pending
    );
    assert_eq!(reconcile(&t, Action::Purge, None, None), Recovery::Conflict);
    fs.crash = false;
    fs.occupied = true;
    assert!(apply(&mut fs, &t, Action::Restore, None).is_err());
    fs.occupied = false;
    apply(&mut fs, &t, Action::Restore, None).unwrap();
    assert_eq!(fs.s.path, t.original);
    apply(&mut fs, &t, Action::Isolate, None).unwrap();
    assert!(apply(&mut fs, &t, Action::Purge, None).is_err());
    apply(&mut fs, &t, Action::Purge, Some(&t.expected)).unwrap();
    assert_eq!(fs.changes, 4);
    assert_eq!(fs.s.path, "");
}

#[test]
fn ancestor_junction_or_parent_swap() {
    let (mut fs, t) = setup();
    let path = &t.original;
    assert!(check_ancestor(&fs.s, path, 9, None).is_ok());
    assert!(check_ancestor(&fs.s, path, 9, Some(t.parent_id)).is_err());
    fs.s.reparse = true;
    assert!(check_ancestor(&fs.s, path, 9, None).is_err());
}

#[test]
fn restore_checks_only_requested_leaf_and_wal_rejects_tampering() {
    let (mut fs, t) = setup();
    let siblings = ["b.tmp", "c.tmp"];
    fs.occupied = siblings.contains(&"a.tmp");
    apply(&mut fs, &t, Action::Isolate, None).unwrap();
    let mut intent = fs.wal[0].clone();
    intent["parentId"] = json!([0]);
    let log = format!("{intent}\n");
    assert!(recover_log(&t, Action::Isolate, log.as_bytes(), None, Some(&t.expected)).is_err());
    apply(&mut fs, &t, Action::Restore, None).unwrap();
    assert_eq!(fs.s.path, t.original);
}
