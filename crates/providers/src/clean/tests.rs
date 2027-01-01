// SPDX-License-Identifier: GPL-3.0-or-later
use super::{Scope::*, *};
use kleno_fixtures::InMemoryFs;

#[test]
fn system_temp_requires_age_admin_and_single_local_link() {
    let roots = [(SystemTemp, r"C:\Windows\Temp".into())];
    let mut fs = InMemoryFs::default();
    for (name, links, cloud, reparse) in [
        ("ok", 1, false, false),
        ("busy", 1, false, false),
        ("link", 2, false, false),
        ("cloud", 1, true, false),
        ("junction", 1, false, true),
    ] {
        fs.files.insert(
            format!(r"C:\Windows\Temp\{name}.tmp"),
            SizeMetrics::new(1, 4, links, cloud, reparse),
        );
    }
    let run = |cutoff| {
        scan_with(ScanGeneration(1), &fs, &roots, cutoff, |p| {
            CandidateEvidence {
                modified_ms: Some(1),
                active: p.ends_with("busy.tmp"),
                ..Default::default()
            }
        })
    };
    assert!(run(None).candidates.is_empty());
    let result = run(Some(2));
    assert_eq!(result.candidates.len(), 1);
    assert!(result.candidates[0].requires_admin);
    assert!(result.candidates[0].display_path.ends_with("ok.tmp"));
}

#[test]
fn rules_and_sentinels() {
    let roots = [
        (Temp, "Temp"),
        (Local, r"Google\Chrome\User Data"),
        (Local, r"Microsoft\Edge\User Data"),
        (Local, r"Mozilla\Firefox\Profiles"),
        (Roaming, "Orca"),
        (Local, "Notion"),
        (Local, "DingTalk"),
        (Local, "CloudMusic"),
        (Roaming, "Code"),
        (Pip, "pip"),
        (Uv, "uv"),
        (Bun, "bun"),
        (Npm, "npm"),
        (Project, "proj"),
        (Downloads, "Downloads"),
        (Recent, "Recent"),
        (Home, "ms-playwright"),
    ]
    .map(|(s, r)| (s, format!("D:\\{r}")));
    let mut fs = InMemoryFs::default();
    for (n,files) in [
        "old.tmp|fresh.tmp|MES-test\\a.tmp|orca\\a.tmp|Bidsys\\a.tmp|codex\\a.tmp|copy\\.git\\HEAD|copy\\b.tmp|work\\package.json|work\\c.tmp",
        "Default\\Cache\\a|Default\\Cookies|Default\\Login Data|Default\\Bookmarks|Default\\Sessions\\file",
        "Profile 1\\Code Cache\\b","profile\\cache2\\entries\\c",
        "GPUCache\\d|Sessions\\x","Cache\\e|data.db","Cache\\f|attachments\\a","Cache\\g|Download\\song.mp3",
        "Code Cache\\h","i","j","k","l","p\\__pycache__\\m.pyc|p\\target\\debug\\bin|p\\node_modules\\lib|p\\.venv\\lib","setup.exe","p.lnk","chromium-100\\chrome.exe"
    ].iter().enumerate(){
        for f in files.split('|'){fs.files.insert(format!("{}\\{f}",roots[n].1),SizeMetrics::new(2,4,1,false,false));}
    }
    let scan = |verified| {
        scan_with(ScanGeneration(7), &fs, &roots, Some(10), |p| {
            CandidateEvidence {
                modified_ms: Some(if p.ends_with("fresh.tmp") { 10 } else { 1 }),
                verified_recent_project: verified,
                standalone_unsigned: verified,
                verified_rebuild: verified,
                active: false,
            }
        })
    };
    let out = scan(false);
    assert!(
        out.candidates
            .iter()
            .all(|i| !i.selected && !i.evidence.is_empty())
    );
    assert_eq!(out.candidates.iter().filter(|i| i.can_plan()).count(), 14);
    assert_eq!(
        out.candidates
            .iter()
            .filter(|i| i.risk == RiskLevel::Protected)
            .count(),
        4
    );
    assert_eq!(
        out.candidates
            .iter()
            .filter(|i| i.risk == RiskLevel::High && !i.can_plan())
            .count(),
        6
    );
    assert_eq!(
        scan(true)
            .categories
            .iter()
            .map(|c| c.reclaimable_bytes)
            .sum::<u64>(),
        80
    );
    assert_eq!(
        out.categories
            .iter()
            .find(|c| c.id == "temp")
            .unwrap()
            .candidate_ids
            .len(),
        1
    );
}

#[test]
fn known_folder_resolution_honors_redirects_and_missing_roots() {
    let roots = known_roots(|name| match name {
        "LocalAppData" => Ok(r"D:\Redirected".into()),
        "Temp" => Ok(r"D:\Scratch".into()),
        _ => Err(std::io::ErrorKind::NotFound.into()),
    });
    assert!(
        roots
            .iter()
            .any(|(s, r)| *s == Temp
                && std::path::Path::new(r) == std::path::Path::new(r"D:\Scratch"))
    );
    assert!(roots.iter().any(|(s, r)| *s == Uv
        && std::path::Path::new(r) == std::path::Path::new(r"D:\Redirected").join(r"uv\cache")));
    assert!(!roots.iter().any(|(s, _)| *s == Roaming));
}

#[test]
fn explicit_roots_do_not_override_active_projects() {
    let mut fs = InMemoryFs::default();
    for file in [
        r"nested\.git\HEAD",
        r"nested\__pycache__\x.pyc",
        r"repo\.git\",
        r"repo\__pycache__\x.pyc",
        r"local\.kleno-protect",
        r"local\__pycache__\x.pyc",
        r"HY_MES\__pycache__\x.pyc",
        r"Bidsys\__pycache__\x.pyc",
        r"Codex\__pycache__\x.pyc",
        r"Orca\__pycache__\x.pyc",
    ] {
        fs.files.insert(
            format!(r"D:\Projects\{file}"),
            SizeMetrics::new(1, 4, 1, false, false),
        );
    }
    let scan = scan_with(
        ScanGeneration(1),
        &fs,
        &[(Project, r"D:\Projects".into())],
        None,
        |_| CandidateEvidence::default(),
    );
    assert_eq!(scan.candidates.len(), 7);
    assert!(
        scan.candidates
            .iter()
            .all(|c| !c.selected && !c.can_plan() && c.size.reclaimable_bytes == 0)
    );
}
