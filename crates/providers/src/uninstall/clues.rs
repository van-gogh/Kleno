// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
pub(super) fn add_clues(
    entries: &mut Vec<Entry>,
    roots: &Folders,
    fs: &dyn VirtualFs,
    reg: &dyn VirtualRegistry,
) {
    let mut locations: HashSet<_> = entries
        .iter()
        .filter_map(|e| e.app.install_location.as_deref().map(norm))
        .collect();
    for key in [
        "ProgramFiles",
        "ProgramFilesX86",
        "Programs",
        "CommonPrograms",
    ] {
        let Some(root) = roots.get(key) else { continue };
        let menu = key.ends_with("Programs");
        for path in fs.list(root).unwrap_or_default() {
            let lower = norm(&path);
            if menu && lower.ends_with(".lnk") {
                let Some((state, target)) = reg
                    .values(&format!("@link:{path}"))
                    .unwrap_or_default()
                    .pop()
                else {
                    continue;
                };
                let normalized = norm(&target);
                if state == "missing"
                    || (state == "present"
                        && norm(&target).ends_with(".exe")
                        && !locations.iter().any(|dir| below(&normalized, dir)))
                {
                    let name = path
                        .rsplit('\\')
                        .next()
                        .unwrap_or("")
                        .rsplit_once('.')
                        .map_or("", |p| p.0);
                    let mut hint = clue(name.into(), path, key == "CommonPrograms");
                    hint.status = state;
                    hint.exe = target;
                    entries.push(hint);
                }
            } else if !menu && lower.ends_with(".exe") {
                let Some((dir, _)) = path.rsplit_once('\\') else {
                    continue;
                };
                let folder = norm(dir);
                if folder == norm(root)
                    || folder.split('\\').any(|s| {
                        matches!(
                            s,
                            "windowsapps" | "common files" | "microsoft" | "windows defender"
                        )
                    })
                {
                    continue;
                }
                if !locations.iter().any(|d| below(&folder, d)) && locations.insert(folder) {
                    entries.push(clue(
                        dir.rsplit('\\').next().unwrap_or(dir).into(),
                        dir.into(),
                        true,
                    ));
                }
            }
        }
    }
}
