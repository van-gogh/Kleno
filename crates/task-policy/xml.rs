// SPDX-License-Identifier: GPL-3.0-or-later
// Task Scheduler supplies validated XML. Normalize line endings and only the
// Settings/Enabled switch; keep all other content, including trigger state and
// case-sensitive command text, in the rollback evidence.
pub(crate) fn definition(xml: &str) -> Option<[String; 3]> {
    if xml.contains("<!") || xml.contains('\0') {
        return None;
    }
    let xml = xml.replace("\r\n", "\n").replace('\r', "\n");
    let lower = xml.to_ascii_lowercase();
    let (head, rest) = lower.split_once("<settings>")?;
    let (body, tail) = rest.split_once("</settings>")?;
    if rest.contains("<settings>") || head.contains("</settings>") || tail.contains("</settings>") {
        return None;
    }
    let offset = head.len() + "<settings>".len();
    let original = &xml[offset..offset + body.len()];
    let mut normalized = original.to_owned();
    if let Some((prefix, rest)) = body.split_once("<enabled>") {
        let (state, suffix) = rest.split_once("</enabled>")?;
        if !matches!(state.trim(), "true" | "false" | "1" | "0")
            || prefix.contains("</enabled>")
            || suffix.contains("<enabled>")
            || suffix.contains("</enabled>")
            || !at_settings_level(prefix)
        {
            return None;
        }
        let before = &original[..prefix.len()];
        let after = &original[original.len() - suffix.len()..];
        // Remove indentation on the switch's own line when the serializer omits
        // the default value entirely. Do not concatenate or trim other elements.
        let start = before.rfind('\n').map_or(0, |n| n + 1);
        if before[start..].trim().is_empty() && after.starts_with('\n') {
            normalized = format!("{}{}", &before[..start], &after[1..]);
        } else {
            normalized = format!("{before}{after}");
        }
    } else if body.contains("</enabled>") {
        return None;
    }
    Some([
        xml[..head.len()].into(),
        normalized,
        xml[xml.len() - tail.len()..].into(),
    ])
}

fn at_settings_level(prefix: &str) -> bool {
    let mut depth = 0usize;
    for part in prefix.split('<').skip(1) {
        let Some((tag, _)) = part.split_once('>') else {
            return false;
        };
        if tag.starts_with('/') {
            let Some(next) = depth.checked_sub(1) else {
                return false;
            };
            depth = next;
        } else if !tag.ends_with('/') {
            depth += 1;
        }
    }
    depth == 0
}
