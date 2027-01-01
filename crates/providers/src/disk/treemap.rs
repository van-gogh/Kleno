// SPDX-License-Identifier: GPL-3.0-or-later
use super::{DiskNode, ScanGeneration, SizeMetrics, add, id};
use kleno_domain::TreemapRectItem;

fn color(node: &DiskNode) -> &'static str {
    if node.is_directory {
        return "#5373CA";
    }
    let extension = node.name.rsplit_once('.').map_or("", |(_, e)| e);
    match extension.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" | "png" | "webp" | "gif" | "svg" => "#11A38D",
        "mp4" | "mkv" | "avi" | "mov" | "mp3" | "wav" => "#895BC2",
        "zip" | "rar" | "7z" | "gz" | "tar" | "iso" => "#D48736",
        "exe" | "msi" | "dll" | "sys" => "#CA5974",
        "docx" | "xlsx" | "pdf" | "txt" | "pptx" => "#378DBE",
        _ => "#708398",
    }
}

pub(super) fn layout(
    generation: ScanGeneration,
    nodes: &mut Vec<DiskNode>,
) -> Vec<TreemapRectItem> {
    let root = nodes[0].id.clone();
    let mut layer: Vec<usize> = (1..nodes.len())
        .filter(|&i| {
            nodes[i].parent_id.as_ref() == Some(&root) && nodes[i].size.allocated_bytes > 0
        })
        .collect();
    layer.sort_unstable_by_key(|&i| (std::cmp::Reverse(nodes[i].size.allocated_bytes), i));
    let threshold = nodes[0].size.allocated_bytes / 1000;
    let keep = layer
        .partition_point(|&i| nodes[i].size.allocated_bytes >= threshold)
        .min(127);
    if layer.len() > keep + 1 {
        let index = nodes.len();
        let bucket = id(generation, index);
        let mut size = SizeMetrics::default();
        for i in layer.drain(keep..) {
            nodes[i].parent_id = Some(bucket.clone());
            add(&mut size, &nodes[i].size);
        }
        nodes.push(DiskNode {
            can_reveal: false,
            id: bucket,
            parent_id: Some(root),
            name: "其他".into(),
            path: String::new(),
            is_directory: true,
            size,
        });
        layer.push(index);
    }
    let mut rects = Vec::with_capacity(layer.len());
    split(&layer, nodes, [0., 0., 1., 1.], &mut rects);
    rects
}

// Bisect the longer axis near half the weight, in normalized coordinates.
fn split(layer: &[usize], nodes: &[DiskNode], bounds: [f64; 4], out: &mut Vec<TreemapRectItem>) {
    let [x, y, width, height] = bounds;
    match layer {
        [] => return,
        [i] => {
            let node = &nodes[*i];
            out.push(TreemapRectItem {
                id: node.id.clone(),
                x,
                y,
                width,
                height,
                color: if node.path.is_empty() {
                    "#94A3B8"
                } else {
                    color(node)
                }
                .into(),
            });
            return;
        }
        _ => {}
    }
    let weight = |&i: &usize| u128::from(nodes[i].size.allocated_bytes);
    let total: u128 = layer.iter().map(weight).sum();
    let mut left = weight(&layer[0]);
    let mut n = 1;
    while left * 2 < total && n < layer.len() - 1 {
        left += weight(&layer[n]);
        n += 1;
    }
    let ratio = left as f64 / total as f64;
    let (a, b) = if width >= height {
        let w = width * ratio;
        ([x, y, w, height], [x + w, y, width - w, height])
    } else {
        let h = height * ratio;
        ([x, y, width, h], [x, y + h, width, height - h])
    };
    split(&layer[..n], nodes, a, out);
    split(&layer[n..], nodes, b, out);
}
