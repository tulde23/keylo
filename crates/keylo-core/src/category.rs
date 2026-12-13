//! Categories are slash-delimited paths: `Product Development/AWS`. A category is still just a string
//! stored on the secret — this module is the shared logic for treating it as a path, so the tree in
//! the UI and, crucially, a scoped access key work the same way: granting a parent category covers
//! every sub-category under it.

use crate::{bail, eq_ic, Result};

/// The character between path segments.
pub const SEPARATOR: char = '/';

/// The path's segments: `"Product Development/AWS"` → `["Product Development", "AWS"]`. Empty for `""`.
pub fn segments(path: &str) -> Vec<&str> {
    if path.is_empty() {
        return vec![];
    }
    path.split(SEPARATOR).collect()
}

/// How deep the path is (a top-level category is 1).
pub fn depth(path: &str) -> usize {
    segments(path).len()
}

/// The parent path (`"Product Development/AWS"` → `"Product Development"`), or `None` at the top level.
pub fn parent(path: &str) -> Option<&str> {
    path.rsplit_once(SEPARATOR).map(|(p, _)| p)
}

/// The last segment, how the category reads on its own (`"Product Development/AWS"` → `"AWS"`).
pub fn leaf(path: &str) -> &str {
    path.rsplit_once(SEPARATOR).map(|(_, l)| l).unwrap_or(path)
}

/// Whether `path` is `ancestor` itself or sits under it (case-insensitive). This is what makes a key
/// or filter on a parent category include everything beneath it — `"prod/aws"` is under `"prod"`, but
/// `"production"` is not.
pub fn is_under(path: &str, ancestor: &str) -> bool {
    eq_ic(path, ancestor) || path.to_lowercase().starts_with(&format!("{}{SEPARATOR}", ancestor.to_lowercase()))
}

/// If `path` is `from` or under it, the same path with the `from` prefix replaced by `to` (keeping the
/// rest), else `None`. Used to move a whole subtree when a parent is renamed or moved:
/// `rename_path("Product Development/AWS", "Product Development", "Products") == Some("Products/AWS")`.
pub fn rename_path(path: &str, from: &str, to: &str) -> Option<String> {
    if !is_under(path, from) {
        return None;
    }
    // Rebuild from segments so case/Unicode in the matched prefix can't corrupt the suffix.
    let mut out = to.to_string();
    for seg in segments(path).iter().skip(depth(from)) {
        out.push(SEPARATOR);
        out.push_str(seg);
    }
    Some(out)
}

/// Trims each segment and rejects empty ones (a leading, trailing or doubled `/`), returning the
/// cleaned path. Callers check emptiness and length separately.
pub fn normalize(raw: &str) -> Result<String> {
    let segs: Vec<&str> = raw.split(SEPARATOR).map(str::trim).collect();
    if segs.iter().any(|s| s.is_empty()) {
        bail!("A category path can't have empty parts — check for a leading, trailing or doubled '{SEPARATOR}'.");
    }
    // "." and ".." read as "this folder" and "the folder above" wherever a path is shown or used as
    // one; as names they'd only mislead.
    if segs.iter().any(|s| *s == "." || *s == "..") {
        bail!("A folder can't be named '.' or '..'.");
    }
    Ok(segs.join(&SEPARATOR.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_folders_are_refused() {
        for bad in ["..", ".", "a/../b", "a/..", "./a", "a/ .. /b"] {
            assert!(normalize(bad).is_err(), "{bad}");
        }
        for ok in ["..a", "a..", "a/...", ".config", "a.b/c"] {
            assert!(normalize(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn splits_and_reads_paths() {
        assert_eq!(segments("Product Development/AWS"), ["Product Development", "AWS"]);
        assert_eq!(depth("a/b/c"), 3);
        assert_eq!(parent("a/b/c"), Some("a/b"));
        assert_eq!(parent("a"), None);
        assert_eq!(leaf("a/b/c"), "c");
        assert_eq!(leaf("solo"), "solo");
    }

    #[test]
    fn is_under_matches_self_and_descendants_only() {
        assert!(is_under("prod", "prod"));
        assert!(is_under("prod/aws", "prod"));
        assert!(is_under("Prod/AWS/key", "prod")); // case-insensitive
        assert!(!is_under("production", "prod")); // not a prefix segment
        assert!(!is_under("prod", "prod/aws")); // a parent isn't under its child
    }

    #[test]
    fn rename_path_rewrites_the_subtree_prefix() {
        assert_eq!(rename_path("Product Development", "Product Development", "Products").as_deref(), Some("Products"));
        assert_eq!(rename_path("Product Development/AWS", "Product Development", "Products").as_deref(), Some("Products/AWS"));
        assert_eq!(rename_path("Product Development/AWS", "product development", "Products").as_deref(), Some("Products/AWS"));
        assert_eq!(rename_path("Other/AWS", "Product Development", "Products"), None);
    }

    #[test]
    fn normalize_trims_and_rejects_empty_parts() {
        assert_eq!(normalize(" Product Development / AWS ").unwrap(), "Product Development/AWS");
        assert_eq!(normalize("Personal").unwrap(), "Personal");
        assert!(normalize("a//b").is_err());
        assert!(normalize("/a").is_err());
        assert!(normalize("a/").is_err());
    }
}
