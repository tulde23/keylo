//! The color theme every device shares: `appearance.json`, synced like `types.json` (cosmetic, so
//! with no review). Light or dark stays per device (each app keeps its own), since it depends on the
//! device and where it's used.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::Result;

pub const FILE: &str = "appearance.json";

/// The color themes, by id (lowercase; the desktop shows them as "QuietViolet", "Ocean"…).
pub const THEMES: &[&str] = &["quietviolet", "graphite", "ocean", "evergreen", "ember", "rose", "teal", "gold", "plum", "sand"];

#[derive(Default, Serialize, Deserialize)]
struct Appearance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    theme: Option<String>,
}

/// A known theme id for `name`, whatever its case ("Ocean" → "ocean").
pub fn theme_id(name: &str) -> Option<&'static str> {
    THEMES.iter().copied().find(|t| t.eq_ignore_ascii_case(name.trim()))
}

/// The shared color theme in `dir`, if one was chosen (on any device) and is known here.
pub fn theme(dir: &Path) -> Option<&'static str> {
    let bytes = fs::read(dir.join(FILE)).ok()?;
    let a: Appearance = serde_json::from_slice(&bytes).ok()?;
    theme_id(a.theme.as_deref()?)
}

/// Chooses the shared color theme. An unknown name is ignored. Unchanged, nothing is written (so
/// sync doesn't send it again).
pub fn set_theme(dir: &Path, name: &str) -> Result<()> {
    let Some(id) = theme_id(name) else { return Ok(()) };
    if theme(dir) == Some(id) {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    let bytes = serde_json::to_vec_pretty(&Appearance { theme: Some(id.to_string()) }).expect("serializes");
    crate::account_kind::write_atomic(&dir.join(FILE), &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_theme_is_kept_by_id_and_unknown_names_are_ignored() {
        let dir = crate::testing::setup();
        assert_eq!(theme(&dir), None);
        set_theme(&dir, "Ocean").unwrap();
        assert_eq!(theme(&dir), Some("ocean"));
        set_theme(&dir, "Neon").unwrap();
        assert_eq!(theme(&dir), Some("ocean"));
        fs::write(dir.join(FILE), br#"{"theme":"neon"}"#).unwrap();
        assert_eq!(theme(&dir), None);
    }
}
