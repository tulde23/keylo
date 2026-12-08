//! App icons, read from the program itself (by keylo_platform::app_icons) and kept in Keylo's data
//! folder (app-icons/), so the Apps page shows a program's real icon even after it moved or was
//! uninstalled.
//!
//! One icon per program path: `<sha256 of the path>.png` (or `.svg` on Linux, where some apps only
//! ship a scalable icon), beside a small `.json` note of the program file it came from (size and
//! modified time) and where the icon was found. The icon is read again only when that note no
//! longer matches the program file. A program that isn't there any more keeps its saved icon.
//! A program with no icon is noted too (no image), so it isn't searched again until it changes.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::paths;

/// An icon image, as a platform reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconImage {
    /// PNG (or, on Linux, SVG) bytes.
    pub bytes: Vec<u8>,
    /// "image/png" or "image/svg+xml".
    pub mime: &'static str,
    /// The file it came from (a program, a shortcut's icon file, a theme icon), for people.
    pub source: String,
}

/// An icon from the cache, and whether the program is still there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedIcon {
    pub bytes: Vec<u8>,
    pub mime: String,
    /// The file name it came from ("doughjo.exe").
    pub source: String,
    /// The program is gone: this is the icon saved earlier.
    pub saved: bool,
}

/// The note beside a cached icon.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    /// The program file's size and modified time when its icon was read ("size:nanos").
    stamp: String,
    /// Where the icon came from; empty when the program had none.
    #[serde(default)]
    source: String,
    /// "png" or "svg"; empty when there's no icon.
    #[serde(default)]
    ext: String,
}

/// The icon cache folder: `<data>/app-icons`.
pub fn dir() -> PathBuf {
    paths::data_dir().join("app-icons")
}

/// The cache's file name for a program (without extension): SHA-256 of its path, separators and
/// (outside Linux) case normalized, so `C:\X\a.exe` and `c:/x/A.EXE` share one icon.
pub fn key(program: &str) -> String {
    let p = program.trim().trim_matches('"').replace('\\', "/");
    let p = if cfg!(target_os = "linux") { p } else { p.to_lowercase() };
    hex::encode(Sha256::digest(p.as_bytes()))[..40].to_string()
}

/// A program file's stamp (size and modified time), or None when it isn't there.
pub fn stamp(program: &Path) -> Option<String> {
    let m = fs::metadata(program).ok().filter(|m| m.is_file())?;
    let nanos = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos()).unwrap_or(0);
    Some(format!("{}:{nanos}", m.len()))
}

/// The icon for `program`, from the cache in `dir`, reading it with `read` when the program is new
/// or changed. A missing program returns the icon saved earlier, if any.
pub fn icon_in(dir: &Path, program: &str, read: impl FnOnce() -> Option<IconImage>) -> Option<CachedIcon> {
    let key = key(program);
    let note_path = dir.join(format!("{key}.json"));
    let note: Option<Note> = fs::read(&note_path).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let load = |n: &Note, saved: bool| -> Option<CachedIcon> {
        if n.ext.is_empty() {
            return None;
        }
        let bytes = fs::read(dir.join(format!("{key}.{}", n.ext))).ok()?;
        Some(CachedIcon { bytes, mime: mime_of(&n.ext).to_string(), source: n.source.clone(), saved })
    };

    let Some(now) = stamp(Path::new(program)) else {
        // Moved or uninstalled: whatever was saved.
        return note.as_ref().and_then(|n| load(n, true));
    };
    if let Some(n) = note.as_ref().filter(|n| n.stamp == now) {
        // Read before (with or without an icon). An image file deleted by hand is read again.
        if n.ext.is_empty() {
            return None;
        }
        if let Some(icon) = load(n, false) {
            return Some(icon);
        }
    }

    match read() {
        Some(img) => {
            let ext = if img.mime == "image/svg+xml" { "svg" } else { "png" };
            let source = file_name(&img.source);
            if fs::create_dir_all(dir).is_ok() {
                // Another kind of image saved before goes, so only one is ever there.
                for other in ["png", "svg"].iter().filter(|e| **e != ext) {
                    let _ = fs::remove_file(dir.join(format!("{key}.{other}")));
                }
                let _ = write_atomic(&dir.join(format!("{key}.{ext}")), &img.bytes);
                let n = Note { stamp: now, source: source.clone(), ext: ext.to_string() };
                let _ = write_atomic(&note_path, &serde_json::to_vec(&n).unwrap_or_default());
            }
            Some(CachedIcon { bytes: img.bytes, mime: img.mime.to_string(), source, saved: false })
        }
        None => {
            // Changed and now without an icon: keep showing the old one, but don't look again
            // until it changes once more.
            let old = note.as_ref().and_then(|n| load(n, false));
            if fs::create_dir_all(dir).is_ok() {
                let n = match &old {
                    Some(_) => Note { stamp: now, ..note.clone().unwrap_or_default() },
                    None => Note { stamp: now, source: String::new(), ext: String::new() },
                };
                let _ = write_atomic(&note_path, &serde_json::to_vec(&n).unwrap_or_default());
            }
            old
        }
    }
}

/// [`icon_in`] in Keylo's own cache folder.
pub fn icon(program: &str, read: impl FnOnce() -> Option<IconImage>) -> Option<CachedIcon> {
    icon_in(&dir(), program, read)
}

fn mime_of(ext: &str) -> &'static str {
    if ext == "svg" { "image/svg+xml" } else { "image/png" }
}

fn file_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_string()
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let temp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&temp, bytes)?;
    fs::rename(&temp, path).inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("keylo-app-icons-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn png(n: u8, source: &str) -> IconImage {
        IconImage { bytes: vec![0x89, b'P', b'N', b'G', n], mime: "image/png", source: source.to_string() }
    }

    #[test]
    fn the_key_ignores_separators_and_case_except_on_linux() {
        assert_eq!(key(r"C:\Apps\x.exe"), key("C:/Apps/x.exe"));
        assert_eq!(key("\"/opt/x\""), key("/opt/x"));
        assert_ne!(key("/opt/x"), key("/opt/y"));
        assert_eq!(key("/opt/x").len(), 40);
        if !cfg!(target_os = "linux") {
            assert_eq!(key(r"C:\APPS\X.EXE"), key(r"c:\apps\x.exe"));
        }
    }

    #[test]
    fn an_icon_is_read_once_and_again_when_the_program_changes() {
        let d = temp("change");
        let cache = d.join("cache");
        let program = d.join("tool.exe");
        fs::write(&program, b"one").unwrap();
        let p = program.to_string_lossy().into_owned();
        let reads = Cell::new(0);

        let first = icon_in(&cache, &p, || {
            reads.set(reads.get() + 1);
            Some(png(1, r"C:\x\tool.exe"))
        })
        .unwrap();
        assert_eq!(first.bytes[4], 1);
        assert_eq!(first.source, "tool.exe");
        assert!(!first.saved);
        // Unchanged: from the cache, not read again.
        let again = icon_in(&cache, &p, || {
            reads.set(reads.get() + 1);
            Some(png(9, "x"))
        })
        .unwrap();
        assert_eq!((again.bytes[4], reads.get()), (1, 1));

        // Changed (another size): read again.
        fs::write(&program, b"two, longer").unwrap();
        let changed = icon_in(&cache, &p, || {
            reads.set(reads.get() + 1);
            Some(png(2, "tool.exe"))
        })
        .unwrap();
        assert_eq!((changed.bytes[4], reads.get()), (2, 2));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_program_keeps_its_saved_icon() {
        let d = temp("missing");
        let cache = d.join("cache");
        let program = d.join("gone.exe");
        fs::write(&program, b"x").unwrap();
        let p = program.to_string_lossy().into_owned();
        icon_in(&cache, &p, || Some(png(7, "gone.exe"))).unwrap();
        fs::remove_file(&program).unwrap();
        let saved = icon_in(&cache, &p, || panic!("a missing program isn't read")).unwrap();
        assert_eq!(saved.bytes[4], 7);
        assert!(saved.saved);
        // Never seen and not there: nothing.
        assert!(icon_in(&cache, &d.join("never.exe").to_string_lossy(), || panic!("not read")).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_program_without_an_icon_is_not_searched_again_until_it_changes() {
        let d = temp("none");
        let cache = d.join("cache");
        let program = d.join("plain");
        fs::write(&program, b"x").unwrap();
        let p = program.to_string_lossy().into_owned();
        let reads = Cell::new(0);
        let none = || {
            reads.set(reads.get() + 1);
            None
        };
        assert!(icon_in(&cache, &p, none).is_none());
        assert!(icon_in(&cache, &p, || panic!("not read again")).is_none());
        assert_eq!(reads.get(), 1);
        fs::write(&program, b"changed").unwrap();
        let svg = IconImage { bytes: b"<svg/>".to_vec(), mime: "image/svg+xml", source: "/usr/share/icons/hicolor/scalable/apps/plain.svg".into() };
        let got = icon_in(&cache, &p, || Some(svg)).unwrap();
        assert_eq!((got.mime.as_str(), got.source.as_str()), ("image/svg+xml", "plain.svg"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_changed_program_that_lost_its_icon_keeps_the_old_one() {
        let d = temp("lost");
        let cache = d.join("cache");
        let program = d.join("tool");
        fs::write(&program, b"x").unwrap();
        let p = program.to_string_lossy().into_owned();
        icon_in(&cache, &p, || Some(png(3, "tool"))).unwrap();
        fs::write(&program, b"updated").unwrap();
        assert_eq!(icon_in(&cache, &p, || None).unwrap().bytes[4], 3);
        assert_eq!(icon_in(&cache, &p, || panic!("not read again")).unwrap().bytes[4], 3);
        let _ = fs::remove_dir_all(&d);
    }
}
