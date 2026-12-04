//! Where a sync folder's files live. Sync reads and writes the folder only through [`SyncStore`]:
//! a folder on disk ([`FsStore`], what the desktop uses, whichever tool syncs it), or anything else
//! that can list, read and write whole files by name: a phone's cloud drive reached through its
//! API, or memory ([`MemoryStore`], for tests and for a snapshot of a remote folder).
//!
//! Paths are relative to the sync folder, with `/` between parts, at most one folder deep
//! (`keylo-sync.json`, `devices/{id}.keylo-sync`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::{Error, Result};

/// A file in a sync folder, as its store lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreFile {
    /// The file's name (no folder).
    pub name: String,
    /// Changes whenever the file's content does: a modification time, an etag, a revision.
    pub version: String,
    pub size: u64,
}

/// A sync folder's files. Writes replace a file whole, so readers see the old content or the new,
/// never part of either.
pub trait SyncStore: Send + Sync {
    /// Where the folder is, in words for messages ("D:\\Drive\\Keylo", "Google Drive › Keylo").
    fn location(&self) -> String;
    /// The files directly in `dir` ("" for the folder itself). An error when it can't be read, a
    /// folder that isn't there included.
    fn list(&self, dir: &str) -> Result<Vec<StoreFile>>;
    /// A file's content; `None` when there's no such file.
    fn read(&self, path: &str) -> Result<Option<Vec<u8>>>;
    /// Writes a file whole, replacing any (atomically: never half-written), making its folder.
    fn write(&self, path: &str, data: &[u8]) -> Result<()>;
    /// Removes a file; false when there was none.
    fn delete(&self, path: &str) -> Result<bool>;
    /// Makes a folder (and is fine when it's there).
    fn create_dir(&self, dir: &str) -> Result<()>;
}

/// A sync folder on this computer's disk.
pub struct FsStore {
    root: PathBuf,
}

impl FsStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FsStore { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, rel: &str) -> PathBuf {
        rel.split('/').filter(|p| !p.is_empty()).fold(self.root.clone(), |p, part| p.join(part))
    }
}

impl SyncStore for FsStore {
    fn location(&self) -> String {
        self.root.display().to_string()
    }

    fn list(&self, dir: &str) -> Result<Vec<StoreFile>> {
        let path = self.path(dir);
        let entries = fs::read_dir(&path).map_err(|e| Error::msg(format!("Couldn't read the sync folder {}: {e}", path.display())))?;
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Ok(m) = entry.metadata() else { continue };
            if !m.is_file() {
                continue;
            }
            let version = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos().to_string())
                .unwrap_or_default();
            out.push(StoreFile { name: entry.file_name().to_string_lossy().into_owned(), version, size: m.len() });
        }
        Ok(out)
    }

    fn read(&self, path: &str) -> Result<Option<Vec<u8>>> {
        match fs::read(self.path(path)) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<()> {
        let path = self.path(path);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        super::write_atomic(&path, data)
    }

    fn delete(&self, path: &str) -> Result<bool> {
        match fs::remove_file(self.path(path)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn create_dir(&self, dir: &str) -> Result<()> {
        Ok(fs::create_dir_all(self.path(dir))?)
    }
}

/// A sync folder in memory: for tests, and for a snapshot of a remote folder that's read before a
/// sync and whose changes are written back after it ([`MemoryStore::take_changes`]).
#[derive(Default)]
pub struct MemoryStore {
    location: String,
    inner: Mutex<MemoryInner>,
}

#[derive(Default)]
struct MemoryInner {
    files: BTreeMap<String, (Vec<u8>, String)>,
    dirs: std::collections::BTreeSet<String>,
    counter: u64,
    /// Paths written or deleted since the last [`MemoryStore::take_changes`].
    changed: std::collections::BTreeSet<String>,
}

/// A change made to a [`MemoryStore`]: the new content, or `None` for a deletion.
pub type StoreChange = (String, Option<Vec<u8>>);

impl MemoryStore {
    pub fn new(location: impl Into<String>) -> Self {
        MemoryStore { location: location.into(), ..Default::default() }
    }

    /// Puts a file in as it is elsewhere (not counted as a change), with its version there.
    pub fn load(&self, path: &str, data: Vec<u8>, version: &str) {
        let mut inner = self.inner.lock().unwrap();
        if let Some((dir, _)) = path.rsplit_once('/') {
            inner.dirs.insert(dir.to_string());
        }
        inner.files.insert(path.to_string(), (data, version.to_string()));
    }

    /// The writes and deletions since the last call, oldest path first.
    pub fn take_changes(&self) -> Vec<StoreChange> {
        let mut inner = self.inner.lock().unwrap();
        let changed = std::mem::take(&mut inner.changed);
        changed.into_iter().map(|p| { let data = inner.files.get(&p).map(|(d, _)| d.clone()); (p, data) }).collect()
    }
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

impl SyncStore for MemoryStore {
    fn location(&self) -> String {
        self.location.clone()
    }

    fn list(&self, dir: &str) -> Result<Vec<StoreFile>> {
        let inner = self.inner.lock().unwrap();
        if !dir.is_empty() && !inner.dirs.contains(dir) {
            return Err(Error::msg(format!("Couldn't read the sync folder {}/{dir}: it isn't there", self.location)));
        }
        Ok(inner
            .files
            .iter()
            .filter(|(p, _)| split(p).0 == dir)
            .map(|(p, (data, version))| StoreFile { name: split(p).1.to_string(), version: version.clone(), size: data.len() as u64 })
            .collect())
    }

    fn read(&self, path: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.inner.lock().unwrap().files.get(path).map(|(d, _)| d.clone()))
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.counter += 1;
        let version = format!("m{}", inner.counter);
        let (dir, _) = split(path);
        if !dir.is_empty() {
            inner.dirs.insert(dir.to_string());
        }
        inner.files.insert(path.to_string(), (data.to_vec(), version));
        inner.changed.insert(path.to_string());
        Ok(())
    }

    fn delete(&self, path: &str) -> Result<bool> {
        let mut inner = self.inner.lock().unwrap();
        let had = inner.files.remove(path).is_some();
        if had {
            inner.changed.insert(path.to_string());
        }
        Ok(had)
    }

    fn create_dir(&self, dir: &str) -> Result<()> {
        self.inner.lock().unwrap().dirs.insert(dir.to_string());
        Ok(())
    }
}
