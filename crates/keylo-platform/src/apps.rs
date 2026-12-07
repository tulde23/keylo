//! The operating system's side of apps Keylo launches (see [`keylo_core::apps`]): the list of
//! installed apps, the shortcuts that start one, and rewriting those shortcuts to start it through
//! `keylo launch` instead (and putting them back).
//!
//! - Windows: installed apps come from the Start menu and the registry's App Paths and Uninstall
//!   entries; shortcuts are the `.lnk` files on the desktop, in the Start menu and pinned to the
//!   taskbar.
//! - Linux: both come from desktop entries (`.desktop` files), which every app menu reads. A
//!   system-wide entry is overridden by a copy in `~/.local/share/applications`.
//! - macOS: installed apps are the bundles in the Applications folders. Dock items and aliases
//!   can't be rewritten, so there are no shortcuts to change.

use std::path::{Path, PathBuf};

use keylo_core::apps::{self as core_apps, InstalledApp, ShortcutRecord};
use keylo_core::{Error, Result};

/// A shortcut that starts an app: where it is, and whether Keylo already starts it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FoundShortcut {
    pub path: String,
    /// Where it is, for people: "Desktop", "Start menu", "Taskbar"…
    pub place: String,
    /// It already starts the app through Keylo.
    pub through_keylo: bool,
}

/// Whether this system has shortcuts Keylo can rewrite.
pub fn shortcuts_supported() -> bool {
    cfg!(any(windows, target_os = "linux"))
}

/// The installed apps, by name, each program once.
pub fn installed() -> Vec<InstalledApp> {
    let mut apps = imp::installed();
    apps.retain(|a| !a.name.trim().is_empty() && !looks_like_a_helper(&a.name, &a.program));
    let mut out: Vec<InstalledApp> = Vec::new();
    for a in apps {
        match out.iter_mut().find(|o| core_apps::same_program(&o.program, &a.program)) {
            Some(o) => {
                if o.publisher.is_none() {
                    o.publisher = a.publisher;
                }
            }
            None => out.push(a),
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

/// Uninstallers, readmes and the like, which aren't apps anyone launches with secrets.
fn looks_like_a_helper(name: &str, program: &str) -> bool {
    let n = name.to_lowercase();
    let p = core_apps::program_stem(program).to_lowercase();
    let path = program.to_lowercase().replace('\\', "/");
    // Installers kept around for repairs aren't apps either.
    if ["/package cache/", "/installshield installation information/", "/windows/installer/"].iter().any(|d| path.contains(d)) || p.ends_with("setup") || p.ends_with("installer") {
        return true;
    }
    ["uninstall", "unins0", "readme", "release notes", "help", "website", "updater", "crash"].iter().any(|w| n.contains(w) || p.contains(w))
}

/// The shortcuts that start `program` (directly, or already through Keylo as `app_name`).
pub fn find_shortcuts(program: &str, app_name: &str) -> Vec<FoundShortcut> {
    imp::find_shortcuts(program, app_name)
}

/// Rewrites a shortcut to start `app_name` through Keylo (`keylo` at `keylo`), keeping its icon,
/// folder and arguments. Returns what it was, to put it back.
pub fn rewrite_shortcut(path: &str, keylo: &Path, app_name: &str, program: &str) -> Result<ShortcutRecord> {
    imp::rewrite_shortcut(path, keylo, app_name, program)
}

/// Puts a shortcut back as it was before Keylo rewrote it.
pub fn restore_shortcut(record: &ShortcutRecord) -> Result<()> {
    imp::restore_shortcut(record)
}

/// Whether process `pid` is running.
pub fn process_alive(pid: u32) -> bool {
    imp::process_alive(pid)
}

/// Every place a shortcut can be, existing or not, for people and for the search.
fn walk(dir: &Path, ext: &str, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if depth > 0 {
                walk(&p, ext, depth - 1, out);
            }
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case(ext)) {
            out.push(p);
        }
    }
}

// ------------------------------------------------------------------------------------------ Windows

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::core::{Interface, HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, STILL_ACTIVE};
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, STGM_READ};
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ};
    use windows::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows::Win32::UI::Shell::{FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_Programs, FOLDERID_PublicDesktop, FOLDERID_RoamingAppData, IShellLinkW, SHGetKnownFolderPath, ShellLink, KF_FLAG_DEFAULT};
    use windows::Win32::UI::WindowsAndMessaging::{SHOW_WINDOW_CMD, SW_SHOWMINNOACTIVE};

    /// COM for this thread, for as long as it's held.
    struct Com(bool);
    impl Com {
        fn init() -> Self {
            Com(unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok())
        }
    }
    impl Drop for Com {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
        unsafe {
            let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
            let s = p.to_string().ok();
            CoTaskMemFree(Some(p.0 as *const _));
            s.map(PathBuf::from)
        }
    }

    /// The folders shortcuts live in, with a name for each.
    fn places() -> Vec<(PathBuf, &'static str, usize)> {
        let mut v = Vec::new();
        if let Some(p) = known_folder(&FOLDERID_Desktop) {
            v.push((p, "Desktop", 0));
        }
        if let Some(p) = known_folder(&FOLDERID_PublicDesktop) {
            v.push((p, "Desktop (all users)", 0));
        }
        if let Some(p) = known_folder(&FOLDERID_Programs) {
            v.push((p, "Start menu", 4));
        }
        if let Some(p) = known_folder(&FOLDERID_CommonPrograms) {
            v.push((p, "Start menu (all users)", 4));
        }
        if let Some(p) = known_folder(&FOLDERID_RoamingAppData) {
            v.push((p.join(r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"), "Taskbar", 0));
        }
        v
    }

    struct Link {
        target: String,
        args: String,
        dir: String,
        icon: String,
        icon_index: i32,
        show: i32,
    }

    fn text(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn open(path: &str, write: bool) -> Result<(IShellLinkW, IPersistFile)> {
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(|e| Error::msg(format!("Can't open shortcuts: {e}")))?;
            let file: IPersistFile = link.cast().map_err(|e| Error::msg(format!("Can't open shortcuts: {e}")))?;
            let mode = if write { windows::Win32::System::Com::STGM_READWRITE } else { STGM_READ };
            file.Load(&HSTRING::from(path), mode).map_err(|e| Error::msg(format!("Can't read the shortcut {path}: {e}")))?;
            Ok((link, file))
        }
    }

    fn read(link: &IShellLinkW) -> Link {
        unsafe {
            let mut target = vec![0u16; 1024];
            let _ = link.GetPath(&mut target, std::ptr::null_mut(), 0);
            let mut args = vec![0u16; 4096];
            let _ = link.GetArguments(&mut args);
            let mut dir = vec![0u16; 1024];
            let _ = link.GetWorkingDirectory(&mut dir);
            let mut icon = vec![0u16; 1024];
            let mut icon_index = 0i32;
            let _ = link.GetIconLocation(&mut icon, &mut icon_index);
            let show = link.GetShowCmd().map(|s| s.0).unwrap_or(1);
            Link { target: text(&target), args: text(&args), dir: text(&dir), icon: text(&icon), icon_index, show }
        }
    }

    fn read_path(path: &str) -> Option<Link> {
        open(path, false).ok().map(|(l, _)| read(&l))
    }

    pub fn installed() -> Vec<InstalledApp> {
        let _com = Com::init();
        let mut out = Vec::new();
        // The Start menu: what people see as their apps, by the names they know.
        for (dir, _, depth) in places().into_iter().filter(|(_, n, _)| n.starts_with("Start menu")) {
            let mut links = Vec::new();
            walk(&dir, "lnk", depth, &mut links);
            for l in links {
                let Some(link) = read_path(&l.to_string_lossy()) else { continue };
                if is_exe(&link.target) {
                    let name = l.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    out.push(InstalledApp { name, program: link.target, publisher: None });
                }
            }
        }
        // Installed programs (Settings → Apps): names and publishers, and programs from their icons.
        for (root, path) in [
            (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ] {
            for sub in subkeys(root, path) {
                let key = format!(r"{path}\{sub}");
                let Some(name) = value(root, &key, "DisplayName") else { continue };
                let publisher = value(root, &key, "Publisher").filter(|p| !p.trim().is_empty());
                let program = value(root, &key, "DisplayIcon").map(|i| icon_path(&i)).filter(|p| is_exe(p));
                match program {
                    Some(program) => out.push(InstalledApp { name, program, publisher }),
                    // No program of its own: lend its publisher to a Start menu entry in its folder.
                    None => {
                        if let (Some(loc), Some(p)) = (value(root, &key, "InstallLocation").filter(|l| !l.trim().is_empty()), publisher) {
                            let loc = loc.trim().trim_matches('"').trim_end_matches('\\').to_lowercase();
                            for a in out.iter_mut().filter(|a| a.publisher.is_none() && a.program.to_lowercase().starts_with(&loc)) {
                                a.publisher = Some(p.clone());
                            }
                        }
                    }
                }
            }
        }
        // App Paths: programs Windows can start by name.
        for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
            for sub in subkeys(root, path) {
                if let Some(p) = value(root, &format!(r"{path}\{sub}"), "").map(|p| p.trim().trim_matches('"').to_string()).filter(|p| is_exe(p)) {
                    out.push(InstalledApp { name: core_apps::program_stem(&sub), program: p, publisher: None });
                }
            }
        }
        out
    }

    /// "C:\x\app.exe,0" or "\"C:\x\app.exe\"" → "C:\x\app.exe".
    fn icon_path(icon: &str) -> String {
        let s = icon.trim();
        let s = match s.rfind(',') {
            Some(i) if s[i + 1..].trim().parse::<i32>().is_ok() => &s[..i],
            _ => s,
        };
        s.trim().trim_matches('"').to_string()
    }

    fn is_exe(path: &str) -> bool {
        path.to_lowercase().ends_with(".exe") && Path::new(path).is_file()
    }

    fn subkeys(root: HKEY, path: &str) -> Vec<String> {
        let mut out = Vec::new();
        unsafe {
            let mut key = HKEY::default();
            if RegOpenKeyExW(root, &HSTRING::from(path), None, KEY_READ, &mut key) != ERROR_SUCCESS {
                return out;
            }
            for i in 0.. {
                let mut name = vec![0u16; 512];
                let mut len = name.len() as u32;
                if RegEnumKeyExW(key, i, Some(PWSTR(name.as_mut_ptr())), &mut len, None, None, None, None) != ERROR_SUCCESS {
                    break;
                }
                out.push(String::from_utf16_lossy(&name[..len as usize]));
            }
            let _ = RegCloseKey(key);
        }
        out
    }

    fn value(root: HKEY, key: &str, name: &str) -> Option<String> {
        unsafe {
            let mut size = 0u32;
            let n = HSTRING::from(name);
            let name_ptr = if name.is_empty() { PCWSTR::null() } else { PCWSTR(n.as_ptr()) };
            if RegGetValueW(root, &HSTRING::from(key), name_ptr, RRF_RT_REG_SZ, None, None, Some(&mut size)) != ERROR_SUCCESS || size == 0 {
                return None;
            }
            let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
            if RegGetValueW(root, &HSTRING::from(key), name_ptr, RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr() as *mut _), Some(&mut size)) != ERROR_SUCCESS {
                return None;
            }
            Some(text(&buf)).filter(|s| !s.trim().is_empty())
        }
    }

    pub fn find_shortcuts(program: &str, app_name: &str) -> Vec<FoundShortcut> {
        let _com = Com::init();
        let ours = core_apps::launch_arguments(app_name, "");
        let mut out = Vec::new();
        for (dir, place, depth) in places() {
            let mut links = Vec::new();
            walk(&dir, "lnk", depth, &mut links);
            for l in links {
                let path = l.to_string_lossy().into_owned();
                let Some(link) = read_path(&path) else { continue };
                let through_keylo = core_apps::is_launch_arguments(&link.args) && link.args.trim().to_lowercase().starts_with(&ours.to_lowercase());
                if through_keylo || core_apps::same_program(&link.target, program) {
                    out.push(FoundShortcut { path, place: place.to_string(), through_keylo });
                }
            }
        }
        out
    }

    pub fn rewrite_shortcut(path: &str, keylo: &Path, app_name: &str, program: &str) -> Result<ShortcutRecord> {
        let _com = Com::init();
        let (link, file) = open(path, true).map_err(|e| denied(path, e))?;
        let was = read(&link);
        let original = serde_json::json!({
            "target": was.target, "args": was.args, "dir": was.dir, "icon": was.icon, "iconIndex": was.icon_index, "show": was.show,
        })
        .to_string();
        let (icon, index) = if was.icon.trim().is_empty() { (program.to_string(), 0) } else { (was.icon.clone(), was.icon_index) };
        let dir = if was.dir.trim().is_empty() { Path::new(program).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default() } else { was.dir.clone() };
        unsafe {
            link.SetPath(&HSTRING::from(keylo.as_os_str())).map_err(|e| denied(path, w(e)))?;
            link.SetArguments(&HSTRING::from(core_apps::launch_arguments(app_name, &was.args))).map_err(|e| denied(path, w(e)))?;
            link.SetIconLocation(&HSTRING::from(icon), index).map_err(|e| denied(path, w(e)))?;
            link.SetWorkingDirectory(&HSTRING::from(dir)).map_err(|e| denied(path, w(e)))?;
            // keylo is a console program: start its window minimized (it closes once the app starts).
            link.SetShowCmd(SW_SHOWMINNOACTIVE).map_err(|e| denied(path, w(e)))?;
            file.Save(PCWSTR::null(), true).map_err(|e| denied(path, w(e)))?;
        }
        Ok(ShortcutRecord { path: path.to_string(), original, created: false })
    }

    pub fn restore_shortcut(record: &ShortcutRecord) -> Result<()> {
        let _com = Com::init();
        let was: serde_json::Value = serde_json::from_str(&record.original).map_err(|e| Error::msg(format!("The saved shortcut is unreadable: {e}")))?;
        let s = |k: &str| was.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let path = &record.path;
        let (link, file) = open(path, true).map_err(|e| denied(path, e))?;
        unsafe {
            link.SetPath(&HSTRING::from(s("target"))).map_err(|e| denied(path, w(e)))?;
            link.SetArguments(&HSTRING::from(s("args"))).map_err(|e| denied(path, w(e)))?;
            link.SetWorkingDirectory(&HSTRING::from(s("dir"))).map_err(|e| denied(path, w(e)))?;
            link.SetIconLocation(&HSTRING::from(s("icon")), was.get("iconIndex").and_then(|v| v.as_i64()).unwrap_or(0) as i32).map_err(|e| denied(path, w(e)))?;
            link.SetShowCmd(SHOW_WINDOW_CMD(was.get("show").and_then(|v| v.as_i64()).unwrap_or(1) as i32)).map_err(|e| denied(path, w(e)))?;
            file.Save(PCWSTR::null(), true).map_err(|e| denied(path, w(e)))?;
        }
        Ok(())
    }

    fn w(e: windows::core::Error) -> Error {
        Error::msg(e.to_string())
    }

    /// A shortcut for all users can only be changed as an administrator: say so plainly.
    fn denied(path: &str, e: Error) -> Error {
        let text = e.to_string();
        if text.contains("0x80070005") || text.to_lowercase().contains("access is denied") {
            Error::msg(format!("{path} is shared by all users, so only an administrator can change it."))
        } else {
            e
        }
    }

    pub fn process_alive(pid: u32) -> bool {
        unsafe {
            let Ok(h): windows::core::Result<HANDLE> = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else { return false };
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code).is_ok();
            let _ = CloseHandle(h);
            ok && code == STILL_ACTIVE.0 as u32
        }
    }

    /// For tests: a shortcut at `path` to `target` with `args` and `dir`.
    #[cfg(test)]
    pub fn make_shortcut(path: &str, target: &str, args: &str, dir: &str) {
        let _com = Com::init();
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).unwrap();
            link.SetPath(&HSTRING::from(target)).unwrap();
            link.SetArguments(&HSTRING::from(args)).unwrap();
            link.SetWorkingDirectory(&HSTRING::from(dir)).unwrap();
            let file: IPersistFile = link.cast().unwrap();
            file.Save(&HSTRING::from(path), true).unwrap();
        }
    }

    /// For tests: what a shortcut points at, (target, args, dir, icon).
    #[cfg(test)]
    pub fn shortcut_fields(path: &str) -> (String, String, String, String) {
        let _com = Com::init();
        let l = read_path(path).unwrap();
        (l.target, l.args, l.dir, l.icon)
    }
}

// ------------------------------------------------------------------------------------------ Linux

#[cfg(target_os = "linux")]
mod imp {
    use super::*;

    fn home() -> PathBuf {
        std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default()
    }

    fn user_dir() -> PathBuf {
        std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".local/share")).join("applications")
    }

    /// Where desktop entries are, the user's own first (they win over the system's).
    fn places() -> Vec<(PathBuf, &'static str)> {
        let mut v = vec![(user_dir(), "App menu"), (home().join("Desktop"), "Desktop")];
        let dirs = std::env::var("XDG_DATA_DIRS").ok().filter(|d| !d.is_empty()).unwrap_or_else(|| "/usr/local/share:/usr/share".into());
        for d in dirs.split(':').filter(|d| !d.is_empty()) {
            v.push((Path::new(d).join("applications"), "App menu (system)"));
        }
        v
    }

    struct Entry {
        name: String,
        exec: String,
        hidden: bool,
    }

    fn parse(text: &str) -> Entry {
        let (mut name, mut exec, mut hidden, mut app, mut section) = (String::new(), String::new(), false, true, false);
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with('[') {
                section = l == "[Desktop Entry]";
                continue;
            }
            if !section {
                continue;
            }
            if let Some(v) = l.strip_prefix("Name=") {
                name = v.to_string();
            } else if let Some(v) = l.strip_prefix("Exec=") {
                exec = v.to_string();
            } else if l == "NoDisplay=true" || l == "Hidden=true" {
                hidden = true;
            } else if let Some(v) = l.strip_prefix("Type=") {
                app = v == "Application";
            }
        }
        Entry { name, exec, hidden: hidden || !app }
    }

    /// The program an Exec line runs: its first word, unquoted, found on PATH if it's a bare name.
    fn program_of(exec: &str) -> Option<String> {
        let words = keylo_core::command::single_invocation(exec).or_else(|| Some(exec.split_whitespace().map(str::to_string).collect()))?;
        let mut words = words.into_iter();
        let mut first = words.next()?;
        if first == "env" {
            first = words.find(|w| !w.contains('='))?;
        }
        if first.contains('/') {
            return Some(first);
        }
        let path = std::env::var("PATH").unwrap_or_default();
        path.split(':').map(|d| Path::new(d).join(&first)).find(|p| p.is_file()).map(|p| p.to_string_lossy().into_owned())
    }

    pub fn installed() -> Vec<InstalledApp> {
        let mut out = Vec::new();
        for (dir, place) in places() {
            if place == "Desktop" {
                continue;
            }
            let mut files = Vec::new();
            walk(&dir, "desktop", 2, &mut files);
            for f in files {
                let Ok(text) = std::fs::read_to_string(&f) else { continue };
                let e = parse(&text);
                if e.hidden || core_apps::is_launch_arguments(exec_args(&e.exec).as_str()) {
                    continue;
                }
                if let Some(program) = program_of(&e.exec) {
                    out.push(InstalledApp { name: e.name, program, publisher: None });
                }
            }
        }
        out
    }

    /// An Exec line after its program: "launch …" when Keylo wrote it.
    fn exec_args(exec: &str) -> String {
        let t = exec.trim_start();
        let rest = if let Some(stripped) = t.strip_prefix('"') { stripped.split_once('"').map(|(_, r)| r).unwrap_or("") } else { t.split_once(' ').map(|(_, r)| r).unwrap_or("") };
        rest.trim_start().to_string()
    }

    pub fn find_shortcuts(program: &str, app_name: &str) -> Vec<FoundShortcut> {
        let ours = core_apps::launch_arguments(app_name, "").to_lowercase();
        let mut out: Vec<FoundShortcut> = Vec::new();
        for (dir, place) in places() {
            let mut files = Vec::new();
            walk(&dir, "desktop", 2, &mut files);
            for f in files {
                let Ok(text) = std::fs::read_to_string(&f) else { continue };
                let e = parse(&text);
                let through_keylo = exec_args(&e.exec).to_lowercase().starts_with(&ours);
                if !(through_keylo || program_of(&e.exec).is_some_and(|p| core_apps::same_program(&p, program))) {
                    continue;
                }
                // A system entry the user already overrides is covered by the override.
                let file_name = f.file_name().map(|n| n.to_owned());
                if place.ends_with("(system)") && out.iter().any(|o| Path::new(&o.path).file_name().map(|n| n.to_owned()) == file_name && o.place == "App menu") {
                    continue;
                }
                out.push(FoundShortcut { path: f.to_string_lossy().into_owned(), place: place.to_string(), through_keylo });
            }
        }
        out
    }

    fn quote(s: &str) -> String {
        if s.chars().any(|c| c.is_whitespace() || c == '"') {
            format!("\"{}\"", s.replace('"', "\\\""))
        } else {
            s.to_string()
        }
    }

    pub fn rewrite_shortcut(path: &str, keylo: &Path, app_name: &str, _program: &str) -> Result<ShortcutRecord> {
        let text = std::fs::read_to_string(path)?;
        let e = parse(&text);
        let exec = format!("{} {}", quote(&keylo.to_string_lossy()), core_apps::launch_arguments(app_name, &exec_args(&e.exec)));
        let mut section = false;
        let new: Vec<String> = text
            .lines()
            .map(|line| {
                let l = line.trim();
                if l.starts_with('[') {
                    section = l == "[Desktop Entry]";
                }
                if section && l.starts_with("Exec=") {
                    format!("Exec={exec}")
                } else if section && l.starts_with("TryExec=") {
                    format!("TryExec={}", keylo.to_string_lossy())
                } else {
                    line.to_string()
                }
            })
            .collect();
        let new = new.join("\n") + "\n";
        // A system-wide entry can't be changed; a copy in your own folder overrides it.
        let writable = !path.starts_with("/usr/") && !path.starts_with("/opt/") && !path.starts_with("/var/");
        if writable {
            std::fs::write(path, new)?;
            Ok(ShortcutRecord { path: path.to_string(), original: text, created: false })
        } else {
            let dir = user_dir();
            std::fs::create_dir_all(&dir)?;
            let copy = dir.join(Path::new(path).file_name().unwrap_or_default());
            if copy.exists() {
                return Err(Error::msg(format!("{} already overrides {path}; change that one instead.", copy.display())));
            }
            std::fs::write(&copy, new)?;
            Ok(ShortcutRecord { path: copy.to_string_lossy().into_owned(), original: text, created: true })
        }
    }

    pub fn restore_shortcut(record: &ShortcutRecord) -> Result<()> {
        if record.created {
            match std::fs::remove_file(&record.path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => return Ok(()),
            }
        }
        std::fs::write(&record.path, &record.original)?;
        Ok(())
    }

    pub fn process_alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as i32, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) }
    }
}

// ------------------------------------------------------------------------------------------ macOS

#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    pub fn installed() -> Vec<InstalledApp> {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        let mut bundles: Vec<PathBuf> = Vec::new();
        for dir in [PathBuf::from("/Applications"), PathBuf::from("/Applications/Utilities"), PathBuf::from("/System/Applications"), home.join("Applications")] {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "app") {
                    bundles.push(p);
                }
            }
        }
        bundles
            .into_iter()
            .filter_map(|b| {
                let plist = b.join("Contents/Info.plist");
                let out = std::process::Command::new("/usr/bin/plutil").args(["-extract", "CFBundleExecutable", "raw", "-o", "-"]).arg(&plist).output().ok()?;
                let exe = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !out.status.success() || exe.is_empty() {
                    return None;
                }
                let program = b.join("Contents/MacOS").join(exe);
                program.is_file().then(|| InstalledApp {
                    name: b.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
                    program: program.to_string_lossy().into_owned(),
                    publisher: None,
                })
            })
            .collect()
    }

    pub fn find_shortcuts(_program: &str, _app_name: &str) -> Vec<FoundShortcut> {
        Vec::new()
    }

    pub fn rewrite_shortcut(_path: &str, _keylo: &Path, _app_name: &str, _program: &str) -> Result<ShortcutRecord> {
        Err(Error::msg("Shortcuts can't be changed on macOS. Start the app with 'keylo launch' instead."))
    }

    pub fn restore_shortcut(_record: &ShortcutRecord) -> Result<()> {
        Ok(())
    }

    pub fn process_alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as i32, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use super::*;
    pub fn installed() -> Vec<InstalledApp> {
        Vec::new()
    }
    pub fn find_shortcuts(_program: &str, _app_name: &str) -> Vec<FoundShortcut> {
        Vec::new()
    }
    pub fn rewrite_shortcut(_path: &str, _keylo: &Path, _app_name: &str, _program: &str) -> Result<ShortcutRecord> {
        Err(Error::msg("Shortcuts can't be changed here."))
    }
    pub fn restore_shortcut(_record: &ShortcutRecord) -> Result<()> {
        Ok(())
    }
    pub fn process_alive(_pid: u32) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_are_left_out() {
        assert!(looks_like_a_helper("Uninstall Doughjo", r"C:\x\unins000.exe"));
        assert!(!looks_like_a_helper("Doughjo", r"C:\x\doughjo.exe"));
        assert!(looks_like_a_helper("AURA", r"C:\ProgramData\Package Cache\{1}\AacSetup.exe"));
    }

    #[test]
    fn this_process_is_alive() {
        assert!(process_alive(std::process::id()));
    }

    /// A shortcut is rewritten to start the app through keylo, keeping its folder and arguments and
    /// borrowing the program's icon, then put back exactly as it was.
    #[cfg(windows)]
    #[test]
    fn a_shortcut_is_rewritten_and_put_back() {
        let dir = std::env::temp_dir().join(format!("keylo-lnk-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("doughjo.exe");
        std::fs::write(&program, b"MZ").unwrap();
        let keylo = dir.join("keylo.exe");
        std::fs::write(&keylo, b"MZ").unwrap();
        let lnk = dir.join("Doughjo.lnk");
        let (lnk_s, prog_s, dir_s) = (lnk.to_string_lossy().into_owned(), program.to_string_lossy().into_owned(), dir.to_string_lossy().into_owned());
        imp::make_shortcut(&lnk_s, &prog_s, "--fast", &dir_s);

        let rec = rewrite_shortcut(&lnk_s, &keylo, "Doughjo", &prog_s).unwrap();
        let (target, args, wd, icon) = imp::shortcut_fields(&lnk_s);
        assert!(core_apps::same_program(&target, &keylo.to_string_lossy()));
        assert_eq!(args, "launch \"Doughjo\" -- --fast");
        assert_eq!(wd, dir_s);
        assert!(core_apps::same_program(&icon, &prog_s));

        restore_shortcut(&rec).unwrap();
        let (target, args, wd, _) = imp::shortcut_fields(&lnk_s);
        assert!(core_apps::same_program(&target, &prog_s));
        assert_eq!(args, "--fast");
        assert_eq!(wd, dir_s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
