//! Keylo's own processes on this computer, for the app's Agents page: the MCP servers agents run,
//! `keylo` commands and sandboxes, and other copies of the app. Each one says what it is, when it
//! started and which app started it, and can be stopped.
//!
//! Stopping is guarded. Only a program named keylo or keylow (keylo.exe, keylow.exe) that runs as
//! the current user is ever stopped, never this app itself, and only when its start time still
//! matches the one the user saw: a process id the OS has since given to another program fails that
//! check. On Windows and Linux the check and the stop go through one handle to the process (a
//! process handle, a pidfd), so the id can't be reused in between.
//!
//! The rules (what counts as Keylo, which role a command line is, the safety checks) are plain
//! functions over a [`ProcessTable`], so they're tested with a fake one. [`system`] is the real one.

use std::collections::HashMap;

use serde::Serialize;

/// What a Keylo process is doing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Role {
    /// `keylo mcp`: the MCP server an agent (Claude Code, Cursor…) runs to use your secrets.
    Mcp,
    /// `keylo shell` (or `keylo sandbox`): a command running in a Keylo sandbox.
    Sandbox,
    /// Another `keylo` command, by its first word ("run", "get"); empty for plain `keylo`. Only the
    /// command word is kept: the rest of a command line can hold names or values.
    Cli { command: String },
    /// Keylo's own background helper (it clears the clipboard after a copy).
    Helper,
    /// A window asking you to approve an agent's request (`keylow --approve`).
    Approval,
    /// Another copy of the desktop app.
    App,
}

impl Role {
    /// The order rows are listed in: agents' servers first.
    fn rank(&self) -> u8 {
        match self {
            Role::Mcp => 0,
            Role::Sandbox => 1,
            Role::Cli { .. } => 2,
            Role::Helper => 3,
            Role::Approval => 4,
            Role::App => 5,
        }
    }
}

/// One Keylo process, as the app lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyloProcess {
    pub pid: u32,
    pub role: Role,
    /// When it started, in milliseconds since 1970 (UTC). Also its identity: stopping it checks this.
    pub started_ms: i64,
    /// The app that started it, by a friendly name ("Claude Code", "cmd.exe"); None when that app
    /// has ended (or its id now belongs to something newer).
    pub parent: Option<String>,
    pub parent_pid: Option<u32>,
    /// That app's program file, when it could be read: the Agents page shows its icon.
    pub parent_path: Option<String>,
    /// Keylo was updated while it runs, so it still runs the version before.
    pub outdated: bool,
}

/// Which Keylo program an executable is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    /// `keylo`, the command line (and the MCP server).
    Cli,
    /// `keylow`, the desktop app.
    App,
}

/// The file name at the end of a path, either separator.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Which Keylo program `image` (a path or a file name) is, or None when it isn't one. Only keylo,
/// keylo.exe, keylow and keylow.exe count (in any case). A `keylo` inside a macOS app bundle
/// (Keylo.app/Contents/MacOS/Keylo) is the app. An update moves the running program aside, and the
/// system then gives its new name (`keylo.exe.20261217161921.old`): it's still Keylo, and it goes on
/// running for as long as the agent that started it does.
pub fn program_of(image: &str) -> Option<Program> {
    let image = image.trim().trim_end_matches(" (deleted)");
    let name = file_name(image).to_ascii_lowercase();
    match before_update(&name) {
        "keylow" | "keylow.exe" => Some(Program::App),
        "keylo" | "keylo.exe" => {
            let lower = image.replace('\\', "/").to_ascii_lowercase();
            Some(if lower.contains(".app/contents/macos/") { Program::App } else { Program::Cli })
        }
        _ => None,
    }
}

/// A program's name without what an update adds when it moves the program aside: `.<14 digits>.old`
/// (keylo_core::updates). Any other name stays as it is.
fn before_update(name: &str) -> &str {
    name.strip_suffix(".old")
        .and_then(|n| n.rsplit_once('.'))
        .filter(|(_, stamp)| stamp.len() == 14 && stamp.bytes().all(|b| b.is_ascii_digit()))
        .map_or(name, |(program, _)| program)
}

/// What a Keylo process is doing, from its arguments (without the program itself).
pub fn classify(program: Program, args: &[String]) -> Role {
    match program {
        Program::App => {
            if args.iter().any(|a| a == keylo_core::approval::ARGUMENT) {
                Role::Approval
            } else {
                Role::App
            }
        }
        Program::Cli => {
            let Some(first) = args.first() else { return Role::Cli { command: String::new() } };
            let word = first.to_lowercase();
            match word.as_str() {
                "mcp" => Role::Mcp,
                "shell" | "sandbox" | "__net-bridge" => Role::Sandbox,
                "__clip-clear" => Role::Helper,
                _ if is_command_word(&word) => Role::Cli { command: word },
                // Not a command Keylo has (a typo, or something that shouldn't be shown): say only
                // that it's a keylo command.
                _ => Role::Cli { command: String::new() },
            }
        }
    }
}

/// A word that looks like one of Keylo's commands ("run", "export-passwords", "--version").
fn is_command_word(word: &str) -> bool {
    let bare = word.trim_start_matches('-');
    !bare.is_empty()
        && word.len() <= 24
        && bare.starts_with(|c: char| c.is_ascii_lowercase())
        && bare.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Whether an update replaced the program at `image` while it runs: moved aside on Windows, deleted on
/// Linux.
fn replaced(image: &str) -> bool {
    let name = file_name(image.trim());
    name.ends_with(" (deleted)") || before_update(name).len() < name.len()
}

/// Any program's name without the mark an update leaves when it moves the running program aside:
/// Keylo's own (see [`before_update`]), or `.old` and then only numbers, as Claude Code does
/// (`claude.exe.old.1797519442057.71736`). For showing who started a process, never for trust.
fn without_old(name: &str) -> &str {
    let ours = before_update(name);
    if ours.len() < name.len() {
        return ours;
    }
    match name.rsplit_once(".old") {
        Some((program, rest)) if !program.is_empty() && rest.bytes().all(|b| b == b'.' || b.is_ascii_digit()) => program,
        _ => name,
    }
}

/// A friendly name for the app that started a process, from its executable's path or name: "Claude
/// Code" for claude.exe, "Windows Terminal" for WindowsTerminal.exe. Anything else keeps its file
/// name ("cmd.exe", "bash").
pub fn app_name(image: &str) -> String {
    let image = image.trim().trim_end_matches(" (deleted)");
    let name = without_old(file_name(image));
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    let path = image.replace('\\', "/").to_ascii_lowercase();
    let friendly = match stem {
        // Claude's desktop app and Claude Code share a name; the desktop app lives in its own folder.
        "claude" if path.contains("anthropicclaude") || path.contains("claude.app/") => "Claude",
        "claude" => "Claude Code",
        "cursor" => "Cursor",
        "code" => "VS Code",
        "code - insiders" => "VS Code Insiders",
        "windsurf" => "Windsurf",
        "zed" => "Zed",
        "goose" => "Goose",
        "opencode" => "opencode",
        "codex" => "Codex",
        "gemini" => "Gemini CLI",
        "node" => "Node.js",
        "windowsterminal" | "openconsole" => "Windows Terminal",
        "explorer" => "File Explorer",
        "pwsh" => "PowerShell",
        "powershell" => "Windows PowerShell",
        "keylow" => "Keylo",
        "terminal" => "Terminal",
        "iterm2" => "iTerm2",
        "ghostty" => "Ghostty",
        "wezterm-gui" => "WezTerm",
        _ => return name.to_string(),
    };
    friendly.to_string()
}

/// Splits a Windows command line into arguments the way Microsoft's C runtime does: whitespace
/// separates, double quotes group, backslashes escape only a quote. The program (the first one) is
/// read by the simpler rule Windows uses for it: quoted, or up to the first space.
pub fn split_command_line(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut chars = line.chars().peekable();
    // The program.
    while chars.peek().is_some_and(|c| c.is_whitespace()) {
        chars.next();
    }
    if chars.peek().is_none() {
        return args;
    }
    let mut program = String::new();
    if chars.peek() == Some(&'"') {
        chars.next();
        for c in chars.by_ref() {
            if c == '"' {
                break;
            }
            program.push(c);
        }
    } else {
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                break;
            }
            program.push(c);
            chars.next();
        }
    }
    args.push(program);

    // The arguments.
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut arg = String::new();
        let mut quoted = false;
        while let Some(&c) = chars.peek() {
            match c {
                '\\' => {
                    let mut slashes = 0;
                    while chars.peek() == Some(&'\\') {
                        slashes += 1;
                        chars.next();
                    }
                    if chars.peek() == Some(&'"') {
                        arg.extend(std::iter::repeat_n('\\', slashes / 2));
                        if slashes % 2 == 1 {
                            arg.push('"');
                            chars.next();
                        }
                    } else {
                        arg.extend(std::iter::repeat_n('\\', slashes));
                    }
                }
                '"' => {
                    chars.next();
                    if quoted && chars.peek() == Some(&'"') {
                        // "" inside quotes is a literal quote.
                        arg.push('"');
                        chars.next();
                    } else {
                        quoted = !quoted;
                    }
                }
                c if c.is_whitespace() && !quoted => break,
                c => {
                    arg.push(c);
                    chars.next();
                }
            }
        }
        args.push(arg);
    }
    args
}

// ---------------------------------------------------------------------------- the process table

/// A process in the OS's list: cheap to get for every process.
#[derive(Clone, Debug)]
pub struct Entry {
    pub pid: u32,
    pub parent_pid: u32,
    /// Its executable's file name (or the OS's short name for it).
    pub name: String,
}

/// What's read from one open process.
#[derive(Clone, Debug, Default)]
pub struct Details {
    /// Its executable's full path (or file name where the path can't be read).
    pub image: String,
    /// Its command line, the program first (empty when it can't be read).
    pub args: Vec<String>,
    /// When it started, in milliseconds since 1970 (UTC).
    pub started_ms: i64,
    /// Whether it runs as the current user.
    pub own_user: bool,
}

/// One process, held open so that reading it and stopping it reach the same process.
pub trait LiveProcess {
    /// What it is now; None when it has ended or can't be read.
    fn details(&self) -> Option<Details>;
    /// Ends it.
    fn terminate(&self) -> Result<(), String>;
}

/// The OS's processes (or a fake one in tests).
pub trait ProcessTable {
    fn entries(&self) -> Vec<Entry>;
    /// Opens a process by id; None when there's none or it can't be opened.
    fn open(&self, pid: u32) -> Option<Box<dyn LiveProcess + '_>>;
}

/// The Keylo processes in `table` that run as the current user, except `self_pid` (this app),
/// agents' MCP servers first, then oldest first.
pub fn list(table: &dyn ProcessTable, self_pid: u32) -> Vec<KeyloProcess> {
    let entries = table.entries();
    let by_pid: HashMap<u32, &Entry> = entries.iter().map(|e| (e.pid, e)).collect();
    let mut found = Vec::new();
    for e in &entries {
        // The cheap name check first: only Keylo's own programs are opened and read.
        if e.pid == self_pid || e.pid == 0 || program_of(&e.name).is_none() {
            continue;
        }
        let Some(live) = table.open(e.pid) else { continue };
        let Some(d) = live.details() else { continue };
        let Some(program) = program_of(&d.image) else { continue };
        if !d.own_user {
            continue;
        }
        let role = classify(program, d.args.get(1..).unwrap_or(&[]));
        let (parent, parent_pid, parent_path) = parent_of(table, &by_pid, e, d.started_ms);
        found.push(KeyloProcess { pid: e.pid, role, started_ms: d.started_ms, parent, parent_pid, parent_path, outdated: replaced(&d.image) });
    }
    found.sort_by(|a, b| a.role.rank().cmp(&b.role.rank()).then(a.started_ms.cmp(&b.started_ms)).then(a.pid.cmp(&b.pid)));
    found
}

/// The app that started `child`: its parent, unless that has ended or its id was reused (a "parent"
/// that started after the child is a different program), with its program's path when that's readable.
fn parent_of(table: &dyn ProcessTable, by_pid: &HashMap<u32, &Entry>, child: &Entry, child_started: i64) -> (Option<String>, Option<u32>, Option<String>) {
    let ppid = child.parent_pid;
    if ppid == 0 || ppid == child.pid {
        return (None, None, None);
    }
    let Some(entry) = by_pid.get(&ppid) else { return (None, None, None) };
    let details = table.open(ppid).and_then(|p| p.details());
    match details {
        Some(d) if d.started_ms > child_started => (None, None, None),
        Some(d) if !d.image.is_empty() => {
            // Only a full path (not a bare file name) is somewhere an icon can be read from.
            let image = d.image.trim().trim_end_matches(" (deleted)");
            let path = image.contains(['/', '\\']).then(|| image.to_string());
            (Some(app_name(&d.image)), Some(ppid), path)
        }
        // Another user's (or a protected) process can't be opened: name it from the list.
        _ => (Some(app_name(&entry.name)), Some(ppid), None),
    }
}

/// Why a process wasn't stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopError {
    /// That's this app.
    ThisApp,
    /// It has already ended (or its id now belongs to a newer process).
    Gone,
    /// It isn't a Keylo program.
    NotKeylo,
    /// It runs as another user.
    NotYours,
    /// The OS refused.
    Failed(String),
}

impl std::fmt::Display for StopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StopError::ThisApp => write!(f, "That's this window. Quit Keylo to close it."),
            StopError::Gone => write!(f, "It has already stopped."),
            StopError::NotKeylo => write!(f, "That process isn't Keylo, so it was left alone."),
            StopError::NotYours => write!(f, "That process belongs to another user, so it was left alone."),
            StopError::Failed(e) => write!(f, "Couldn't stop it: {e}"),
        }
    }
}

/// Stops process `pid` if it's still the Keylo process that started at `started_ms` and runs as the
/// current user. Checked on the open process right before it's stopped.
pub fn stop(table: &dyn ProcessTable, self_pid: u32, pid: u32, started_ms: i64) -> Result<(), StopError> {
    if pid == self_pid {
        return Err(StopError::ThisApp);
    }
    if pid == 0 {
        return Err(StopError::Gone);
    }
    let live = table.open(pid).ok_or(StopError::Gone)?;
    let d = live.details().ok_or(StopError::Gone)?;
    if d.started_ms != started_ms {
        return Err(StopError::Gone);
    }
    if program_of(&d.image).is_none() {
        return Err(StopError::NotKeylo);
    }
    if !d.own_user {
        return Err(StopError::NotYours);
    }
    live.terminate().map_err(StopError::Failed)
}

/// Stops every listed Keylo process whose role `which` picks. Returns how many stopped, and the
/// ones that didn't with why.
pub fn stop_where(table: &dyn ProcessTable, self_pid: u32, which: impl Fn(&Role) -> bool) -> (usize, Vec<(KeyloProcess, StopError)>) {
    let mut stopped = 0;
    let mut failed = Vec::new();
    for p in list(table, self_pid).into_iter().filter(|p| which(&p.role)) {
        match stop(table, self_pid, p.pid, p.started_ms) {
            Ok(()) => stopped += 1,
            Err(StopError::Gone) => {} // ended on its own meanwhile: that's what was wanted
            Err(e) => failed.push((p, e)),
        }
    }
    (stopped, failed)
}

/// This computer's process table.
/// One process in a caller's chain, for the audit log: its id and name, its executable's path, and
/// for an interpreter (node, python…) the script it runs. The command line is read only for an
/// interpreter, and only the script is kept, never the arguments after it. A process that ended, or
/// that this one may not inspect, keeps its name without a path.
pub fn ancestor(pid: u32, name: String) -> keylo_core::platform::AncestorProcess {
    let path = os::image(pid);
    let interpreter = keylo_core::caller::is_interpreter(&name) || path.as_deref().is_some_and(keylo_core::caller::is_interpreter);
    let script = if interpreter { keylo_core::caller::script_of(&os::args(pid)) } else { None };
    keylo_core::platform::AncestorProcess { process_id: pid, executable_name: name, path, script }
}

pub fn system() -> &'static dyn ProcessTable {
    &os::Table
}

// ---------------------------------------------------------------------------- Windows

#[cfg(windows)]
mod os {
    use super::{split_command_line, Details, Entry, LiveProcess, ProcessTable};
    use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, UNICODE_STRING};
    use windows::Win32::Security::{EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    pub struct Table;

    impl ProcessTable for Table {
        fn entries(&self) -> Vec<Entry> {
            let mut out = Vec::new();
            unsafe {
                let Ok(h) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
                let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
                if Process32FirstW(h, &mut entry).is_ok() {
                    loop {
                        let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                        out.push(Entry {
                            pid: entry.th32ProcessID,
                            parent_pid: entry.th32ParentProcessID,
                            name: String::from_utf16_lossy(&entry.szExeFile[..len]),
                        });
                        if Process32NextW(h, &mut entry).is_err() {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(h);
            }
            out
        }

        fn open(&self, pid: u32) -> Option<Box<dyn LiveProcess + '_>> {
            // With the right to end it when that's allowed; reading alone otherwise (listing works,
            // stopping then fails with the OS's reason).
            let h = unsafe {
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, false, pid)
                    .or_else(|_| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid))
                    .ok()?
            };
            Some(Box::new(Handle(h)))
        }
    }

    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    impl LiveProcess for Handle {
        fn details(&self) -> Option<Details> {
            let image = image_path(self.0)?;
            let started_ms = started_ms(self.0)?;
            Some(Details { image, args: command_line(self.0).map(|l| split_command_line(&l)).unwrap_or_default(), started_ms, own_user: same_user(self.0) })
        }

        fn terminate(&self) -> Result<(), String> {
            unsafe { TerminateProcess(self.0, 1) }.map_err(|e| e.message())
        }
    }

    /// Process `pid`'s executable path.
    pub fn image(pid: u32) -> Option<String> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()? };
        let image = image_path(h);
        let _ = unsafe { CloseHandle(h) };
        image
    }

    /// Process `pid`'s command line, the program first (empty when it can't be read).
    pub fn args(pid: u32) -> Vec<String> {
        let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else { return vec![] };
        let line = command_line(h);
        let _ = unsafe { CloseHandle(h) };
        line.map(|l| split_command_line(&l)).unwrap_or_default()
    }

    fn image_path(h: HANDLE) -> Option<String> {
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, windows::core::PWSTR(buf.as_mut_ptr()), &mut len) }.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }

    fn started_ms(h: HANDLE) -> Option<i64> {
        let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) }.ok()?;
        let ticks = ((c.dwHighDateTime as i64) << 32) | c.dwLowDateTime as i64; // 100 ns since 1601
        Some(ticks / 10_000 - 11_644_473_600_000)
    }

    /// The process's command line (Windows 8.1 and later).
    fn command_line(h: HANDLE) -> Option<String> {
        unsafe {
            let mut needed = 0u32;
            let _ = NtQueryInformationProcess(h, ProcessCommandLineInformation, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 || needed > 1 << 20 {
                return None;
            }
            // u64s, so the UNICODE_STRING at the front is aligned.
            let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
            let status = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed);
            if status.0 < 0 {
                return None;
            }
            let s = &*(buf.as_ptr() as *const UNICODE_STRING);
            if s.Buffer.is_null() || s.Length == 0 {
                return Some(String::new());
            }
            let text = std::slice::from_raw_parts(s.Buffer.0, s.Length as usize / 2);
            Some(String::from_utf16_lossy(text))
        }
    }

    /// The user a process's token belongs to, as the raw TOKEN_USER buffer.
    fn token_user(process: HANDLE) -> Option<Vec<u64>> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(process, TOKEN_QUERY, &mut token).ok()?;
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
            let ok = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), (buf.len() * 8) as u32, &mut needed).is_ok();
            let _ = CloseHandle(token);
            ok.then_some(buf)
        }
    }

    /// Whether `process` runs as the same user as this one. False when it can't tell.
    fn same_user(process: HANDLE) -> bool {
        let (Some(mine), Some(theirs)) = (token_user(unsafe { GetCurrentProcess() }), token_user(process)) else { return false };
        unsafe {
            let a = &*(mine.as_ptr() as *const TOKEN_USER);
            let b = &*(theirs.as_ptr() as *const TOKEN_USER);
            EqualSid(a.User.Sid, b.User.Sid).is_ok()
        }
    }
}

// ---------------------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod os {
    use super::{Details, Entry, LiveProcess, ProcessTable};
    use std::os::fd::{FromRawFd, OwnedFd, AsRawFd};
    use std::os::unix::fs::MetadataExt;

    pub struct Table;

    /// /proc/PID/stat: (parent pid, short name, start in clock ticks after boot).
    fn stat(pid: u32) -> Option<(u32, String, u64)> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let open = text.find('(')?;
        let close = text.rfind(')')?;
        let name = text[open + 1..close].to_string();
        let fields: Vec<&str> = text.get(close + 2..)?.split(' ').collect();
        Some((fields.get(1)?.parse().ok()?, name, fields.get(19)?.parse().ok()?))
    }

    /// When the computer started, in milliseconds since 1970.
    fn boot_ms() -> Option<i64> {
        let text = std::fs::read_to_string("/proc/stat").ok()?;
        let secs: i64 = text.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
        Some(secs * 1000)
    }

    impl ProcessTable for Table {
        fn entries(&self) -> Vec<Entry> {
            let Ok(dir) = std::fs::read_dir("/proc") else { return vec![] };
            dir.filter_map(|d| d.ok()?.file_name().to_str()?.parse::<u32>().ok())
                .filter_map(|pid| {
                    let (parent_pid, comm, _) = stat(pid)?;
                    // The short name is cut at 15 characters; the program's file name isn't.
                    let name = std::fs::read_link(format!("/proc/{pid}/exe"))
                        .ok()
                        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                        .unwrap_or(comm);
                    Some(Entry { pid, parent_pid, name })
                })
                .collect()
        }

        fn open(&self, pid: u32) -> Option<Box<dyn LiveProcess + '_>> {
            // A pidfd keeps naming this process even if it ends and its id is reused (Linux 5.3+).
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
            let fd = if fd >= 0 {
                Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
            } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                return None;
            } else {
                None
            };
            Some(Box::new(Proc { pid, fd }))
        }
    }

    struct Proc {
        pid: u32,
        fd: Option<OwnedFd>,
    }

    /// Process `pid`'s executable path.
    pub fn image(pid: u32) -> Option<String> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
    }

    /// Process `pid`'s command line, the program first (empty when it can't be read).
    pub fn args(pid: u32) -> Vec<String> {
        std::fs::read(format!("/proc/{pid}/cmdline"))
            .map(|b| b.split(|&c| c == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect())
            .unwrap_or_default()
    }

    impl LiveProcess for Proc {
        fn details(&self) -> Option<Details> {
            let (_, comm, ticks) = stat(self.pid)?;
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as i64;
            let started_ms = boot_ms()? + (ticks as i64) * 1000 / hz;
            let image = std::fs::read_link(format!("/proc/{}/exe", self.pid)).map(|p| p.to_string_lossy().into_owned()).unwrap_or(comm);
            let args = std::fs::read(format!("/proc/{}/cmdline", self.pid))
                .map(|b| b.split(|&c| c == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect())
                .unwrap_or_default();
            let own_user = std::fs::metadata(format!("/proc/{}", self.pid)).is_ok_and(|m| m.uid() == unsafe { libc::getuid() });
            Some(Details { image, args, started_ms, own_user })
        }

        fn terminate(&self) -> Result<(), String> {
            let r = match &self.fd {
                Some(fd) => unsafe {
                    libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), libc::SIGTERM, std::ptr::null::<libc::siginfo_t>(), 0) as i32
                },
                None => unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGTERM) },
            };
            if r == 0 { Ok(()) } else { Err(std::io::Error::last_os_error().to_string()) }
        }
    }
}

// ---------------------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
mod os {
    use super::{Details, Entry, LiveProcess, ProcessTable};

    pub struct Table;

    fn bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let n = unsafe { libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
        (n == size).then_some(info)
    }

    fn c_name(raw: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = raw.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn path_of(pid: u32) -> Option<String> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
        (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    }

    /// Process `pid`'s executable path.
    pub fn image(pid: u32) -> Option<String> {
        path_of(pid)
    }

    /// Process `pid`'s command line, the program first (empty when it can't be read).
    pub fn args(pid: u32) -> Vec<String> {
        args_of(pid)
    }

    /// The process's arguments, from sysctl KERN_PROCARGS2: argc, the executable path, padding, then
    /// argc strings.
    fn args_of(pid: u32) -> Vec<String> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
        let mut size: libc::size_t = 0;
        if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) } != 0 || size < 4 {
            return vec![];
        }
        let mut buf = vec![0u8; size];
        if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) } != 0 {
            return vec![];
        }
        buf.truncate(size);
        let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]).max(0) as usize;
        let rest = &buf[4..];
        let Some(end) = rest.iter().position(|&c| c == 0) else { return vec![] };
        let mut at = end;
        while at < rest.len() && rest[at] == 0 {
            at += 1;
        }
        rest[at..].split(|&c| c == 0).take(argc).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
    }

    impl ProcessTable for Table {
        fn entries(&self) -> Vec<Entry> {
            let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
            if n <= 0 {
                return vec![];
            }
            let mut pids = vec![0 as libc::pid_t; n as usize + 64];
            let size = (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
            let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
            pids.truncate(n.max(0) as usize);
            pids.into_iter()
                .filter(|&p| p > 0)
                .filter_map(|p| {
                    let info = bsd_info(p as u32)?;
                    let name = path_of(p as u32)
                        .map(|path| super::file_name(&path).to_string())
                        .unwrap_or_else(|| c_name(if info.pbi_name[0] != 0 { &info.pbi_name } else { &info.pbi_comm }));
                    Some(Entry { pid: p as u32, parent_pid: info.pbi_ppid, name })
                })
                .collect()
        }

        fn open(&self, pid: u32) -> Option<Box<dyn LiveProcess + '_>> {
            bsd_info(pid)?;
            Some(Box::new(Proc { pid }))
        }
    }

    struct Proc {
        pid: u32,
    }

    impl LiveProcess for Proc {
        fn details(&self) -> Option<Details> {
            let info = bsd_info(self.pid)?;
            let started_ms = (info.pbi_start_tvsec as i64) * 1000 + (info.pbi_start_tvusec as i64) / 1000;
            let image = path_of(self.pid).unwrap_or_else(|| c_name(&info.pbi_comm));
            let own_user = info.pbi_uid == unsafe { libc::getuid() };
            Some(Details { image, args: args_of(self.pid), started_ms, own_user })
        }

        fn terminate(&self) -> Result<(), String> {
            // macOS has no pidfd: details() was read just before, so the window for the id to be
            // reused is the time between two system calls.
            if unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGTERM) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().to_string())
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod os {
    use super::{Entry, LiveProcess, ProcessTable};

    pub struct Table;

    pub fn image(_pid: u32) -> Option<String> {
        None
    }

    pub fn args(_pid: u32) -> Vec<String> {
        vec![]
    }

    impl ProcessTable for Table {
        fn entries(&self) -> Vec<Entry> {
            vec![]
        }
        fn open(&self, _pid: u32) -> Option<Box<dyn LiveProcess + '_>> {
            None
        }
    }
}

// ---------------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn a(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn an_ancestor_is_described_with_its_path_and_a_gone_one_keeps_its_name() {
        let me = super::ancestor(std::process::id(), "me".into());
        let exe = std::env::current_exe().unwrap().to_string_lossy().to_lowercase();
        assert_eq!(me.path.map(|p| p.to_lowercase()), Some(exe));
        // Not an interpreter: its command line isn't read.
        assert!(me.script.is_none());
        let gone = super::ancestor(u32::MAX - 3, "gone".into());
        assert_eq!((gone.executable_name.as_str(), gone.path, gone.script), ("gone", None, None));
    }

    #[test]
    fn a_program_an_update_moved_aside_is_still_keylo() {
        let aside = |program: &str, stamp: &str| program_of(&format!("{program}.{stamp}.old"));
        let time = "20261217161921";
        assert_eq!(aside(r"C:\Users\me\AppData\Local\Keylo\keylo.exe", time), Some(Program::Cli));
        assert_eq!(aside(r"C:\Users\me\AppData\Local\Keylo\keylow.exe", time), Some(Program::App));
        assert_eq!(aside("/usr/local/bin/keylo", time), Some(Program::Cli));
        assert_eq!(aside("notkeylo.exe", time), None);
        for stamp in ["2026", "2026121716192x", ""] {
            assert_eq!(aside("keylo.exe", stamp), None, "{stamp}");
        }
        assert_eq!(program_of(&format!("keylo.exe.{time}")), None, "not moved aside");
        assert_eq!(program_of(".old"), None);
    }

    #[test]
    fn programs_are_only_keylo_and_keylow() {
        assert_eq!(program_of(r"C:\Program Files\Keylo\keylo.exe"), Some(Program::Cli));
        assert_eq!(program_of(r"C:\Program Files\Keylo\KEYLO.EXE"), Some(Program::Cli));
        assert_eq!(program_of("/usr/bin/keylo"), Some(Program::Cli));
        assert_eq!(program_of("keylow.exe"), Some(Program::App));
        assert_eq!(program_of("/usr/bin/keylow"), Some(Program::App));
        assert_eq!(program_of("/Applications/Keylo.app/Contents/MacOS/Keylo"), Some(Program::App));
        assert_eq!(program_of("/usr/bin/keylo (deleted)"), Some(Program::Cli));
        for other in ["keylo-cli.exe", "keylo.exe.old", "notkeylo.exe", "keylo.sh", "cmd.exe", r"C:\keylo\node.exe", "", "keylox"] {
            assert_eq!(program_of(other), None, "{other}");
        }
    }

    #[test]
    fn roles_come_from_the_command_line() {
        assert_eq!(classify(Program::Cli, &a(&["mcp"])), Role::Mcp);
        assert_eq!(classify(Program::Cli, &a(&["MCP", "--stdio"])), Role::Mcp);
        assert_eq!(classify(Program::Cli, &a(&["shell", "--secret", "x", "--", "claude"])), Role::Sandbox);
        assert_eq!(classify(Program::Cli, &a(&["sandbox", "--profile", "p"])), Role::Sandbox);
        assert_eq!(classify(Program::Cli, &a(&["__net-bridge", "--port", "1"])), Role::Sandbox);
        assert_eq!(classify(Program::Cli, &a(&["__clip-clear", "5"])), Role::Helper);
        assert_eq!(classify(Program::Cli, &a(&["run", "--secret", "gh", "--", "gh"])), Role::Cli { command: "run".into() });
        assert_eq!(classify(Program::Cli, &a(&["export-passwords"])), Role::Cli { command: "export-passwords".into() });
        assert_eq!(classify(Program::Cli, &[]), Role::Cli { command: String::new() });
        assert_eq!(classify(Program::App, &[]), Role::App);
        assert_eq!(classify(Program::App, &a(&["--import", "a.csv"])), Role::App);
        assert_eq!(classify(Program::App, &a(&["--approve", "eyJ..."])), Role::Approval);
    }

    #[test]
    fn only_the_command_word_is_kept() {
        // A first argument that isn't a command word (a value, a path) is never shown.
        for odd in ["sk-live-abc_123", "C:\\x", "hunter2!", "a b", "ÄÖ", "averyveryverylongcommandword"] {
            assert_eq!(classify(Program::Cli, &a(&[odd])), Role::Cli { command: String::new() }, "{odd}");
        }
        assert_eq!(classify(Program::Cli, &a(&["--version"])), Role::Cli { command: "--version".into() });
    }

    #[test]
    fn friendly_app_names() {
        assert_eq!(app_name(r"C:\Users\me\.local\bin\claude.exe"), "Claude Code");
        assert_eq!(app_name(r"C:\Users\me\AppData\Local\AnthropicClaude\app-1.0\claude.exe"), "Claude");
        assert_eq!(app_name("/Applications/Claude.app/Contents/MacOS/Claude"), "Claude");
        assert_eq!(app_name("/usr/local/bin/claude"), "Claude Code");
        assert_eq!(app_name("Cursor.exe"), "Cursor");
        assert_eq!(app_name("WindowsTerminal.exe"), "Windows Terminal");
        assert_eq!(app_name("Code.exe"), "VS Code");
        assert_eq!(app_name("cmd.exe"), "cmd.exe");
        // Updated while it runs: still the same app.
        assert_eq!(app_name(r"C:\Users\me\.local\bin\claude.exe.old.1797519442057.71736"), "Claude Code");
        assert_eq!(app_name("claude.exe.old"), "Claude Code");
        assert_eq!(app_name("tool.exe.20261217161921.old"), "tool.exe");
        assert_eq!(app_name("tool.older"), "tool.older");
        assert_eq!(app_name(".old"), ".old");
        assert!(replaced(&format!("C:\\Keylo\\keylo.exe.{}.old", "20261217161921")) && replaced("/usr/bin/keylo (deleted)"));
        assert!(!replaced(r"C:\Keylo\keylo.exe") && !replaced("/usr/bin/keylo"));
        assert_eq!(app_name("/bin/bash"), "bash");
    }

    #[test]
    fn windows_command_lines_split_like_the_c_runtime() {
        assert_eq!(split_command_line(r#""C:\Program Files\Keylo\keylo.exe" mcp"#), a(&[r"C:\Program Files\Keylo\keylo.exe", "mcp"]));
        assert_eq!(split_command_line(r"keylo.exe   run  --secret gh"), a(&["keylo.exe", "run", "--secret", "gh"]));
        assert_eq!(split_command_line(r#"x "a b" c"#), a(&["x", "a b", "c"]));
        assert_eq!(split_command_line(r#"x a\\\"b"#), a(&["x", r#"a\"b"#]));
        assert_eq!(split_command_line(r#"x "a\\" b"#), a(&["x", r"a\", "b"]));
        assert_eq!(split_command_line(r"x a\\b"), a(&["x", r"a\\b"]));
        assert_eq!(split_command_line(r#"x "a""b""#), a(&["x", r#"a"b"#]));
        assert_eq!(split_command_line(r#"x """#), a(&["x", ""]));
        assert_eq!(split_command_line(r"C:\dir\keylo.exe"), a(&[r"C:\dir\keylo.exe"]));
        assert!(split_command_line("   ").is_empty());
    }

    // A fake process table: nothing here touches a real process.
    #[derive(Clone)]
    struct Fake {
        pid: u32,
        ppid: u32,
        image: &'static str,
        args: Vec<String>,
        started: i64,
        own: bool,
    }

    struct FakeTable {
        procs: RefCell<Vec<Fake>>,
        killed: RefCell<Vec<u32>>,
        /// Replaces a process between listing and stopping (an id the OS reused).
        reuse_on_open: RefCell<Option<Fake>>,
    }

    impl FakeTable {
        fn new(procs: Vec<Fake>) -> Self {
            FakeTable { procs: RefCell::new(procs), killed: RefCell::new(vec![]), reuse_on_open: RefCell::new(None) }
        }
    }

    struct FakeLive<'a> {
        table: &'a FakeTable,
        p: Fake,
    }

    impl LiveProcess for FakeLive<'_> {
        fn details(&self) -> Option<Details> {
            Some(Details { image: self.p.image.to_string(), args: self.p.args.clone(), started_ms: self.p.started, own_user: self.p.own })
        }
        fn terminate(&self) -> Result<(), String> {
            self.table.killed.borrow_mut().push(self.p.pid);
            Ok(())
        }
    }

    impl ProcessTable for FakeTable {
        fn entries(&self) -> Vec<Entry> {
            self.procs.borrow().iter().map(|p| Entry { pid: p.pid, parent_pid: p.ppid, name: file_name(p.image).to_string() }).collect()
        }
        fn open(&self, pid: u32) -> Option<Box<dyn LiveProcess + '_>> {
            if let Some(n) = self.reuse_on_open.borrow_mut().take() {
                if n.pid == pid {
                    self.procs.borrow_mut().retain(|p| p.pid != pid);
                    self.procs.borrow_mut().push(n);
                }
            }
            let p = self.procs.borrow().iter().find(|p| p.pid == pid)?.clone();
            Some(Box::new(FakeLive { table: self, p }))
        }
    }

    fn p(pid: u32, ppid: u32, image: &'static str, args: &[&str], started: i64) -> Fake {
        let mut all = vec![image.to_string()];
        all.extend(a(args));
        Fake { pid, ppid, image, args: all, started, own: true }
    }

    const ME: u32 = 100;

    fn table() -> FakeTable {
        FakeTable::new(vec![
            p(ME, 1, r"C:\Keylo\keylow.exe", &[], 1000),
            p(10, 1, r"C:\Users\me\.local\bin\claude.exe", &[], 500),
            p(11, 10, r"C:\Keylo\keylo.exe", &["mcp"], 2000),
            p(20, 1, r"C:\Windows\System32\cmd.exe", &[], 600),
            p(21, 20, r"C:\Keylo\keylo.exe", &["run", "--secret", "gh", "--", "gh"], 3000),
            p(22, 1, r"C:\Keylo\keylo.exe", &["shell", "--all", "--", "claude"], 2500),
            p(23, 99, r"C:\Keylo\keylow.exe", &[], 1500), // its parent has ended
            p(30, 1, r"C:\Windows\System32\notepad.exe", &[], 700),
            Fake { own: false, ..p(40, 1, r"C:\Keylo\keylo.exe", &["mcp"], 800) }, // another user's
            p(50, 60, r"C:\Keylo\keylo.exe", &["mcp"], 4000),
            p(60, 1, r"C:\Tools\Cursor.exe", &[], 9000), // started after its "child": a reused id
        ])
    }

    #[test]
    fn lists_only_the_users_keylo_processes_but_not_this_app() {
        let list = list(&table(), ME);
        let pids: Vec<u32> = list.iter().map(|p| p.pid).collect();
        // MCP servers first (oldest first), then the sandbox, the command, the other app.
        assert_eq!(pids, vec![11, 50, 22, 21, 23]);
        assert_eq!(list[0].role, Role::Mcp);
        assert_eq!(list[0].parent.as_deref(), Some("Claude Code"));
        assert_eq!(list[0].parent_pid, Some(10));
        assert_eq!(list[0].parent_path.as_deref(), Some(r"C:\Users\me\.local\bin\claude.exe"));
        assert_eq!(list[1].parent_path, None);
        assert_eq!(list[1].parent, None, "a parent that started after its child is someone else");
        assert_eq!(list[2].role, Role::Sandbox);
        assert_eq!(list[3].role, Role::Cli { command: "run".into() });
        assert_eq!(list[3].parent.as_deref(), Some("cmd.exe"));
        assert_eq!(list[4].role, Role::App);
        assert_eq!(list[4].parent, None);
    }

    #[test]
    fn stops_a_listed_process() {
        let t = table();
        assert_eq!(stop(&t, ME, 11, 2000), Ok(()));
        assert_eq!(*t.killed.borrow(), vec![11]);
    }

    #[test]
    fn never_stops_this_app() {
        let t = table();
        assert_eq!(stop(&t, ME, ME, 1000), Err(StopError::ThisApp));
        assert!(t.killed.borrow().is_empty());
    }

    #[test]
    fn never_stops_another_program() {
        let t = table();
        assert_eq!(stop(&t, ME, 30, 700), Err(StopError::NotKeylo));
        assert_eq!(stop(&t, ME, 10, 500), Err(StopError::NotKeylo));
        assert!(t.killed.borrow().is_empty());
    }

    #[test]
    fn never_stops_another_users_process() {
        let t = table();
        assert_eq!(stop(&t, ME, 40, 800), Err(StopError::NotYours));
        assert!(t.killed.borrow().is_empty());
    }

    #[test]
    fn a_reused_id_is_left_alone() {
        // The listed keylo ended and Windows gave its id to notepad: the start time no longer matches.
        let t = table();
        *t.reuse_on_open.borrow_mut() = Some(p(11, 1, r"C:\Windows\notepad.exe", &[], 5000));
        assert_eq!(stop(&t, ME, 11, 2000), Err(StopError::Gone));
        // Even another keylo on that id isn't the one the user chose.
        let t = table();
        *t.reuse_on_open.borrow_mut() = Some(p(11, 1, r"C:\Keylo\keylo.exe", &["mcp"], 5000));
        assert_eq!(stop(&t, ME, 11, 2000), Err(StopError::Gone));
        assert!(t.killed.borrow().is_empty());
    }

    #[test]
    fn an_ended_process_is_gone() {
        let t = table();
        assert_eq!(stop(&t, ME, 12345, 1), Err(StopError::Gone));
        assert_eq!(stop(&t, ME, 0, 1), Err(StopError::Gone));
    }

    #[test]
    fn stop_where_stops_only_the_chosen_role() {
        let t = table();
        let (stopped, failed) = stop_where(&t, ME, |r| *r == Role::Mcp);
        assert_eq!(stopped, 2);
        assert!(failed.is_empty());
        let mut killed = t.killed.borrow().clone();
        killed.sort();
        assert_eq!(killed, vec![11, 50]); // not 40 (another user's), not the sandbox or the command
    }

    /// Reads (never signals) the real process table: this test's own process is in it, as this user.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn reads_this_process_from_the_real_table() {
        let me = std::process::id();
        let entries = system().entries();
        let entry = entries.iter().find(|e| e.pid == me).expect("this process is listed");
        assert!(entry.parent_pid != 0 || cfg!(target_os = "macos"));
        let live = system().open(me).expect("this process opens");
        let d = live.details().expect("its details read");
        assert!(d.own_user);
        let exe = std::env::current_exe().unwrap();
        assert_eq!(file_name(&d.image).to_lowercase(), exe.file_name().unwrap().to_string_lossy().to_lowercase());
        assert!(!d.args.is_empty());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        assert!(d.started_ms > now - 3_600_000 && d.started_ms <= now + 1000, "started {} vs now {now}", d.started_ms);
        // Read twice, the start time is the same: it's what stopping checks.
        assert_eq!(system().open(me).unwrap().details().unwrap().started_ms, d.started_ms);
    }

    #[test]
    fn roles_serialize_for_the_app() {
        assert_eq!(serde_json::to_value(Role::Mcp).unwrap(), serde_json::json!({ "kind": "mcp" }));
        assert_eq!(serde_json::to_value(Role::Cli { command: "run".into() }).unwrap(), serde_json::json!({ "kind": "cli", "command": "run" }));
        let p = KeyloProcess { pid: 1, role: Role::App, started_ms: 5, parent: None, parent_pid: None, parent_path: None, outdated: false };
        let v = serde_json::to_value(p).unwrap();
        assert_eq!(v["startedMs"], 5);
        assert_eq!(v["parentPid"], serde_json::Value::Null);
        assert_eq!(v["parentPath"], serde_json::Value::Null);
    }
}
