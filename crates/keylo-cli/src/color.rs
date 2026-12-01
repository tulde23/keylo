//! Tiny ANSI color helper for the CLI's human-facing output.
//!
//! Color is on only when stdout is a terminal, `NO_COLOR` is unset and `TERM` isn't `dumb`
//! (<https://no-color.org>); `CLICOLOR_FORCE`/`FORCE_COLOR` force it on. On Windows we also turn on
//! virtual-terminal processing so the escapes render. The decision is made once and cached.

use std::io::IsTerminal;
use std::sync::OnceLock;

static ENABLED: OnceLock<bool> = OnceLock::new();

/// Whether colored output is active for this process (decided once).
pub fn enabled() -> bool {
    *ENABLED.get_or_init(detect)
}

fn detect() -> bool {
    // An explicit force wins over everything, including NO_COLOR, so color can be opted back in on a
    // machine that sets NO_COLOR globally.
    let forced = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0")
        || std::env::var_os("FORCE_COLOR").is_some_and(|v| v != "0");
    if !forced {
        if std::env::var_os("NO_COLOR").is_some() {
            return false;
        }
        if !std::io::stdout().is_terminal() {
            return false;
        }
        if std::env::var("TERM").is_ok_and(|t| t == "dumb") {
            return false;
        }
    }
    enable_windows_vt();
    true
}

#[cfg(windows)]
fn enable_windows_vt() {
    use windows::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
    };
    unsafe {
        if let Ok(h) = GetStdHandle(STD_OUTPUT_HANDLE) {
            let mut mode = CONSOLE_MODE::default();
            if GetConsoleMode(h, &mut mode).is_ok() {
                let _ = SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

#[cfg(not(windows))]
fn enable_windows_vt() {}

fn wrap(open: &str, s: &str) -> String {
    if enabled() {
        format!("\x1b[{open}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn bold(s: &str) -> String {
    wrap("1", s)
}
pub fn dim(s: &str) -> String {
    wrap("2", s)
}
pub fn red(s: &str) -> String {
    wrap("31", s)
}
pub fn green(s: &str) -> String {
    wrap("32", s)
}
pub fn yellow(s: &str) -> String {
    wrap("33", s)
}
pub fn cyan(s: &str) -> String {
    wrap("36", s)
}
/// Keylo's brand purple — a light tint that stays legible on a dark terminal (the deep #7C3AED
/// reads as near-grey on black). Truecolor; degrades gracefully on 256-color terminals.
pub fn brand(s: &str) -> String {
    wrap("38;2;167;139;250", s)
}
/// Brand purple, bold.
pub fn brand_bold(s: &str) -> String {
    wrap("1;38;2;167;139;250", s)
}
/// Underline (for headings).
pub fn underline(s: &str) -> String {
    wrap("4", s)
}
