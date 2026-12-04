//! keylo log: shows Keylo's diagnostic log (keylo_core::diag): errors, warnings and notable events
//! from the app, the keylo command and the MCP servers. Never contains secret values.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::Duration;

use keylo_core::diag::{self, Entry, Level};

use crate::args::{Args, CliResult};
use crate::color;
use crate::terminal::info;
use crate::usage;

const DEFAULT_LINES: usize = 50;

pub fn log_cmd(args: &Args) -> CliResult<i32> {
    let lines = match args.option("lines") {
        Some(n) => match n.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => usage!("--lines needs a positive number."),
        },
        None => DEFAULT_LINES,
    };
    let level = match args.option("level") {
        Some(l) => match Level::parse(&l) {
            Some(l) => l,
            None => usage!("--level is error, warn or info."),
        },
        None => Level::Info,
    };
    let follow = args.flag("follow");
    let json = args.flag("json");
    let show_path = args.flag("path");
    let clear = args.flag("clear");
    args.throw_on_unknown(Some(0))?;

    if show_path {
        println!("{}", diag::path().display());
        return Ok(0);
    }
    if clear {
        let removed = diag::clear();
        if removed.is_empty() {
            info("The diagnostic log was already empty.");
        } else {
            for f in &removed {
                info(&format!("Removed {}", f.display()));
            }
        }
        return Ok(0);
    }

    // Oldest first, like tail: the newest line ends up next to the prompt (and where --follow goes on).
    let mut entries = diag::read(lines, level);
    entries.reverse();
    if json && !follow {
        println!("{}", serde_json::to_string_pretty(&entries).unwrap());
        return Ok(0);
    }
    if entries.is_empty() && !json {
        info(&format!("No entries in {}.", diag::path().display()));
    }
    for e in &entries {
        print_entry(e, json);
    }
    if follow {
        follow_log(level, json);
    }
    Ok(0)
}

fn print_entry(e: &Entry, json: bool) {
    if json {
        println!("{}", serde_json::to_string(e).unwrap());
        return;
    }
    let level = format!("{:<5}", e.level.as_str());
    let level = match e.level {
        Level::Error => color::red(&level),
        Level::Warn => color::yellow(&level),
        Level::Info => color::cyan(&level),
    };
    println!(
        "{} {level} {} {}: {}",
        color::dim(&e.time),
        color::dim(&format!("{}[{}]", e.component, e.pid)),
        color::bold(&e.target),
        e.message
    );
}

/// Prints lines as they're appended, until interrupted. Polls the current file; when it's rotated
/// (a new file, or shorter than what we've read) starts again from its beginning.
fn follow_log(level: Level, json: bool) -> ! {
    let path = diag::path();
    let stamp = || std::fs::metadata(&path).ok().map(|m| (m.created().ok(), m.len()));
    let mut created = stamp().and_then(|(c, _)| c);
    let mut offset = stamp().map(|(_, l)| l).unwrap_or(0);
    let mut partial = String::new();
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let Some((now_created, len)) = stamp() else {
            offset = 0;
            partial.clear();
            continue;
        };
        if now_created != created || len < offset {
            created = now_created;
            offset = 0;
            partial.clear();
        }
        if len == offset {
            continue;
        }
        let Ok(mut f) = File::open(&path) else { continue };
        if f.seek(SeekFrom::Start(offset)).is_err() {
            continue;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            continue;
        }
        offset += buf.len() as u64;
        partial.push_str(&String::from_utf8_lossy(&buf));
        while let Some(i) = partial.find('\n') {
            let line: String = partial.drain(..=i).collect();
            if let Some(e) = diag::parse(line.trim_end()).filter(|e| e.level <= level) {
                print_entry(&e, json);
            }
        }
    }
}
