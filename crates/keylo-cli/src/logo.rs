//! The Keylo mark in the terminal: a real inline image where the terminal supports one
//! (iTerm2/WezTerm's OSC 1337, or the kitty graphics protocol), otherwise a truecolor
//! half-block rendering, and nothing at all when stdout isn't a terminal.

use std::io::{IsTerminal, Write};

use crate::color;

include!("logo_art.rs"); // const LOGO_ART: &[&str]

const LOGO_PNG: &[u8] = include_bytes!("../assets/keylo-128.png");
/// Cell footprint of the inline image — matches the half-block art's height.
const COLS: u32 = 22;
const ROWS: u32 = 11;

enum Inline {
    ITerm,
    Kitty,
}

fn inline_protocol() -> Option<Inline> {
    let env = |k: &str| std::env::var(k).ok();
    // kitty, Ghostty and WezTerm (kitty mode) all speak the kitty graphics protocol.
    if env("TERM").as_deref() == Some("xterm-kitty")
        || std::env::var_os("KITTY_WINDOW_ID").is_some()
        || env("TERM_PROGRAM").as_deref() == Some("ghostty")
    {
        return Some(Inline::Kitty);
    }
    // iTerm2 and WezTerm support the OSC 1337 inline-image escape.
    if matches!(env("TERM_PROGRAM").as_deref(), Some("iTerm.app") | Some("WezTerm"))
        || env("LC_TERMINAL").as_deref() == Some("iTerm2")
    {
        return Some(Inline::ITerm);
    }
    None
}

/// Writes the Keylo mark to `out`, indented by `pad` spaces. No-op when stdout isn't a terminal.
pub fn print_banner(pad: usize) {
    if !std::io::stdout().is_terminal() {
        return;
    }
    let indent = " ".repeat(pad);
    match inline_protocol() {
        Some(Inline::ITerm) => print_iterm(&indent),
        Some(Inline::Kitty) => print_kitty(&indent),
        None if color::enabled() => print_art(&indent),
        None => {}
    }
}

fn print_art(indent: &str) {
    for line in LOGO_ART {
        println!("{indent}{line}");
    }
}

fn print_iterm(indent: &str) {
    let b64 = base64(LOGO_PNG);
    print!("{indent}");
    // ESC ] 1337 ; File = args : base64 BEL
    print!(
        "\x1b]1337;File=inline=1;width={COLS};height={ROWS};preserveAspectRatio=1;size={}:{b64}\x07",
        LOGO_PNG.len()
    );
    println!();
    let _ = std::io::stdout().flush();
}

fn print_kitty(indent: &str) {
    let b64 = base64(LOGO_PNG);
    let bytes = b64.as_bytes();
    let mut out = std::io::stdout().lock();
    let _ = write!(out, "{indent}");
    // f=100 (PNG), a=T (transmit+display), c/r place it in a cell box. Payload is chunked at 4096.
    let chunks: Vec<&[u8]> = bytes.chunks(4096).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let more = if i + 1 < chunks.len() { 1 } else { 0 };
        if i == 0 {
            let _ = write!(out, "\x1b_Gf=100,a=T,c={COLS},r={ROWS},m={more};");
        } else {
            let _ = write!(out, "\x1b_Gm={more};");
        }
        let _ = out.write_all(chunk);
        let _ = write!(out, "\x1b\\");
    }
    let _ = writeln!(out);
    let _ = out.flush();
}

/// Standard base64 (RFC 4648), no line wrapping.
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        s.push(A[(n >> 18 & 63) as usize] as char);
        s.push(A[(n >> 12 & 63) as usize] as char);
        s.push(if c.len() > 1 { A[(n >> 6 & 63) as usize] as char } else { '=' });
        s.push(if c.len() > 2 { A[(n & 63) as usize] as char } else { '=' });
    }
    s
}
