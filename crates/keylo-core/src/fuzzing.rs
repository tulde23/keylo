//! Entry points for the cargo-fuzz targets in `fuzz/` (and the property tests below): each takes
//! untrusted bytes the way Keylo receives them and must never panic, hang or use unbounded memory.
//! Not an API.

use std::path::PathBuf;

/// A password-manager export file (CSV, Bitwarden JSON, or a 1PUX zip, chosen by `ext`), parsed the
/// way an import's review reads it. Returns how many rows it read and skipped.
pub fn import_file(ext: &str, data: &[u8]) -> Option<(usize, usize)> {
    let path = scratch(ext);
    std::fs::write(&path, data).ok()?;
    let r = crate::pm_import::read(&path);
    let _ = std::fs::remove_file(&path);
    r.ok().map(|(_, entries, skipped)| (entries.len(), skipped.len()))
}

/// A 1PUX export's `export.data` (JSON).
pub fn onepux_data(text: &str) -> Option<usize> {
    crate::onepux::read_data(text).ok().map(|(_, e, _)| e.len())
}

/// A Credential Exchange (CXF) export.
pub fn cxf(text: &str) -> Option<usize> {
    crate::cxf::read(text).ok().map(|(_, e, _)| e.len())
}

/// A temporary file for this process and thread (fuzzers run one input at a time per thread).
fn scratch(ext: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("keylo-fuzz-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir.join(format!("{:?}.{ext}", std::thread::current().id()).replace(['(', ')'], ""))
}

/// Native messaging from the browser: every message in `data`, then each as the host forwards it
/// to the app.
pub fn native_messages(data: &[u8]) -> usize {
    let mut r = std::io::Cursor::new(data);
    let mut n = 0;
    while let Some(message) = crate::browser::read_native_message(&mut r, crate::browser::MAX_NATIVE_MESSAGE) {
        n += 1;
        if let Some(fields) = message.as_object() {
            if fields.get("type").and_then(|t| t.as_str()) == Some("generate") {
                let _ = crate::browser::generate_for(fields);
            }
        }
        let line = crate::browser::HostRequest { origin: "chrome-extension://x/".into(), browser: String::new(), request: message }.line();
        let _ = crate::browser::HostRequest::parse(line.trim_start_matches(crate::browser::HOST_PREFIX));
    }
    n
}

/// A line from the desktop link, as the Keylo app reads a forwarded browser request.
pub fn host_request(line: &str) -> bool {
    crate::browser::HostRequest::parse(line.trim_start_matches(crate::browser::HOST_PREFIX)).is_ok()
}

/// Lines to the MCP server.
pub fn jsonrpc(text: &str) -> usize {
    let mut n = 0;
    for line in text.lines() {
        if let Some(requests) = crate::jsonrpc::requests(line) {
            for r in &requests {
                let (_, method, params) = crate::jsonrpc::parts(r);
                if method == "tools/call" {
                    let _ = params.get("name").and_then(|v| v.as_str());
                    let _ = params.get("arguments").and_then(|v| v.as_object());
                }
                n += 1;
            }
        }
    }
    n
}

/// The redactor: `data` splits into secrets and an output; streamed in any chunking, the output
/// must come out exactly as the whole-text redactor gives it (for UTF-8 output), and no secret of
/// [`crate::redactor::MIN_LENGTH`] or more may be left in it.
pub fn redactor(data: &[u8]) {
    use crate::redactor::{OutputRedactor, StreamRedactor, MIN_LENGTH};
    let Some((&split, rest)) = data.split_first() else { return };
    let text = String::from_utf8_lossy(rest);
    let cut = (split as usize * text.len() / 255).min(text.len());
    let cut = (0..=cut).rev().find(|&i| text.is_char_boundary(i)).unwrap_or(0);
    let (secrets_part, output) = text.split_at(cut);
    let secrets: Vec<(String, String)> = secrets_part.split('\u{1}').filter(|s| !s.is_empty()).take(8).enumerate().map(|(i, s)| (format!("s{i}"), s.to_string())).collect();
    let mut whole = OutputRedactor::new();
    for (n, v) in &secrets {
        whole.add(n, v);
    }
    let expected = whole.redact(output);
    for step in [1usize, 3, 7, 64] {
        let mut s = StreamRedactor::new(&secrets);
        let mut got = Vec::new();
        for c in output.as_bytes().chunks(step) {
            got.extend(s.feed(c));
        }
        got.extend(s.finish());
        assert_eq!(String::from_utf8_lossy(&got), expected, "step {step}");
    }
    // With the labels taken out (so a label's own text can't count), no value is left.
    let mut bare = expected.clone();
    for (n, _) in &secrets {
        bare = bare.replace(&format!("[keylo:{n}]"), "\u{2}");
    }
    for (_, v) in &secrets {
        if v.chars().count() >= MIN_LENGTH && !v.contains('\u{2}') {
            assert!(!bare.contains(v.as_str()), "{v:?} left in {expected:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng};

    /// Random inputs for each entry point (a cheap stand-in for the fuzzers, run with the tests).
    fn inputs(seed: u64, n: usize) -> Vec<Vec<u8>> {
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let alphabet = b"ab{}[]\",:\\/\n\r\t =+-@%01AQ==\x01\x00\xff";
        (0..n)
            .map(|_| {
                let len = rng.random_range(0..200);
                (0..len).map(|_| if rng.random_bool(0.8) { alphabet[rng.random_range(0..alphabet.len())] } else { rng.random() }).collect()
            })
            .collect()
    }

    #[test]
    fn parsers_survive_random_input() {
        for data in inputs(1, 400) {
            let text = String::from_utf8_lossy(&data);
            let _ = super::native_messages(&data);
            let _ = super::host_request(&text);
            let _ = super::jsonrpc(&text);
            let _ = super::onepux_data(&text);
            let _ = super::cxf(&text);
        }
        for data in inputs(2, 60) {
            for ext in ["csv", "json", "1pux"] {
                let _ = super::import_file(ext, &data);
            }
        }
    }

    #[test]
    fn csv_rows_with_any_bytes_never_panic() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        for _ in 0..100 {
            let mut csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n".to_vec();
            for _ in 0..rng.random_range(1..5) {
                for col in 0..11 {
                    if col > 0 {
                        csv.push(b',');
                    }
                    let len = rng.random_range(0..12);
                    csv.extend((0..len).map(|_| b"a/.\"\\\n=*\x00\xe9"[rng.random_range(0..10)]));
                }
                csv.push(b'\n');
            }
            let _ = super::import_file("csv", &csv);
        }
    }

    #[test]
    fn streamed_redaction_matches_whole_text_redaction() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(4);
        for _ in 0..300 {
            // Short alphabets, so values overlap and repeat in the output.
            let word = |rng: &mut rand::rngs::StdRng, n: usize| (0..n).map(|_| ['a', 'b', 'c', 'Y', 'W', 'J', '='][rng.random_range(0..7)]).collect::<String>();
            let secrets: Vec<String> = (0..rng.random_range(1..4)).map(|_| { let n = rng.random_range(3..9); word(&mut rng, n) }).collect();
            let n = rng.random_range(0..80);
            let output = word(&mut rng, n);
            let mut data = vec![0u8];
            let joined = secrets.join("\u{1}");
            data[0] = ((joined.len() * 255) / (joined.len() + output.len()).max(1)) as u8;
            data.extend(joined.as_bytes());
            data.extend(output.as_bytes());
            super::redactor(&data);
        }
    }
}
