//! Output redaction: a value coming back to the agent in a command's output or an API response.
//! Redaction is documented as catching each value as it is, trimmed, and in common encodings (base64,
//! hex, percent-encoding, JSON escapes), not values a program transforms some other way on purpose;
//! tests for those pin the documented limit.

use crate::redactor::{OutputRedactor, MIN_LENGTH};

fn redactor(secrets: &[(&str, &str)]) -> OutputRedactor {
    let mut r = OutputRedactor::new();
    for (name, value) in secrets {
        r.add(name, value);
    }
    r
}

// Attack: echo the value many times, in the middle of other text, at the very start and end.
// Defense: every occurrence is replaced.
#[test]
fn every_occurrence_is_replaced() {
    let r = redactor(&[("tok", "s3cr3t-T0k3n")]);
    let out = r.redact("s3cr3t-T0k3n|x=s3cr3t-T0k3n&y=s3cr3t-T0k3ns3cr3t-T0k3n\ns3cr3t-T0k3n");
    assert!(!out.contains("s3cr3t"), "{out}");
    assert_eq!(out.matches("[keylo:tok]").count(), 5);
}

// Attack: two secrets whose values overlap in the output (the end of one is the start of the
// other), so replacing one first leaves part of the other behind. Defense: overlapping matches are
// merged and replaced as one span: no fragment of either survives.
#[test]
fn overlapping_values_leave_no_fragment() {
    let r = redactor(&[("a", "AAAA1111"), ("b", "1111BBBB")]);
    let out = r.redact("x AAAA1111BBBB y");
    assert!(!out.contains("1111") && !out.contains("BBBB") && !out.contains("AAAA"), "{out}");
    // Many secrets chained end to start.
    let r = redactor(&[("a", "abcdEFGH"), ("b", "EFGHijkl"), ("c", "ijklMNOP")]);
    let out = r.redact("abcdEFGHijklMNOP");
    for frag in ["abcd", "EFGH", "ijkl", "MNOP"] {
        assert!(!out.contains(frag), "{out}");
    }
    // A value that overlaps itself.
    let r = redactor(&[("a", "abab")]);
    assert!(!r.redact("ababab").contains("ab"), "{}", r.redact("ababab"));
}

// Attack: a secret whose value contains another secret's value. Defense: the longer value goes
// whole, labeled as itself.
#[test]
fn a_value_inside_another_goes_whole() {
    let r = redactor(&[("short", "pass1234"), ("long", "user:pass1234@db")]);
    assert_eq!(r.redact("url=user:pass1234@db"), "url=[keylo:long]");
}

// Attack: a value saved with a trailing newline (from a file), echoed without it. Defense: the
// trimmed form is redacted too.
#[test]
fn a_trimmed_value_is_redacted() {
    let r = redactor(&[("pem", "line-one-of-a-key\n")]);
    assert_eq!(r.redact("key: line-one-of-a-key."), "key: [keylo:pem].");
}

// Pinned (documented): values shorter than MIN_LENGTH characters aren't redacted, since they'd
// match ordinary text.
#[test]
fn values_under_the_minimum_length_are_not_redacted() {
    assert_eq!(MIN_LENGTH, 4);
    let r = redactor(&[("pin", "123")]);
    assert_eq!(r.redact("pin 123"), "pin 123");
    let r = redactor(&[("pin", "1234")]);
    assert_eq!(r.redact("pin 1234"), "pin [keylo:pin]");
}

// Attack: print the value encoded the ways programs commonly do: base64 (both alphabets, with and
// without padding), hex (either case), percent-encoded (strict, form, encodeURIComponent, path) and
// JSON-escaped (minimal, ASCII-only, with '/' escaped). Defense: each form is redacted whole.
#[test]
fn encoded_forms_are_redacted() {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let value = "sk-live-Ab+/c?d~\u{e9} \"q\"";
    let r = redactor(&[("k", value)]);
    let json = serde_json::to_string(value).unwrap();
    let json = &json[1..json.len() - 1];
    let ascii_json = json.replace('\u{e9}', "\\u00e9");
    let pct = |lower: bool, plus: bool| {
        value.bytes().map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            b' ' if plus => "+".into(),
            _ if lower => format!("%{b:02x}"),
            _ => format!("%{b:02X}"),
        }).collect::<String>()
    };
    let forms = [
        STANDARD.encode(value),
        STANDARD_NO_PAD.encode(value),
        URL_SAFE.encode(value),
        URL_SAFE_NO_PAD.encode(value),
        hex::encode(value),
        hex::encode_upper(value),
        pct(false, false),
        pct(true, false),
        pct(false, true),
        json.to_string(),
        ascii_json.clone(),
        ascii_json.replace('/', "\\/"),
    ];
    for f in forms {
        let out = r.redact(&format!("x={f}&y=1"));
        assert_eq!(out, "x=[keylo:k]&y=1", "{f:?}");
    }
}

// Attack: the value inside a longer text that's base64-encoded as a whole (a JSON blob, a basic-auth
// header, a config file), so its encoding depends on where it falls in a 3-byte group. Defense: at
// every offset, every character that depends only on the value is redacted.
#[test]
fn a_value_inside_a_longer_base64_text_is_redacted_at_every_offset() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    let value = "s3cr3t-T0k3n-value";
    let r = redactor(&[("k", value)]);
    for prefix in ["", "a", "ab", "abc", "user:", "{\"token\":\""] {
        for suffix in ["", "x", "\"}", "&more=1"] {
            let whole = format!("{prefix}{value}{suffix}");
            for engine in [&STANDARD, &URL_SAFE_NO_PAD] {
                let enc = engine.encode(&whole);
                let out = r.redact(&format!("auth {enc} end"));
                assert!(out.contains("[keylo:k]"), "{prefix:?}{suffix:?}: {out}");
                // The characters that depend only on the value are gone.
                let (p, n) = (prefix.len(), value.len());
                let inner = &enc[(8 * p).div_ceil(6)..8 * (p + n) / 6];
                for w in inner.as_bytes().windows(6) {
                    assert!(!out.contains(std::str::from_utf8(w).unwrap()), "{prefix:?}{suffix:?}: {out}");
                }
            }
        }
    }
}

// Attack: a long value (a key file) printed by `base64`, which wraps lines at 76 characters, or in
// PEM's 64. Defense: the wrapped form is redacted whole, no line of it left.
#[test]
fn wrapped_base64_of_a_long_value_is_redacted_whole() {
    use base64::Engine;
    let value: String = (0..300).map(|i| char::from(b'a' + (i * 7 % 26) as u8)).collect();
    let r = redactor(&[("key", &value)]);
    let enc = base64::engine::general_purpose::STANDARD.encode(&value);
    for (width, nl) in [(76, "\n"), (64, "\n"), (76, "\r\n")] {
        let wrapped = enc.as_bytes().chunks(width).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(nl);
        let out = r.redact(&format!("$ base64 key.pem\n{wrapped}\n$ "));
        assert_eq!(out, "$ base64 key.pem\n[keylo:key]\n$ ", "width {width}");
    }
}

// Pinned (documented): base64 and hex forms need a value of at least MIN_ENCODED_VALUE bytes, since
// the encodings of shorter ones are short enough to turn up in ordinary output.
#[test]
fn short_values_are_not_matched_encoded() {
    use crate::redactor::MIN_ENCODED_VALUE;
    use base64::Engine;
    assert_eq!(MIN_ENCODED_VALUE, 6);
    let r = redactor(&[("pin", "12345")]);
    let b = base64::engine::general_purpose::STANDARD.encode("12345");
    assert_eq!(r.redact(&b), b);
    assert_eq!(r.redact("12345"), "[keylo:pin]");
    let r = redactor(&[("pin", "123456")]);
    assert_eq!(r.redact(&base64::engine::general_purpose::STANDARD.encode("123456")), "[keylo:pin]");
}

// Pinned (documented): a program that transforms a value some other way gets it past the redactor:
// reversed, a case change, a line break inside it, a different Unicode normalization, a part of the
// value, base64 twice, or ROT13. The documented defense against deliberate leaks is the command and
// egress allowlists.
#[test]
fn other_transformations_pass_as_documented() {
    use base64::Engine;
    let value = "sk-live-Ab+/c?d~\u{e9}";
    let r = redactor(&[("k", value)]);
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let rot13: String = value.chars().map(|c| match c {
        'a'..='z' => (((c as u8 - b'a' + 13) % 26) + b'a') as char,
        'A'..='Z' => (((c as u8 - b'A' + 13) % 26) + b'A') as char,
        c => c,
    }).collect();
    let forms = [
        value.chars().rev().collect::<String>(),
        value.to_uppercase(),
        "sk-live-Ab\n+/c?d~\u{e9}".to_string(),
        "sk-live-Ab+/c?d~e\u{301}".to_string(), // NFD
        value[..8].to_string(),
        b64(&b64(value)),
        rot13,
    ];
    for f in forms {
        assert_eq!(r.redact(&f), f, "documented as not redacted: {f:?}");
    }
}

// Attack: text that looks like a label, to confuse a reader. Defense: labels are plain text; a value
// next to one is still replaced.
#[test]
fn label_look_alikes_do_not_shield_a_value() {
    let r = redactor(&[("k", "real-value-1")]);
    assert_eq!(r.redact("[keylo:k]real-value-1[keylo:k"), "[keylo:k][keylo:k][keylo:k");
}
