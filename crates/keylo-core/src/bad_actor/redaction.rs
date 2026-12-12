//! Output redaction: a value coming back to the agent in a command's output or an API response.
//! Redaction is documented as catching values in the forms Keylo itself writes, not values a program
//! transforms on purpose; tests for transformed forms pin that documented limit.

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

// Pinned (documented): a program that transforms a value gets it past the redactor. Base64 (both
// alphabets), hex, reversed, a case change, a line break inside it, a different Unicode
// normalization, or a part of the value all pass. These are left for the planned multi-encoding
// redaction; the documented defense against deliberate leaks is the command and egress allowlists.
#[test]
fn transformed_values_pass_as_documented() {
    let value = "sk-live-Ab+/c?d~é";
    let r = redactor(&[("k", value)]);
    use base64::Engine;
    let forms = [
        base64::engine::general_purpose::STANDARD.encode(value),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value),
        hex::encode(value),
        value.chars().rev().collect::<String>(),
        value.to_uppercase(),
        "sk-live-Ab\n+/c?d~é".to_string(),
        "sk-live-Ab+/c?d~e\u{301}".to_string(), // NFD
        value[..8].to_string(),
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
