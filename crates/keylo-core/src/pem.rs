//! Repairs a PEM block (a private key, certificate, .p8…) that lost its line breaks on the way in.
//! A single-line text box turns a pasted key's newlines into spaces (or drops them), and OpenSSL
//! then refuses it ("PEM routines: NO_START_LINE"). Re-wrapping is safe only when it's unambiguous:
//! nothing but `-----BEGIN X-----`, base64, `-----END X-----` blocks. Anything else (an encrypted
//! key's `Proc-Type:` headers, text around the blocks) is left alone and reported as broken.

use base64::Engine;

/// What [`repair_flattened`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PemRepair {
    /// Not PEM, or PEM that still has its line breaks: nothing to do.
    Unchanged,
    /// One or more PEM blocks on one line, re-wrapped: header, base64 in lines, footer.
    Repaired(String),
    /// PEM on one line that can't be re-wrapped unambiguously. Tools will likely reject it.
    Unrepairable,
}

/// The value of a secret field after [`repair_flattened`]: the repaired text, or the value as given.
pub fn repaired_or_same(text: &str) -> std::borrow::Cow<'_, str> {
    match repair_flattened(text) {
        PemRepair::Repaired(fixed) => std::borrow::Cow::Owned(fixed),
        _ => std::borrow::Cow::Borrowed(text),
    }
}

/// Re-wraps PEM text that has no line breaks. See the module docs.
pub fn repair_flattened(text: &str) -> PemRepair {
    let trimmed = text.trim();
    if !trimmed.contains("-----BEGIN") || trimmed.contains(['\n', '\r']) {
        return PemRepair::Unchanged;
    }
    let mut out = String::new();
    let mut rest = trimmed;
    while !rest.is_empty() {
        let Some((block, after)) = one_block(rest) else { return PemRepair::Unrepairable };
        out.push_str(&block);
        rest = after.trim_start();
    }
    PemRepair::Repaired(out)
}

/// The first block of `text` (which must start with it), re-wrapped, and what follows it.
fn one_block(text: &str) -> Option<(String, &str)> {
    let after_begin = text.strip_prefix("-----BEGIN ")?;
    let label_end = after_begin.find("-----")?;
    let label = &after_begin[..label_end];
    if label.trim().is_empty() || label != label.trim() || label.contains('-') {
        return None;
    }
    let body_and_rest = &after_begin[label_end + 5..];
    let footer = format!("-----END {label}-----");
    let footer_at = body_and_rest.find(&footer)?;
    let body: String = body_and_rest[..footer_at].chars().filter(|c| !c.is_whitespace()).collect();
    // Only plain base64 (no "Proc-Type:"-style headers), and it has to decode.
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(&body).ok()?;
    // OpenSSH writes its private keys 70 columns wide; everything else (RFC 7468) is 64.
    let width = if label == "OPENSSH PRIVATE KEY" { 70 } else { 64 };
    let mut block = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(width) {
        block.push_str(std::str::from_utf8(line).ok()?);
        block.push('\n');
    }
    block.push_str(&footer);
    block.push('\n');
    Some((block, &body_and_rest[footer_at + footer.len()..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A well-formed PEM block of `bytes` random-looking bytes, wrapped at `width`.
    fn pem(label: &str, bytes: usize, width: usize) -> String {
        let data: Vec<u8> = (0..bytes).map(|i| (i * 37 % 251) as u8).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        let lines: Vec<&str> = b64.as_bytes().chunks(width).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    #[test]
    fn rewraps_newlines_turned_into_spaces() {
        let good = pem("PRIVATE KEY", 138, 64); // an App Store Connect .p8 is about this size
        let flat = good.trim_end().replace('\n', " ");
        assert_eq!(repair_flattened(&flat), PemRepair::Repaired(good));
    }

    #[test]
    fn rewraps_newlines_that_were_dropped() {
        let good = pem("CERTIFICATE", 400, 64);
        let flat = good.replace('\n', "");
        assert_eq!(repair_flattened(&flat), PemRepair::Repaired(good));
    }

    #[test]
    fn rewraps_a_chain_of_blocks() {
        let good = format!("{}{}", pem("CERTIFICATE", 300, 64), pem("CERTIFICATE", 200, 64));
        let flat = format!("  {}  ", good.trim_end().replace('\n', " "));
        assert_eq!(repair_flattened(&flat), PemRepair::Repaired(good));
    }

    #[test]
    fn keeps_openssh_keys_70_wide() {
        let good = pem("OPENSSH PRIVATE KEY", 400, 70);
        assert_eq!(repair_flattened(&good.replace('\n', " ")), PemRepair::Repaired(good));
    }

    #[test]
    fn leaves_good_pem_and_other_text_alone() {
        assert_eq!(repair_flattened(&pem("PRIVATE KEY", 138, 64)), PemRepair::Unchanged);
        assert_eq!(repair_flattened("hunter2"), PemRepair::Unchanged);
        assert_eq!(repair_flattened(""), PemRepair::Unchanged);
        assert_eq!(repaired_or_same("sk-abc"), "sk-abc");
    }

    #[test]
    fn refuses_what_it_cant_rewrap_unambiguously() {
        // Legacy encrypted keys carry headers that need their own lines.
        let encrypted = "-----BEGIN RSA PRIVATE KEY----- Proc-Type: 4,ENCRYPTED DEK-Info: AES-128-CBC,00FF AAAA -----END RSA PRIVATE KEY-----";
        assert_eq!(repair_flattened(encrypted), PemRepair::Unrepairable);
        // No footer, or a mismatched one.
        assert_eq!(repair_flattened("-----BEGIN PRIVATE KEY----- MIGTAgEA"), PemRepair::Unrepairable);
        assert_eq!(repair_flattened("-----BEGIN PRIVATE KEY----- AAAA -----END CERTIFICATE-----"), PemRepair::Unrepairable);
        // Text around the block, or a body that isn't base64.
        assert_eq!(repair_flattened("key: -----BEGIN PRIVATE KEY----- AAAA -----END PRIVATE KEY-----"), PemRepair::Unrepairable);
        assert_eq!(repair_flattened("-----BEGIN PRIVATE KEY----- AAA -----END PRIVATE KEY-----"), PemRepair::Unrepairable);
    }
}
