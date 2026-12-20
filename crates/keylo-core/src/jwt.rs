//! **JWTs** (JSON Web Tokens): reading what a token says about itself (who issued it, who it's for,
//! when it expires) so Keylo can show it and warn before it runs out. The signature is *not* checked:
//! nothing here trusts a token, it only reads the dates and names a person would read on jwt.io. Only
//! signed tokens (three parts, `header.payload.signature`) are read; encrypted ones (five parts) keep
//! their contents hidden, as they're meant to.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};

/// The built-in JWT type's id, and its fields filled in from the token when it's saved.
pub const TYPE_ID: &str = "jwt";
pub const ISSUER_FIELD: &str = "issuer";
pub const AUDIENCE_FIELD: &str = "audience";
pub const EXPIRES_FIELD: &str = "expires";

/// A token longer than this isn't read (a real one is a few kilobytes at most).
const MAX_LEN: usize = 64 * 1024;
/// How soon before it expires a token is flagged in the password check.
pub const EXPIRING_WITHIN_DAYS: i64 = 14;

/// What a token says about itself. Every part is optional: a token needn't carry any of them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Claims {
    /// `iss`: who issued it (often a sign-in address).
    pub issuer: Option<String>,
    /// `aud`: who it's for; several are joined with ", ".
    pub audience: Option<String>,
    /// `sub`: whom it's about (a user or service id).
    pub subject: Option<String>,
    /// `exp`: when it stops working.
    pub expires: Option<DateTime<Utc>>,
    /// `iat`: when it was issued.
    pub issued: Option<DateTime<Utc>>,
}

/// Reads a signed JWT's claims, or None when `value` isn't one. A leading "Bearer " is allowed.
pub fn claims(value: &str) -> Option<Claims> {
    let token = value.trim();
    let token = token.strip_prefix("Bearer ").or_else(|| token.strip_prefix("bearer ")).unwrap_or(token).trim();
    if token.len() > MAX_LEN || !token.starts_with("eyJ") {
        return None;
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[..2].iter().any(|p| p.is_empty()) {
        return None;
    }
    let json = |part: &str| -> Option<serde_json::Map<String, serde_json::Value>> {
        let bytes = URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok()?;
        match serde_json::from_slice(&bytes).ok()? {
            serde_json::Value::Object(map) => Some(map),
            _ => None,
        }
    };
    let header = json(parts[0])?;
    // Every JWT header names its algorithm; that's what tells a token from other dotted base64.
    header.get("alg")?.as_str()?;
    let payload = json(parts[1])?;
    let text = |key: &str| payload.get(key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(String::from);
    let date = |key: &str| {
        let secs = payload.get(key)?.as_f64()?;
        DateTime::from_timestamp(secs as i64, 0)
    };
    let audience = match payload.get("aud") {
        Some(serde_json::Value::Array(list)) => {
            let names: Vec<&str> = list.iter().filter_map(|v| v.as_str()).collect();
            (!names.is_empty()).then(|| names.join(", "))
        }
        _ => text("aud"),
    };
    Some(Claims { issuer: text("iss"), audience, subject: text("sub"), expires: date("exp"), issued: date("iat") })
}

/// How an expiry date is written in a JWT secret's Expires field: "2026-12-23 10:00 UTC".
pub fn format_expiry(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// Reads an Expires field back: the form [`format_expiry`] writes, an RFC 3339 time or a bare date.
pub fn parse_expiry(text: &str) -> Option<DateTime<Utc>> {
    let t = text.trim();
    if let Ok(d) = chrono::NaiveDateTime::parse_from_str(t.trim_end_matches(" UTC"), "%Y-%m-%d %H:%M") {
        return Some(d.and_utc());
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(t) {
        return Some(d.with_timezone(&Utc));
    }
    chrono::NaiveDate::parse_from_str(t, "%Y-%m-%d").ok()?.and_hms_opt(0, 0, 0).map(|d| d.and_utc())
}

/// The password check's note for a token that has expired or soon will, or None when it has
/// [`EXPIRING_WITHIN_DAYS`] or more to go.
pub fn expiry_note(expires: DateTime<Utc>, now: DateTime<Utc>) -> Option<String> {
    let left = expires - now;
    if left >= Duration::days(EXPIRING_WITHIN_DAYS) {
        return None;
    }
    Some(if left <= Duration::zero() {
        match (now - expires).num_days() {
            0 => "Expired today".into(),
            1 => "Expired yesterday".into(),
            d => format!("Expired {d} days ago"),
        }
    } else {
        match left.num_days() {
            0 => format!("Expires in {} hours", left.num_hours().max(1)),
            1 => "Expires tomorrow".into(),
            d => format!("Expires in {d} days"),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up token: unsigned (the signature part is a placeholder), never a real credential.
    fn token(payload: &str) -> String {
        format!("{}.{}.c2ln", URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#), URL_SAFE_NO_PAD.encode(payload))
    }

    #[test]
    fn a_token_tells_who_issued_it_and_when_it_ends() {
        let t = token(r#"{"iss":"https://login.example.com","aud":["api","web"],"sub":"svc-1","exp":1798000000,"iat":1797990000}"#);
        let c = claims(&format!("Bearer {t}")).unwrap();
        assert_eq!(c.issuer.as_deref(), Some("https://login.example.com"));
        assert_eq!(c.audience.as_deref(), Some("api, web"));
        assert_eq!(c.subject.as_deref(), Some("svc-1"));
        assert_eq!(c.expires, DateTime::from_timestamp(1_798_000_000, 0));
        assert_eq!(parse_expiry(&format_expiry(c.expires.unwrap())), c.expires.map(|d| d - Duration::seconds(d.timestamp() % 60)));
        assert_eq!(claims(&token(r#"{"aud":"api"}"#)).unwrap().audience.as_deref(), Some("api"));
    }

    #[test]
    fn other_text_is_not_a_token() {
        assert_eq!(claims("hunter2"), None);
        assert_eq!(claims("a.b.c"), None);
        // Dotted base64 without a JWT header, an encrypted token's five parts, a payload that isn't JSON.
        let no_alg = format!("{}.{}.x", URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT"}"#), URL_SAFE_NO_PAD.encode("{}"));
        assert_eq!(claims(&no_alg), None);
        assert_eq!(claims(&format!("{}.x.y.z", token("{}"))), None);
        let not_json = format!("{}.{}.x", URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#), URL_SAFE_NO_PAD.encode("hello"));
        assert_eq!(claims(&not_json), None);
    }

    #[test]
    fn expiry_notes_count_days_both_ways() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        assert_eq!(expiry_note(now + Duration::days(30), now), None);
        assert_eq!(expiry_note(now + Duration::days(5), now).as_deref(), Some("Expires in 5 days"));
        assert_eq!(expiry_note(now + Duration::hours(3), now).as_deref(), Some("Expires in 3 hours"));
        assert_eq!(expiry_note(now - Duration::days(3), now).as_deref(), Some("Expired 3 days ago"));
        assert_eq!(parse_expiry("2026-12-23").map(|d| d.timestamp() % 86400), Some(0));
    }
}
