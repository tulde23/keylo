//! A small, bundled catalog of well-known services and the hosts they talk to, used to suggest
//! egress allowlist rules from a secret's or folder's name (and type). It is static and offline —
//! no network, in keeping with Keylo being local-first. Extend `services.json` to add more.

use serde::{Deserialize, Serialize};

const SERVICES_JSON: &str = include_str!("services.json");

/// One known service: its display name, the match hints that tie a secret/folder name to it, the
/// egress hosts it uses, and optional connection info (auth style, docs link).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub id: String,
    pub name: String,
    /// Keywords that, found in a secret/folder name or type, mark it as this service.
    #[serde(default, rename = "match")]
    pub keywords: Vec<String>,
    /// Egress rules (hosts, optionally with path/methods) this service is reached at.
    pub egress: Vec<String>,
    /// The CLI(s) this service is used through, for a `run_with_secrets` command allowlist (e.g.
    /// `aws`, `gh`). Empty when the service is API-only.
    #[serde(default, rename = "commands", skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// How `call_with_secrets` should present the value: "bearer", "basic", or "header".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// For `auth: "header"`, the header the raw value goes in (e.g. "x-api-key"). Used to infer the
    /// scheme when the caller omits it.
    #[serde(default, rename = "authHeader", skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs: Option<String>,
}

/// The whole catalog, A–Z by name.
pub fn all() -> Vec<Service> {
    let mut v: Vec<Service> = serde_json::from_str(SERVICES_JSON).unwrap_or_default();
    v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    v
}

/// A service by id (case-insensitive).
pub fn find(id: &str) -> Option<Service> {
    all().into_iter().find(|s| s.id.eq_ignore_ascii_case(id))
}

/// Services suggested for the given hints — a secret's name and path, its type, its folder name, etc.
/// Best match first. A hint matches a service when one of its keywords (or its id or name) equals a
/// word in the hint, or appears in it. Short, ambiguous matches score lower than whole-word hits.
pub fn suggest(hints: &[&str]) -> Vec<Service> {
    let hays: Vec<String> = hints.iter().map(|h| h.to_lowercase()).filter(|h| !h.is_empty()).collect();
    let mut scored: Vec<(i32, Service)> = Vec::new();
    for s in all() {
        let mut terms: Vec<String> = s.keywords.iter().map(|k| k.to_lowercase()).collect();
        terms.push(s.id.to_lowercase());
        terms.push(s.name.to_lowercase());
        let mut best = 0;
        for t in terms.iter().filter(|t| !t.is_empty()) {
            for h in &hays {
                if h == t {
                    best = best.max(3);
                } else if h.split(|c: char| !c.is_alphanumeric()).any(|w| w == t) {
                    best = best.max(2);
                } else if t.len() >= 4 && h.contains(t.as_str()) {
                    best = best.max(1);
                }
            }
        }
        if best > 0 {
            scored.push((best, s));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase())));
    scored.into_iter().map(|(_, s)| s).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_parses_and_is_nonempty() {
        let all = all();
        assert!(all.len() > 20);
        // Every entry has at least one egress host and a stable id.
        assert!(all.iter().all(|s| !s.egress.is_empty() && !s.id.is_empty()));
    }

    #[test]
    fn find_is_case_insensitive() {
        assert_eq!(find("GitHub").unwrap().id, "github");
        assert!(find("nope").is_none());
    }

    #[test]
    fn header_auth_carries_its_header_name() {
        // call_with_secrets infers the scheme from this when the caller omits it.
        let a = find("anthropic").unwrap();
        assert_eq!(a.auth.as_deref(), Some("header"));
        assert_eq!(a.auth_header.as_deref(), Some("x-api-key"));
        // A bearer service needs no header name.
        assert_eq!(find("github").unwrap().auth.as_deref(), Some("bearer"));
    }

    #[test]
    fn suggests_from_a_secret_name() {
        let hits = suggest(&["stripe-live"]);
        assert_eq!(hits.first().map(|s| s.id.as_str()), Some("stripe"));
        assert!(hits[0].egress.contains(&"api.stripe.com".to_string()));
    }

    #[test]
    fn suggests_from_a_folder_name_and_type() {
        assert_eq!(suggest(&["Billing/Stripe"]).first().map(|s| s.id.clone()), Some("stripe".into()));
        assert_eq!(suggest(&["prod-key", "openai"]).first().map(|s| s.id.clone()), Some("openai".into()));
        assert_eq!(suggest(&["gpt-4o"]).first().map(|s| s.id.clone()), Some("openai".into()));
    }

    #[test]
    fn a_whole_word_beats_a_substring() {
        // "aws" as a word (redteam-aws) should match AWS; an unrelated name shouldn't.
        assert_eq!(suggest(&["redteam-aws"]).first().map(|s| s.id.clone()), Some("aws".into()));
        assert!(suggest(&["my-login"]).is_empty());
    }
}
