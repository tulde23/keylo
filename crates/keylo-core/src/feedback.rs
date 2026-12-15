//! Where people send feedback: a GitHub issue for a problem, a GitHub discussion for an idea or a
//! question, or an email. Each link comes filled in with the Keylo version and platform, never with
//! anything from the vault. The phone app and the browser extension build the same links
//! (mobile/src/feedback.ts, browser/extension/feedback.js): keep them in step.

/// The public repository the issues and discussions live in.
pub const REPO: &str = "https://github.com/tulde23/keylo";
/// The address for feedback by email.
pub const SUPPORT_EMAIL: &str = "support@keylo.dev";
/// keylo.dev's page with every way to get help.
pub const SUPPORT_PAGE: &str = "https://keylo.dev/support/";

/// What a report says about where it came from.
#[derive(Debug, Clone, Copy)]
pub struct Source<'a> {
    /// Which Keylo: "Desktop app", "Command line".
    pub app: &'a str,
    /// Keylo's version.
    pub version: &'a str,
    /// The operating system, like "Windows (x86_64)".
    pub platform: &'a str,
}

/// This system, as a report names it: "Windows (x86_64)", "macOS (aarch64)", "Linux (x86_64)".
pub fn system() -> String {
    let os = match std::env::consts::OS {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        "android" => "Android",
        "ios" => "iOS",
        other => other,
    };
    format!("{os} ({})", std::env::consts::ARCH)
}

/// A new GitHub issue from the bug form, with the version and platform filled in.
pub fn bug_url(s: Source) -> String {
    format!(
        "{REPO}/issues/new?template=bug.yml&version={}&platform={}",
        encode(&format!("{} ({})", s.version, s.app)),
        encode(s.platform)
    )
}

/// A new discussion in Ideas.
pub fn idea_url() -> String {
    format!("{REPO}/discussions/new?category=ideas")
}

/// A new discussion in Q&A.
pub fn question_url() -> String {
    format!("{REPO}/discussions/new?category=q-a")
}

/// An email to support, with the version and platform at the bottom.
pub fn email_url(s: Source) -> String {
    let body = format!("\n\n\n---\nKeylo {} ({})\n{}\n", s.version, s.app, s.platform);
    format!("mailto:{SUPPORT_EMAIL}?subject={}&body={}", encode("Keylo feedback"), encode(&body))
}

/// Percent-encodes everything but RFC 3986's unreserved characters, for a query value.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Source = Source { app: "Desktop app", version: "2.5.0", platform: "Windows (x86_64)" };

    #[test]
    fn bug_link_fills_in_version_and_platform() {
        assert_eq!(
            bug_url(S),
            "https://github.com/tulde23/keylo/issues/new?template=bug.yml&version=2.5.0%20%28Desktop%20app%29&platform=Windows%20%28x86_64%29"
        );
    }

    #[test]
    fn email_link_carries_only_version_and_platform() {
        let u = email_url(S);
        assert!(u.starts_with("mailto:support@keylo.dev?subject=Keylo%20feedback&body="));
        assert!(u.contains("Keylo%202.5.0%20%28Desktop%20app%29%0AWindows%20%28x86_64%29"));
        assert!(!u.contains(' ') && !u.contains('\n'));
    }

    #[test]
    fn discussion_links_name_their_category() {
        assert!(idea_url().ends_with("/discussions/new?category=ideas"));
        assert!(question_url().ends_with("/discussions/new?category=q-a"));
    }

    #[test]
    fn query_values_cannot_break_out() {
        assert_eq!(encode("a&b=c#d?e/f"), "a%26b%3Dc%23d%3Fe%2Ff");
        assert_eq!(encode("é"), "%C3%A9");
    }
}
