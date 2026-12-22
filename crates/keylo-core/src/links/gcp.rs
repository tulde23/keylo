//! Google Cloud Secret Manager through the Google Cloud CLI (`gcloud secrets ...`), signed in with
//! `gcloud auth login`. Keylo keeps no Google credentials.
//!
//! Linking: a secret points at a secret by name, with the project it was found in; its latest
//! version is read each time it's used. A JSON object becomes one field per key, anything else a
//! single "value" field (bytes that aren't text as base64).
//!
//! Pushing: copies Keylo secrets to "{prefix}{name}" ("keylo-" by default), labelled
//! keylo-managed=true so later pushes add a new version; secrets Keylo didn't create are never
//! touched. Values go to `--data-file=-`, that is stdin.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine;
use serde_json::Value;
use zeroize::Zeroizing;

use super::process::{Output, Runner};
use super::*;

pub const DEFAULT_PREFIX: &str = "keylo-";
const MANAGED_LABEL: &str = "keylo-managed";

pub struct Gcp {
    runner: Arc<dyn Runner>,
}

/// How to install the Google Cloud CLI on this OS.
pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        "winget install Google.CloudSDK"
    } else if cfg!(target_os = "macos") {
        "brew install --cask gcloud-cli"
    } else {
        "see https://cloud.google.com/sdk/docs/install"
    }
}

fn not_installed() -> String {
    format!("The Google Cloud CLI (gcloud) isn't installed. To install it: {}", install_hint())
}

const SIGNED_OUT: &str = "The Google Cloud CLI isn't signed in. Run: gcloud auth login";
const NO_PROJECT: &str = "Choose a project: keylo provider set gcp project PROJECT_ID (or Settings → Vault providers).";

/// A gcloud failure as a message, with the fix for the usual causes.
fn explain(out: &Output) -> Error {
    if out.code.is_none() {
        return Error::msg(not_installed());
    }
    let text = out.stderr.trim();
    let lower = text.to_lowercase();
    if lower.contains("gcloud auth login") || lower.contains("no active account") || lower.contains("reauthentication") || lower.contains("refreshing your current auth tokens") {
        return Error::msg(SIGNED_OUT);
    }
    if lower.contains("property [project] is not currently set") {
        return Error::msg(NO_PROJECT);
    }
    let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("WARNING")).unwrap_or("the gcloud command failed");
    // "ERROR: (gcloud.secrets.list) PERMISSION_DENIED: ..." → the part after the command.
    let line = line.strip_prefix("ERROR: ").unwrap_or(line);
    let line = match line.strip_prefix('(').and_then(|r| r.split_once(") ")) {
        Some((_, rest)) => rest,
        None => line,
    };
    if let Some(rest) = line.strip_prefix("PERMISSION_DENIED: ") {
        return Error::msg(format!("Google Cloud denied access: {rest}"));
    }
    Error::msg(format!("Google Cloud: {line}"))
}

/// "{prefix}{name}", with characters Secret Manager doesn't allow (anything but letters, digits,
/// '-' and '_') replaced by '-'.
pub fn gcp_name(secret_name: &str, settings: &Settings) -> String {
    let prefix = setting(settings, "prefix").unwrap_or(DEFAULT_PREFIX);
    safe_name(&format!("{prefix}{secret_name}"), "-_").chars().take(255).collect()
}

/// The short name and project of "projects/P/secrets/NAME".
fn split_name(full: &str) -> (String, Option<String>) {
    let parts: Vec<&str> = full.split('/').collect();
    match parts.as_slice() {
        ["projects", project, "secrets", name, ..] => (name.to_string(), Some(project.to_string())),
        _ => (full.to_string(), None),
    }
}

/// Payload bytes from gcloud's JSON, which may use either base64 alphabet.
fn decode(data: &str) -> Result<Zeroizing<Vec<u8>>> {
    let standard: String = data.chars().filter(|c| !c.is_whitespace()).map(|c| match c { '-' => '+', '_' => '/', c => c }).collect();
    let standard = Zeroizing::new(standard);
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(standard.trim_end_matches('='))
        .map(Zeroizing::new)
        .map_err(|e| Error::msg(format!("Google Cloud returned a value Keylo couldn't read: {e}")))
}

impl Gcp {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        Gcp { runner }
    }

    /// Runs `gcloud secrets ARGS [--project P] --format=json --quiet`.
    fn call(&self, args: &[&str], project: Option<&str>, stdin: Option<&str>) -> Result<Value> {
        let mut all: Vec<String> = std::iter::once("secrets").chain(args.iter().copied()).map(str::to_string).collect();
        if let Some(p) = project {
            all.extend(["--project".into(), p.into()]);
        }
        all.extend(["--format=json".into(), "--quiet".into()]);
        let out = self.runner.run("gcloud", &all, stdin)?;
        if !out.ok() {
            return Err(explain(&out));
        }
        if out.stdout.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&out.stdout).map_err(|e| Error::msg(format!("Google Cloud returned something unexpected: {e}")))
    }

    /// The secret's metadata (labels, never its value), or None when there's none of that name.
    fn describe_secret(&self, name: &str, project: &str) -> Result<Option<Value>> {
        match self.call(&["describe", name], Some(project), None) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.to_string().contains("NOT_FOUND") => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn value(&self, target: &LinkTarget, settings: &Settings) -> Result<Vec<(LinkedField, Zeroizing<String>)>> {
        // A link reads from the project it was made with, whatever the settings say now.
        let project = target.vault_id.as_deref().filter(|p| !p.is_empty()).or_else(|| setting(settings, "project"));
        let v = self.call(&["versions", "access", "latest", "--secret", &target.item_id], project, None)?;
        let bytes = decode(v["payload"]["data"].as_str().unwrap_or(""))?;
        Ok(match std::str::from_utf8(&bytes) {
            Ok(text) => text_fields(text),
            Err(_) => vec![(
                LinkedField::new("value", "Value (base64)", true),
                Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(bytes.as_slice())),
            )],
        })
    }
}

impl VaultProvider for Gcp {
    fn program(&self) -> &'static str {
        "gcloud"
    }

    fn not_installed(&self) -> String {
        not_installed()
    }

    fn id(&self) -> &'static str {
        "gcp"
    }

    fn display_name(&self) -> &'static str {
        "Google Cloud Secret Manager"
    }

    fn setting_descriptions(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("project", "Project ID to link from and push into (required to push; the CLI's current project otherwise)"),
            ("prefix", "Name prefix for pushed secrets (optional; keylo- otherwise)"),
        ]
    }

    fn search(&self, query: Option<&str>, settings: &Settings) -> Result<Vec<LinkedItemSummary>> {
        let configured = setting(settings, "project");
        let list = self.call(&["list"], configured, None)?;
        let mut found: Vec<LinkedItemSummary> = list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| {
                let (name, from_path) = split_name(s["name"].as_str()?);
                let project = configured.map(str::to_string).or(from_path);
                let labels: Vec<String> = s["labels"].as_object().into_iter().flatten().map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or(""))).collect();
                let mut texts = vec![name.as_str()];
                texts.extend(labels.iter().map(String::as_str));
                matches_words(query, &texts).then(|| LinkedItemSummary {
                    item_id: name.clone(),
                    title: name.clone(),
                    vault_id: project.clone(),
                    vault_name: project,
                    location: None,
                    category: None,
                })
            })
            .collect();
        found.sort_by_key(|s| s.title.to_lowercase());
        Ok(found)
    }

    fn describe(&self, target: &LinkTarget, settings: &Settings) -> Result<Vec<LinkedField>> {
        Ok(self.value(target, settings)?.into_iter().map(|(f, _)| f).collect())
    }

    fn resolve(&self, target: &LinkTarget, settings: &Settings) -> Result<BTreeMap<String, String>> {
        Ok(self.value(target, settings)?.into_iter().filter(|(_, v)| !v.is_empty()).map(|(f, v)| (f.id, v.to_string())).collect())
    }

    fn push_configured(&self, settings: &Settings) -> bool {
        setting(settings, "project").is_some()
    }

    fn status(&self, settings: &Settings) -> ProviderStatus {
        let Some(project) = setting(settings, "project") else {
            return ProviderStatus { ready: false, message: NO_PROJECT.into() };
        };
        match self.call(&["list", "--limit", "1"], Some(project), None) {
            Ok(_) => ProviderStatus { ready: true, message: format!("Ready (project '{project}')") },
            Err(e) => ProviderStatus { ready: false, message: e.to_string() },
        }
    }

    fn preview(&self, secret_name: &str, settings: &Settings) -> PushPreview {
        let name = gcp_name(secret_name, settings);
        let project = setting(settings, "project").unwrap_or("");
        let exists = (!project.is_empty()).then(|| self.describe_secret(&name, project).ok().map(|e| e.is_some())).flatten();
        PushPreview { target: format!("Google Cloud Secret Manager as “{name}” (project '{project}')"), exists }
    }

    fn push(&self, secret: &Secret, settings: &Settings) -> PushResult {
        let info = &secret.info;
        let result = (|| -> Result<String> {
            let Some(project) = setting(settings, "project") else { bail!("{NO_PROJECT}") };
            let name = gcp_name(&info.name, settings);
            let value = push_text(secret)?;
            match self.describe_secret(&name, project)? {
                Some(existing) => {
                    if existing["labels"][MANAGED_LABEL].as_str() != Some("true") {
                        bail!("“{name}” already exists in project '{project}' and wasn't created by Keylo, so it was left alone.");
                    }
                    self.call(&["versions", "add", &name, "--data-file=-"], Some(project), Some(&value))?;
                    Ok(format!("Updated “{name}” in project '{project}'"))
                }
                None => {
                    let labels = format!("--labels={MANAGED_LABEL}=true");
                    self.call(&["create", &name, "--replication-policy=automatic", &labels, "--data-file=-"], Some(project), Some(&value))?;
                    Ok(format!("Created “{name}” in project '{project}'"))
                }
            }
        })();
        match result {
            Ok(message) => PushResult { name: info.name.clone(), succeeded: true, message },
            Err(e) => PushResult { name: info.name.clone(), succeeded: false, message: e.to_string() },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::process::fake::{fail, ok, on_a_command_line, Fake};
    use super::super::tests::secret;
    use super::*;

    // Shapes from `gcloud secrets list`, `secrets describe` and `secrets versions access` (--format=json).
    const LIST: &str = r#"[
      {"createTime":"2026-01-05T10:00:00.123456Z","etag":"\"1612a3b4c5d6e7\"","labels":{"team":"core"},
       "name":"projects/123456789012/secrets/orders-db","replication":{"automatic":{}}},
      {"createTime":"2026-01-05T10:00:00.123456Z","etag":"\"1612a3b4c5d6e8\"",
       "name":"projects/123456789012/secrets/stripe-key","replication":{"automatic":{}}}
    ]"#;
    // {"username":"orders","password":"pw-123"}
    const ACCESS: &str = r#"{"name":"projects/123456789012/secrets/orders-db/versions/3","payload":{"data":"eyJ1c2VybmFtZSI6Im9yZGVycyIsInBhc3N3b3JkIjoicHctMTIzIn0=","dataCrc32c":"2817215040"}}"#;

    fn answer(args: &[String], stdin: Option<&str>) -> Output {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match &a[1..] {
            ["list", ..] => ok(LIST),
            ["versions", "access", ..] => ok(ACCESS),
            ["describe", "keylo-stranger", ..] => ok(r#"{"name":"projects/123456789012/secrets/keylo-stranger","labels":{}}"#),
            ["describe", "keylo-mine", ..] => ok(r#"{"name":"projects/123456789012/secrets/keylo-mine","labels":{"keylo-managed":"true"}}"#),
            ["describe", ..] => fail(1, "ERROR: (gcloud.secrets.describe) NOT_FOUND: Secret [projects/123456789012/secrets/keylo-deploy-key] not found or has no versions."),
            ["create", ..] | ["versions", "add", ..] => {
                assert_eq!(stdin, Some("s3cret-value"));
                ok(r#"{"name":"projects/123456789012/secrets/keylo-deploy-key/versions/1"}"#)
            }
            _ => ok("{}"),
        }
    }

    fn settings() -> Settings {
        let mut s = Settings::new();
        s.insert("project".into(), "acme-prod".into());
        s
    }

    #[test]
    fn search_and_resolve() {
        let fake = Fake::new("gcloud", answer);
        let g = Gcp::new(fake.clone());
        let found = g.search(Some("core"), &settings()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].item_id.as_str(), found[0].vault_id.as_deref()), ("orders-db", Some("acme-prod")));
        // Without a project setting, the project comes from the secret's path.
        assert_eq!(g.search(Some("stripe"), &Settings::new()).unwrap()[0].vault_id.as_deref(), Some("123456789012"));

        let target = LinkTarget { provider: "gcp".into(), item_id: "orders-db".into(), vault_id: Some("acme-prod".into()), location: None };
        let values = g.resolve(&target, &Settings::new()).unwrap();
        assert_eq!(values["password"], "pw-123");
        assert_eq!(values["username"], "orders");
        let (args, _) = fake.find(&["access", "latest"]).unwrap();
        assert!(args.windows(2).any(|w| w == ["--secret", "orders-db"]) && args.windows(2).any(|w| w == ["--project", "acme-prod"]));
    }

    #[test]
    fn decodes_both_base64_alphabets() {
        assert_eq!(decode("-_8=").unwrap().as_slice(), &[0xfb, 0xff]);
        assert_eq!(decode("+/8").unwrap().as_slice(), &[0xfb, 0xff]);
    }

    #[test]
    fn errors_say_what_to_run() {
        let signed_out = "ERROR: (gcloud.secrets.list) You do not currently have an active account selected.\nPlease run:\n\n  $ gcloud auth login\n\nto obtain new credentials.";
        let g = Gcp::new(Fake::new("gcloud", move |_: &[String], _: Option<&str>| fail(1, signed_out)));
        assert!(g.search(None, &settings()).unwrap_err().to_string().contains("Run: gcloud auth login"));
        let denied = "ERROR: (gcloud.secrets.list) PERMISSION_DENIED: Permission 'secretmanager.secrets.list' denied for resource 'projects/acme-prod' (or it may not exist).";
        let g = Gcp::new(Fake::new("gcloud", move |_: &[String], _: Option<&str>| fail(1, denied)));
        assert!(g.search(None, &settings()).unwrap_err().to_string().starts_with("Google Cloud denied access: Permission"));
        assert!(Gcp::new(Fake::new("gcloud", answer)).status(&Settings::new()).message.contains("project"));
        assert!(Gcp::new(Fake::new("gcloud", answer)).status(&settings()).ready);
    }

    #[test]
    fn push_sends_the_value_on_stdin() {
        let fake = Fake::new("gcloud", answer);
        let g = Gcp::new(fake.clone());
        let r = g.push(&secret("deploy key", None, "s3cret-value"), &settings());
        assert!(r.succeeded, "{}", r.message);
        let (args, _) = fake.find(&["create", "keylo-deploy-key", "--data-file=-"]).unwrap();
        assert!(args.iter().any(|a| a == "--labels=keylo-managed=true"));
        assert!(g.push(&secret("mine", None, "s3cret-value"), &settings()).succeeded);
        assert!(fake.find(&["versions", "add", "keylo-mine"]).is_some());
        assert!(!g.push(&secret("stranger", None, "v"), &settings()).succeeded);
        assert!(!on_a_command_line(&fake, "s3cret-value"));
    }
}
