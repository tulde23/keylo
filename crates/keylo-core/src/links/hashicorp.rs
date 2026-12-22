//! HashiCorp Vault (KV version 2 secrets engine) through the `vault` CLI, with the token from the
//! CLI's own sign-in (`vault login`, kept in ~/.vault-token) or VAULT_TOKEN. Keylo keeps no Vault
//! credentials.
//!
//! Linking: a secret points at a path in a KV mount ("secret" by default), with the server address
//! it was found on; its latest version is read each time it's used, one field per key.
//!
//! Pushing: copies Keylo secrets to "{prefix}{name}" ("keylo/" by default) as key/value data (a
//! plain secret as "value", or "username" and "password"), marked with the custom metadata
//! keylo-managed=true so later pushes add a version; paths Keylo didn't create are never touched.
//! Data goes to `vault kv put PATH -`, which reads it as JSON from stdin.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::process::{Output, Runner};
use super::*;

pub const DEFAULT_PREFIX: &str = "keylo/";
pub const DEFAULT_MOUNT: &str = "secret";
const MANAGED_KEY: &str = "keylo-managed";
/// Searching lists folders one call at a time; stop after this many secrets.
const MAX_LISTED: usize = 2000;

pub struct HashiCorp {
    runner: Arc<dyn Runner>,
}

/// How to install the Vault CLI on this OS.
pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        "winget install Hashicorp.Vault"
    } else if cfg!(target_os = "macos") {
        "brew tap hashicorp/tap && brew install hashicorp/tap/vault"
    } else {
        "see https://developer.hashicorp.com/vault/install"
    }
}

fn not_installed() -> String {
    format!("The HashiCorp Vault CLI (vault) isn't installed. To install it: {}", install_hint())
}

/// Which server, namespace and KV mount a call uses.
#[derive(Debug, Clone)]
struct Scope {
    address: Option<String>,
    namespace: Option<String>,
    mount: String,
}

impl Scope {
    fn from(settings: &Settings) -> Scope {
        Scope {
            address: setting(settings, "address").map(str::to_string),
            namespace: setting(settings, "namespace").map(str::to_string),
            mount: setting(settings, "mount").unwrap_or(DEFAULT_MOUNT).trim_matches('/').to_string(),
        }
    }

    fn login(&self) -> String {
        let mut command = "vault login".to_string();
        if let Some(a) = &self.address {
            command += &format!(" -address={a}");
        }
        if let Some(n) = &self.namespace {
            command += &format!(" -namespace={n}");
        }
        command
    }

    fn server(&self) -> String {
        self.address.clone().unwrap_or_else(|| "VAULT_ADDR".into())
    }
}

/// A vault failure as a message, with the fix for the usual causes.
fn explain(out: &Output, scope: &Scope) -> Error {
    if out.code.is_none() {
        return Error::msg(not_installed());
    }
    let text = out.stderr.trim();
    let lower = text.to_lowercase();
    if lower.contains("missing client token") || lower.contains("token is expired") || lower.contains("invalid token") {
        return Error::msg(format!("HashiCorp Vault: you're not signed in. Run: {}", scope.login()));
    }
    if lower.contains("permission denied") || lower.contains("code: 403") {
        return Error::msg(format!(
            "HashiCorp Vault: permission denied. Your token's policies may not allow this, or it has expired (sign in again: {}).",
            scope.login()
        ));
    }
    if lower.contains("connection refused") || lower.contains("no such host") || lower.contains("dial tcp") {
        return Error::msg(format!(
            "HashiCorp Vault: couldn't reach the server at {}. Set its address: keylo provider set vault address https://vault.example.com:8200",
            scope.server()
        ));
    }
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("* "))
        .or_else(|| text.lines().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or("the vault command failed");
    Error::msg(format!("HashiCorp Vault: {}", line.trim_start_matches("* ")))
}

fn not_found(e: &Error) -> bool {
    e.to_string().contains("No value found at")
}

/// "{prefix}{name}" as a path.
pub fn vault_path(secret_name: &str, settings: &Settings) -> String {
    let prefix = setting(settings, "prefix").unwrap_or(DEFAULT_PREFIX);
    safe_name(&format!("{prefix}{secret_name}"), "-_./@").trim_matches('/').to_string()
}

impl HashiCorp {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        HashiCorp { runner }
    }

    /// Runs `vault kv COMMAND... -format=json [-address] [-namespace] [-mount] TAIL...`.
    fn kv(&self, scope: &Scope, command: &[&str], use_mount: bool, tail: &[&str], stdin: Option<&str>) -> Result<Value> {
        let mut all: Vec<String> = std::iter::once("kv").chain(command.iter().copied()).map(str::to_string).collect();
        all.push("-format=json".into());
        if let Some(a) = &scope.address {
            all.push(format!("-address={a}"));
        }
        if let Some(n) = &scope.namespace {
            all.push(format!("-namespace={n}"));
        }
        if use_mount {
            all.push(format!("-mount={}", scope.mount));
        }
        all.extend(tail.iter().map(|t| t.to_string()));
        self.run(scope, &all, stdin)
    }

    fn run(&self, scope: &Scope, args: &[String], stdin: Option<&str>) -> Result<Value> {
        let out = self.runner.run("vault", args, stdin)?;
        if !out.ok() {
            return Err(explain(&out, scope));
        }
        if out.stdout.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&out.stdout).map_err(|e| Error::msg(format!("HashiCorp Vault returned something unexpected: {e}")))
    }

    /// Every secret's path under the mount, listing folder by folder.
    fn list_all(&self, scope: &Scope) -> Result<Vec<String>> {
        let mut found = Vec::new();
        let mut folders = vec![String::new()];
        while let Some(folder) = folders.pop() {
            let at = format!("{}/{folder}", scope.mount);
            let keys = match self.kv(scope, &["list"], false, &[&at], None) {
                Ok(v) => v,
                Err(e) if not_found(&e) => continue,
                Err(e) => return Err(e),
            };
            for key in keys.as_array().into_iter().flatten().filter_map(Value::as_str) {
                let path = format!("{folder}{key}");
                if key.ends_with('/') {
                    folders.push(path);
                } else {
                    found.push(path);
                }
            }
            if found.len() >= MAX_LISTED {
                break;
            }
        }
        Ok(found)
    }

    /// The custom metadata of a path, or None when there's nothing there.
    fn metadata(&self, scope: &Scope, path: &str) -> Result<Option<Value>> {
        match self.kv(scope, &["metadata", "get"], true, &[path], None) {
            Ok(v) => Ok(Some(v["data"]["custom_metadata"].clone())),
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn scope_for_target(target: &LinkTarget, settings: &Settings) -> Scope {
        // A link reads from the mount and server it was made with, whatever the settings say now.
        let mut scope = Scope::from(settings);
        if let Some(m) = target.vault_id.as_deref().filter(|m| !m.is_empty()) {
            scope.mount = m.to_string();
        }
        if let Some(a) = target.location.as_deref().filter(|a| !a.is_empty()) {
            scope.address = Some(a.to_string());
        }
        scope
    }

    fn values(&self, target: &LinkTarget, settings: &Settings) -> Result<Vec<(LinkedField, Zeroizing<String>)>> {
        let scope = Self::scope_for_target(target, settings);
        let v = self.kv(&scope, &["get"], true, &[&target.item_id], None)?;
        let data = &v["data"]["data"];
        if !data.is_object() {
            bail!("HashiCorp Vault: '{}' in '{}' has no key/value data. Is it a KV version 2 mount?", target.item_id, scope.mount);
        }
        Ok(text_fields(&data.to_string()))
    }
}

impl VaultProvider for HashiCorp {
    fn program(&self) -> &'static str {
        "vault"
    }

    fn not_installed(&self) -> String {
        not_installed()
    }

    fn id(&self) -> &'static str {
        "vault"
    }

    fn display_name(&self) -> &'static str {
        "HashiCorp Vault"
    }

    fn setting_descriptions(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("address", "Server address, e.g. https://vault.example.com:8200 (optional; VAULT_ADDR otherwise)"),
            ("mount", "KV version 2 mount (optional; secret otherwise)"),
            ("namespace", "Namespace, for HCP Vault and Vault Enterprise (optional)"),
            ("prefix", "Path prefix for pushed secrets (optional; keylo/ otherwise)"),
        ]
    }

    fn search(&self, query: Option<&str>, settings: &Settings) -> Result<Vec<LinkedItemSummary>> {
        let scope = Scope::from(settings);
        let mut found: Vec<LinkedItemSummary> = self
            .list_all(&scope)?
            .into_iter()
            .filter(|p| matches_words(query, &[p]))
            .map(|p| LinkedItemSummary {
                item_id: p.clone(),
                title: p,
                vault_id: Some(scope.mount.clone()),
                vault_name: Some(scope.mount.clone()),
                location: scope.address.clone(),
                category: None,
            })
            .collect();
        found.sort_by_key(|s| s.title.to_lowercase());
        Ok(found)
    }

    fn describe(&self, target: &LinkTarget, settings: &Settings) -> Result<Vec<LinkedField>> {
        Ok(self.values(target, settings)?.into_iter().map(|(f, _)| f).collect())
    }

    fn resolve(&self, target: &LinkTarget, settings: &Settings) -> Result<BTreeMap<String, String>> {
        Ok(self.values(target, settings)?.into_iter().filter(|(_, v)| !v.is_empty()).map(|(f, v)| (f.id, v.to_string())).collect())
    }

    /// Pushing is offered once an address or mount is set, so Vault isn't offered to everyone.
    fn push_configured(&self, settings: &Settings) -> bool {
        setting(settings, "address").is_some() || setting(settings, "mount").is_some()
    }

    fn status(&self, settings: &Settings) -> ProviderStatus {
        let scope = Scope::from(settings);
        let mut args = vec!["token".to_string(), "lookup".into(), "-format=json".into()];
        if let Some(a) = &scope.address {
            args.push(format!("-address={a}"));
        }
        if let Some(n) = &scope.namespace {
            args.push(format!("-namespace={n}"));
        }
        match self.run(&scope, &args, None) {
            Ok(v) => {
                let who = v["data"]["display_name"].as_str().filter(|d| !d.is_empty()).unwrap_or("signed in");
                ProviderStatus { ready: true, message: format!("Ready ({}, {who}, mount '{}')", scope.server(), scope.mount) }
            }
            Err(e) => ProviderStatus { ready: false, message: e.to_string() },
        }
    }

    fn preview(&self, secret_name: &str, settings: &Settings) -> PushPreview {
        let scope = Scope::from(settings);
        let path = vault_path(secret_name, settings);
        let exists = self.metadata(&scope, &path).ok().map(|m| m.is_some());
        PushPreview { target: format!("HashiCorp Vault as “{}/{path}” ({})", scope.mount, scope.server()), exists }
    }

    fn push(&self, secret: &Secret, settings: &Settings) -> PushResult {
        let info = &secret.info;
        let result = (|| -> Result<String> {
            let scope = Scope::from(settings);
            let path = vault_path(&info.name, settings);
            let existing = self.metadata(&scope, &path)?;
            if let Some(meta) = &existing {
                if meta[MANAGED_KEY].as_str() != Some("true") {
                    bail!("“{}/{path}” already exists and wasn't created by Keylo, so it was left alone.", scope.mount);
                }
            }
            let text = push_text(secret)?;
            let data = Zeroizing::new(match serde_json::from_str::<Map<String, Value>>(&text) {
                Ok(object) if text.trim_start().starts_with('{') => Value::Object(object).to_string(),
                _ => serde_json::json!({ "value": text.as_str() }).to_string(),
            });
            self.kv(&scope, &["put"], true, &[&path, "-"], Some(&data))?;
            if existing.is_none() {
                self.kv(&scope, &["metadata", "put"], true, &[&format!("-custom-metadata={MANAGED_KEY}=true"), &path], None)?;
                return Ok(format!("Created “{}/{path}”", scope.mount));
            }
            Ok(format!("Updated “{}/{path}”", scope.mount))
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

    // Shapes from `vault kv list|get|metadata get -format=json` and `vault token lookup -format=json`.
    const GET: &str = r#"{"request_id":"9d0f6c1e-0000-4000-8000-000000000001","lease_id":"","lease_duration":0,"renewable":false,
      "data":{"data":{"password":"pw-123","username":"orders","port":5432},
              "metadata":{"created_time":"2026-01-05T10:00:00.000000Z","custom_metadata":null,"deletion_time":"","destroyed":false,"version":2}},
      "warnings":null,"mount_type":"kv"}"#;
    const LOOKUP: &str = r#"{"request_id":"r1","lease_id":"","lease_duration":0,"renewable":false,
      "data":{"accessor":"a1","display_name":"oidc-jo","entity_id":"e1","expire_time":"2026-12-11T10:00:00Z","policies":["default","dev"],"ttl":2764800},"warnings":null}"#;
    const NOT_FOUND: &str = "No value found at secret/metadata/keylo/deploy-key";

    fn answer(args: &[String], stdin: Option<&str>) -> Output {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let last = *a.last().unwrap();
        match &a[..] {
            ["token", "lookup", ..] => ok(LOOKUP),
            ["kv", "list", ..] => match last {
                "secret/" => ok(r#"["app/","orders-db"]"#),
                "secret/app/" => ok(r#"["api-key","nested/"]"#),
                _ => fail(2, "No value found at secret/metadata/app/nested"),
            },
            ["kv", "get", ..] => ok(GET),
            ["kv", "metadata", "get", .., "keylo/mine"] => ok(r#"{"data":{"current_version":1,"custom_metadata":{"keylo-managed":"true"}}}"#),
            ["kv", "metadata", "get", .., "keylo/stranger"] => ok(r#"{"data":{"current_version":3,"custom_metadata":null}}"#),
            ["kv", "metadata", "get", ..] => fail(2, NOT_FOUND),
            ["kv", "put", ..] => {
                assert_eq!(last, "-");
                let data: Value = serde_json::from_str(stdin.unwrap()).unwrap();
                assert_eq!(data["value"], "s3cret-value");
                ok(r#"{"data":{"version":1}}"#)
            }
            _ => ok("{}"),
        }
    }

    fn settings() -> Settings {
        let mut s = Settings::new();
        s.insert("address".into(), "https://vault.acme.dev:8200".into());
        s
    }

    #[test]
    fn search_lists_folders_and_resolve_reads_the_data() {
        let fake = Fake::new("vault", answer);
        let v = HashiCorp::new(fake.clone());
        let found = v.search(None, &settings()).unwrap();
        let titles: Vec<&str> = found.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(titles, ["app/api-key", "orders-db"]);
        assert_eq!(found[0].location.as_deref(), Some("https://vault.acme.dev:8200"));

        let target = LinkTarget { provider: "vault".into(), item_id: "orders-db".into(), vault_id: Some("secret".into()), location: Some("https://vault.acme.dev:8200".into()) };
        let fields = v.describe(&target, &Settings::new()).unwrap();
        let ids: Vec<&str> = fields.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["password", "username", "port"]);
        let values = v.resolve(&target, &Settings::new()).unwrap();
        assert_eq!((values["password"].as_str(), values["port"].as_str()), ("pw-123", "5432"));
        let (args, _) = fake.find(&["get", "orders-db"]).unwrap();
        assert!(args.iter().any(|a| a == "-address=https://vault.acme.dev:8200") && args.iter().any(|a| a == "-mount=secret"));
    }

    #[test]
    fn errors_say_what_to_run() {
        let denied = "Error making API request.\n\nURL: GET https://vault.acme.dev:8200/v1/auth/token/lookup-self\nCode: 403. Errors:\n\n* permission denied";
        let v = HashiCorp::new(Fake::new("vault", move |_: &[String], _: Option<&str>| fail(2, denied)));
        let st = v.status(&settings());
        assert!(!st.ready && st.message.contains("vault login -address=https://vault.acme.dev:8200"), "{}", st.message);
        let refused = "Error checking seal status: Get \"https://127.0.0.1:8200/v1/sys/seal-status\": dial tcp 127.0.0.1:8200: connect: connection refused";
        let v = HashiCorp::new(Fake::new("vault", move |_: &[String], _: Option<&str>| fail(2, refused)));
        assert!(v.search(None, &Settings::new()).unwrap_err().to_string().contains("keylo provider set vault address"));
        assert!(HashiCorp::new(Fake::new("vault", answer)).status(&settings()).message.contains("oidc-jo"));
    }

    #[test]
    fn push_reads_data_from_stdin_and_marks_new_paths() {
        let fake = Fake::new("vault", answer);
        let v = HashiCorp::new(fake.clone());
        let r = v.push(&secret("deploy-key", None, "s3cret-value"), &settings());
        assert!(r.succeeded, "{}", r.message);
        assert!(fake.find(&["put", "keylo/deploy-key", "-"]).is_some());
        assert!(fake.find(&["metadata", "put", "-custom-metadata=keylo-managed=true", "keylo/deploy-key"]).is_some());
        assert!(v.push(&secret("mine", None, "s3cret-value"), &settings()).succeeded);
        assert!(!v.push(&secret("stranger", None, "s3cret-value"), &settings()).succeeded);
        assert!(!on_a_command_line(&fake, "s3cret-value"));
        assert_eq!(v.preview("deploy-key", &settings()).exists, Some(false));
    }
}
