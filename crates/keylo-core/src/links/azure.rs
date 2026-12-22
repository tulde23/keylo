//! Azure Key Vault through the Azure CLI (`az keyvault secret ...`), signed in with `az login`.
//! Keylo keeps no Azure credentials.
//!
//! Linking: a secret points at a secret by name, with the key vault (and subscription) it was
//! found in; the value is read each time it's used. A JSON object becomes one field per key,
//! anything else a single "value" field. The content type shows as the item's category.
//!
//! Pushing: copies Keylo secrets to "{prefix}{name}" ("keylo-" by default), tagged keylo-managed so
//! later pushes update them; secrets Keylo didn't create are never overwritten. The CLI takes a
//! value only as an argument or a file, so values go in a private temporary file (`--file`),
//! zeroed and deleted straight after.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use super::process::{Output, Runner, TempValue};
use super::*;

pub const DEFAULT_PREFIX: &str = "keylo-";
const MANAGED_TAG: &str = "keylo-managed";

pub struct Azure {
    runner: Arc<dyn Runner>,
}

/// How to install the Azure CLI on this OS.
pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        "winget install Microsoft.AzureCLI"
    } else if cfg!(target_os = "macos") {
        "brew install azure-cli"
    } else {
        "see https://learn.microsoft.com/cli/azure/install-azure-cli"
    }
}

fn not_installed() -> String {
    format!("The Azure CLI (az) isn't installed. To install it: {}", install_hint())
}

const SIGNED_OUT: &str = "The Azure CLI isn't signed in. Run: az login";

/// An az failure as a message, with the fix for the usual causes.
fn explain(out: &Output) -> Error {
    if out.code.is_none() {
        return Error::msg(not_installed());
    }
    let text = out.stderr.trim();
    let lower = text.to_lowercase();
    if lower.contains("az login") || lower.contains("refresh token has expired") || lower.contains("interactive authentication is needed") {
        return Error::msg(SIGNED_OUT);
    }
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("WARNING"))
        .unwrap_or("the az command failed");
    let line = line.strip_prefix("ERROR: ").unwrap_or(line);
    if line.contains("(Forbidden)") {
        return Error::msg(format!("Azure denied access: {}", line.replace("(Forbidden) ", "")));
    }
    if lower.contains("failed to resolve") || lower.contains("getaddrinfo") || lower.contains("name or service not known") {
        return Error::msg(format!("Azure: couldn't reach that key vault. Check its name. ({line})"));
    }
    Error::msg(format!("Azure: {line}"))
}

/// Where a call goes: the key vault, and the subscription when set (else the CLI's current one).
#[derive(Debug, Clone)]
struct Scope {
    vault: String,
    subscription: Option<String>,
}

fn scope_from(settings: &Settings) -> Result<Scope> {
    let vault = setting(settings, "vault_name")
        .ok_or_else(|| Error::msg("Choose a key vault: keylo provider set azure vault_name NAME (or Settings → Vault providers)."))?;
    Ok(Scope { vault: vault.into(), subscription: setting(settings, "subscription").map(str::to_string) })
}

/// "{prefix}{name}", with characters Key Vault doesn't allow in names (anything but letters,
/// digits and '-') replaced by '-'.
pub fn azure_name(secret_name: &str, settings: &Settings) -> String {
    let prefix = setting(settings, "prefix").unwrap_or(DEFAULT_PREFIX);
    let name = safe_name(&format!("{prefix}{secret_name}"), "-");
    name.chars().take(127).collect()
}

impl Azure {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        Azure { runner }
    }

    /// Runs `az keyvault secret <command> --vault-name V ...` and returns its JSON output.
    fn call(&self, scope: &Scope, command: &str, args: &[String]) -> Result<Value> {
        let mut all = vec!["keyvault".to_string(), "secret".into(), command.into(), "--vault-name".into(), scope.vault.clone()];
        all.extend(args.iter().cloned());
        if let Some(s) = &scope.subscription {
            all.extend(["--subscription".into(), s.clone()]);
        }
        all.extend(["--output".into(), "json".into(), "--only-show-errors".into()]);
        let out = self.runner.run("az", &all, None)?;
        if !out.ok() {
            return Err(explain(&out));
        }
        if out.stdout.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&out.stdout).map_err(|e| Error::msg(format!("Azure returned something unexpected: {e}")))
    }

    /// The secret (with its value), or None when there's none of that name.
    fn show(&self, scope: &Scope, name: &str) -> Result<Option<Value>> {
        match self.call(scope, "show", &["--name".into(), name.into()]) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.to_string().contains("SecretNotFound") || e.to_string().contains("was not found") => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn scope_for_target(target: &LinkTarget, settings: &Settings) -> Result<Scope> {
        // A link reads from the vault it was made with, whatever the settings say now.
        match target.vault_id.as_deref().filter(|v| !v.is_empty()) {
            Some(v) => Ok(Scope { vault: v.into(), subscription: target.location.clone().filter(|l| !l.is_empty()) }),
            None => scope_from(settings),
        }
    }

    fn value(&self, target: &LinkTarget, settings: &Settings) -> Result<Vec<(LinkedField, zeroize::Zeroizing<String>)>> {
        let scope = Self::scope_for_target(target, settings)?;
        let v = self
            .show(&scope, &target.item_id)?
            .ok_or_else(|| Error::msg(format!("Azure: there's no secret '{}' in key vault '{}'.", target.item_id, scope.vault)))?;
        Ok(text_fields(v["value"].as_str().unwrap_or("")))
    }
}

impl VaultProvider for Azure {
    fn program(&self) -> &'static str {
        "az"
    }

    fn not_installed(&self) -> String {
        not_installed()
    }

    fn unavailable(&self, settings: &Settings) -> Option<String> {
        if super::process::which("az").is_none() {
            return Some(not_installed());
        }
        scope_from(settings).err().map(|e| e.to_string())
    }

    fn id(&self) -> &'static str {
        "azure"
    }

    fn display_name(&self) -> &'static str {
        "Azure Key Vault"
    }

    fn setting_descriptions(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("vault_name", "Key vault to link from and push into (required), e.g. acme-prod-kv"),
            ("subscription", "Subscription name or ID (optional; the CLI's current one otherwise)"),
            ("prefix", "Name prefix for pushed secrets (optional; keylo- otherwise)"),
        ]
    }

    fn search(&self, query: Option<&str>, settings: &Settings) -> Result<Vec<LinkedItemSummary>> {
        let scope = scope_from(settings)?;
        let list = self.call(&scope, "list", &[])?;
        let mut found: Vec<LinkedItemSummary> = list
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| s["attributes"]["enabled"].as_bool() != Some(false))
            .filter_map(|s| {
                let name = s["name"].as_str()?.to_string();
                let content_type = s["contentType"].as_str().filter(|c| !c.is_empty()).map(str::to_string);
                let mut texts = vec![name.as_str(), content_type.as_deref().unwrap_or("")];
                let tags: Vec<String> = s["tags"].as_object().into_iter().flatten().filter_map(|(_, v)| v.as_str().map(str::to_string)).collect();
                texts.extend(tags.iter().map(String::as_str));
                matches_words(query, &texts).then(|| LinkedItemSummary {
                    item_id: name.clone(),
                    title: name.clone(),
                    vault_id: Some(scope.vault.clone()),
                    vault_name: Some(scope.vault.clone()),
                    location: scope.subscription.clone(),
                    category: content_type,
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
        setting(settings, "vault_name").is_some()
    }

    fn status(&self, settings: &Settings) -> ProviderStatus {
        let result = scope_from(settings).and_then(|scope| self.call(&scope, "list", &["--maxresults".into(), "1".into()]).map(|_| scope));
        match result {
            Ok(scope) => ProviderStatus {
                ready: true,
                message: format!("Ready (key vault '{}'{})", scope.vault, scope.subscription.map(|s| format!(", {s}")).unwrap_or_default()),
            },
            Err(e) => ProviderStatus { ready: false, message: e.to_string() },
        }
    }

    fn preview(&self, secret_name: &str, settings: &Settings) -> PushPreview {
        let name = azure_name(secret_name, settings);
        let vault = setting(settings, "vault_name").unwrap_or("");
        let exists = scope_from(settings).and_then(|scope| self.show(&scope, &name)).ok().map(|e| e.is_some());
        PushPreview { target: format!("Azure Key Vault “{vault}” as “{name}”"), exists }
    }

    fn push(&self, secret: &Secret, settings: &Settings) -> PushResult {
        let info = &secret.info;
        let result = (|| -> Result<String> {
            let scope = scope_from(settings)?;
            let name = azure_name(&info.name, settings);
            let existing = self.show(&scope, &name)?;
            if let Some(e) = &existing {
                if e["tags"][MANAGED_TAG].as_str() != Some("true") {
                    bail!("“{name}” already exists in key vault '{}' and wasn't created by Keylo, so it was left alone.", scope.vault);
                }
            }
            let value = push_text(secret)?;
            let file = TempValue::new(value.as_bytes())?;
            let mut args = vec![
                "--name".to_string(),
                name.clone(),
                "--file".into(),
                file.path.display().to_string(),
                "--encoding".into(),
                "utf-8".into(),
                "--tags".into(),
                format!("{MANAGED_TAG}=true"),
                format!("keylo-name={}", info.name),
            ];
            if value.trim_start().starts_with('{') {
                args.extend(["--content-type".into(), "application/json".into()]);
            }
            self.call(&scope, "set", &args)?;
            Ok(format!("{} “{name}” in key vault '{}'", if existing.is_some() { "Updated" } else { "Created" }, scope.vault))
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

    // Shapes from `az keyvault secret list` and `az keyvault secret show` (--output json).
    const LIST: &str = r#"[
      {"attributes":{"created":"2026-01-05T10:00:00+00:00","enabled":true,"expires":null,"notBefore":null,"recoverableDays":90,"recoveryLevel":"Recoverable+Purgeable","updated":"2026-01-05T10:00:00+00:00"},
       "contentType":"application/json","id":"https://acme-kv.vault.azure.net/secrets/orders-db","managed":null,"name":"orders-db","tags":{"team":"core"}},
      {"attributes":{"created":"2026-01-05T10:00:00+00:00","enabled":true,"updated":"2026-01-05T10:00:00+00:00"},
       "contentType":null,"id":"https://acme-kv.vault.azure.net/secrets/stripe-key","managed":null,"name":"stripe-key","tags":{}},
      {"attributes":{"enabled":false},"contentType":null,"id":"https://acme-kv.vault.azure.net/secrets/old","managed":null,"name":"old","tags":null}
    ]"#;
    const SHOW: &str = r#"{"attributes":{"created":"2026-01-05T10:00:00+00:00","enabled":true,"expires":null,"notBefore":null,"recoverableDays":90,"recoveryLevel":"Recoverable+Purgeable","updated":"2026-01-05T10:00:00+00:00"},
      "contentType":"application/json","id":"https://acme-kv.vault.azure.net/secrets/orders-db/4b1c2d3e","kid":null,"managed":null,"name":"orders-db",
      "tags":{"team":"core"},"value":"{\"username\":\"orders\",\"password\":\"pw-123\",\"port\":5432}"}"#;
    const NOT_FOUND: &str = "ERROR: (SecretNotFound) A secret with (name/id) keylo-deploy-key was not found in this key vault. If you recently deleted this secret you may be able to recover it using the correct recovery command.\nCode: SecretNotFound\nMessage: A secret with (name/id) keylo-deploy-key was not found in this key vault.";

    fn answer(args: &[String], _stdin: Option<&str>) -> Output {
        match args[2].as_str() {
            "list" => ok(LIST),
            "show" if args.contains(&"orders-db".to_string()) => ok(SHOW),
            "show" if args.contains(&"keylo-stranger".to_string()) => ok(r#"{"name":"keylo-stranger","tags":{},"value":"x"}"#),
            "show" => fail(3, NOT_FOUND),
            "set" => {
                // The value arrives in the file named by --file.
                let i = args.iter().position(|a| a == "--file").unwrap();
                let text = std::fs::read_to_string(&args[i + 1]).unwrap();
                assert_eq!(text, "s3cret-value");
                ok(r#"{"name":"keylo-deploy-key","value":"s3cret-value"}"#)
            }
            _ => ok("{}"),
        }
    }

    fn settings() -> Settings {
        let mut s = Settings::new();
        s.insert("vault_name".into(), "acme-kv".into());
        s.insert("subscription".into(), "acme-prod".into());
        s
    }

    #[test]
    fn search_and_resolve() {
        let fake = Fake::new("az", answer);
        let az = Azure::new(fake.clone());
        let found = az.search(Some("core"), &settings()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].item_id.as_str(), found[0].category.as_deref()), ("orders-db", Some("application/json")));
        assert_eq!(az.search(None, &settings()).unwrap().len(), 2, "disabled secrets are left out");

        let target = LinkTarget { provider: "azure".into(), item_id: "orders-db".into(), vault_id: Some("acme-kv".into()), location: Some("acme-prod".into()) };
        let values = az.resolve(&target, &Settings::new()).unwrap();
        assert_eq!(values["password"], "pw-123");
        assert_eq!(values["port"], "5432");
        let (args, _) = fake.find(&["show", "orders-db"]).unwrap();
        assert!(args.windows(2).any(|w| w == ["--vault-name", "acme-kv"]) && args.windows(2).any(|w| w == ["--subscription", "acme-prod"]));
    }

    #[test]
    fn errors_say_what_to_run() {
        let az = Azure::new(Fake::new("az", |_: &[String], _: Option<&str>| fail(1, "ERROR: Please run 'az login' to setup account.")));
        let e = az.search(None, &settings()).unwrap_err().to_string();
        assert!(e.contains("az login"), "{e}");
        assert!(Azure::new(Fake::new("az", |_: &[String], _: Option<&str>| Output::default())).status(&settings()).message.contains("isn't installed"));
        assert!(Azure::new(Fake::new("az", answer)).status(&Settings::new()).message.contains("vault_name"));
        assert!(Azure::new(Fake::new("az", answer)).status(&settings()).ready);
    }

    #[test]
    fn push_writes_the_value_to_a_file_and_tags_it() {
        let fake = Fake::new("az", answer);
        let az = Azure::new(fake.clone());
        let r = az.push(&secret("deploy key", None, "s3cret-value"), &settings());
        assert!(r.succeeded, "{}", r.message);
        let (args, stdin) = fake.find(&["set"]).unwrap();
        assert!(stdin.is_none());
        assert!(args.windows(2).any(|w| w == ["--name", "keylo-deploy-key"]));
        assert!(args.iter().any(|a| a == "keylo-managed=true"));
        assert!(!on_a_command_line(&fake, "s3cret-value"));
        // The temporary file is gone.
        let i = args.iter().position(|a| a == "--file").unwrap();
        assert!(!std::path::Path::new(&args[i + 1]).exists());

        let r = az.push(&secret("stranger", None, "v"), &settings());
        assert!(!r.succeeded && r.message.contains("wasn't created by Keylo"));
        assert_eq!(az.preview("deploy key", &settings()).exists, Some(false));
    }
}
