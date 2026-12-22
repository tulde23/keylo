//! Doppler through its CLI (`doppler`), signed in with `doppler login`. Keylo keeps no Doppler
//! tokens.
//!
//! Linking: a secret points at a secret by name in a project and config (dev, stg, prd…); the value
//! is read with `doppler secrets get` each time it's used. Doppler's configs are Keylo's
//! environments: an environment keeps a config and, optionally, its own project (in the two
//! settings AWS uses for a profile and region), so a secret linked per environment is used as
//! NAME@dev, NAME@prd, each read from that config.
//!
//! Pushing: copies Keylo secrets into the configured project and config as "{prefix}{NAME}"
//! ("KEYLO_" by default; Doppler names are upper case). Doppler has no tags, so the prefix is what
//! keeps pushes apart from your own secrets: a push updates a secret of the same name. Values go to
//! `doppler secrets set NAME` on stdin.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;
use zeroize::Zeroizing;

use super::process::{Output, Runner};
use super::*;

pub const DEFAULT_PREFIX: &str = "KEYLO_";

pub struct Doppler {
    runner: Arc<dyn Runner>,
}

/// How to install the Doppler CLI on this OS.
pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        "scoop bucket add doppler https://github.com/DopplerHQ/scoop-doppler.git; scoop install doppler"
    } else if cfg!(target_os = "macos") {
        "brew install dopplerhq/cli/doppler"
    } else {
        "see https://docs.doppler.com/docs/install-cli"
    }
}

fn not_installed() -> String {
    format!("The Doppler CLI (doppler) isn't installed. To install it: {}", install_hint())
}

const SIGNED_OUT: &str = "The Doppler CLI isn't signed in. Run: doppler login";
const NO_SCOPE: &str = "Choose a project and config: keylo provider set doppler project NAME, then keylo provider set doppler config dev.";

/// A doppler failure as a message, with the fix for the usual causes.
fn explain(out: &Output) -> Error {
    if out.code.is_none() {
        return Error::msg(not_installed());
    }
    let text = format!("{}\n{}", out.stderr, out.stdout);
    let lower = text.to_lowercase();
    if lower.contains("must provide a token") || lower.contains("invalid auth token") || lower.contains("unable to authenticate") || lower.contains("doppler login") {
        return Error::msg(SIGNED_OUT);
    }
    if lower.contains("must specify a project") || lower.contains("must specify a config") {
        return Error::msg(NO_SCOPE);
    }
    let line = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("the doppler command failed");
    Error::msg(format!("Doppler: {}", line.trim_start_matches("Doppler Error: ")))
}

/// Which project and config a call uses; None leaves it to the CLI's own setup (`doppler setup`).
#[derive(Debug, Clone, Default)]
struct Scope {
    project: Option<String>,
    config: Option<String>,
}

impl Scope {
    fn args(&self) -> Vec<String> {
        let mut a = Vec::new();
        if let Some(p) = &self.project {
            a.extend(["--project".into(), p.clone()]);
        }
        if let Some(c) = &self.config {
            a.extend(["--config".into(), c.clone()]);
        }
        a
    }

    fn describe(&self) -> String {
        format!("{}/{}", self.project.as_deref().unwrap_or("(project)"), self.config.as_deref().unwrap_or("(config)"))
    }
}

/// The settings' project and config, or the environment's when settings name one.
fn scope_for(settings: &Settings) -> Result<Scope> {
    let project = setting(settings, "project").map(str::to_string);
    let Some(name) = setting(settings, ENVIRONMENT_SETTING) else {
        return Ok(Scope { project, config: setting(settings, "config").map(str::to_string) });
    };
    let env = environments::find(settings, name)
        .ok_or_else(|| Error::msg(format!("There's no Doppler environment '{name}'. Add it in Settings → Vault providers.")))?;
    // An environment keeps its config in the first slot and, optionally, a project in the second.
    Ok(Scope { project: env.region.or(project), config: env.profile.or(Some(env.name)) })
}

/// "{prefix}{NAME}" in Doppler's style: upper case, with anything but letters, digits and '_' as '_'.
pub fn doppler_name(secret_name: &str, settings: &Settings) -> String {
    let prefix = setting(settings, "prefix").unwrap_or(DEFAULT_PREFIX);
    format!("{prefix}{secret_name}").chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect()
}

/// Names from `doppler secrets --only-names --json`: an object keyed by name, or a list.
fn names_from(v: &Value) -> Vec<String> {
    let names: Vec<String> = match v {
        Value::Object(o) if o.get("names").is_some_and(Value::is_array) => names_from(&o["names"]),
        Value::Object(o) => o.keys().cloned().collect(),
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().or_else(|| x["name"].as_str()).map(str::to_string)).collect(),
        _ => vec![],
    };
    // Doppler adds these to every config; they aren't secrets.
    names.into_iter().filter(|n| !matches!(n.as_str(), "DOPPLER_PROJECT" | "DOPPLER_CONFIG" | "DOPPLER_ENVIRONMENT")).collect()
}

impl Doppler {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        Doppler { runner }
    }

    fn call(&self, args: &[&str], scope: &Scope, stdin: Option<&str>) -> Result<Output> {
        let mut all: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        all.extend(scope.args());
        let out = self.runner.run("doppler", &all, stdin)?;
        if !out.ok() {
            return Err(explain(&out));
        }
        Ok(out)
    }

    fn json(&self, args: &[&str], scope: &Scope) -> Result<Value> {
        let out = self.call(args, scope, None)?;
        serde_json::from_str(&out.stdout).map_err(|e| Error::msg(format!("Doppler returned something unexpected: {e}")))
    }

    fn names(&self, scope: &Scope) -> Result<Vec<String>> {
        Ok(names_from(&self.json(&["secrets", "--only-names", "--json"], scope)?))
    }

    /// The scope and name a link reads: per environment from the environment, otherwise the
    /// project and config it was made with.
    fn target_scope(target: &LinkTarget, settings: &Settings) -> Result<(Scope, String)> {
        if target.location.as_deref() == Some(PER_ENVIRONMENT) {
            let mut scoped = settings.clone();
            if setting(&scoped, ENVIRONMENT_SETTING).is_none() {
                let d = environments::default(settings).ok_or_else(|| {
                    Error::msg("This secret is linked per environment; choose one (name@env), or set a default environment.")
                })?;
                scoped.insert(ENVIRONMENT_SETTING.into(), d);
            }
            let name = setting(settings, SECRET_ID_SETTING).unwrap_or(&target.item_id).to_string();
            return Ok((scope_for(&scoped)?, name));
        }
        let fallback = scope_for(settings)?;
        let scope = Scope {
            project: target.vault_id.clone().filter(|v| !v.is_empty()).or(fallback.project),
            config: target.location.clone().filter(|v| !v.is_empty()).or(fallback.config),
        };
        Ok((scope, target.item_id.clone()))
    }

    fn value(&self, target: &LinkTarget, settings: &Settings) -> Result<Vec<(LinkedField, Zeroizing<String>)>> {
        let (scope, name) = Self::target_scope(target, settings)?;
        // JSON rather than --plain, so the value comes back exactly (no added line break).
        let v = self.json(&["secrets", "get", &name, "--json"], &scope)?;
        let entry = v.as_object().and_then(|o| o.iter().find(|(k, _)| eq_ic(k, &name)).map(|(_, e)| e.clone())).unwrap_or(Value::Null);
        let text = entry["computed"].as_str().or_else(|| entry["raw"].as_str()).or_else(|| entry.as_str());
        let Some(text) = text else { bail!("Doppler: there's no secret '{name}' in {}.", scope.describe()) };
        Ok(text_fields(text))
    }
}

impl VaultProvider for Doppler {
    fn program(&self) -> &'static str {
        "doppler"
    }

    fn not_installed(&self) -> String {
        not_installed()
    }

    fn id(&self) -> &'static str {
        "doppler"
    }

    fn display_name(&self) -> &'static str {
        "Doppler"
    }

    fn setting_descriptions(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("project", "Project to link from and push into (required to push), e.g. backend"),
            ("config", "Config to link from and push into (required to push), e.g. dev, stg or prd"),
            ("prefix", "Name prefix for pushed secrets (optional; KEYLO_ otherwise)"),
        ]
    }

    fn has_environments(&self) -> bool {
        true
    }

    fn environment_columns(&self) -> [(&'static str, &'static str); 2] {
        [("Config", "same as the name"), ("Project", "the project setting")]
    }

    fn search(&self, query: Option<&str>, settings: &Settings) -> Result<Vec<LinkedItemSummary>> {
        let scope = scope_for(settings)?;
        let mut found: Vec<LinkedItemSummary> = self
            .names(&scope)?
            .into_iter()
            .filter(|n| matches_words(query, &[n]))
            .map(|n| LinkedItemSummary {
                item_id: n.clone(),
                title: n,
                vault_id: scope.project.clone(),
                vault_name: scope.project.clone(),
                location: scope.config.clone(),
                category: None,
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
        setting(settings, "project").is_some() && setting(settings, "config").is_some()
    }

    fn status(&self, settings: &Settings) -> ProviderStatus {
        let not_ready = |message: String| ProviderStatus { ready: false, message };
        let me = match self.call(&["me", "--json"], &Scope::default(), None) {
            Ok(o) => serde_json::from_str::<Value>(&o.stdout).unwrap_or(Value::Null),
            Err(e) => return not_ready(e.to_string()),
        };
        if !self.push_configured(settings) {
            return not_ready(NO_SCOPE.into());
        }
        let scope = Scope { project: setting(settings, "project").map(str::to_string), config: setting(settings, "config").map(str::to_string) };
        if let Err(e) = self.names(&scope) {
            return not_ready(e.to_string());
        }
        let workplace = me["workplace"]["name"].as_str().map(|w| format!(", {w}")).unwrap_or_default();
        ProviderStatus { ready: true, message: format!("Ready ({}{workplace})", scope.describe()) }
    }

    fn preview(&self, secret_name: &str, settings: &Settings) -> PushPreview {
        let name = doppler_name(secret_name, settings);
        let scope = Scope { project: setting(settings, "project").map(str::to_string), config: setting(settings, "config").map(str::to_string) };
        let exists = self.names(&scope).ok().map(|all| all.iter().any(|n| n == &name));
        PushPreview { target: format!("Doppler as “{name}” ({})", scope.describe()), exists }
    }

    fn push(&self, secret: &Secret, settings: &Settings) -> PushResult {
        let info = &secret.info;
        let result = (|| -> Result<String> {
            if !self.push_configured(settings) {
                bail!("{NO_SCOPE}");
            }
            let scope = Scope { project: setting(settings, "project").map(str::to_string), config: setting(settings, "config").map(str::to_string) };
            let name = doppler_name(&info.name, settings);
            let value = push_text(secret)?;
            let existed = self.names(&scope)?.iter().any(|n| n == &name);
            // NAME alone, with the value on stdin; --silent keeps the CLI from printing it back.
            self.call(&["secrets", "set", &name, "--silent"], &scope, Some(&value))?;
            Ok(format!("{} “{name}” in {}", if existed { "Updated" } else { "Created" }, scope.describe()))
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

    fn arg<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        args.windows(2).find(|w| w[0] == flag).map(|w| w[1].as_str())
    }

    // Shapes from `doppler secrets --json`, `doppler secrets get NAME --json` and `doppler me --json`.
    fn answer(args: &[String], stdin: Option<&str>) -> Output {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match &a[..] {
            ["me", ..] => ok(r#"{"name":"jo-laptop","slug":"0b1c","type":"cli","workplace":{"name":"Acme","slug":"acme"},"token_preview":"dp.ct.abc…"}"#),
            ["secrets", "--only-names", ..] => ok(
                r#"{"DATABASE_URL":{"computed":null,"note":""},"STRIPE_KEY":{"computed":null,"note":""},"KEYLO_MINE":{"computed":null,"note":""},
                    "DOPPLER_CONFIG":{"computed":null},"DOPPLER_ENVIRONMENT":{"computed":null},"DOPPLER_PROJECT":{"computed":null}}"#,
            ),
            ["secrets", "get", name, ..] => {
                let config = arg(args, "--config").unwrap_or("dev");
                let mut v = serde_json::Map::new();
                v.insert(name.to_string(), serde_json::json!({"computed": format!("{name}-{config}"), "computedVisibility": "masked", "note": ""}));
                ok(&Value::Object(v).to_string())
            }
            ["secrets", "set", ..] => {
                assert_eq!(stdin, Some("s3cret-value"));
                ok("")
            }
            _ => ok("{}"),
        }
    }

    fn settings() -> Settings {
        let mut s = Settings::new();
        s.insert("project".into(), "backend".into());
        s.insert("config".into(), "dev".into());
        s
    }

    #[test]
    fn search_leaves_out_doppler_s_own_names() {
        let fake = Fake::new("doppler", answer);
        let d = Doppler::new(fake.clone());
        let found = d.search(None, &settings()).unwrap();
        let titles: Vec<&str> = found.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(titles, ["DATABASE_URL", "KEYLO_MINE", "STRIPE_KEY"]);
        assert_eq!((found[0].vault_id.as_deref(), found[0].location.as_deref()), (Some("backend"), Some("dev")));
        assert_eq!(names_from(&serde_json::json!(["A", "B"])), ["A", "B"]);
    }

    #[test]
    fn resolve_reads_the_linked_config() {
        let d = Doppler::new(Fake::new("doppler", answer));
        let target = LinkTarget { provider: "doppler".into(), item_id: "STRIPE_KEY".into(), vault_id: Some("backend".into()), location: Some("stg".into()) };
        assert_eq!(d.resolve(&target, &Settings::new()).unwrap()["value"], "STRIPE_KEY-stg");
    }

    #[test]
    fn per_environment_links_read_each_config() {
        let fake = Fake::new("doppler", answer);
        let d = Doppler::new(fake.clone());
        let mut s = settings();
        environments::write(
            &mut s,
            &[
                VaultEnvironment { name: "dev".into(), profile: None, region: None, always_ask: false },
                VaultEnvironment { name: "prod".into(), profile: Some("prd".into()), region: Some("backend-prod".into()), always_ask: true },
            ],
            Some("dev"),
        )
        .unwrap();
        let target = LinkTarget { provider: "doppler".into(), item_id: "STRIPE_KEY".into(), vault_id: None, location: Some(PER_ENVIRONMENT.into()) };
        // The default environment, whose config is its name.
        assert_eq!(d.resolve(&target, &s).unwrap()["value"], "STRIPE_KEY-dev");
        s.insert(ENVIRONMENT_SETTING.into(), "prod".into());
        s.insert(SECRET_ID_SETTING.into(), "STRIPE_LIVE_KEY".into());
        assert_eq!(d.resolve(&target, &s).unwrap()["value"], "STRIPE_LIVE_KEY-prd");
        let (args, _) = fake.find(&["get", "STRIPE_LIVE_KEY"]).unwrap();
        assert_eq!(arg(&args, "--project"), Some("backend-prod"));
    }

    #[test]
    fn errors_say_what_to_run() {
        let d = Doppler::new(Fake::new("doppler", |_: &[String], _: Option<&str>| fail(1, "Doppler Error: you must provide a token")));
        assert!(d.search(None, &settings()).unwrap_err().to_string().contains("doppler login"));
        assert!(Doppler::new(Fake::new("doppler", |_: &[String], _: Option<&str>| Output::default())).status(&settings()).message.contains("isn't installed"));
        assert!(Doppler::new(Fake::new("doppler", answer)).status(&Settings::new()).message.contains("project"));
        let st = Doppler::new(Fake::new("doppler", answer)).status(&settings());
        assert!(st.ready && st.message.contains("backend/dev"), "{}", st.message);
    }

    #[test]
    fn push_sends_the_value_on_stdin() {
        let fake = Fake::new("doppler", answer);
        let d = Doppler::new(fake.clone());
        let r = d.push(&secret("stripe/live-key", None, "s3cret-value"), &settings());
        assert!(r.succeeded, "{}", r.message);
        assert!(r.message.starts_with("Created “KEYLO_STRIPE_LIVE_KEY”"), "{}", r.message);
        assert!(fake.find(&["set", "KEYLO_STRIPE_LIVE_KEY", "--silent"]).is_some());
        assert!(d.push(&secret("mine", None, "s3cret-value"), &settings()).message.starts_with("Updated"));
        assert!(!on_a_command_line(&fake, "s3cret-value"));
        assert_eq!(d.preview("mine", &settings()).exists, Some(true));
    }
}
