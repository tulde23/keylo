//! Email aliases: a new address for each site you sign up on, made by an alias service you connect
//! once (Addy.io, SimpleLogin, Fastmail Masked Email, Firefox Relay or DuckDuckGo Email Protection).
//!
//! The service's API key is an ordinary Keylo secret; the setting (`emailAlias` in config.json, a
//! signed setting) names that secret and never holds the key. Only the Keylo app makes the request:
//! the browser extension asks the app for a new alias and gets back just the address.
//!
//! Each service is a pair of pure steps, so they can be tested without a network: build the HTTP
//! request(s) for "make an alias for this site", then read the address out of the reply. The
//! requests go out through a [`Transport`]; [`HttpTransport`] is Keylo's HTTPS client
//! ([`crate::net`]) with the key secret's egress allowlist applied, as `call_with_secrets` does.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::categories::CategoryCatalog;
use crate::config::KeyloConfig;
use crate::store::SecretStore;
use crate::types::{self, SecretTypeCatalog};
use crate::{links, Error, Result};

/// The config.json setting: `{ "service": "addy", "secret": "Email/addy-api-key", "domain": "…" }`.
pub const SETTING: &str = "emailAlias";

/// How long one request to a service may take.
const TIMEOUT: Duration = Duration::from_secs(20);
/// The most of a service's reply Keylo reads.
const MAX_REPLY: u64 = 256 * 1024;

/// Fastmail's JMAP capability for masked email addresses.
const FASTMAIL_MASKED_EMAIL: &str = "https://www.fastmail.com/dev/maskedemail";
const JMAP_CORE: &str = "urn:ietf:params:jmap:core";

/// The alias services Keylo can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Service {
    #[serde(rename = "addy")]
    Addy,
    #[serde(rename = "simplelogin")]
    SimpleLogin,
    #[serde(rename = "fastmail")]
    Fastmail,
    #[serde(rename = "firefox-relay")]
    FirefoxRelay,
    #[serde(rename = "duckduckgo")]
    DuckDuckGo,
}

impl Service {
    pub const ALL: [Service; 5] = [Service::Addy, Service::SimpleLogin, Service::Fastmail, Service::FirefoxRelay, Service::DuckDuckGo];

    pub fn id(self) -> &'static str {
        match self {
            Service::Addy => "addy",
            Service::SimpleLogin => "simplelogin",
            Service::Fastmail => "fastmail",
            Service::FirefoxRelay => "firefox-relay",
            Service::DuckDuckGo => "duckduckgo",
        }
    }

    pub fn parse(id: &str) -> Option<Service> {
        Service::ALL.into_iter().find(|s| crate::eq_ic(s.id(), id.trim()))
    }

    pub fn name(self) -> &'static str {
        match self {
            Service::Addy => "Addy.io",
            Service::SimpleLogin => "SimpleLogin",
            Service::Fastmail => "Fastmail",
            Service::FirefoxRelay => "Firefox Relay",
            Service::DuckDuckGo => "DuckDuckGo",
        }
    }

    /// The host the API key is sent to: what a new key secret's egress allowlist names.
    pub fn host(self) -> &'static str {
        match self {
            Service::Addy => "app.addy.io",
            Service::SimpleLogin => "app.simplelogin.io",
            Service::Fastmail => "api.fastmail.com",
            Service::FirefoxRelay => "relay.firefox.com",
            Service::DuckDuckGo => "quack.duckduckgo.com",
        }
    }

    /// Whether the service needs the domain new aliases are made on (Addy.io does).
    pub fn needs_domain(self) -> bool {
        self == Service::Addy
    }

    /// Whether Keylo can check the key without making an alias.
    pub fn can_check(self) -> bool {
        self != Service::DuckDuckGo
    }

    /// Where to find the API key, in a sentence.
    pub fn key_help(self) -> &'static str {
        match self {
            Service::Addy => "In Addy.io, open Settings, then API Keys, and make a new key.",
            Service::SimpleLogin => "In SimpleLogin, open API Keys from the menu and make a new key.",
            Service::Fastmail => "In Fastmail, open Settings, then Privacy & Security, then API tokens. Make a token with Masked Email access.",
            Service::FirefoxRelay => "In Firefox Relay, open Settings. Your API key is at the bottom of the page.",
            Service::DuckDuckGo => {
                "DuckDuckGo has no page for this. In Email Protection's Autofill tab, make an address with your browser's developer tools open, and copy the token after \"Bearer\" from that request."
            }
        }
    }

    /// The service's page for its API key.
    pub fn key_url(self) -> &'static str {
        match self {
            Service::Addy => "https://app.addy.io/settings/api",
            Service::SimpleLogin => "https://app.simplelogin.io/dashboard/api_key",
            Service::Fastmail => "https://app.fastmail.com/settings/security/tokens",
            Service::FirefoxRelay => "https://relay.firefox.com/accounts/settings/",
            Service::DuckDuckGo => "https://duckduckgo.com/email/settings/autofill",
        }
    }
}

/// The connected service: which one, the Keylo secret holding its API key, and Addy.io's domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AliasSettings {
    pub service: Service,
    /// The name (path) of the secret that holds the API key. Never the key itself.
    pub secret: String,
    /// The domain new aliases are made on (Addy.io: e.g. "anonaddy.me" or your username's domain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

impl AliasSettings {
    /// Checks the settings make sense, and tidies them (trimmed, an empty domain dropped).
    pub fn cleaned(mut self) -> Result<AliasSettings> {
        self.secret = self.secret.trim().to_string();
        if self.secret.is_empty() {
            crate::bail!("Choose the secret that holds your {} API key.", self.service.name());
        }
        self.domain = self.domain.map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase()).filter(|d| !d.is_empty());
        if !self.service.needs_domain() {
            self.domain = None;
        } else {
            match &self.domain {
                None => crate::bail!("Enter the domain {} makes your aliases on.", self.service.name()),
                Some(d) if !valid_domain(d) => crate::bail!("'{d}' isn't a domain name."),
                _ => {}
            }
        }
        Ok(self)
    }
}

/// The connected service, if any.
pub fn settings(config: &KeyloConfig) -> Option<AliasSettings> {
    config.other.get(SETTING).and_then(|v| serde_json::from_value(v.clone()).ok())
}

/// Connects a service (`Some`) or disconnects it (`None`). Save the config afterwards.
pub fn set_settings(config: &mut KeyloConfig, settings: Option<&AliasSettings>) {
    match settings {
        Some(s) => drop(config.other.insert(SETTING.into(), serde_json::to_value(s).unwrap())),
        None => drop(config.other.remove(SETTING)),
    }
}

// ---------------------------------------------------------------------------- HTTP

/// One request to a service.
pub struct Request {
    pub method: &'static str,
    pub url: String,
    /// Header name and value. The API key is in one of them, so the values are wiped when dropped.
    pub headers: Vec<(&'static str, Zeroizing<String>)>,
    pub body: Option<String>,
}

impl Request {
    fn new(method: &'static str, url: String) -> Request {
        Request { method, url, headers: Vec::new(), body: None }
    }

    fn header(mut self, name: &'static str, value: impl Into<String>) -> Request {
        self.headers.push((name, Zeroizing::new(value.into())));
        self
    }

    fn json(mut self, body: Value) -> Request {
        self.body = Some(body.to_string());
        self.header("Content-Type", "application/json")
    }

    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// A service's reply.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

/// Sends requests to a service. [`HttpTransport`] for real; tests answer with canned replies.
pub trait Transport {
    fn send(&self, request: &Request) -> Result<Response>;
}

/// Keylo's HTTPS client: post-quantum TLS ([`crate::net`]), no redirects followed, and the API key
/// secret's egress allowlist applied to every request, including the address a name resolves to.
pub struct HttpTransport {
    /// The key secret's name, for messages.
    secret: String,
    /// Its egress rules (its own and its folders'); empty: no limit.
    rules: Vec<String>,
}

impl HttpTransport {
    pub fn new(secret: &str, rules: Vec<String>) -> HttpTransport {
        HttpTransport { secret: secret.to_string(), rules }
    }
}

impl Transport for HttpTransport {
    fn send(&self, request: &Request) -> Result<Response> {
        let target = crate::egress::target(&request.url).map_err(Error::msg)?;
        if target.scheme != "https" {
            crate::bail!("Keylo sends an API key only over https.");
        }
        if !self.rules.is_empty() && !crate::egress::allows_target(&self.rules, request.method, &target) {
            crate::bail!(
                "'{}' may not be sent to {}. Its site rules allow: {}. Add {} to them, or pick another secret.",
                self.secret,
                target.host,
                crate::egress::describe(&self.rules),
                target.host
            );
        }
        let config = crate::net::agent_config(TIMEOUT).http_status_as_error(false).max_redirects(0).build();
        let policies = if self.rules.is_empty() { Vec::new() } else { vec![self.rules.clone()] };
        let agent = crate::net::checked_agent(config, &target.host, policies);
        let sent = match (request.method, &request.body) {
            ("GET", _) => {
                let mut b = agent.get(target.uri.clone());
                for (name, value) in &request.headers {
                    b = b.header(*name, value.as_str());
                }
                b.call()
            }
            (_, body) => {
                let mut b = agent.post(target.uri.clone());
                for (name, value) in &request.headers {
                    b = b.header(*name, value.as_str());
                }
                match body {
                    Some(body) => b.send(body.as_str()),
                    None => b.send_empty(),
                }
            }
        };
        let mut answer = sent.map_err(|e| Error::msg(format!("Keylo couldn't reach {}: {e}", target.host)))?;
        let status = answer.status().as_u16();
        let body = answer.body_mut().with_config().limit(MAX_REPLY).read_to_string().unwrap_or_default();
        Ok(Response { status, body })
    }
}

// ---------------------------------------------------------------------------- making an alias

/// Makes a new alias for `site` (a domain, like "example.com") with the connected service and
/// returns its address. `key` is the service's API key.
pub fn create(t: &dyn Transport, settings: &AliasSettings, key: &str, site: &str) -> Result<String> {
    let site = site.trim().to_ascii_lowercase();
    if !valid_domain(&site) {
        crate::bail!("Keylo makes an alias only for a website.");
    }
    let key = clean_key(key, settings)?;
    let service = settings.service;
    let address = match service {
        Service::Fastmail => {
            let session = fastmail_session(t, &key)?;
            let reply = t.send(&fastmail_create(&session, &key, &site))?;
            read_fastmail_create(&checked(service, reply, &key)?.body)?
        }
        _ => {
            let reply = t.send(&create_request(settings, &key, &site)?)?;
            read_created(service, &checked(service, reply, &key)?.body)?
        }
    };
    if !valid_address(&address) {
        crate::bail!("{} answered with something that isn't an email address.", service.name());
    }
    Ok(address)
}

/// Checks the key without making an alias, and says what the service said (e.g. the account).
pub fn check(t: &dyn Transport, settings: &AliasSettings, key: &str) -> Result<String> {
    let key = clean_key(key, settings)?;
    let service = settings.service;
    match service {
        Service::Addy => {
            let r = Request::new("GET", "https://app.addy.io/api/v1/api-token-details".into());
            checked(service, t.send(&addy_headers(r, &key))?, &key)?;
            Ok("Addy.io accepted the key.".into())
        }
        Service::SimpleLogin => {
            let r = Request::new("GET", "https://app.simplelogin.io/api/user_info".into()).header("Authentication", key.as_str());
            let reply = checked(service, t.send(&r)?, &key)?;
            let who = serde_json::from_str::<Value>(&reply.body).ok().and_then(|v| v["email"].as_str().map(str::to_string));
            Ok(match who {
                Some(email) => format!("SimpleLogin accepted the key for {email}."),
                None => "SimpleLogin accepted the key.".into(),
            })
        }
        Service::Fastmail => {
            let session = fastmail_session(t, &key)?;
            Ok(match session.username {
                Some(u) => format!("Fastmail accepted the token for {u}, and it can make masked email addresses."),
                None => "Fastmail accepted the token, and it can make masked email addresses.".into(),
            })
        }
        Service::FirefoxRelay => {
            let r = Request::new("GET", "https://relay.firefox.com/api/v1/profiles/".into()).header("Authorization", format!("Token {}", key.as_str()));
            checked(service, t.send(&r)?, &key)?;
            Ok("Firefox Relay accepted the key.".into())
        }
        Service::DuckDuckGo => crate::bail!("DuckDuckGo has no way to check a token without making an address."),
    }
}

fn clean_key(key: &str, settings: &AliasSettings) -> Result<Zeroizing<String>> {
    let key = key.trim();
    if key.is_empty() {
        crate::bail!("'{}' is empty. Paste your {} API key into it.", settings.secret, settings.service.name());
    }
    if key.chars().any(|c| c.is_control() || c.is_whitespace()) {
        crate::bail!("'{}' doesn't look like an API key: it has spaces or line breaks.", settings.secret);
    }
    Ok(Zeroizing::new(key.to_string()))
}

fn addy_headers(r: Request, key: &str) -> Request {
    r.header("Authorization", format!("Bearer {key}")).header("Accept", "application/json").header("X-Requested-With", "XMLHttpRequest")
}

/// The request that makes an alias, for every service but Fastmail (which needs its session first).
fn create_request(settings: &AliasSettings, key: &str, site: &str) -> Result<Request> {
    Ok(match settings.service {
        // https://app.addy.io/docs/#aliases-POSTapi-v1-aliases
        Service::Addy => {
            let Some(domain) = settings.domain.as_deref() else { crate::bail!("Enter the domain Addy.io makes your aliases on, in Settings.") };
            addy_headers(Request::new("POST", "https://app.addy.io/api/v1/aliases".into()), key).json(json!({ "domain": domain, "description": site }))
        }
        // https://github.com/simple-login/app/blob/master/docs/api.md (POST /api/alias/random/new)
        Service::SimpleLogin => Request::new("POST", format!("https://app.simplelogin.io/api/alias/random/new?hostname={}", escape(site)))
            .header("Authentication", key)
            .json(json!({ "note": site })),
        // https://github.com/mozilla/fx-private-relay (api/serializers/emails.py, RelayAddressSerializer)
        Service::FirefoxRelay => Request::new("POST", "https://relay.firefox.com/api/v1/relayaddresses/".into())
            .header("Authorization", format!("Token {key}"))
            .json(json!({ "enabled": true, "description": site, "generated_for": site })),
        // No public documentation: the request DuckDuckGo's own Email Protection page makes.
        Service::DuckDuckGo => Request::new("POST", "https://quack.duckduckgo.com/api/email/addresses".into()).header("Authorization", format!("Bearer {key}")),
        Service::Fastmail => unreachable!("Fastmail goes through its session"),
    })
}

/// Reads the new address from a service's reply (every service but Fastmail).
fn read_created(service: Service, body: &str) -> Result<String> {
    let v: Value = serde_json::from_str(body).map_err(|_| Error::msg(format!("{} sent a reply Keylo couldn't read.", service.name())))?;
    let address = match service {
        Service::Addy => v["data"]["email"].as_str().map(str::to_string),
        // The alias's details, as GET /api/aliases/:id gives them; older servers said "alias".
        Service::SimpleLogin => v["email"].as_str().or_else(|| v["alias"].as_str()).map(str::to_string),
        Service::FirefoxRelay => v["full_address"].as_str().map(str::to_string),
        Service::DuckDuckGo => v["address"]
            .as_str()
            .filter(|a| !a.is_empty() && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
            .map(|a| format!("{a}@duck.com")),
        Service::Fastmail => None,
    };
    address.map(|a| a.trim().to_string()).ok_or_else(|| Error::msg(format!("{} didn't send the new address.", service.name())))
}

/// What Fastmail's JMAP session says: where to send requests, and the account that has masked email.
struct FastmailSession {
    api_url: String,
    account: String,
    username: Option<String>,
}

/// https://www.fastmail.com/dev/ (JMAP session, and the MaskedEmail data type)
fn fastmail_session(t: &dyn Transport, key: &str) -> Result<FastmailSession> {
    let r = Request::new("GET", "https://api.fastmail.com/jmap/session".into()).header("Authorization", format!("Bearer {key}"));
    let reply = checked(Service::Fastmail, t.send(&r)?, key)?;
    read_fastmail_session(&reply.body)
}

fn read_fastmail_session(body: &str) -> Result<FastmailSession> {
    let v: Value = serde_json::from_str(body).map_err(|_| Error::msg("Fastmail sent a reply Keylo couldn't read."))?;
    let Some(account) = v["primaryAccounts"][FASTMAIL_MASKED_EMAIL].as_str().filter(|a| !a.is_empty()) else {
        crate::bail!("This Fastmail token can't make masked email addresses. Make a new token with Masked Email access.");
    };
    let api_url = v["apiUrl"].as_str().unwrap_or("").to_string();
    // The key goes to this address next: only to Fastmail itself, over https.
    let fastmail = crate::egress::target(&api_url).is_ok_and(|t| t.scheme == "https" && (t.host == "fastmail.com" || t.host.ends_with(".fastmail.com")));
    if !fastmail {
        crate::bail!("Fastmail's session pointed somewhere unexpected, so Keylo stopped.");
    }
    Ok(FastmailSession { api_url, account: account.to_string(), username: v["username"].as_str().map(str::to_string) })
}

fn fastmail_create(session: &FastmailSession, key: &str, site: &str) -> Request {
    // forDomain is the site the address is for (scheme and host). Fastmail asks that description
    // be left for your own note, so it stays empty.
    Request::new("POST", session.api_url.clone()).header("Authorization", format!("Bearer {key}")).json(json!({
        "using": [JMAP_CORE, FASTMAIL_MASKED_EMAIL],
        "methodCalls": [["MaskedEmail/set", {
            "accountId": session.account,
            "create": { "keylo": { "state": "enabled", "forDomain": format!("https://{site}"), "description": "" } },
        }, "0"]],
    }))
}

fn read_fastmail_create(body: &str) -> Result<String> {
    let v: Value = serde_json::from_str(body).map_err(|_| Error::msg("Fastmail sent a reply Keylo couldn't read."))?;
    let first = &v["methodResponses"][0];
    match first[0].as_str() {
        Some("MaskedEmail/set") => {
            if let Some(email) = first[1]["created"]["keylo"]["email"].as_str() {
                return Ok(email.trim().to_string());
            }
            let why = first[1]["notCreated"]["keylo"]["description"].as_str().or_else(|| first[1]["notCreated"]["keylo"]["type"].as_str());
            crate::bail!("Fastmail didn't make the address{}", why.map(|w| format!(": {}", clip(w))).unwrap_or_else(|| ".".into()));
        }
        Some("error") => {
            let why = first[1]["description"].as_str().or_else(|| first[1]["type"].as_str()).unwrap_or("an error");
            crate::bail!("Fastmail didn't make the address: {}", clip(why));
        }
        _ => crate::bail!("Fastmail didn't send the new address."),
    }
}

/// The reply, if it says yes; otherwise a plain error that never repeats the key.
fn checked(service: Service, reply: Response, key: &str) -> Result<Response> {
    if (200..300).contains(&reply.status) {
        return Ok(reply);
    }
    let name = service.name();
    let said = serde_json::from_str::<Value>(&reply.body)
        .ok()
        .and_then(|v| ["error", "message", "detail", "description"].iter().find_map(|k| v[*k].as_str().map(str::to_string)))
        .map(|m| clip(&m.replace(key, "…")))
        .filter(|m| !m.is_empty());
    let extra = said.map(|m| format!(" It said: {m}")).unwrap_or_default();
    Err(Error::msg(match reply.status {
        401 | 403 => format!("{name} didn't accept the API key. Check the key saved in Keylo.{extra}"),
        429 => format!("{name} says there were too many requests. Try again in a few minutes.{extra}"),
        300..=399 => format!("{name} sent Keylo somewhere else ({}), so it stopped.", reply.status),
        s => format!("{name} couldn't make an alias ({s}).{extra}"),
    }))
}

fn clip(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).take(200).collect();
    s.trim().to_string()
}

/// Percent-encodes everything but unreserved characters (RFC 3986).
fn escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A domain name: letters, digits, hyphens and dots, with at least one dot.
pub fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// Something that can go in an email field: one `@`, a domain after it, nothing that isn't text.
pub fn valid_address(a: &str) -> bool {
    let Some((local, domain)) = a.split_once('@') else { return false };
    a.len() <= 254
        && !local.is_empty()
        && local.len() <= 64
        && !domain.contains('@')
        && valid_domain(&domain.to_ascii_lowercase())
        && local.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '<' | '>' | '"' | '\'' | '\\' | '(' | ')' | ',' | ';' | ':' | '[' | ']'))
}

// ---------------------------------------------------------------------------- the key

/// The API key from the secret `name` (its main value) and its egress rules (its own and its
/// folders'), for [`HttpTransport`].
pub fn read_key(store: &SecretStore, name: &str) -> Result<(Zeroizing<String>, Vec<String>)> {
    let info = store.find(name)?.ok_or_else(|| Error::msg(format!("Keylo has no secret named '{name}'. Choose the API key again in Settings → Browser.")))?;
    if links::is_linked(&info) {
        crate::bail!("'{name}' is linked to another vault. Keep the alias service's API key in Keylo itself.");
    }
    let secret = store.get(&info.name)?;
    if crate::binary::describe(&secret.value).is_some() {
        crate::bail!("'{name}' holds a file, not an API key.");
    }
    let t = SecretTypeCatalog::default().find(secret.info.type_id.as_deref())?;
    let key = Zeroizing::new(types::main_value(t.as_ref(), &secret).unwrap_or_default());
    let mut rules = info.egress.clone();
    if let Some(category) = &info.category {
        for r in CategoryCatalog::default().effective_egress(category) {
            if !rules.iter().any(|e| crate::eq_ic(e, &r)) {
                rules.push(r);
            }
        }
    }
    Ok((key, rules))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// A request as sent: method, URL, headers and body.
    type Sent = (String, String, Vec<(String, String)>, Option<String>);

    /// Answers each request with the next canned reply, and keeps what was sent.
    struct Canned {
        replies: RefCell<Vec<(u16, String)>>,
        sent: RefCell<Vec<Sent>>,
    }

    impl Canned {
        fn new(replies: &[(u16, &str)]) -> Canned {
            Canned { replies: RefCell::new(replies.iter().rev().map(|(s, b)| (*s, b.to_string())).collect()), sent: RefCell::new(Vec::new()) }
        }
        fn sent(&self, i: usize) -> (String, String, Vec<(String, String)>, Option<Value>) {
            let (m, u, h, b) = self.sent.borrow()[i].clone();
            (m, u, h, b.map(|b| serde_json::from_str(&b).unwrap()))
        }
        fn header(&self, i: usize, name: &str) -> Option<String> {
            self.sent.borrow()[i].2.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
        }
    }

    impl Transport for Canned {
        fn send(&self, r: &Request) -> Result<Response> {
            let headers = r.headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
            self.sent.borrow_mut().push((r.method.to_string(), r.url.clone(), headers, r.body.clone()));
            let (status, body) = self.replies.borrow_mut().pop().expect("an unexpected request");
            Ok(Response { status, body })
        }
    }

    fn settings(service: Service) -> AliasSettings {
        AliasSettings { service, secret: "Email/alias-key".into(), domain: service.needs_domain().then(|| "anonaddy.me".into()) }
    }

    #[test]
    fn addy_makes_an_alias_on_your_domain_described_by_the_site() {
        let t = Canned::new(&[(201, r#"{"data":{"id":"50c9","email":"x7k2p@anonaddy.me","active":true,"description":"example.com"}}"#)]);
        let a = create(&t, &settings(Service::Addy), "addy-key", "example.com").unwrap();
        assert_eq!(a, "x7k2p@anonaddy.me");
        let (method, url, _, body) = t.sent(0);
        assert_eq!((method.as_str(), url.as_str()), ("POST", "https://app.addy.io/api/v1/aliases"));
        assert_eq!(body.unwrap(), json!({ "domain": "anonaddy.me", "description": "example.com" }));
        assert_eq!(t.header(0, "Authorization").unwrap(), "Bearer addy-key");
        assert_eq!(t.header(0, "X-Requested-With").unwrap(), "XMLHttpRequest");
        assert_eq!(t.header(0, "Content-Type").unwrap(), "application/json");
    }

    #[test]
    fn simplelogin_passes_the_site_as_hostname_and_note() {
        let t = Canned::new(&[(201, r#"{"id":12,"email":"shy.owl123@simplelogin.com","note":"example.com","enabled":true}"#)]);
        assert_eq!(create(&t, &settings(Service::SimpleLogin), "sl-key", "Example.com").unwrap(), "shy.owl123@simplelogin.com");
        let (method, url, _, body) = t.sent(0);
        assert_eq!(method, "POST");
        assert_eq!(url, "https://app.simplelogin.io/api/alias/random/new?hostname=example.com");
        assert_eq!(body.unwrap(), json!({ "note": "example.com" }));
        assert_eq!(t.header(0, "Authentication").unwrap(), "sl-key", "SimpleLogin's own header, no scheme");
        assert!(t.header(0, "Authorization").is_none());
        // An older server's reply.
        assert_eq!(read_created(Service::SimpleLogin, r#"{"alias":"a.b@sl.lan"}"#).unwrap(), "a.b@sl.lan");
    }

    #[test]
    fn firefox_relay_uses_token_auth_and_reads_the_full_address() {
        let t = Canned::new(&[(201, r#"{"mask_type":"random","enabled":true,"id":9,"address":"abc123","domain":2,"full_address":"abc123@mozmail.com"}"#)]);
        assert_eq!(create(&t, &settings(Service::FirefoxRelay), "relay-key", "example.com").unwrap(), "abc123@mozmail.com");
        let (_, url, _, body) = t.sent(0);
        assert_eq!(url, "https://relay.firefox.com/api/v1/relayaddresses/");
        assert_eq!(body.unwrap(), json!({ "enabled": true, "description": "example.com", "generated_for": "example.com" }));
        assert_eq!(t.header(0, "Authorization").unwrap(), "Token relay-key");
    }

    #[test]
    fn duckduckgo_adds_its_domain_to_the_address() {
        let t = Canned::new(&[(201, r#"{"address":"quiet-otter-lamp"}"#)]);
        assert_eq!(create(&t, &settings(Service::DuckDuckGo), "ddg-token", "example.com").unwrap(), "quiet-otter-lamp@duck.com");
        let (method, url, _, body) = t.sent(0);
        assert_eq!((method.as_str(), url.as_str()), ("POST", "https://quack.duckduckgo.com/api/email/addresses"));
        assert!(body.is_none());
        assert_eq!(t.header(0, "Authorization").unwrap(), "Bearer ddg-token");
        // An address that isn't one is refused.
        assert!(read_created(Service::DuckDuckGo, r#"{"address":"a@b.com\"<x>"}"#).is_err());
    }

    const SESSION: &str = r#"{"username":"you@fastmail.com","apiUrl":"https://api.fastmail.com/jmap/api/",
        "primaryAccounts":{"urn:ietf:params:jmap:core":"u123","https://www.fastmail.com/dev/maskedemail":"u123"}}"#;

    #[test]
    fn fastmail_finds_its_account_then_makes_a_masked_email_for_the_site() {
        let t = Canned::new(&[
            (200, SESSION),
            (200, r#"{"methodResponses":[["MaskedEmail/set",{"created":{"keylo":{"id":"me1","email":"apple.pie1234@fastmail.com","state":"enabled"}}},"0"]],"sessionState":"x"}"#),
        ]);
        assert_eq!(create(&t, &settings(Service::Fastmail), "fm-token", "example.com").unwrap(), "apple.pie1234@fastmail.com");
        let (method, url, _, _) = t.sent(0);
        assert_eq!((method.as_str(), url.as_str()), ("GET", "https://api.fastmail.com/jmap/session"));
        assert_eq!(t.header(0, "Authorization").unwrap(), "Bearer fm-token");
        let (method, url, _, body) = t.sent(1);
        assert_eq!((method.as_str(), url.as_str()), ("POST", "https://api.fastmail.com/jmap/api/"));
        let body = body.unwrap();
        assert_eq!(body["using"], json!([JMAP_CORE, FASTMAIL_MASKED_EMAIL]));
        let call = &body["methodCalls"][0];
        assert_eq!(call[0], "MaskedEmail/set");
        assert_eq!(call[1]["accountId"], "u123");
        assert_eq!(call[1]["create"]["keylo"], json!({ "state": "enabled", "forDomain": "https://example.com", "description": "" }));
    }

    #[test]
    fn fastmail_says_why_it_cant() {
        // A token without masked email access.
        let t = Canned::new(&[(200, r#"{"apiUrl":"https://api.fastmail.com/jmap/api/","primaryAccounts":{"urn:ietf:params:jmap:core":"u1"}}"#)]);
        let e = create(&t, &settings(Service::Fastmail), "fm", "example.com").unwrap_err().to_string();
        assert!(e.contains("Masked Email access"), "{e}");
        // A session that sends the key somewhere else.
        let elsewhere = SESSION.replace("https://api.fastmail.com/jmap/api/", "https://evil.example/jmap/");
        let t = Canned::new(&[(200, &elsewhere)]);
        assert!(create(&t, &settings(Service::Fastmail), "fm", "example.com").is_err());
        assert_eq!(t.sent.borrow().len(), 1, "nothing sent to the other address");
        // Refused by the server.
        let t = Canned::new(&[(200, SESSION), (200, r#"{"methodResponses":[["MaskedEmail/set",{"notCreated":{"keylo":{"type":"overQuota","description":"Too many"}}},"0"]]}"#)]);
        assert!(create(&t, &settings(Service::Fastmail), "fm", "example.com").unwrap_err().to_string().contains("Too many"));
        let t = Canned::new(&[(200, SESSION), (200, r#"{"methodResponses":[["error",{"type":"forbidden"},"0"]]}"#)]);
        assert!(create(&t, &settings(Service::Fastmail), "fm", "example.com").unwrap_err().to_string().contains("forbidden"));
    }

    #[test]
    fn errors_are_plain_and_never_repeat_the_key() {
        let t = Canned::new(&[(401, r#"{"message":"Unauthenticated: bad key sekrit-key"}"#)]);
        let e = create(&t, &settings(Service::Addy), "sekrit-key", "example.com").unwrap_err().to_string();
        assert!(e.contains("didn't accept the API key"), "{e}");
        assert!(!e.contains("sekrit-key"), "{e}");
        let t = Canned::new(&[(429, r#"{"detail":"Request was throttled."}"#)]);
        assert!(create(&t, &settings(Service::FirefoxRelay), "k", "example.com").unwrap_err().to_string().contains("too many requests"));
        let t = Canned::new(&[(302, "")]);
        assert!(create(&t, &settings(Service::SimpleLogin), "k", "example.com").unwrap_err().to_string().contains("somewhere else"));
        let t = Canned::new(&[(201, "not json")]);
        assert!(create(&t, &settings(Service::Addy), "k", "example.com").is_err());
        let t = Canned::new(&[(201, r#"{"data":{"email":"not an address"}}"#)]);
        assert!(create(&t, &settings(Service::Addy), "k", "example.com").is_err());
    }

    #[test]
    fn nothing_is_sent_for_a_bad_key_or_site() {
        let t = Canned::new(&[]);
        assert!(create(&t, &settings(Service::Addy), "  ", "example.com").is_err());
        assert!(create(&t, &settings(Service::Addy), "two\nlines", "example.com").is_err());
        assert!(create(&t, &settings(Service::Addy), "k", "localhost").is_err());
        assert!(create(&t, &settings(Service::Addy), "k", "a b.com").is_err());
        assert!(t.sent.borrow().is_empty());
    }

    #[test]
    fn checks_dont_make_an_alias() {
        let t = Canned::new(&[(200, r#"{"name":"Keylo","created_at":"2026-01-01 09:00:00","expires_at":null}"#)]);
        check(&t, &settings(Service::Addy), "k").unwrap();
        assert_eq!(t.sent(0).1, "https://app.addy.io/api/v1/api-token-details");
        assert_eq!(t.sent(0).0, "GET");
        let t = Canned::new(&[(200, r#"{"name":"You","email":"you@example.com","is_premium":false}"#)]);
        assert!(check(&t, &settings(Service::SimpleLogin), "k").unwrap().contains("you@example.com"));
        assert_eq!(t.sent(0).1, "https://app.simplelogin.io/api/user_info");
        let t = Canned::new(&[(200, SESSION)]);
        assert!(check(&t, &settings(Service::Fastmail), "k").unwrap().contains("you@fastmail.com"));
        assert_eq!(t.sent.borrow().len(), 1);
        let t = Canned::new(&[(200, "[]")]);
        check(&t, &settings(Service::FirefoxRelay), "k").unwrap();
        assert_eq!(t.sent(0).1, "https://relay.firefox.com/api/v1/profiles/");
        let t = Canned::new(&[]);
        assert!(check(&t, &settings(Service::DuckDuckGo), "k").is_err());
        for s in Service::ALL {
            assert_eq!(s.can_check(), s != Service::DuckDuckGo);
        }
    }

    #[test]
    fn settings_hold_a_secret_name_and_round_trip() {
        let mut config = KeyloConfig::default();
        assert!(super::settings(&config).is_none());
        let s = AliasSettings { service: Service::Addy, secret: " Email/addy ".into(), domain: Some(" @You.Anonaddy.com ".into()) }.cleaned().unwrap();
        assert_eq!(s.secret, "Email/addy");
        assert_eq!(s.domain.as_deref(), Some("you.anonaddy.com"));
        set_settings(&mut config, Some(&s));
        assert_eq!(config.other[SETTING], json!({ "service": "addy", "secret": "Email/addy", "domain": "you.anonaddy.com" }));
        assert_eq!(super::settings(&config), Some(s));
        set_settings(&mut config, None);
        assert!(super::settings(&config).is_none());

        // Addy.io needs its domain; the others drop it.
        assert!(AliasSettings { service: Service::Addy, secret: "k".into(), domain: None }.cleaned().is_err());
        assert!(AliasSettings { service: Service::Addy, secret: "k".into(), domain: Some("not a domain".into()) }.cleaned().is_err());
        assert!(AliasSettings { service: Service::Fastmail, secret: "".into(), domain: None }.cleaned().is_err());
        assert_eq!(AliasSettings { service: Service::Fastmail, secret: "k".into(), domain: Some("x.com".into()) }.cleaned().unwrap().domain, None);
        for s in Service::ALL {
            assert_eq!(Service::parse(s.id()), Some(s));
            assert_eq!(serde_json::to_value(s).unwrap(), json!(s.id()));
        }
    }

    #[test]
    fn addresses_are_checked_before_a_page_gets_them() {
        for ok in ["a@b.co", "x7k2p@anonaddy.me", "first.last+tag@sub.example.com"] {
            assert!(valid_address(ok), "{ok}");
        }
        for bad in ["", "a", "a@b", "@b.com", "a@@b.com", "a b@c.com", "a@b.com<script>", "\"a\"@b.com", "a@-b.com"] {
            assert!(!valid_address(bad), "{bad}");
        }
    }

    /// The real client refuses a key secret's egress rules before connecting.
    #[test]
    fn the_http_client_keeps_to_the_secrets_site_rules() {
        let t = HttpTransport::new("Email/addy", vec!["api.github.com".into()]);
        let r = Request::new("GET", "https://app.addy.io/api/v1/api-token-details".into());
        let e = t.send(&r).unwrap_err().to_string();
        assert!(e.contains("may not be sent to app.addy.io"), "{e}");
        let t = HttpTransport::new("Email/addy", vec![]);
        assert!(t.send(&Request::new("GET", "http://app.addy.io/".into())).unwrap_err().to_string().contains("https"));
    }
}
