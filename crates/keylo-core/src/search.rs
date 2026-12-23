//! Searching secrets by their details, never their values. One search for every place that has
//! one: the desktop app, the phone (and its fill screen), the CLI, MCP's `search_secrets` and the
//! browser extension. It's forgiving:
//!
//! - **Case, accents, spaces and punctuation don't matter**: "etrade" finds "E*TRADE", "e trade"
//!   does too (each word must match), "cafe" finds "Café".
//! - **Nicknames**: a word that names a site in the built-in catalog ([`crate::account_kind`]) by its
//!   name, nickname or domain ("amex", "bofa", "twitter") finds secrets named after that site and
//!   logins saved for it, or for a site that shares its login ([`crate::related`]: "youtube" finds a
//!   Google login).
//! - **Typos**: a word of 5 letters or more may be off by one letter (a missing, extra, wrong or
//!   swapped one); 8 or more, by two.
//! - **Ranking**: a match in the name comes first, then the website, the username, the notes, and
//!   other details; an exact match beats a typo.
//! - **"Did you mean"** ([`did_you_mean`]): when nothing matches, the closest names.
//!
//! "cat:work" only matches the folder, "type:login" only the type, "tag:1password" only the tags
//! (other words match tags too, as other details). Every word must match somewhere.

use crate::account_kind::{self, Site};
use crate::secrets::SecretInfo;
use crate::{contains_ic, eq_ic};

// ---------------------------------------------------------------------------- folding

/// A letter without its accent ("é" → "e"), for the Latin letters people type without them.
fn unaccent(c: char) -> char {
    match c {
        'à'..='å' | 'ā' | 'ă' | 'ą' => 'a',
        'ç' | 'ć' | 'č' => 'c',
        'è'..='ë' | 'ē' | 'ė' | 'ę' | 'ě' => 'e',
        'ì'..='ï' | 'ī' | 'į' | 'ı' => 'i',
        'ñ' | 'ń' | 'ň' => 'n',
        'ò'..='ö' | 'ø' | 'ō' | 'ő' => 'o',
        'ù'..='ü' | 'ū' | 'ů' | 'ű' | 'ų' => 'u',
        'ý' | 'ÿ' => 'y',
        'ś' | 'š' | 'ş' => 's',
        'ź' | 'ż' | 'ž' => 'z',
        'ł' => 'l',
        'đ' | 'ď' => 'd',
        'ř' => 'r',
        'ť' => 't',
        'ğ' => 'g',
        _ => c,
    }
}

fn lower_letters(s: &str) -> impl Iterator<Item = char> + '_ {
    s.chars().flat_map(char::to_lowercase).map(unaccent)
}

/// Text as search compares it: lowercase, without accents, letters and digits only
/// ("E*TRADE" → "etrade", "Café Rouge" → "caferouge").
pub fn fold(s: &str) -> String {
    lower_letters(s).filter(|c| c.is_alphanumeric()).collect()
}

/// The words of a text, folded ("Bank of America" → ["bank", "of", "america"]).
fn words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in lower_letters(s) {
        if c.is_alphanumeric() {
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// How many letters apart two words are: missing, extra, wrong, or two swapped (each counts one).
pub fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for j in 0..=m {
        d[0][j] = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[n][m]
}

/// The typos a word of `len` letters may have and still match: none under 5 letters, one up to 7,
/// two from 8.
fn typo_budget(len: usize) -> usize {
    match len {
        0..=4 => 0,
        5..=7 => 1,
        _ => 2,
    }
}

// ---------------------------------------------------------------------------- the query

#[derive(PartialEq)]
enum Scope {
    Anywhere,
    /// "cat:…": the folder only.
    Folder,
    /// "type:…": the type id only.
    Type,
    /// "tag:…": the tags only.
    Tag,
}

struct Term {
    /// As typed, lowercase.
    raw: String,
    folded: String,
    scope: Scope,
    /// Catalog sites the word names ("amex" → American Express).
    sites: Vec<&'static Site>,
}

impl Term {
    fn parse(word: &str) -> Term {
        let lower = word.to_lowercase();
        let (scope, text) = if let Some(c) = lower.strip_prefix("cat:") {
            (Scope::Folder, c.to_string())
        } else if let Some(t) = lower.strip_prefix("type:") {
            (Scope::Type, t.to_string())
        } else if let Some(t) = lower.strip_prefix("tag:") {
            (Scope::Tag, t.to_string())
        } else {
            (Scope::Anywhere, lower.clone())
        };
        let sites = if scope == Scope::Anywhere { account_kind::sites_named(&text) } else { Vec::new() };
        Term { raw: text.clone(), folded: fold(&text), scope, sites }
    }

    /// How well the term matches `text`: 0 for an exact match (folded), 1 for a typo.
    fn hit(&self, text: &str) -> Option<u32> {
        if text.is_empty() {
            return None;
        }
        if self.folded.is_empty() {
            // All punctuation ("@", "#"): as typed.
            return (!self.raw.is_empty() && contains_ic(text, &self.raw)).then_some(0);
        }
        let folded = fold(text);
        if folded.contains(&self.folded) {
            return Some(0);
        }
        let len = self.folded.chars().count();
        let budget = typo_budget(len);
        if budget == 0 {
            return None;
        }
        let close = |w: &str| {
            let wl = w.chars().count();
            wl.abs_diff(len) <= budget && distance(w, &self.folded) <= budget
        };
        // A whole word, or the whole text run together ("bankofamerca").
        (words(text).iter().any(|w| close(w)) || close(&folded)).then_some(1)
    }
}

fn parse(query: Option<&str>) -> Vec<Term> {
    query.map(|q| q.split_whitespace().map(Term::parse).filter(|t| !t.raw.is_empty() || t.scope == Scope::Anywhere).collect()).unwrap_or_default()
}

// ---------------------------------------------------------------------------- a secret

/// Field ids that hold a website.
const WEBSITE_FIELDS: &[&str] = &["url", "website", "rp_id", "endpoint", "admin_url", "login_url"];

/// A secret's text by how much a match there counts: name, website, username, notes, the rest.
struct Texts<'a> {
    name: &'a str,
    leaf: &'a str,
    websites: Vec<String>,
    /// The sites of its websites ("google.com"), for nicknames.
    sites: Vec<String>,
    username: Option<&'a str>,
    notes: Option<&'a str>,
    other: Vec<String>,
}

fn looks_like_address(v: &str) -> bool {
    let v = v.trim().to_ascii_lowercase();
    v.starts_with("https://") || v.starts_with("http://") || v.starts_with("androidapp://")
}

fn texts(s: &SecretInfo) -> Texts<'_> {
    let mut websites = Vec::new();
    let mut sites = Vec::new();
    let mut other = Vec::new();
    for (id, v) in &s.fields {
        // (A one-time code field's "on" marker isn't content.)
        if v == crate::types::TOTP_MARKER || v.trim().is_empty() {
            continue;
        }
        if WEBSITE_FIELDS.iter().any(|f| eq_ic(f, id)) || looks_like_address(v) {
            for a in crate::types::addresses(v) {
                websites.push(a.to_string());
                if let Some(host) = crate::doctor::host_of(a) {
                    // Its catalog name and nicknames ("American Express", "amex") and the sites that
                    // share its login ("youtube.com" for a Google login) count as its website too.
                    if let Some(site) = account_kind::site_for(&host) {
                        websites.push(site.name.clone());
                        websites.extend(site.aliases.iter().cloned());
                    }
                    let own = crate::sites::site_of(&host);
                    if let Some(g) = crate::related::group_of(&own) {
                        websites.push(g.name.to_string());
                        websites.extend(g.sites.iter().map(|x| x.to_string()));
                        sites.extend(g.sites.iter().map(|x| x.to_string()));
                    }
                    sites.push(own);
                }
            }
        } else {
            other.push(v.clone());
        }
    }
    if let Some(t) = &s.type_id {
        other.push(t.clone());
    }
    other.extend(s.tags.iter().cloned());
    // Custom fields' names (never their values, which are only in the encrypted value).
    other.extend(s.custom_fields.iter().map(|f| f.name.clone()));
    if let Some(kind) = &s.binary {
        // "binary", "file" or the kind ("PKCS#12", "keystore") finds secrets holding a file's bytes.
        other.push(format!("binary file {kind}"));
    }
    Texts {
        name: &s.name,
        leaf: s.name.rsplit('/').next().unwrap_or(&s.name),
        websites,
        sites,
        username: s.username.as_deref(),
        notes: s.notes.as_deref(),
        other,
    }
}

/// How well one term fits: lower is better. None: it doesn't.
fn term_score(t: &Term, s: &SecretInfo, x: &Texts) -> Option<u32> {
    match t.scope {
        Scope::Folder => return s.category.as_deref().and_then(|c| t.hit(c)).map(|q| q * 2),
        Scope::Type => return s.type_id.as_deref().and_then(|ty| t.hit(ty)).map(|q| q * 2),
        Scope::Tag => return s.tags.iter().filter_map(|tag| t.hit(tag)).min().map(|q| q * 2),
        Scope::Anywhere => {}
    }
    let mut best: Option<u32> = None;
    let mut offer = |tier: u32, q: Option<u32>| {
        if let Some(q) = q {
            let v = tier * 2 + q;
            best = Some(best.map_or(v, |b| b.min(v)));
        }
    };
    offer(0, t.hit(x.name));
    // A nickname: the site it names is in the secret's name, or the login is for that site.
    if !t.sites.is_empty() {
        let name = fold(x.name);
        if t.sites.iter().any(|site| account_kind::site_names(site).any(|n| n.len() >= 3 && name.contains(&n))) {
            offer(0, Some(0));
        }
        if t.sites.iter().any(|site| site.domains.iter().any(|d| x.sites.iter().any(|own| crate::sites::site_of(d) == *own))) {
            offer(1, Some(0));
        }
    }
    offer(1, x.websites.iter().filter_map(|w| t.hit(w)).min());
    offer(2, x.username.and_then(|u| t.hit(u)));
    offer(3, x.notes.and_then(|n| t.hit(n)));
    offer(4, x.other.iter().filter_map(|o| t.hit(o)).min());
    best
}

fn score_terms(terms: &[Term], s: &SecretInfo) -> Option<u32> {
    if terms.is_empty() {
        return Some(0);
    }
    let x = texts(s);
    let mut total = 0;
    for t in terms {
        total += term_score(t, s, &x)?;
    }
    // A name that starts with what was typed comes first among equals.
    let first = terms.iter().find(|t| t.scope == Scope::Anywhere).map(|t| t.folded.as_str()).unwrap_or("");
    let starts = !first.is_empty() && fold(x.leaf).starts_with(first);
    Some(total * 2 + u32::from(!starts))
}

/// How well `s` matches `query`: lower is better; None when it doesn't. An empty query matches
/// everything equally.
pub fn score(s: &SecretInfo, query: Option<&str>) -> Option<u32> {
    score_terms(&parse(query), s)
}

/// Whether `s` matches every word of `query` (see the module notes). An empty query matches.
pub fn matches(s: &SecretInfo, query: Option<&str>) -> bool {
    score(s, query).is_some()
}

/// The secrets matching `query`, best first (equals keep their order). Without a query, all of them
/// in their order.
pub fn rank<'a>(secrets: &'a [SecretInfo], query: Option<&str>) -> Vec<&'a SecretInfo> {
    rank_by(secrets, query, |s| s)
}

/// [`rank`] for anything that holds a secret's details.
pub fn rank_by<'a, T>(items: &'a [T], query: Option<&str>, info: impl Fn(&T) -> &SecretInfo) -> Vec<&'a T> {
    let terms = parse(query.filter(|q| !q.trim().is_empty()));
    let mut hits: Vec<(u32, usize, &T)> = items.iter().enumerate().filter_map(|(i, it)| score_terms(&terms, info(it)).map(|sc| (sc, i, it))).collect();
    hits.sort_by_key(|(sc, i, _)| (*sc, *i));
    hits.into_iter().map(|(_, _, it)| it).collect()
}

/// The secrets in `category` (exactly, when given) matching `query`, best first.
pub fn filter<'a>(secrets: &'a [SecretInfo], query: Option<&str>, category: Option<&str>) -> Vec<&'a SecretInfo> {
    rank(secrets, query)
        .into_iter()
        .filter(|s| category.is_none_or(|c| s.category.as_deref().is_some_and(|sc| eq_ic(sc, c))))
        .collect()
}

/// When `query` finds nothing: the same query with each word that matches nothing swapped for the
/// closest word in a secret's name or folder (or a catalog site's name), if that finds something.
/// "githbu" → "github". None when there's nothing close.
pub fn did_you_mean(secrets: &[SecretInfo], query: &str) -> Option<String> {
    let terms = parse(Some(query));
    if terms.is_empty() || secrets.iter().any(|s| score_terms(&terms, s).is_some()) {
        return None;
    }
    let mut vocabulary: Vec<String> = Vec::new();
    for s in secrets {
        for w in words(&s.name) {
            if w.chars().count() >= 3 && !vocabulary.contains(&w) {
                vocabulary.push(w);
            }
        }
        let x = texts(s);
        for w in x.websites.iter().filter(|w| !looks_like_address(w)).flat_map(|w| words(w)) {
            if w.chars().count() >= 3 && !vocabulary.contains(&w) {
                vocabulary.push(w);
            }
        }
    }
    let mut changed = false;
    let mut out: Vec<String> = Vec::new();
    for (word, t) in query.split_whitespace().zip(&terms) {
        let alone = std::slice::from_ref(t);
        let found = t.scope != Scope::Anywhere || secrets.iter().any(|s| score_terms(alone, s).is_some());
        if found {
            out.push(word.to_string());
            continue;
        }
        let len = t.folded.chars().count();
        if len < 3 {
            return None;
        }
        let allowed = (len / 3).max(1);
        let best = vocabulary.iter().map(|w| (distance(w, &t.folded), w)).filter(|(d, _)| *d <= allowed).min_by(|a, b| a.0.cmp(&b.0).then(a.1.len().cmp(&b.1.len())).then(a.1.cmp(b.1)));
        let (_, w) = best?;
        out.push(w.clone());
        changed = true;
    }
    let suggestion = out.join(" ");
    let suggested = parse(Some(&suggestion));
    (changed && secrets.iter().any(|s| score_terms(&suggested, s).is_some())).then_some(suggestion)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_kind::tests::info;

    fn with(name: &str, user: Option<&str>, url: Option<&str>, notes: Option<&str>) -> SecretInfo {
        let mut s = info(name, Some("login"), user, url);
        s.notes = notes.map(str::to_string);
        s
    }

    fn names(found: Vec<&SecretInfo>) -> Vec<&str> {
        found.into_iter().map(|s| s.name.as_str()).collect()
    }

    fn vault() -> Vec<SecretInfo> {
        vec![
            with("Investing/E-TRADE", Some("me@example.com"), Some("https://us.etrade.com"), None),
            with("Personal/American Express", None, None, None),
            with("Personal/card", Some("alex"), Some("https://www.americanexpress.com/login"), None),
            with("Bank of America", None, None, None),
            with("Social/X", Some("@alex"), Some("https://x.com"), None),
            with("Mail/Google", Some("alex@gmail.com"), Some("https://accounts.google.com"), None),
            with("Café Rouge", None, None, Some("table booking")),
            with("Work/github", Some("alex-work"), Some("https://github.com"), None),
            with("Notes about netflix", None, None, None),
            with("Streaming", Some("netflix-family"), None, Some("netflix login")),
        ]
    }

    #[test]
    fn folds_case_accents_spaces_and_punctuation() {
        let v = vault();
        assert_eq!(fold("E*TRADE"), "etrade");
        assert_eq!(fold("Café Rouge"), "caferouge");
        assert_eq!(names(rank(&v, Some("etrade"))), vec!["Investing/E-TRADE"]);
        assert_eq!(names(rank(&v, Some("E-Trade"))), vec!["Investing/E-TRADE"]);
        assert_eq!(names(rank(&v, Some("e trade"))), vec!["Investing/E-TRADE"], "each word matches");
        assert_eq!(names(rank(&v, Some("cafe"))), vec!["Café Rouge"]);
        assert_eq!(names(rank(&v, Some("bankofamerica"))), vec!["Bank of America"]);
    }

    #[test]
    fn nicknames_find_names_and_sites() {
        let v = vault();
        let amex = names(rank(&v, Some("amex")));
        assert_eq!(amex, vec!["Personal/American Express", "Personal/card"], "the name first, then the login saved for the site");
        assert_eq!(names(rank(&v, Some("bofa"))), vec!["Bank of America"]);
        assert_eq!(names(rank(&v, Some("twitter"))), vec!["Social/X"]);
        assert_eq!(names(rank(&v, Some("youtube"))), vec!["Mail/Google"], "a site that shares the login");
        assert_eq!(names(rank(&v, Some("Microsoft"))), Vec::<&str>::new());
    }

    #[test]
    fn typos_on_longer_words_only() {
        let v = vault();
        assert_eq!(names(rank(&v, Some("githbu"))), vec!["Work/github"], "two letters swapped");
        assert_eq!(names(rank(&v, Some("netflx"))).first(), Some(&"Notes about netflix"));
        assert_eq!(names(rank(&v, Some("bank of amercia"))), vec!["Bank of America"]);
        assert!(rank(&v, Some("gitb")).is_empty(), "under 5 letters, no typos");
        assert!(rank(&v, Some("gitlab")).is_empty(), "two off isn't one");
        assert_eq!(distance("github", "githbu"), 1);
        assert_eq!(distance("kitten", "sitting"), 3);
    }

    #[test]
    fn ranks_name_then_website_then_username_then_notes() {
        let v = vec![
            with("notes-hit", None, None, Some("acme")),
            with("user-hit", Some("acme-admin"), None, None),
            with("site-hit", None, Some("https://acme.example"), None),
            with("Acme", None, None, None),
            with("old acme", None, None, None),
        ];
        assert_eq!(names(rank(&v, Some("acme"))), vec!["Acme", "old acme", "site-hit", "user-hit", "notes-hit"]);
        // In the same place, an exact match beats a typo.
        let v = vec![with("Netflox", None, None, None), with("Netflix", None, None, None)];
        assert_eq!(names(rank(&v, Some("netflix"))), vec!["Netflix", "Netflox"]);
    }

    #[test]
    fn did_you_mean_offers_the_closest_name() {
        let v = vault();
        assert_eq!(did_you_mean(&v, "githbuu"), Some("github".into()), "too far off to match, close enough to suggest");
        assert_eq!(did_you_mean(&v, "work githbuu"), Some("work github".into()));
        assert_eq!(did_you_mean(&v, "cafr"), Some("cafe".into()));
        assert_eq!(did_you_mean(&v, "rouje"), None, "a typo already matches");
        assert_eq!(did_you_mean(&v, "github"), None, "it already finds something");
        assert_eq!(did_you_mean(&v, "zzzzzz"), None);
        assert_eq!(did_you_mean(&v, "qq"), None);
    }

    #[test]
    fn tags() {
        let mut v = vault();
        let mut imported = info("Personal/bank", Some("login"), None, None);
        imported.tags = vec!["1password".into(), "Work Stuff".into()];
        v.push(imported);
        assert_eq!(names(rank(&v, Some("tag:1password"))), vec!["Personal/bank"]);
        assert_eq!(names(rank(&v, Some("1password"))), vec!["Personal/bank"], "other words match tags too");
        assert_eq!(names(rank(&v, Some("tag:workstuff"))), vec!["Personal/bank"]);
        assert!(rank(&v, Some("tag:github")).is_empty(), "tag: looks at tags only");
    }

    #[test]
    fn custom_field_names() {
        let mut v = vault();
        let mut bank = info("Personal/bank", Some("login"), None, None);
        bank.custom_fields = vec![crate::custom_fields::CustomFieldName { name: "Member number".into(), hidden: false }];
        v.push(bank);
        assert_eq!(names(rank(&v, Some("member number"))), vec!["Personal/bank"]);
    }

    #[test]
    fn folders_types_and_values() {
        let mut v = vault();
        v.push(info("db/prod", Some("database"), None, None));
        assert_eq!(names(rank(&v, Some("cat:work"))), vec!["Work/github"]);
        assert_eq!(names(rank(&v, Some("type:data"))), vec!["db/prod"]);
        assert_eq!(names(filter(&v, Some("github"), Some("work"))), vec!["Work/github"]);
        assert_eq!(names(filter(&v, Some("github"), Some("social"))), Vec::<&str>::new());
        assert_eq!(rank(&v, None).len(), v.len());
        assert_eq!(rank(&v, Some("   ")).len(), v.len());
        let mut coded = info("otp", Some("login"), None, None);
        coded.fields.insert("totp".into(), crate::types::TOTP_MARKER.into());
        assert!(!matches(&coded, Some(crate::types::TOTP_MARKER)), "the code marker isn't content");
        assert!(matches(&v[4], Some("@alex")));
    }
}
