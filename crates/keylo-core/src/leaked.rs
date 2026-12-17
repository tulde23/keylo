//! **Leaked passwords**: whether a password is in a known data breach, from Have I Been Pwned's
//! Pwned Passwords. Only when the person asks for it: it's the one password check that goes online.
//!
//! The password never leaves this device, and neither does its full hash. Keylo sends the first 5 of
//! the 40 characters of its SHA-1 hash; the service answers with the rest of every leaked hash that
//! starts that way (hundreds), and Keylo looks for a match here. It asks for padded answers, so their
//! size doesn't give away which prefix was asked for. No names, usernames or websites are sent.
//!
//! SHA-1 is the service's format, not a protection: what protects the password is sending so little.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use sha1::{Digest, Sha1};

const SERVICE: &str = "https://api.pwnedpasswords.com/range/";
/// How much of the hash is sent.
const PREFIX: usize = 5;
/// Requests at once.
const WORKERS: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(15);
/// An answer is about 40 KB, or 80 KB padded.
const MAX_ANSWER: u64 = 4 * 1024 * 1024;

/// A password's SHA-1 in the service's form (40 uppercase hex characters). Compared here; only its
/// first 5 characters are ever sent.
pub fn hash(password: &str) -> String {
    hex::encode_upper(Sha1::digest(password.as_bytes()))
}

/// What a lookup found.
#[derive(Debug, Default)]
pub struct Found {
    /// How many times each leaked hash was seen. A hash that isn't here wasn't found, or wasn't
    /// looked up: see `error`.
    pub seen: BTreeMap<String, u64>,
    /// Why some couldn't be looked up.
    pub error: Option<String>,
}

/// Looks `hashes` up.
pub fn look_up(hashes: &BTreeSet<String>) -> Found {
    look_up_at(SERVICE, hashes)
}

fn look_up_at(service: &str, hashes: &BTreeSet<String>) -> Found {
    // In order of the prefix, so the order says nothing about the vault.
    let prefixes: Vec<&str> = hashes.iter().filter_map(|h| h.get(..PREFIX)).collect::<BTreeSet<_>>().into_iter().collect();
    let agent = ureq::Agent::new_with_config(crate::net::agent_config(TIMEOUT).max_redirects(0).build());
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let found = Mutex::new(Found::default());
    std::thread::scope(|s| {
        for _ in 0..WORKERS.min(prefixes.len()) {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let Some(prefix) = prefixes.get(next.fetch_add(1, Ordering::Relaxed)) else { break };
                    match ask(&agent, service, prefix) {
                        Ok(answer) => {
                            let leaked = parse(prefix, &answer);
                            let mut found = found.lock().unwrap();
                            found.seen.extend(leaked.into_iter().filter(|(h, _)| hashes.contains(h)));
                        }
                        Err(e) => {
                            // Offline, most likely: don't wait for every other one to fail too.
                            stop.store(true, Ordering::Relaxed);
                            found.lock().unwrap().error.get_or_insert(e);
                        }
                    }
                }
            });
        }
    });
    found.into_inner().unwrap()
}

fn ask(agent: &ureq::Agent, service: &str, prefix: &str) -> Result<String, String> {
    let mut answer = agent.get(format!("{service}{prefix}")).header("Add-Padding", "true").call().map_err(|e| match e {
        ureq::Error::StatusCode(code) => format!("Have I Been Pwned answered with an error ({code}). Try again later."),
        ureq::Error::Timeout(_) => "Have I Been Pwned took too long to answer. Try again later.".to_string(),
        _ => "Couldn't reach Have I Been Pwned. Check your internet connection.".to_string(),
    })?;
    // A redirect (a hotel's sign-in page, say) isn't an answer, and must not read as "no leaks".
    if answer.status() != 200 {
        return Err("Couldn't reach Have I Been Pwned: something on the network answered instead.".into());
    }
    let text = answer.body_mut().with_config().limit(MAX_ANSWER).read_to_string().map_err(|_| "Have I Been Pwned's answer was cut short. Try again later.".to_string())?;
    // Every prefix has hundreds of leaked hashes, so an answer with none isn't from the service.
    if parse(prefix, &text).is_empty() {
        return Err("Couldn't read Have I Been Pwned's answer. Try again later.".into());
    }
    Ok(text)
}

/// The leaked hashes in an answer ("<35 hex characters>:<times seen>" lines). Padding is seen 0 times.
fn parse(prefix: &str, answer: &str) -> Vec<(String, u64)> {
    answer
        .lines()
        .filter_map(|l| {
            let (rest, count) = l.trim().split_once(':')?;
            let count: u64 = count.trim().parse().ok().filter(|c| *c > 0)?;
            (rest.len() == 40 - PREFIX && rest.bytes().all(|b| b.is_ascii_hexdigit())).then(|| (format!("{prefix}{}", rest.to_ascii_uppercase()), count))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Arc;

    /// A stand-in service: gives `answer` to everything, and keeps what it was sent.
    fn service(status: &'static str, answer: String) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/range/", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                log.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
            }
        });
        (url, asked)
    }

    #[test]
    fn the_hash_is_the_services() {
        assert_eq!(hash("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn a_leaked_password_is_found_and_only_five_characters_are_sent() {
        let (bad, good) = (hash("password"), hash("a made-up one nobody leaked"));
        // The same rest for both prefixes: only "password" has it. The good one's is padding.
        let (url, asked) = service("200 OK", format!("{}:42\r\n{}:0\r\n", &bad[5..], &good[5..]));
        let found = look_up_at(&url, &BTreeSet::from([bad.clone(), good.clone()]));
        assert_eq!(found.error, None);
        assert_eq!(found.seen, BTreeMap::from([(bad.clone(), 42)]));
        let asked = asked.lock().unwrap();
        assert_eq!(asked.len(), 2);
        for r in asked.iter() {
            let first = r.lines().next().unwrap();
            assert!(first == format!("GET /range/{} HTTP/1.1", &bad[..5]) || first == format!("GET /range/{} HTTP/1.1", &good[..5]), "{first}");
            assert!(r.to_lowercase().contains("add-padding: true"));
            assert!(!r.contains(&bad[5..]) && !r.contains(&good[5..]) && !r.contains("password"));
        }
    }

    #[test]
    fn an_answer_that_isnt_the_services_is_an_error_not_a_clean_result() {
        let hashes = BTreeSet::from([hash("password")]);
        for (status, body) in [("200 OK", "<html>Sign in to the hotel</html>"), ("302 Found", ""), ("503 Service Unavailable", ""), ("200 OK", "")] {
            let (url, _) = service(status, body.to_string());
            let found = look_up_at(&url, &hashes);
            assert!(found.error.is_some() && found.seen.is_empty(), "{status} {body}");
        }
        // Nothing is listening.
        assert!(look_up_at("http://127.0.0.1:1/range/", &hashes).error.is_some());
        // Nothing to look up asks nothing.
        assert!(look_up_at("http://127.0.0.1:1/range/", &BTreeSet::new()).error.is_none());
    }

    /// The real service. `cargo test -p keylo-core -- --ignored leaked::`.
    #[test]
    #[ignore = "needs the network"]
    fn the_real_service_knows_a_famous_password() {
        let (bad, good) = (hash("password"), hash(&crate::password::generate(40, true)));
        let found = look_up(&BTreeSet::from([bad.clone(), good.clone()]));
        assert_eq!(found.error, None);
        assert!(found.seen[&bad] > 1_000_000 && !found.seen.contains_key(&good));
    }
}
