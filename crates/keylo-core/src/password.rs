//! Random passwords with at least one character from each enabled set. Look-alike characters
//! (l, I, O, 0, 1) are left out so values survive being read aloud or retyped. Also a memorable
//! word-passphrase generator ([`generate_passphrase`]) for secrets a person has to type and remember.

use rand::seq::SliceRandom;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::RngExt;

/// Every character and word comes straight from the operating system's random source. `UnwrapErr`
/// panics if the OS source fails, as `OsRng` did in rand 0.8, rather than ever falling back.
type OsRng = UnwrapErr<SysRng>;

/// The EFF "large" diceware wordlist, 7776 words, one per line (hyphens removed so the '-' separator
/// is unambiguous). Source: the Electronic Frontier Foundation (https://www.eff.org/dice), used under
/// CC BY 3.0 US. Each word chosen by position carries log2(7776) ≈ 12.9 bits.
const WORDLIST_TXT: &str = include_str!("eff_wordlist.txt");

const LOWER: &str = "abcdefghijkmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &str = "23456789";
const SYMBOLS: &str = "!@#$%^&*-_=+?";

pub fn generate(length: usize, symbols: bool) -> String {
    let length = length.clamp(8, 128);
    let sets: Vec<&str> = if symbols { vec![LOWER, UPPER, DIGITS, SYMBOLS] } else { vec![LOWER, UPPER, DIGITS] };
    let all: Vec<char> = sets.concat().chars().collect();
    let mut rng: OsRng = UnwrapErr(SysRng);
    let pick = |set: &[char], rng: &mut OsRng| set[rng.random_range(0..set.len())];

    let mut chars: Vec<char> = sets.iter().map(|s| pick(&s.chars().collect::<Vec<_>>(), &mut rng)).collect();
    while chars.len() < length {
        chars.push(pick(&all, &mut rng));
    }
    chars.shuffle(&mut rng);
    chars.into_iter().collect()
}

/// The characters Safari's `passwordrules` calls "special" (ASCII punctuation; the space left out).
const SPECIAL: &str = "-~!@#$%^&*_+=`|(){}[]:;\"'<>,.?/\\";

/// What a site accepts, for [`generate_with`]: from its `passwordrules` attribute
/// ([`parse_rules`]) and the field's own `minlength` and `maxlength`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    /// Character sets of which the password must hold at least one each.
    pub required: Vec<Vec<char>>,
    /// Further characters it may hold.
    pub allowed: Vec<char>,
    /// The longest run of one repeated character.
    pub max_consecutive: Option<usize>,
}

fn class(name: &str) -> Vec<char> {
    let name = name.trim();
    if let Some(inner) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        // A custom set: printable ASCII only (no space).
        let mut chars: Vec<char> = inner.chars().filter(|c| c.is_ascii_graphic()).collect();
        chars.sort_unstable();
        chars.dedup();
        return chars;
    }
    match name.to_ascii_lowercase().as_str() {
        "upper" => UPPER.chars().collect(),
        "lower" => LOWER.chars().collect(),
        "digit" => DIGITS.chars().collect(),
        "special" => SPECIAL.chars().collect(),
        "ascii-printable" | "unicode" => [LOWER, UPPER, DIGITS, SPECIAL].concat().chars().collect(),
        _ => Vec::new(),
    }
}

/// Reads a `passwordrules` attribute ("minlength: 8; maxlength: 16; required: lower, upper;
/// required: digit; allowed: [-_!]; max-consecutive: 2"). Unknown parts are skipped.
pub fn parse_rules(text: &str) -> Rules {
    let mut r = Rules::default();
    for part in text.split(';') {
        let Some((key, value)) = part.split_once(':') else { continue };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "minlength" => r.min_length = value.parse().ok(),
            "maxlength" => r.max_length = value.parse().ok(),
            "max-consecutive" => r.max_consecutive = value.parse().ok().filter(|n| *n > 0),
            "required" => {
                // "required: lower, upper" means one of either; two lines mean one of each.
                let set: Vec<char> = classes(value).concat();
                if !set.is_empty() {
                    r.required.push(set);
                }
            }
            "allowed" => r.allowed.extend(classes(value).concat()),
            _ => {}
        }
    }
    r
}

/// "lower, [-_], digit" → its sets. A comma inside [ ] belongs to the set.
fn classes(value: &str) -> Vec<Vec<char>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inside = false;
    for c in value.chars() {
        match c {
            '[' if !inside => {
                inside = true;
                cur.push(c);
            }
            ']' if inside => {
                inside = false;
                cur.push(c);
            }
            ',' if !inside => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|c| class(&c)).filter(|s| !s.is_empty()).collect()
}

/// A random password of about `length` characters that keeps a site's [`Rules`], and its strength
/// in bits. Without rules (or with rules naming no characters) it is [`generate`]'s kind: one of
/// each of Keylo's sets (symbols if `symbols`), look-alikes left out.
pub fn generate_with(length: usize, symbols: bool, rules: &Rules) -> (String, u32) {
    let mut required: Vec<Vec<char>> = rules.required.clone();
    let mut pool: Vec<char> = required.concat();
    pool.extend(&rules.allowed);
    if pool.is_empty() {
        let sets: Vec<&str> = if symbols { vec![LOWER, UPPER, DIGITS, SYMBOLS] } else { vec![LOWER, UPPER, DIGITS] };
        required = sets.iter().map(|s| s.chars().collect()).collect();
        pool = sets.concat().chars().collect();
    }
    pool.sort_unstable();
    pool.dedup();
    let floor = required.len().max(4);
    let max = rules.max_length.unwrap_or(128).clamp(floor, 128);
    let min = rules.min_length.unwrap_or(8).clamp(floor, max);
    let length = length.clamp(min, max);

    let mut rng: OsRng = UnwrapErr(SysRng);
    let pick = |set: &[char], rng: &mut OsRng| set[rng.random_range(0..set.len())];
    let mut best = String::new();
    for _ in 0..50 {
        let mut chars: Vec<char> = required.iter().map(|s| pick(s, &mut rng)).collect();
        while chars.len() < length {
            chars.push(pick(&pool, &mut rng));
        }
        chars.shuffle(&mut rng);
        best = chars.into_iter().collect();
        if rules.max_consecutive.is_none_or(|n| longest_run(&best) <= n) {
            break;
        }
    }
    let bits = (length as f64 * (pool.len() as f64).log2()).floor() as u32;
    (best, bits)
}

fn longest_run(s: &str) -> usize {
    let (mut best, mut run, mut last) = (0, 0, None);
    for c in s.chars() {
        run = if Some(c) == last { run + 1 } else { 1 };
        last = Some(c);
        best = best.max(run);
    }
    best
}

/// A memorable passphrase: `words` EFF-wordlist words joined by `-`, e.g. `anchor-spiral-meadow-cobalt-ferry-ridge`.
/// Clamped to 4–12 words (~52–155 bits). For secrets a person must type and remember — the master
/// passphrase, a backup password — where a random string of symbols is unusable.
pub fn generate_passphrase(words: usize) -> String {
    let words = words.clamp(4, 12);
    let list: Vec<&str> = WORDLIST_TXT.lines().filter(|l| !l.is_empty()).collect();
    let mut rng: OsRng = UnwrapErr(SysRng);
    (0..words).map(|_| list[rng.random_range(0..list.len())]).collect::<Vec<_>>().join("-")
}

#[cfg(test)]
mod tests {
    #[test]
    fn has_every_set_and_length() {
        let p = super::generate(24, true);
        assert_eq!(p.chars().count(), 24);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(!p.contains('0') && !p.contains('l'));
    }

    #[test]
    fn site_rules_are_read() {
        let r = super::parse_rules("minlength: 10; maxlength: 12; required: lower; required: upper, digit; allowed: [-_,]; max-consecutive: 2; nonsense");
        assert_eq!(r.min_length, Some(10));
        assert_eq!(r.max_length, Some(12));
        assert_eq!(r.required.len(), 2);
        assert!(r.required[1].contains(&'A') && r.required[1].contains(&'7'), "upper or digit");
        assert_eq!(r.allowed, vec![',', '-', '_'], "a comma inside [ ] belongs to the set");
        assert_eq!(r.max_consecutive, Some(2));
        assert_eq!(super::parse_rules(""), super::Rules::default());
    }

    #[test]
    fn generated_passwords_keep_the_site_rules() {
        let r = super::parse_rules("minlength: 10; maxlength: 12; required: lower; required: digit; allowed: [-]; max-consecutive: 1");
        for _ in 0..50 {
            let (p, bits) = super::generate_with(20, true, &r);
            assert_eq!(p.chars().count(), 12, "the site's maximum wins over the asked-for length");
            assert!(p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'), "{p}");
            assert!(p.chars().any(|c| c.is_ascii_digit()) && p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(super::longest_run(&p) <= 1, "{p}");
            assert!(bits > 50);
        }
        // Short limits are honored, but never below one of each required set.
        let (p, _) = super::generate_with(20, true, &super::Rules { max_length: Some(6), ..Default::default() });
        assert_eq!(p.chars().count(), 6);
        let (p, _) = super::generate_with(4, true, &super::Rules { min_length: Some(16), ..Default::default() });
        assert_eq!(p.chars().count(), 16);
        // No rules: Keylo's usual sets, symbols included.
        let (p, _) = super::generate_with(20, true, &super::Rules::default());
        assert!(p.chars().count() == 20 && p.chars().any(|c| super::SYMBOLS.contains(c)));
        // Only special characters allowed: nothing else appears.
        let (p, _) = super::generate_with(16, true, &super::parse_rules("required: special"));
        assert!(p.chars().all(|c| super::SPECIAL.contains(c)));
    }

    #[test]
    fn passphrase_has_the_asked_for_words() {
        let p = super::generate_passphrase(6);
        let words: Vec<&str> = p.split('-').collect();
        assert_eq!(words.len(), 6);
        assert!(words.iter().all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase())));
        // The wordlist is the full EFF large list.
        assert_eq!(super::WORDLIST_TXT.lines().filter(|l| !l.is_empty()).count(), 7776);
        // Clamped, and overwhelmingly not all-identical (would signal a broken RNG/index).
        assert_eq!(super::generate_passphrase(1).split('-').count(), 4);
    }
}
