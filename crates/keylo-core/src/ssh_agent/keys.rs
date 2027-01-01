//! SSH private keys: reading them (OpenSSH's own format, and the older PEM ones) and signing with
//! them for the agent.
//!
//! **Formats.** `-----BEGIN OPENSSH PRIVATE KEY-----` (what `ssh-keygen` writes), read with the
//! `ssh-key` crate and decrypted with the secret's stored passphrase when it has one. And the PEM
//! formats older keys use: `RSA PRIVATE KEY` (PKCS#1), `EC PRIVATE KEY` (SEC1) and `PRIVATE KEY`
//! (PKCS#8). Encrypted PEM keys (`Proc-Type: 4,ENCRYPTED`, `ENCRYPTED PRIVATE KEY`) aren't read: the
//! message says to convert them with `ssh-keygen -p`.
//!
//! **Signing** is done with aws-lc-rs: Ed25519, ECDSA on P-256, P-384 and P-521, and RSA with
//! SHA-256 or SHA-512 (`rsa-sha2-256`, `rsa-sha2-512`). RSA with SHA-1 (`ssh-rsa` signatures) is
//! refused: OpenSSH stopped using it in 8.8.
//!
//! A key is decrypted only to sign and dropped right after: [`AgentKey`] holds aws-lc-rs key pairs,
//! which wipe their memory when freed, and every buffer that holds private bytes here is
//! [`Zeroizing`].

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, RsaKeyPair};
use base64::Engine;
use num_bigint::BigUint;
use ssh_key::private::{EcdsaKeypair, KeypairData};
use zeroize::Zeroizing;

use super::wire::Writer;

/// The agent protocol's flags on a sign request for an RSA key.
pub const RSA_SHA2_256: u32 = 2;
pub const RSA_SHA2_512: u32 = 4;

/// Why a key couldn't be used. The text is shown to people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(text: impl Into<String>) -> KeyError {
    KeyError(text.into())
}

enum Kind {
    Ed25519(Ed25519KeyPair),
    Ecdsa { pair: EcdsaKeyPair, curve: &'static str },
    Rsa(RsaKeyPair),
}

/// A private key ready to sign, and its public key in the SSH wire format.
pub struct AgentKey {
    kind: Kind,
    public: Vec<u8>,
}

impl std::fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentKey").field("algorithm", &self.algorithm()).finish_non_exhaustive()
    }
}

impl AgentKey {
    /// Reads a private key in any supported format. `passphrase` decrypts an encrypted OpenSSH key.
    pub fn parse(text: &str, passphrase: Option<&str>) -> Result<AgentKey, KeyError> {
        let text = text.trim();
        let label = pem_label(text).ok_or_else(|| err("This isn't a private key: it should start with -----BEGIN … PRIVATE KEY-----."))?;
        match label {
            "OPENSSH PRIVATE KEY" => from_openssh(text, passphrase),
            "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "PRIVATE KEY" => {
                if text.contains("Proc-Type:") {
                    return Err(err(ENCRYPTED_PEM));
                }
                let der = pem_body(text)?;
                from_der(label, &der)
            }
            "ENCRYPTED PRIVATE KEY" => Err(err(ENCRYPTED_PEM)),
            other => Err(err(format!("Keylo can't use a \"{other}\" key with SSH."))),
        }
    }

    /// The public key, in the SSH wire format (what the agent lists, and what a sign request names).
    pub fn public_blob(&self) -> &[u8] {
        &self.public
    }

    /// The public key as an `authorized_keys` line ("ssh-ed25519 AAAA… comment").
    pub fn public_openssh(&self, comment: &str) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(&self.public);
        let line = format!("{} {b64}", self.algorithm());
        if comment.trim().is_empty() { line } else { format!("{line} {}", comment.trim()) }
    }

    /// The key's algorithm name ("ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa").
    pub fn algorithm(&self) -> &'static str {
        match &self.kind {
            Kind::Ed25519(_) => "ssh-ed25519",
            Kind::Ecdsa { curve, .. } => match *curve {
                "nistp256" => "ecdsa-sha2-nistp256",
                "nistp384" => "ecdsa-sha2-nistp384",
                _ => "ecdsa-sha2-nistp521",
            },
            Kind::Rsa(_) => "ssh-rsa",
        }
    }

    /// Signs `data` and returns the signature in the SSH wire format. `flags` choose the hash for an
    /// RSA key; without one, RSA asks for SHA-1, which Keylo refuses.
    pub fn sign(&self, data: &[u8], flags: u32) -> Result<Vec<u8>, KeyError> {
        let rng = SystemRandom::new();
        let mut out = Writer::new();
        match &self.kind {
            Kind::Ed25519(pair) => {
                out.string(b"ssh-ed25519");
                out.string(pair.sign(data).as_ref());
            }
            Kind::Ecdsa { pair, .. } => {
                let sig = pair.sign(&rng, data).map_err(|_| err("Keylo couldn't sign with this key."))?;
                // FIXED signing gives r and s back to back, each the curve's size.
                let raw = sig.as_ref();
                let (r, s) = raw.split_at(raw.len() / 2);
                let mut inner = Writer::new();
                inner.mpint(r);
                inner.mpint(s);
                out.string(self.algorithm().as_bytes());
                out.string(&inner.into_bytes());
            }
            Kind::Rsa(pair) => {
                let (name, alg): (&str, &'static dyn signature::RsaEncoding) = if flags & RSA_SHA2_512 != 0 {
                    ("rsa-sha2-512", &signature::RSA_PKCS1_SHA512)
                } else if flags & RSA_SHA2_256 != 0 {
                    ("rsa-sha2-256", &signature::RSA_PKCS1_SHA256)
                } else {
                    return Err(err("This program asked for an RSA signature with SHA-1, which Keylo doesn't make. Update OpenSSH (8.8 or later uses SHA-2)."));
                };
                let mut sig = vec![0u8; pair.public_modulus_len()];
                pair.sign(alg, &rng, data, &mut sig).map_err(|_| err("Keylo couldn't sign with this key."))?;
                out.string(name.as_bytes());
                out.string(&sig);
            }
        }
        Ok(out.into_bytes())
    }
}

/// The kind of key [`generate`] makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewKind {
    /// The default: short, fast, and what GitHub and GitLab suggest.
    Ed25519,
    /// For servers that take only RSA.
    Rsa4096,
}

/// Makes a new key: its private key in OpenSSH's format (what `ssh-keygen` writes; no passphrase,
/// as Keylo's vault protects it) and its public key line, ending in `comment`. The private key is
/// read back and used to sign before it's returned, so what's saved is what the agent can use.
pub fn generate(kind: NewKind, comment: &str) -> Result<(Zeroizing<String>, String), KeyError> {
    use ssh_key::private::{Ed25519Keypair, RsaKeypair, RsaPrivateKey};
    let failed = || err("Keylo couldn't make the key.");
    let data = match kind {
        NewKind::Ed25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            aws_lc_rs::rand::fill(&mut *seed).map_err(|_| failed())?;
            let pair = Ed25519KeyPair::from_seed_unchecked(&*seed).map_err(|_| failed())?;
            // ssh-key takes the seed and the public key together.
            let mut both = Zeroizing::new([0u8; 64]);
            both[..32].copy_from_slice(&*seed);
            both[32..].copy_from_slice(pair.public_key().as_ref());
            KeypairData::Ed25519(Ed25519Keypair::from_bytes(&both).map_err(|_| failed())?)
        }
        NewKind::Rsa4096 => {
            use aws_lc_rs::encoding::AsDer;
            let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa4096).map_err(|_| failed())?;
            let pkcs8 = pair.as_der().map_err(|_| failed())?;
            // PKCS#8 holds PKCS#1: version, n, e, d, p, q, dp, dq, qinv.
            let ints = pkcs1_integers(pkcs8.as_ref()).ok_or_else(failed)?;
            let m = |b: &[u8]| ssh_key::Mpint::from_bytes(b).map_err(|_| failed());
            let public = ssh_key::public::RsaPublicKey::new(m(ints[2])?, m(ints[1])?).map_err(|_| failed())?;
            let private = RsaPrivateKey::new(m(ints[3])?, m(ints[8])?, m(ints[4])?, m(ints[5])?).map_err(|_| failed())?;
            KeypairData::Rsa(RsaKeypair::new(public, private).map_err(|_| failed())?)
        }
    };
    let key = ssh_key::PrivateKey::new(data, comment.trim()).map_err(|_| failed())?;
    let private = key.to_openssh(ssh_key::LineEnding::LF).map_err(|_| failed())?;
    let public = key.public_key().to_openssh().map_err(|_| failed())?;
    let back = AgentKey::parse(&private, None)?;
    if back.public_blob() != key.public_key().to_bytes().map_err(|_| failed())?.as_slice() || back.sign(b"check", RSA_SHA2_512).is_err() {
        return Err(failed());
    }
    Ok((Zeroizing::new(private.to_string()), public))
}

/// One DER element: its tag, its contents and what follows it.
fn der_next(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |acc, &x| (acc << 8) | x as usize);
        rest = &rest[n..];
        len
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The integers of the PKCS#1 key inside a PKCS#8 one.
fn pkcs1_integers(pkcs8: &[u8]) -> Option<Vec<&[u8]>> {
    let (0x30, outer, _) = der_next(pkcs8)? else { return None };
    let (0x02, _, rest) = der_next(outer)? else { return None };
    let (0x30, _, rest) = der_next(rest)? else { return None };
    let (0x04, pkcs1, _) = der_next(rest)? else { return None };
    let (0x30, mut seq, _) = der_next(pkcs1)? else { return None };
    let mut ints = Vec::new();
    while !seq.is_empty() {
        let (0x02, int, rest) = der_next(seq)? else { return None };
        ints.push(int);
        seq = rest;
    }
    (ints.len() == 9).then_some(ints)
}

const ENCRYPTED_PEM: &str = "Keylo can't open this older encrypted key format. Convert it once with `ssh-keygen -p -f <file>` (it rewrites the key in OpenSSH's format, with the same passphrase), then save the new file's contents in Keylo.";

/// The label of the first PEM block ("OPENSSH PRIVATE KEY"), if `text` starts with one.
fn pem_label(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("-----BEGIN ")?;
    let end = rest.find("-----")?;
    Some(&rest[..end])
}

/// The decoded body of the first PEM block (headers skipped).
fn pem_body(text: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let mut b64 = Zeroizing::new(String::new());
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with("-----BEGIN ") {
            inside = true;
        } else if line.starts_with("-----END ") {
            break;
        } else if inside && !line.contains(':') {
            b64.push_str(line);
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| err("This key's text is damaged (it isn't valid base64)."))
}

fn from_openssh(text: &str, passphrase: Option<&str>) -> Result<AgentKey, KeyError> {
    let mut key = ssh_key::PrivateKey::from_openssh(text).map_err(|e| err(format!("Keylo couldn't read this key ({e}).")))?;
    if key.is_encrypted() {
        let Some(pass) = passphrase.filter(|p| !p.is_empty()) else {
            return Err(err("This key has a passphrase. Save it in the key's Passphrase field."));
        };
        key = key.decrypt(pass.as_bytes()).map_err(|_| err("This key's passphrase is wrong. Check the key's Passphrase field."))?;
    }
    let public = key.public_key().to_bytes().map_err(|e| err(format!("Keylo couldn't read this key's public part ({e}).")))?;
    let kind = match key.key_data() {
        KeypairData::Ed25519(k) => {
            let seed = Zeroizing::new(k.private.to_bytes());
            Kind::Ed25519(Ed25519KeyPair::from_seed_and_public_key(seed.as_ref(), k.public.as_ref()).map_err(|_| err(DAMAGED))?)
        }
        KeypairData::Ecdsa(k) => {
            let (alg, curve, private, point): (&'static EcdsaSigningAlgorithm, _, &[u8], &[u8]) = match k {
                EcdsaKeypair::NistP256 { public, private } => (&signature::ECDSA_P256_SHA256_FIXED_SIGNING, "nistp256", private.as_slice(), public.as_bytes()),
                EcdsaKeypair::NistP384 { public, private } => (&signature::ECDSA_P384_SHA384_FIXED_SIGNING, "nistp384", private.as_slice(), public.as_bytes()),
                EcdsaKeypair::NistP521 { public, private } => (&signature::ECDSA_P521_SHA512_FIXED_SIGNING, "nistp521", private.as_slice(), public.as_bytes()),
            };
            Kind::Ecdsa { pair: EcdsaKeyPair::from_private_key_and_public_key(alg, private, point).map_err(|_| err(DAMAGED))?, curve }
        }
        KeypairData::Rsa(k) => {
            // The unsigned magnitude, without leading zeros; zero can't be part of a real key.
            let part = |m: &ssh_key::Mpint| if m.is_zero() { Err(err(DAMAGED)) } else { Ok(m.as_bytes().to_vec()) };
            let (public, private) = (k.public(), k.private());
            let der = rsa_pkcs1_der(
                &part(public.n())?,
                &part(public.e())?,
                &Zeroizing::new(part(private.d())?),
                &Zeroizing::new(part(private.p())?),
                &Zeroizing::new(part(private.q())?),
                &Zeroizing::new(part(private.iqmp())?),
            );
            Kind::Rsa(RsaKeyPair::from_der(&der).map_err(|_| err(DAMAGED))?)
        }
        KeypairData::Encrypted(_) => return Err(err("This key has a passphrase. Save it in the key's Passphrase field.")),
        _ => return Err(err("Keylo can use Ed25519, ECDSA and RSA keys with SSH. Security keys (sk-) and DSA keys aren't supported.")),
    };
    Ok(AgentKey { kind, public })
}

const DAMAGED: &str = "This key looks damaged: its parts don't fit together.";

fn from_der(label: &str, der: &[u8]) -> Result<AgentKey, KeyError> {
    let curves: [(&'static EcdsaSigningAlgorithm, &'static str); 3] = [
        (&signature::ECDSA_P256_SHA256_FIXED_SIGNING, "nistp256"),
        (&signature::ECDSA_P384_SHA384_FIXED_SIGNING, "nistp384"),
        (&signature::ECDSA_P521_SHA512_FIXED_SIGNING, "nistp521"),
    ];
    let kind = match label {
        "RSA PRIVATE KEY" => RsaKeyPair::from_der(der).ok().map(Kind::Rsa),
        "EC PRIVATE KEY" => curves.iter().find_map(|(alg, curve)| EcdsaKeyPair::from_private_key_der(alg, der).ok().map(|pair| Kind::Ecdsa { pair, curve })),
        _ => RsaKeyPair::from_pkcs8(der)
            .ok()
            .map(Kind::Rsa)
            .or_else(|| Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).ok().map(Kind::Ed25519))
            .or_else(|| curves.iter().find_map(|(alg, curve)| EcdsaKeyPair::from_pkcs8(alg, der).ok().map(|pair| Kind::Ecdsa { pair, curve }))),
    }
    .ok_or_else(|| err("Keylo couldn't read this key. It may be damaged, or of a kind SSH doesn't use."))?;
    let mut w = Writer::new();
    match &kind {
        Kind::Ed25519(pair) => {
            w.string(b"ssh-ed25519");
            w.string(pair.public_key().as_ref());
        }
        Kind::Ecdsa { pair, curve } => {
            w.string(format!("ecdsa-sha2-{curve}").as_bytes());
            w.string(curve.as_bytes());
            w.string(pair.public_key().as_ref());
        }
        Kind::Rsa(pair) => {
            // The public key is PKCS#1 DER: SEQUENCE { modulus, exponent }.
            let (n, e) = der::rsa_public(pair.public_key().as_ref()).ok_or_else(|| err(DAMAGED))?;
            w.string(b"ssh-rsa");
            w.mpint(e);
            w.mpint(n);
        }
    }
    Ok(AgentKey { kind, public: w.into_bytes() })
}

/// An RSA key as PKCS#1 DER (RFC 8017), which aws-lc-rs reads. OpenSSH's format doesn't keep the
/// CRT exponents (d mod p-1, d mod q-1), so they're worked out here.
fn rsa_pkcs1_der(n: &[u8], e: &[u8], d: &[u8], p: &[u8], q: &[u8], iqmp: &[u8]) -> Zeroizing<Vec<u8>> {
    let one = BigUint::from(1u8);
    let dn = BigUint::from_bytes_be(d);
    let dp = Zeroizing::new((&dn % (BigUint::from_bytes_be(p) - &one)).to_bytes_be());
    let dq = Zeroizing::new((&dn % (BigUint::from_bytes_be(q) - &one)).to_bytes_be());
    drop(dn);
    let mut body = Zeroizing::new(Vec::new());
    for part in [&[0u8][..], n, e, d, p, q, &dp, &dq, iqmp] {
        der_integer(&mut body, part);
    }
    let mut out = Zeroizing::new(vec![0x30]);
    der_length(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

fn der_integer(out: &mut Vec<u8>, big_endian: &[u8]) {
    let trimmed = match big_endian.iter().position(|&b| b != 0) {
        Some(i) => &big_endian[i..],
        None => &[0u8][..],
    };
    let pad = trimmed[0] & 0x80 != 0;
    out.push(0x02);
    der_length(out, trimmed.len() + usize::from(pad));
    if pad {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
}

fn der_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// Just enough DER reading for an RSA public key.
mod der {
    /// (tag, contents, what follows).
    pub fn next(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let tag = *b.first()?;
        let first = *b.get(1)?;
        let (len, head) = if first & 0x80 == 0 {
            (first as usize, 2)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            (b.get(2..2 + n)?.iter().fold(0usize, |a, &x| (a << 8) | x as usize), 2 + n)
        };
        let body = b.get(head..head.checked_add(len)?)?;
        Some((tag, body, &b[head + len..]))
    }

    /// The modulus and exponent of a PKCS#1 `RSAPublicKey`.
    pub fn rsa_public(der: &[u8]) -> Option<(&[u8], &[u8])> {
        let (0x30, seq, _) = next(der)? else { return None };
        let (0x02, n, rest) = next(seq)? else { return None };
        let (0x02, e, _) = next(rest)? else { return None };
        Some((n, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_agent::wire::Reader;
    use aws_lc_rs::encoding::{AsBigEndian, AsDer};

    /// A new Ed25519 key in OpenSSH's format (and the bytes of its public key), made for the test:
    /// no key is kept in the source.
    fn openssh_ed25519(passphrase: Option<&str>) -> (String, Vec<u8>) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let seed = pair.seed().unwrap();
        let mut both = [0u8; 64];
        both[..32].copy_from_slice(seed.as_be_bytes().unwrap().as_ref());
        both[32..].copy_from_slice(pair.public_key().as_ref());
        let kp = ssh_key::private::Ed25519Keypair::from_bytes(&both).unwrap();
        let mut key = ssh_key::PrivateKey::new(KeypairData::Ed25519(kp), "test").unwrap();
        if let Some(p) = passphrase {
            let kdf = ssh_key::Kdf::Bcrypt { salt: vec![7; 16], rounds: 4 };
            key = key.encrypt_with(ssh_key::Cipher::Aes256Ctr, kdf, 0x1234_5678, p).unwrap();
        }
        (key.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string(), pair.public_key().as_ref().to_vec())
    }

    #[test]
    fn reads_an_openssh_ed25519_key_and_signs() {
        let (text, public) = openssh_ed25519(None);
        let key = AgentKey::parse(&text, None).unwrap();
        assert_eq!(key.algorithm(), "ssh-ed25519");
        assert!(key.public_openssh("test").starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
        assert!(key.public_openssh("test").ends_with(" test"));
        let sig = key.sign(b"hello", 0).unwrap();
        let mut r = Reader::new(&sig);
        assert_eq!(r.string().unwrap(), b"ssh-ed25519");
        let raw = r.string().unwrap();
        assert_eq!(raw.len(), 64);
        assert_eq!(Reader::new(key.public_blob()).nth_string(1).unwrap(), &public[..]);
        signature::UnparsedPublicKey::new(&signature::ED25519, &public).verify(b"hello", raw).unwrap();
    }

    #[test]
    fn an_encrypted_openssh_key_needs_its_passphrase() {
        let (text, public) = openssh_ed25519(Some("correct horse"));
        assert!(AgentKey::parse(&text, None).unwrap_err().0.contains("has a passphrase"));
        assert!(AgentKey::parse(&text, Some("wrong")).unwrap_err().0.contains("passphrase is wrong"));
        let key = AgentKey::parse(&text, Some("correct horse")).unwrap();
        assert_eq!(Reader::new(key.public_blob()).nth_string(1).unwrap(), &public[..]);
    }

    #[test]
    fn an_openssh_rsa_key_is_rebuilt_and_signs() {
        // OpenSSH's RSA format has no CRT exponents: the key is rebuilt from n, e, d, p, q, iqmp.
        let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs1 = pkcs1_from_pkcs8(pair.as_der().unwrap().as_ref());
        let p = der_integers(&pkcs1);
        // DER pads a number whose top bit is set with a 0; the mpint wants it without.
        let m = |b: &Vec<u8>| ssh_key::Mpint::from_bytes(&b[b.iter().position(|&x| x != 0).unwrap()..]).unwrap();
        let kp = ssh_key::private::RsaKeypair::new(
            ssh_key::public::RsaPublicKey::new(m(&p[2]), m(&p[1])).unwrap(),
            ssh_key::private::RsaPrivateKey::new(m(&p[3]), m(&p[8]), m(&p[4]), m(&p[5])).unwrap(),
        )
        .unwrap();
        let text = ssh_key::PrivateKey::new(KeypairData::Rsa(kp), "rsa").unwrap().to_openssh(ssh_key::LineEnding::LF).unwrap();
        let key = AgentKey::parse(&text, None).unwrap();
        assert_eq!(key.algorithm(), "ssh-rsa");
        let sig = key.sign(b"data", RSA_SHA2_256).unwrap();
        let mut r = Reader::new(&sig);
        assert_eq!(r.string().unwrap(), b"rsa-sha2-256");
        let strip = |b: &[u8]| b[b.iter().position(|&x| x != 0).unwrap()..].to_vec();
        signature::RsaPublicKeyComponents { n: strip(&p[1]), e: strip(&p[2]) }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, b"data", r.string().unwrap())
            .unwrap();
    }

    #[test]
    fn pkcs8_keys_of_each_kind_sign_and_verify() {
        let rng = SystemRandom::new();
        // Ed25519
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pem = to_pem("PRIVATE KEY", doc.as_ref());
        let key = AgentKey::parse(&pem, None).unwrap();
        assert_eq!(key.algorithm(), "ssh-ed25519");
        let sig = key.sign(b"data", 0).unwrap();
        let mut r = Reader::new(&sig);
        r.string().unwrap();
        let pk = Reader::new(key.public_blob()).nth_string(1).unwrap();
        signature::UnparsedPublicKey::new(&signature::ED25519, pk).verify(b"data", r.string().unwrap()).unwrap();
        // ECDSA on each curve: the signature is two mpints, r and s.
        for (alg, verify, name) in [
            (&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &signature::ECDSA_P256_SHA256_FIXED, "ecdsa-sha2-nistp256"),
            (&signature::ECDSA_P384_SHA384_FIXED_SIGNING, &signature::ECDSA_P384_SHA384_FIXED, "ecdsa-sha2-nistp384"),
            (&signature::ECDSA_P521_SHA512_FIXED_SIGNING, &signature::ECDSA_P521_SHA512_FIXED, "ecdsa-sha2-nistp521"),
        ] {
            let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            let key = AgentKey::parse(&to_pem("PRIVATE KEY", doc.as_ref()), None).unwrap();
            assert_eq!(key.algorithm(), name);
            let sig = key.sign(b"data", 0).unwrap();
            let mut r = Reader::new(&sig);
            assert_eq!(r.string().unwrap(), name.as_bytes());
            let inner = r.string().unwrap();
            let mut i = Reader::new(inner);
            let size = (key.public_blob().len() - 4 - name.len() - 4 - 8 - 4 - 1) / 2;
            let (rr, ss) = (i.mpint().unwrap(), i.mpint().unwrap());
            let mut fixed = vec![0u8; size * 2];
            fixed[size - rr.len()..size].copy_from_slice(rr);
            fixed[2 * size - ss.len()..].copy_from_slice(ss);
            let point = Reader::new(key.public_blob()).nth_string(2).unwrap();
            signature::UnparsedPublicKey::new(verify, point).verify(b"data", &fixed).unwrap();
        }
    }

    #[test]
    fn rsa_signs_with_sha2_only() {
        // An RSA key built from its parts, the way an OpenSSH key arrives, must match aws-lc-rs's own.
        let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let doc = pair.as_der().unwrap();
        let key = AgentKey::parse(&to_pem("PRIVATE KEY", doc.as_ref()), None).unwrap();
        assert_eq!(key.algorithm(), "ssh-rsa");
        assert!(key.sign(b"data", 0).is_err(), "SHA-1 is refused");
        for (flag, name, verify) in [
            (RSA_SHA2_256, "rsa-sha2-256", &signature::RSA_PKCS1_2048_8192_SHA256),
            (RSA_SHA2_512, "rsa-sha2-512", &signature::RSA_PKCS1_2048_8192_SHA512),
        ] {
            let sig = key.sign(b"data", flag).unwrap();
            let mut r = Reader::new(&sig);
            assert_eq!(r.string().unwrap(), name.as_bytes());
            let raw = r.string().unwrap();
            let mut p = Reader::new(key.public_blob());
            p.string().unwrap();
            let (e, n) = (p.mpint().unwrap(), p.mpint().unwrap());
            signature::RsaPublicKeyComponents { n, e }.verify(verify, b"data", raw).unwrap();
        }
    }

    #[test]
    fn rebuilt_pkcs1_matches_the_original_key() {
        let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs8 = pair.as_der().unwrap();
        // Pull the PKCS#1 parts back out of PKCS#8, drop the CRT exponents, and rebuild.
        let pkcs1 = pkcs1_from_pkcs8(pkcs8.as_ref());
        let parts = der_integers(&pkcs1);
        let rebuilt = rsa_pkcs1_der(&parts[1], &parts[2], &parts[3], &parts[4], &parts[5], &parts[8]);
        assert_eq!(&rebuilt[..], &pkcs1[..], "same DER, CRT exponents included");
        assert!(RsaKeyPair::from_der(&rebuilt).is_ok());
    }

    #[test]
    fn makes_new_keys_ssh_can_read() {
        for kind in [NewKind::Ed25519, NewKind::Rsa4096] {
            let (private, public) = generate(kind, "keylo-test").unwrap();
            assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
            let key = AgentKey::parse(&private, None).unwrap();
            assert_eq!(key.public_openssh("keylo-test"), public);
            let parsed = ssh_key::PublicKey::from_openssh(&public).unwrap();
            assert_eq!(parsed.comment().to_string(), "keylo-test");
            if kind == NewKind::Rsa4096 {
                assert!(public.starts_with("ssh-rsa "));
                // 4096 bits: the modulus is 512 bytes.
                let n = Reader::new(key.public_blob()).nth_string(2).unwrap();
                assert_eq!(n.iter().skip_while(|b| **b == 0).count(), 512);
            } else {
                assert!(public.starts_with("ssh-ed25519 "));
            }
        }
        // Two keys are never the same.
        assert_ne!(generate(NewKind::Ed25519, "a").unwrap().1, generate(NewKind::Ed25519, "a").unwrap().1);
    }

    #[test]
    fn explains_what_it_cant_read() {
        assert!(AgentKey::parse("not a key", None).unwrap_err().0.contains("isn't a private key"));
        let enc = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----";
        assert!(AgentKey::parse(enc, None).unwrap_err().0.contains("ssh-keygen -p"));
        assert!(AgentKey::parse("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----", None).unwrap_err().0.contains("ssh-keygen -p"));
        assert!(AgentKey::parse("-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----", None).unwrap_err().0.contains("DSA"));
    }

    fn to_pem(label: &str, der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    fn der_next(b: &[u8]) -> (u8, &[u8], &[u8]) {
        der::next(b).unwrap()
    }

    fn pkcs1_from_pkcs8(pkcs8: &[u8]) -> Vec<u8> {
        let (_, seq, _) = der_next(pkcs8);
        let (_, _, rest) = der_next(seq); // version
        let (_, _, rest) = der_next(rest); // algorithm
        let (tag, octets, _) = der_next(rest);
        assert_eq!(tag, 0x04);
        octets.to_vec()
    }

    fn der_integers(pkcs1: &[u8]) -> Vec<Vec<u8>> {
        let (_, mut seq, _) = der_next(pkcs1);
        let mut out = Vec::new();
        while !seq.is_empty() {
            let (_, v, rest) = der_next(seq);
            out.push(v.to_vec());
            seq = rest;
        }
        out
    }
}
