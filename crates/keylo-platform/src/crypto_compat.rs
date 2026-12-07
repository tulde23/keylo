//! Known answers for the crypto that protects data already on disk: the vault (SQLite and the
//! passphrase file), backups and sync. Each expected value was produced by the crate versions
//! Keylo shipped with before the RustCrypto 0.11–0.13 upgrade. If a dependency upgrade changes any
//! of them, existing vaults and backups would stop opening, so these must never be "fixed" by
//! changing the expected value.

use crate::crypto;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

const KEY: [u8; 32] = [7u8; 32];

#[test]
fn sha256() {
    assert_eq!(hex(&Sha256::digest(b"keylo")), "3ee0ccedc12b4ae65d606f59ac3754f442da4cc97162636c3033d13473ee2499");
}

#[test]
fn hmac_sha256() {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&KEY).unwrap();
    m.update(b"keylo-vault:item");
    assert_eq!(hex(&m.finalize().into_bytes()), "9215a0734cc5f342c4847fe15f39615f36e826a523a16ec4aeb39f2f9aba0c27");
}

#[test]
fn hkdf_sha256() {
    let mut k = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, &KEY).expand(b"keylo-vault:files:v1", &mut k).unwrap();
    assert_eq!(hex(&k), "dedf3e971f2b32a02b1d1a91b428db2c603313c3d44a9020115f4802e054382d");
}

#[test]
fn pbkdf2_sha256() {
    let mut k = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(b"correct horse", b"0123456789abcdef", 1000, &mut k);
    assert_eq!(hex(&k), "70183c0f60ee9e0441f64efab334e17f97a17f2073f7dd5acba3d3f12af09383");
}

#[test]
fn argon2id() {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(256, 2, 1, Some(32)).unwrap();
    let mut k = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(b"correct horse", b"0123456789abcdef", &mut k)
        .unwrap();
    assert_eq!(hex(&k), "05a5b87e96872a309958018361dbedaf12ef4a1fd245350fa04881eb2b646c2b");
}

/// A value sealed by the old aes-gcm still opens, and decrypts to the same bytes.
#[test]
fn aes_256_gcm_opens_old_data() {
    let sealed = unhex("ac9d618c0cdb53d5916531d5bf7c04c0f61eec87f598cecb0c0652370683a7d52b4776fc2137e7793d3655078c7458c0b7bae560a24ad08d4b776b08ea95");
    let plain = crypto::open(&KEY, &sealed, b"aad").expect("data sealed by the old aes-gcm opens");
    assert_eq!(&plain[..], b"a secret sealed before the upgrade");
}

#[test]
#[ignore = "prints fresh values; run by hand only when adding a new known answer"]
fn print_sealed() {
    println!("AESGCM={}", hex(&crypto::seal(&KEY, b"a secret sealed before the upgrade", b"aad").unwrap()));
}
