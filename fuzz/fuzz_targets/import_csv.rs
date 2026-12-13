//! A password-manager CSV export (Chrome, Bitwarden, 1Password, LastPass, KeePassXC…).
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = keylo_core::fuzzing::import_file("csv", data);
});
