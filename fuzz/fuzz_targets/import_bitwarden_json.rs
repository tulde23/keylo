//! A Bitwarden JSON export.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = keylo_core::fuzzing::import_file("json", data);
});
