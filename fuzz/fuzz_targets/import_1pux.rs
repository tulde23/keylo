//! A 1Password 1PUX export (a zip).
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = keylo_core::fuzzing::import_file("1pux", data);
});
