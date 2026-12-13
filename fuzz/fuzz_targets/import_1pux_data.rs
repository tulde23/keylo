//! The export.data JSON inside a 1PUX export.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = keylo_core::fuzzing::onepux_data(text);
    }
});
