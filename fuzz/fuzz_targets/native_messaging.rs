//! The browser extension's native messages: length-prefixed JSON on the host's stdin.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = keylo_core::fuzzing::native_messages(data);
});
