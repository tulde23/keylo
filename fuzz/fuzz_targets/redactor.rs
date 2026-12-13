//! Output redaction: streamed in any chunking it matches whole-text redaction, and no value is left.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    keylo_core::fuzzing::redactor(data);
});
