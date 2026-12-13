//! A line on the desktop link (the local channel between `keylo` and the Keylo app), read as the
//! app reads it, then parsed as a forwarded browser request.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Some(line) = keylo_platform::desktop_link::read_line(data) {
        let _ = keylo_core::fuzzing::host_request(&line);
    }
});
