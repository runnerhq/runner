#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    runner_sandbox::fuzzing::registry_and_http_framing(data);
});
