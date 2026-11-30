#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    runner_sandbox::fuzzing::oci_unpack_and_zip(data);
});
