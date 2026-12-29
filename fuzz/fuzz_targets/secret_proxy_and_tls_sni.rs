#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    runner_sandbox::fuzzing::secret_proxy_and_tls_sni(data);
});
