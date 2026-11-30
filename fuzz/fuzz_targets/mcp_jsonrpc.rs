#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    runner_core::mcp::fuzzing::mcp_jsonrpc(data);
});
