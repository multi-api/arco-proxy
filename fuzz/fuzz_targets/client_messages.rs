#![no_main]

#[path = "../../crates/arco-proxy-core/tests/entry/mod.rs"]
mod entry;

libfuzzer_sys::fuzz_target!(|data: &[u8]| entry::client_messages(data));
