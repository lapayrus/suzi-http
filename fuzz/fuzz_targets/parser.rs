//! The `.http` parser never panics, and stopping at the first error accepts exactly the files
//! that error recovery reports as clean.
#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use suzi_http::parser::{parse_all, parse_str};

fuzz_target!(|input: &str| {
    // The directory does not exist, so schema file directives cannot read anything.
    let first = parse_str("/nonexistent-suzi-fuzz/api.http", input);
    let all = parse_all(
        "/nonexistent-suzi-fuzz/api.http",
        Path::new("/nonexistent-suzi-fuzz"),
        input,
    );
    match first {
        Ok(file) => {
            assert!(all.errors.is_empty(), "only parse_all: {:?}", all.errors);
            assert_eq!(file, all.file);
        }
        Err(error) => assert!(!all.errors.is_empty(), "only parse_str: {error:?}"),
    }
    assert_eq!(all.file.requests.len(), all.spans.len());
});
