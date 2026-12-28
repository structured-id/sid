//! Cargo builds only the suites Cargo.toml names, so a file of `tests/` that no
//! suite names would never run, and nothing would say so.

use std::fs;
use std::path::Path;

#[test]
fn every_test_file_belongs_to_one_suite() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suites: Vec<String> = fs::read_dir(tests.join("suites"))
        .expect("the suites")
        .map(|suite| fs::read_to_string(suite.expect("a suite").path()).expect("its text"))
        .collect();

    let misplaced: Vec<String> = fs::read_dir(&tests)
        .expect("the test files")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .filter(|file| {
            let named = format!("#[path = \"../{file}\"]");
            let times: usize = suites
                .iter()
                .map(|suite| suite.matches(&named).count())
                .sum();
            times != 1
        })
        .collect();

    assert!(
        misplaced.is_empty(),
        "not in exactly one of tests/suites: {misplaced:?}"
    );
}
