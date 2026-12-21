//! Runs one Wycheproof file of the ML-KEM or ML-DSA set, every case, and holds the run to the file's totals.
//! The including test declares `tests/common/json.rs` as `mod json`.

use crate::json::{Json, parse_file};

/// Calls `case(group, test, is_valid, id)` for every case of `tests/data/wycheproof/<name>.json` and asserts that
/// exactly `valid` + `invalid` cases ran, which is the file's `numberOfTests`. These files have no `acceptable` case:
/// any result other than `valid` or `invalid` is a failure.
pub fn run(
    name: &str,
    valid: usize,
    invalid: usize,
    mut case: impl FnMut(&Json, &Json, bool, &str),
) {
    let file = parse_file(&format!("tests/data/wycheproof/{name}.json"));
    let (mut ran_valid, mut ran_invalid) = (0, 0);
    for group in file.field("testGroups").arr() {
        for test in group.field("tests").arr() {
            let id = format!(
                "{name} tcId {} {} {:?}",
                test.field("tcId").int(),
                test.get("comment").map_or("", Json::str),
                test.get("flags")
            );
            match test.field("result").str() {
                "valid" => {
                    case(group, test, true, &id);
                    ran_valid += 1;
                }
                "invalid" => {
                    case(group, test, false, &id);
                    ran_invalid += 1;
                }
                other => panic!("{id}: result {other:?}"),
            }
        }
    }
    assert_eq!((ran_valid, ran_invalid), (valid, invalid), "{name}");
    let total = usize::try_from(file.field("numberOfTests").int()).unwrap();
    assert_eq!(valid + invalid, total, "{name}: numberOfTests");
}

/// Whether the case carries `flag`.
pub fn flagged(test: &Json, flag: &str) -> bool {
    test.field("flags").arr().iter().any(|f| f.str() == flag)
}
