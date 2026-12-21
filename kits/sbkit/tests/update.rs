//! Stubs for the `update` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.update.auth-write: open"]
fn kek_signed_db_write_is_accepted() {}

#[test]
#[ignore = "sb.update.auth-write: open"]
fn stale_timestamp_is_refused() {}

#[test]
#[ignore = "sb.update.auth-write: open"]
fn append_does_not_duplicate_entries() {}

#[test]
#[ignore = "sb.update.auth-write: open"]
fn setup_mode_skips_the_signature_check() {}
