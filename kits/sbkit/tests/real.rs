//! Stubs for the `real` group of rows in ROADMAP.md. Every test is `#[ignore]` until its row is built;
//! the ignore reason names the row id. Do not delete a stub: fill it in.

#[test]
#[ignore = "sb.real.dbx: open"]
fn dbx_entry_counts_by_type() {}

#[test]
#[ignore = "sb.real.dbx: open"]
fn listed_hash_is_forbidden() {}

#[test]
#[ignore = "sb.real.dbx: open"]
fn x509_sha_entries_are_64_bytes_with_owner() {}

#[test]
#[ignore = "sb.real.history: open"]
fn hash_is_forbidden_from_the_update_that_adds_it() {}

#[test]
#[ignore = "sb.real.history: open"]
fn time_of_revocation_in_series_is_honoured() {}

#[test]
#[ignore = "sb.real.shim: open"]
fn signed_shim_is_allowed_by_ms_uefi_ca() {}

#[test]
#[ignore = "sb.real.shim: open"]
fn same_shim_is_forbidden_after_dbx_entry() {}
