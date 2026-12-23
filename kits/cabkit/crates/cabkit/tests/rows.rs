//! Stubs for the ROADMAP rows. Each is `#[ignore]` until the row is built; remove the attribute with the row.

#[test]
#[ignore = "cab.set: not built"]
fn row_cab_set() {
    unimplemented!("cab.set");
}

#[test]
#[ignore = "bomb.output: not built"]
fn row_bomb_output() {
    unimplemented!("bomb.output");
}

#[test]
#[ignore = "safe.nounsafe: not built"]
fn row_safe_nounsafe() {
    unimplemented!("safe.nounsafe");
}

#[test]
#[ignore = "diff.cabread: not built"]
fn row_diff_cabread() {
    unimplemented!("diff.cabread");
}

#[test]
#[ignore = "cli.list: not built"]
fn row_cli_list() {
    unimplemented!("cli.list");
}
