//! The `cli.info` row of `ROADMAP.md`: the `isokit` command, built with `--features cli`.
#![cfg(feature = "cli")]

mod common;

use std::process::Command;

fn image(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("isokit-test-{}-{name}.iso", std::process::id()));
    std::fs::write(&p, common::volume()).unwrap();
    p
}

fn run(args: &[&str]) -> (i32, Vec<u8>) {
    let o = Command::new(env!("CARGO_BIN_EXE_isokit"))
        .args(args)
        .output()
        .unwrap();
    (o.status.code().unwrap(), o.stdout)
}

#[test]
fn cli_info_ls_cat() {
    let img = image("a");
    let p = img.to_str().unwrap();
    let (code, out) = run(&["info", p]);
    assert_eq!(code, 0);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("volume id:        ISOKIT_T"), "{out}");
    assert!(out.contains("Primary"), "{out}");
    let (code, out) = run(&["ls", p]);
    assert_eq!(code, 0);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("d "), "{out}");
    assert!(out.contains("README.TXT;1"), "{out}");
    let (code, out) = run(&["cat", p, "boot/vmlinuz"]);
    assert_eq!(code, 0);
    assert_eq!(out, common::pattern(common::KERNEL_LEN));
    std::fs::remove_file(img).unwrap();
}

#[test]
fn cli_errors_have_exit_codes() {
    let img = image("b");
    let p = img.to_str().unwrap();
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["cat", p]).0, 2);
    assert_eq!(run(&["cat", p, "NOPE"]).0, 1);
    assert_eq!(run(&["info", "does-not-exist.iso"]).0, 1);
    std::fs::write(&img, vec![0u8; 100]).unwrap();
    assert_eq!(run(&["info", p]).0, 1);
    std::fs::remove_file(img).unwrap();
}

#[test]
fn cli_ls_shows_rock_ridge_names_and_masks_control_characters() {
    let img = image("c");
    let su = common::nm(0, b"posix\x1bname");
    std::fs::write(&img, common::susp_volume(0, &[(b"A.;1", su)], &[])).unwrap();
    let p = img.to_str().unwrap();
    let out = String::from_utf8(run(&["ls", p]).1).unwrap();
    assert!(out.contains("posix?name"), "{out}");
    let out = String::from_utf8(run(&["info", p]).1).unwrap();
    assert!(out.contains("SUSP, skip 0"), "{out}");
    std::fs::remove_file(img).unwrap();
}

#[test]
fn cli_sysarea_boot_pt() {
    let p = std::env::temp_dir().join(format!("isokit-test-{}-structures.iso", std::process::id()));
    std::fs::write(
        &p,
        common::tree_volume(&common::TREE, &[0, 1, 2, 3, 4], false).img,
    )
    .unwrap();
    let p = p.to_str().unwrap();
    let (code, out) = run(&["sysarea", p]);
    assert_eq!((code, out.len()), (0, 16 * 2048));
    let (code, out) = run(&["boot", p]);
    assert_eq!((code, out.len()), (0, 0));
    let (code, out) = run(&["pt", p]);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(code, 0);
    assert!(
        out.contains("L     4 extent       21 parent     2 CCC"),
        "{out}"
    );
    assert!(
        out.contains("M     5 extent       22 parent     3 CCC"),
        "{out}"
    );
    assert!(!out.contains("mismatch"), "{out}");
    std::fs::remove_file(p).unwrap();
}
