//! Process-boundary tests over hand-built VHDX files. The builder is `vhdkit`'s own test writer, included by path from
//! the sibling checkout (`../../vhdkit/tests/common/mod.rs`); it is built from `vhdkit/docs/sources.md`, not captured
//! from Windows. A real image is never required: the last test is skipped unless `DISKKIT_VHDX_TEST_IMAGE` is set.

#[path = "../../../vhdkit/tests/common/mod.rs"]
mod common;

use std::path::PathBuf;
use std::process::{Command, Output};

use common::{ImageBuilder, MB, locator};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("diskkit-vhdx-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_diskkit-vhdx"))
        .args(args)
        .output()
        .unwrap()
}

/// An MBR sector: one record of type 0x83 at sectors 8..24 of the virtual disk.
fn mbr_sector(i: usize) -> u8 {
    let mut s = [0u8; 512];
    s[446 + 4] = 0x83;
    s[446 + 8] = 8;
    s[446 + 12] = 16;
    s[510] = 0x55;
    s[511] = 0xAA;
    s.get(i).copied().unwrap_or(0)
}

fn vhdx_with_mbr() -> Vec<u8> {
    let mut b = ImageBuilder::new(MB, 1 << 20, 512);
    b.present_block(0, mbr_sector);
    b.build()
}

#[test]
fn a_fixed_style_vhdx_with_an_mbr_is_read_through_the_virtual_disk() {
    let d = Dir::new("mbr");
    let p = d.0.join("m.vhdx");
    std::fs::write(&p, vhdx_with_mbr()).unwrap();
    let out = run(&["inspect", "--format", "json", p.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "{\"kind\":\"mbr\",\"block_size\":512,\"disk_bytes\":1048576,\"partitions\":[{\"index\":0,\"offset\":4096,\"len\":8192,\"type\":\"83\",\"name\":null}],\"gpt\":null,\"notes\":[]}\n"
    );
}

#[test]
fn an_empty_virtual_disk_is_not_a_partition_table() {
    let d = Dir::new("empty");
    let p = d.0.join("e.vhdx");
    std::fs::write(&p, ImageBuilder::new(MB, 1 << 20, 512).build()).unwrap();
    let out = run(&["inspect", "--format", "json", p.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("\"kind\":\"none\"")
    );
}

#[test]
fn a_differencing_vhdx_is_refused_with_exit_three() {
    let d = Dir::new("diff");
    let p = d.0.join("c.vhdx");
    let b = ImageBuilder::new(MB, 1 << 20, 512)
        .differencing(locator(&[("relative_path", ".\\p.vhdx")]));
    std::fs::write(&p, b.build()).unwrap();
    let out = run(&["inspect", p.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stdout, Vec::<u8>::new());
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("differencing")
    );
}

#[test]
fn not_a_vhdx_missing_file_and_usage() {
    let d = Dir::new("bad");
    let p = d.0.join("x.vhdx");
    std::fs::write(&p, vec![0u8; 4096]).unwrap();
    assert_eq!(
        run(&["inspect", p.to_str().unwrap()]).status.code(),
        Some(3)
    );
    let gone = d.0.join("gone.vhdx");
    assert_eq!(
        run(&["inspect", gone.to_str().unwrap()]).status.code(),
        Some(1)
    );
    assert_eq!(run(&["inspect"]).status.code(), Some(1));
}

/// Skipped unless `DISKKIT_VHDX_TEST_IMAGE` names a VHDX file; nothing is written to it.
#[test]
fn env_gated_real_image_reports_a_table_or_none() {
    let Some(path) = std::env::var_os("DISKKIT_VHDX_TEST_IMAGE") else {
        return;
    };
    let out = run(&["inspect", "--format", "json", path.to_str().unwrap()]);
    let code = out.status.code().unwrap();
    assert!(matches!(code, 0 | 2 | 3), "exit {code}");
}
