//! What the program must not leave unsaid: packets it cannot read and interfaces a conversion drops.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

/// A directory removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("pcapkit-warn-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len() + 12).unwrap().to_le_bytes();
    [&kind.to_le_bytes()[..], &length, body, &length].concat()
}

fn section(major: u16) -> Vec<u8> {
    let body = [
        &0x1A2B_3C4D_u32.to_le_bytes()[..],
        &major.to_le_bytes(),
        &[0, 0],
        &[0xFF; 8],
    ]
    .concat();
    block(0x0A0D_0D0A, &body)
}

fn interface() -> Vec<u8> {
    block(1, &[1, 0, 0, 0, 0, 0, 0, 0])
}

/// An Enhanced Packet Block of four octets on interface 0.
fn packet() -> Vec<u8> {
    let mut body = Vec::new();
    for field in [0u32, 0, 0, 4, 4, 0] {
        body.extend_from_slice(&field.to_le_bytes());
    }
    block(6, &body)
}

fn run(arguments: &[&dyn AsRef<std::ffi::OsStr>]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pcapkit"))
        .args(arguments.iter().map(AsRef::as_ref))
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

#[test]
fn info_and_list_warn_of_a_section_they_cannot_read() {
    let scratch = Scratch::new("version");
    let file = [section(1), interface(), packet(), section(2), packet()].concat();
    let file = scratch.file("a.pcapng", &file);
    for command in ["info", "list"] {
        let output = run(&[&command, &file]);
        assert_eq!(output.status.code(), Some(0), "{command}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.starts_with("pcapkit: warning: section 1 has unsupported pcapng version 2.0"),
            "{command}: {stderr}"
        );
    }
    let supported = scratch.file("b.pcapng", &[section(1), interface(), packet()].concat());
    for command in ["info", "list"] {
        assert_eq!(text(&run(&[&command, &supported]).stderr), "", "{command}");
    }
}

#[test]
fn convert_reports_dropped_interfaces_with_every_other_loss() {
    let scratch = Scratch::new("idle");
    let file = [section(1), interface(), interface(), packet()].concat();
    let file = scratch.file("a.pcapng", &file);
    let output = run(&[&"convert", &file, &scratch.0.join("out.pcap")]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stderr), "");
    assert!(
        text(&output.stdout).contains("not carried over: 1 interfaces without packets\n"),
        "{}",
        text(&output.stdout)
    );
}

#[test]
fn info_flushes_standard_output_before_it_warns() {
    let scratch = Scratch::new("order");
    let file = [section(1), interface(), packet(), section(2), packet()].concat();
    let file = scratch.file("a.pcapng", &file);
    // Both streams go to one file, so that the order they were written in can be read back.
    let log = scratch.0.join("both.txt");
    let stdout = fs::File::create(&log).unwrap();
    let stderr = stdout.try_clone().unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_pcapkit"))
        .arg("info")
        .arg(&file)
        .stdout(stdout)
        .stderr(stderr)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    let both = fs::read_to_string(&log).unwrap();
    let warning = both.find("warning:").expect("no warning");
    let structure = both.find("section 0: version").expect("no structure");
    assert!(structure < warning, "the warning came first:\n{both}");
}
