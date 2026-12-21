//! Runs the built program on captures written by the library's own writers.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pcapkit::Timestamp;
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};

/// A directory removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("pcapkit-cli-{}-{name}", std::process::id()));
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

/// An Ethernet frame holding an IPv4 UDP datagram (protocol 17) or TCP segment (protocol 6).
fn frame(protocol: u8, source: u16, destination: u16) -> Vec<u8> {
    let mut transport = Vec::new();
    transport.extend(source.to_be_bytes());
    transport.extend(destination.to_be_bytes());
    if protocol == 17 {
        transport.extend([0, 10, 0, 0, b'h', b'i']);
    } else {
        transport.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0]);
    }
    let mut out = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, 0x45, 0];
    out.extend(u16::try_from(20 + transport.len()).unwrap().to_be_bytes());
    out.extend([0, 1, 0x40, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    out.extend(transport);
    out
}

fn capture() -> Vec<u8> {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for (secs, data) in (100..).zip([frame(17, 68, 67), frame(6, 4000, 80), frame(17, 5000, 69)]) {
        let len = u32::try_from(data.len()).unwrap();
        let time = Timestamp::new(secs, 0).unwrap();
        writer.write_record(time, len, &data).unwrap();
    }
    writer.into_inner()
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

/// The first word of each line: the packet numbers of a listing.
fn listed(file: &Path, ports: &[&str]) -> Vec<String> {
    let mut arguments: Vec<&dyn AsRef<std::ffi::OsStr>> = vec![&"list", &file];
    for port in ports {
        arguments.push(port);
    }
    let output = run(&arguments);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    text(&output.stdout)
        .lines()
        .map(|l| l.split(' ').next().unwrap().to_owned())
        .collect()
}

#[test]
fn help_and_version() {
    let help = run(&[&"--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(text(&help.stdout).contains("pcapkit convert [--force] <in> <out>"));
    let version = run(&[&"--version"]);
    assert_eq!(
        text(&version.stdout).trim_end(),
        format!("pcapkit {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn bad_usage_exits_two() {
    let cases: [&[&str]; 9] = [
        &[],
        &["frobnicate"],
        &["info"],
        &["info", "a", "b"],
        &["list", "a", "--udp-port"],
        &["list", "a", "--udp-port", "65536"],
        &["info", "a", "--udp-port", "1"],
        &["list", "a", "--force"],
        &["list", "a", "--what"],
    ];
    for case in cases {
        let arguments: Vec<&dyn AsRef<std::ffi::OsStr>> = case
            .iter()
            .map(|a| a as &dyn AsRef<std::ffi::OsStr>)
            .collect();
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(2), "{case:?}");
        assert!(text(&output.stderr).starts_with("pcapkit: "), "{case:?}");
    }
}

#[test]
fn list_filters_by_port() {
    let scratch = Scratch::new("list");
    let file = scratch.file("a.pcap", &capture());
    assert_eq!(listed(&file, &[]), ["0", "1", "2"]);
    assert_eq!(listed(&file, &["--udp-port", "67"]), ["0"]);
    assert_eq!(
        listed(&file, &["--udp-port", "67", "--udp-port", "69"]),
        ["0", "2"]
    );
    assert_eq!(listed(&file, &["--tcp-port", "80"]), ["1"]);
    assert_eq!(listed(&file, &["--tcp-port", "67"]), [""; 0]);
    let output = run(&[&"list", &file, &"--udp-port", &"68"]);
    assert_eq!(
        text(&output.stdout),
        "0 100.000000000 if 0.0 10.0.0.1:68 > 10.0.0.2:67 UDP len 2\n"
    );
}

#[test]
fn info_summarises_both_formats_and_convert_goes_both_ways() {
    let scratch = Scratch::new("convert");
    let original = capture();
    let pcap = scratch.file("a.pcap", &original);
    let ng = scratch.0.join("a.pcapng");
    let back = scratch.0.join("back.pcap");

    let info = run(&[&"info", &pcap]);
    assert_eq!(info.status.code(), Some(0), "{}", text(&info.stderr));
    for line in [
        "format: pcap",
        "link type: 1",
        "packets: 3",
        "UDP: 2, TCP: 1",
    ] {
        assert!(text(&info.stdout).contains(line), "{line}");
    }

    let output = run(&[&"convert", &pcap, &ng]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let info = run(&[&"info", &ng]);
    for line in ["format: pcapng", "interface 0.0: link type 1", "packets: 3"] {
        assert!(text(&info.stdout).contains(line), "{line}");
    }
    assert_eq!(run(&[&"convert", &ng, &back]).status.code(), Some(0));
    assert_eq!(fs::read(&back).unwrap(), original);
}

#[test]
fn convert_replaces_an_output_only_with_force() {
    let scratch = Scratch::new("force");
    let pcap = scratch.file("a.pcap", &capture());
    let out = scratch.file("out", b"precious");
    let refused = run(&[&"convert", &pcap, &out]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused.stderr).contains("--force"));
    assert_eq!(fs::read(&out).unwrap(), b"precious");

    let forced = run(&[&"convert", &"--force", &pcap, &out]);
    assert_eq!(forced.status.code(), Some(0), "{}", text(&forced.stderr));
    assert_ne!(fs::read(&out).unwrap(), b"precious");

    // A bad input leaves the output alone, forced or not.
    let bad = scratch.file("bad", b"not a capture");
    let kept = scratch.file("kept", b"precious");
    assert_eq!(
        run(&[&"convert", &"--force", &bad, &kept]).status.code(),
        Some(1)
    );
    assert_eq!(fs::read(&kept).unwrap(), b"precious");
}

#[test]
fn convert_never_writes_over_its_input() {
    let scratch = Scratch::new("same");
    let original = capture();
    let pcap = scratch.file("a.pcap", &original);
    fs::create_dir(scratch.0.join("sub")).unwrap();
    let same = scratch.0.join("sub").join("..").join("a.pcap");
    for output in [&pcap, &same] {
        let refused = run(&[&"convert", &"--force", &pcap, output]);
        assert_eq!(refused.status.code(), Some(1), "{output:?}");
        assert!(text(&refused.stderr).contains("same file"), "{output:?}");
        assert_eq!(fs::read(&pcap).unwrap(), original);
    }

    // Another name for the same octets: replacing that name leaves the input as it was.
    let link = scratch.0.join("link");
    fs::hard_link(&pcap, &link).unwrap();
    let forced = run(&[&"convert", &"--force", &pcap, &link]);
    assert_eq!(forced.status.code(), Some(0), "{}", text(&forced.stderr));
    assert_eq!(fs::read(&pcap).unwrap(), original);
    assert_ne!(fs::read(&link).unwrap(), original);
    // Nothing else is left in the directory.
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 3);
}

#[test]
fn hostile_and_missing_files_fail_without_a_panic() {
    let scratch = Scratch::new("hostile");
    let whole = capture();
    let mut huge = whole.clone();
    // The captured length of the first record claims 4 GiB.
    huge[32..36].copy_from_slice(&[0xFF; 4]);
    let files = [
        scratch.file("empty", b""),
        scratch.file("text", b"hello, world"),
        scratch.file("short", &whole[..10]),
        scratch.file("cut", &whole[..30]),
        scratch.file("huge", &huge),
        scratch.file("shb", &[0x0A, 0x0D, 0x0D, 0x0A, 0xFF, 0xFF, 0xFF, 0xFF]),
        scratch.0.join("missing"),
    ];
    let out = scratch.0.join("out");
    for file in &files {
        for output in [
            run(&[&"info", file]),
            run(&[&"list", file]),
            run(&[&"convert", file, &out]),
        ] {
            let stderr = text(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{file:?}: {stderr}");
            assert!(stderr.starts_with("pcapkit: "), "{stderr}");
        }
        assert!(!out.exists(), "{file:?}");
    }
}

/// A capture whose last record header is cut short: it reads up to there and then fails.
fn cut_capture() -> Vec<u8> {
    let mut bytes = capture();
    bytes.extend([0; 7]);
    bytes
}

#[test]
fn a_read_failure_names_the_file() {
    let scratch = Scratch::new("named");
    let file = scratch.file("cut.pcap", &cut_capture());
    for command in ["info", "list"] {
        let output = run(&[&command, &file]);
        assert_eq!(output.status.code(), Some(1), "{command}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains(&file.display().to_string()),
            "{command}: {stderr}"
        );
    }
}

#[test]
fn an_info_that_stopped_early_says_so_on_standard_output() {
    let scratch = Scratch::new("partial");
    let file = scratch.file("cut.pcap", &cut_capture());
    let output = run(&[&"info", &file]);
    assert_eq!(output.status.code(), Some(1));
    // A report kept with `> report.txt` must not read as complete.
    let stdout = text(&output.stdout);
    assert!(stdout.contains("packets: 3"), "{stdout}");
    assert!(
        stdout.contains("incomplete: input ends inside a header"),
        "{stdout}"
    );
    // A whole file has no such line.
    let whole = scratch.file("whole.pcap", &capture());
    assert!(!text(&run(&[&"info", &whole]).stdout).contains("incomplete"));
}

#[test]
fn an_output_that_is_a_directory_says_so() {
    let scratch = Scratch::new("dir");
    let input = scratch.file("a.pcap", &capture());
    let directory = scratch.0.join("out");
    fs::create_dir(&directory).unwrap();
    for force in [false, true] {
        let mut arguments: Vec<&dyn AsRef<std::ffi::OsStr>> = vec![&"convert"];
        if force {
            arguments.push(&"--force");
        }
        arguments.push(&input);
        arguments.push(&directory);
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(1), "force {force}");
        assert!(
            text(&output.stderr).contains("is a directory"),
            "force {force}: {}",
            text(&output.stderr)
        );
    }
}
