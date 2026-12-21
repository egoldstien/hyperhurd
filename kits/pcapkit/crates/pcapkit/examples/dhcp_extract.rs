//! Counts the UDP datagrams to ports 67 (server) and 68 (client) in a capture and prints the first few with their
//! time and direction.
//!
//!     cargo run -p pcapkit --example dhcp_extract -- boot.pcapng [--mac 00-15-5D-AA-00-02] [-n 20]
//!
//! `--mac` is the guest's address; without it the direction column is `-`. The logic is in [`extract`] and
//! [`render`]; `tests/examples.rs` runs them over a generated capture.

use std::fmt::Write as _;
use std::process::ExitCode;

use pcapkit::Timestamp;
use pcapkit::flow::{self, Direction, PortFilter};
use pcapkit::link::MacAddr;

/// One datagram worth listing.
pub struct Line {
    /// Position among the packets of the file.
    pub index: u64,
    /// Capture time, when the file gives one.
    pub time: Option<Timestamp>,
    /// Which way it went, when `--mac` was given and the frame is Ethernet.
    pub direction: Option<Direction>,
    /// Sender, address and port.
    pub source: String,
    /// Addressee, address and port.
    pub destination: String,
    /// UDP payload octets captured.
    pub payload_len: usize,
}

/// What `extract` found.
#[derive(Default)]
pub struct Report {
    /// Packets in the capture.
    pub packets: u64,
    /// UDP datagrams addressed to port 67.
    pub to_67: u64,
    /// UDP datagrams addressed to port 68.
    pub to_68: u64,
    /// The first datagrams of either kind, in file order.
    pub first: Vec<Line>,
}

/// Reads `file` and reports its DHCP datagrams. `mac` is the machine whose point of view `direction` takes.
pub(crate) fn extract(
    file: &[u8],
    mac: Option<MacAddr>,
    first: usize,
) -> Result<Report, flow::Error> {
    let mut ports = PortFilter::default();
    ports.udp.extend([67, 68]);
    let mut report = Report::default();
    for packet in flow::packets(file)? {
        let packet = packet?;
        report.packets += 1;
        if !ports.matches(&packet) {
            continue;
        }
        match packet.destination.and_then(|d| d.port) {
            Some(67) => report.to_67 += 1,
            Some(68) => report.to_68 += 1,
            _ => {}
        }
        if report.first.len() < first {
            report.first.push(Line {
                index: packet.index,
                time: packet.time,
                direction: mac.and_then(|mac| packet.direction(mac)),
                source: packet.source.map_or_else(|| "?".into(), |e| e.to_string()),
                destination: packet
                    .destination
                    .map_or_else(|| "?".into(), |e| e.to_string()),
                payload_len: packet.payload.len(),
            });
        }
    }
    Ok(report)
}

/// The text the program prints.
pub(crate) fn render(report: &Report) -> String {
    let mut out = format!(
        "{} packets, {} to port 67, {} to port 68\n",
        report.packets, report.to_67, report.to_68
    );
    for line in &report.first {
        let time = line
            .time
            .map_or_else(|| "-".into(), |t| format!("{}.{:09}", t.secs, t.nanos));
        let direction = line.direction.map_or("-", |d| match d {
            Direction::Sent => "sent",
            Direction::Received => "received",
            Direction::Other => "other",
        });
        let _ = writeln!(
            out,
            "#{} {time} {direction} {} -> {} {} bytes",
            line.index, line.source, line.destination, line.payload_len
        );
    }
    out
}

/// Parses `aa-bb-cc-dd-ee-ff` or the same with colons.
pub(crate) fn parse_mac(text: &str) -> Option<MacAddr> {
    let mut octets = [0u8; 6];
    let mut parts = text.split(['-', ':']);
    for octet in &mut octets {
        let part = parts.next().filter(|p| p.len() == 2)?;
        *octet = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(MacAddr(octets))
}

/// The whole program apart from printing: the arguments after the program name, to the text or a message.
pub(crate) fn run(args: &[String]) -> Result<String, String> {
    const USAGE: &str = "usage: dhcp_extract <capture> [--mac AA-BB-CC-DD-EE-FF] [-n COUNT]";
    let (mut path, mut mac, mut count) = (None, None, 10usize);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mac" => {
                let value = args.next().ok_or(USAGE)?;
                mac = Some(parse_mac(value).ok_or_else(|| format!("bad MAC address: {value}"))?);
            }
            "-n" => {
                let value = args.next().ok_or(USAGE)?;
                count = value.parse().map_err(|_| format!("bad count: {value}"))?;
            }
            _ if path.is_none() => path = Some(arg),
            _ => return Err(USAGE.into()),
        }
    }
    let path = path.ok_or(USAGE)?;
    let file = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let report = extract(&file, mac, count).map_err(|e| format!("{path}: {e}"))?;
    Ok(render(&report))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
