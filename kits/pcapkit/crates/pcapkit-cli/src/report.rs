//! What the subcommands print. Captures are read leniently, so that a lying length is shown rather than ending the
//! listing.

use std::io::{self, Write};

use pcapkit::Timestamp;
use pcapkit::flow::{self, Format, Losses, Packet, PortFilter, Protocol};
use pcapkit::link::{Link, Protocol as LinkProtocol};
use pcapkit::pcap;
use pcapkit::pcapng::{self, Block};

use crate::Failure;

fn read_failure(error: impl std::fmt::Display) -> Failure {
    Failure::Run(error.to_string())
}

fn time_text(time: Option<Timestamp>) -> String {
    time.map_or_else(|| "-".to_owned(), |t| format!("{}.{:09}", t.secs, t.nanos))
}

/// The line `list` prints for a packet. Times are seconds since the epoch of the file.
fn line(packet: &Packet<'_>) -> String {
    let ends = match (packet.source, packet.destination, packet.link) {
        (Some(source), Some(destination), _) => format!("{source} > {destination}"),
        (_, _, Some(Link::Ethernet(frame))) => {
            let kind = match frame.protocol {
                LinkProtocol::Unsupported(what) => format!("{what:?}"),
                LinkProtocol::Ipv4 => "IPv4".to_owned(),
                LinkProtocol::Ipv6 => "IPv6".to_owned(),
            };
            format!("{} > {} {kind}", frame.source, frame.destination)
        }
        (_, _, Some(Link::Unsupported { link_type, .. })) => {
            format!("link type {}", link_type.0)
        }
        _ => "-".to_owned(),
    };
    let mut text = format!(
        "{} {} if {}.{} {ends} {} len {}",
        packet.index,
        time_text(packet.time),
        packet.section,
        packet.interface,
        packet.protocol,
        packet.payload.len(),
    );
    if !packet.anomalies.is_empty() {
        text = format!("{text} [{}]", packet.anomalies);
    }
    text
}

/// Says on standard error what the user should know although the command succeeds.
fn warn(message: std::fmt::Arguments<'_>) {
    // There is nowhere left to report a failure to write this.
    let _ = writeln!(io::stderr(), "pcapkit: warning: {message}");
}

/// Warns of pcapng sections whose version is not read: their packets appear nowhere in what is printed.
fn warn_unsupported(input: &[u8]) {
    let (mut section, mut count, mut first) = (0u64, 0u64, None);
    // An error here is reported by the packet pass.
    for block in pcapng::Reader::lenient(input).map_while(Result::ok) {
        if let Block::SectionHeader(header) = block {
            if !header.supported {
                count += 1;
                first.get_or_insert((section, header.major, header.minor));
            }
            section += 1;
        }
    }
    if let Some((section, major, minor)) = first {
        warn(format_args!(
            "section {section} has unsupported pcapng version {major}.{minor}; its packets are not read \
             (unsupported sections in the file: {count})"
        ));
    }
}

pub fn list(input: &[u8], ports: &PortFilter, out: &mut impl Write) -> Result<(), Failure> {
    let packets = flow::packets_lenient(input).map_err(read_failure)?;
    if packets.format() == Format::Pcapng {
        warn_unsupported(input);
    }
    for packet in packets {
        let packet = packet.map_err(read_failure)?;
        if ports.is_empty() || ports.matches(&packet) {
            writeln!(out, "{}", line(&packet))?;
        }
    }
    Ok(())
}

/// Prints the header of a pcap file, or the sections and interfaces of a pcapng file, as far as it reads.
fn structure(input: &[u8], format: Format, out: &mut impl Write) -> Result<(), Failure> {
    if format == Format::Pcap {
        let header = pcap::Header::parse(input, pcap::Options::lenient()).map_err(read_failure)?;
        writeln!(
            out,
            "version: {}.{}",
            header.version_major, header.version_minor
        )?;
        writeln!(out, "byte order: {:?}", header.byte_order)?;
        writeln!(out, "timestamp resolution: {:?}", header.resolution)?;
        writeln!(out, "snapshot length: {}", header.snaplen)?;
        writeln!(out, "link type: {}", header.link_type().0)?;
        return Ok(());
    }
    let mut sections = 0u64;
    // An error here is reported by the packet pass that follows.
    for block in pcapng::Reader::lenient(input).map_while(Result::ok) {
        match block {
            Block::SectionHeader(header) => {
                writeln!(
                    out,
                    "section {sections}: version {}.{}, byte order {:?}",
                    header.major, header.minor, header.endian
                )?;
                sections += 1;
            }
            Block::InterfaceDescription(interface) => writeln!(
                out,
                "interface {}.{}: link type {}, snapshot length {}, if_tsresol {}",
                sections.saturating_sub(1),
                interface.id,
                interface.link_type.0,
                interface.snaplen,
                interface.resolution.0,
            )?,
            _ => {}
        }
    }
    Ok(())
}

pub fn info(input: &[u8], out: &mut impl Write) -> Result<(), Failure> {
    let packets = flow::packets_lenient(input).map_err(read_failure)?;
    let format = packets.format();
    writeln!(out, "format: {format}")?;
    writeln!(out, "size: {} bytes", input.len())?;
    structure(input, format, out)?;
    if format == Format::Pcapng {
        // What was printed comes before the warning, also where both streams end up in one place.
        out.flush()?;
        warn_unsupported(input);
    }

    let (mut count, mut udp, mut tcp, mut ip, mut other, mut odd) = (0u64, 0u64, 0, 0, 0, 0u64);
    let (mut earliest, mut latest) = (None::<Timestamp>, None::<Timestamp>);
    let mut failure = None;
    for packet in packets {
        let packet = match packet {
            Ok(packet) => packet,
            Err(error) => {
                failure = Some(read_failure(error));
                break;
            }
        };
        count += 1;
        match packet.protocol {
            Protocol::Udp => udp += 1,
            Protocol::Tcp => tcp += 1,
            Protocol::Ip(_) => ip += 1,
            Protocol::Other => other += 1,
        }
        odd += u64::from(!packet.anomalies.is_empty());
        if let Some(time) = packet.time {
            earliest = Some(earliest.map_or(time, |t| t.min(time)));
            latest = latest.max(Some(time));
        }
    }
    writeln!(out, "packets: {count}")?;
    writeln!(
        out,
        "UDP: {udp}, TCP: {tcp}, other IP: {ip}, other: {other}"
    )?;
    writeln!(out, "earliest: {}", time_text(earliest))?;
    writeln!(out, "latest: {}", time_text(latest))?;
    writeln!(out, "packets with anomalies: {odd}")?;
    if let Some(Failure::Run(message)) = &failure {
        // The counts stop where the file stops reading, and a report kept from standard output must say so.
        writeln!(out, "incomplete: {message}")?;
    }
    failure.map_or(Ok(()), Err)
}

/// Says what a conversion left behind.
pub fn losses(losses: Losses, out: &mut impl Write) -> Result<(), Failure> {
    if losses.options > 0 {
        writeln!(out, "not carried over: {} options", losses.options)?;
    }
    if losses.blocks > 0 {
        writeln!(out, "not carried over: {} other blocks", losses.blocks)?;
    }
    if losses.interfaces_merged {
        writeln!(out, "several interfaces were merged into one")?;
    }
    if losses.interfaces_dropped > 0 {
        writeln!(
            out,
            "not carried over: {} interfaces without packets",
            losses.interfaces_dropped
        )?;
    }
    if losses.drop_counts > 0 {
        writeln!(out, "not carried over: {} drop counts", losses.drop_counts)?;
    }
    if losses.timestamps_rounded {
        writeln!(out, "timestamps were cut to nanoseconds")?;
    }
    if losses.fcs_length {
        writeln!(
            out,
            "not carried over: the frame check sequence length (not one whole-word length for every packet)"
        )?;
    }
    Ok(())
}
