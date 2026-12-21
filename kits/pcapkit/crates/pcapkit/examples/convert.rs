//! Converts a pcapng capture to pcap (or pcap to pcapng) and prints what the other format could not carry.
//!
//!     cargo run -p pcapkit --example convert -- boot.pcapng boot.pcap
//!
//! An existing output file is never overwritten. The logic is in [`convert`]; `tests/examples.rs` runs it over a
//! generated capture.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::ExitCode;

use pcapkit::flow::{self, ConvertError, Converted, Format};

/// Converts `file`, reading strictly.
pub(crate) fn convert(file: &[u8]) -> Result<Converted, ConvertError> {
    flow::convert(file)
}

/// The text the program prints: what was written, then every loss.
pub(crate) fn render(converted: &Converted) -> String {
    let format = match converted.format {
        Format::Pcap => "pcap",
        Format::Pcapng => "pcapng",
    };
    let losses = converted.losses;
    let mut out = format!("wrote {} packets as {format}\n", converted.packets);
    let counts = [
        ("option(s) not carried over", losses.options),
        ("block(s) not carried over", losses.blocks),
        ("interface(s) without packets", losses.interfaces_dropped),
        ("packet(s) with a drop count", losses.drop_counts),
    ];
    for (what, count) in counts {
        if count != 0 {
            let _ = writeln!(out, "lost: {count} {what}");
        }
    }
    let flags = [
        ("several interfaces became one", losses.interfaces_merged),
        (
            "timestamps rounded to nanoseconds",
            losses.timestamps_rounded,
        ),
        ("frame check sequence length", losses.fcs_length),
    ];
    for (what, set) in flags {
        if set {
            let _ = writeln!(out, "lost: {what}");
        }
    }
    if losses == flow::Losses::default() {
        out += "nothing lost\n";
    }
    out
}

/// The whole program apart from printing: the arguments after the program name, to the text or a message.
pub(crate) fn run(args: &[String]) -> Result<String, String> {
    let [input, output] = args else {
        return Err("usage: convert <in> <out>".into());
    };
    let file = std::fs::read(input).map_err(|e| format!("{input}: {e}"))?;
    let converted = convert(&file).map_err(|e| format!("{input}: {e}"))?;
    // `create_new` refuses a file that exists.
    let mut sink = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|e| format!("{output}: {e}"))?;
    sink.write_all(&converted.bytes)
        .map_err(|e| format!("{output}: {e}"))?;
    Ok(render(&converted))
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
