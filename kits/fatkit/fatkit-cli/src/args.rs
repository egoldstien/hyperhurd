//! Hand-rolled argument parsing: no dependency, no surprises. Every option has one meaning for every command.

/// What the command line asked for.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub offset: Option<u64>,
    pub length: Option<u64>,
    pub json: bool,
    pub recursive: bool,
    pub max_bytes: Option<u64>,
    /// The partition of a disk image or VHDX to open.
    pub partition: Option<usize>,
    pub positional: Vec<String>,
}

pub const USAGE: &str = "usage: fatkit-cli <command> [options] <image> [arguments]

commands:
  info    <image>                      volume type, geometry, serial, label
  ls      <image> [path]               list a directory (long names shown); -r recurses
  stat    <image> <path>               everything the volume records about one entry
  cat     <image> <path>               write a file to standard output
  extract <image> <path> <dest>        copy a file or a directory tree to a new place on this machine
  partitions <image>                   list the partitions of a raw disk image (GPT or MBR) or a VHDX

options:
  --partition N   the volume is partition N of the image (see partitions); not with --offset or --length
  --offset N      the volume starts N bytes into the image (default 0)
  --length N      the volume is N bytes long (default: the rest of the image)
  --json          machine-readable output (info, ls, stat, partitions)
  -r, --recursive list the whole tree below the path (ls)
  --max-bytes N   raise the cap on bytes written by cat and extract (default 16M); K, M, G suffixes

The image is opened read-only and nothing in it is ever changed. extract never overwrites: it creates new files.";

/// The default cap on what `cat` and `extract` write, in bytes.
pub const DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// A whole number of bytes, optionally with a K, M or G suffix (powers of 1024).
pub fn parse_size(text: &str) -> Result<u64, String> {
    let (digits, factor) = match text.chars().last() {
        Some('k' | 'K') => (&text[..text.len() - 1], 1u64 << 10),
        Some('m' | 'M') => (&text[..text.len() - 1], 1u64 << 20),
        Some('g' | 'G') => (&text[..text.len() - 1], 1u64 << 30),
        _ => (text, 1),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .ok_or_else(|| format!("{text:?} is not a number of bytes"))
}

/// A partition number: a decimal number from 1.
fn parse_partition(text: &str) -> Result<usize, String> {
    match text.parse::<usize>() {
        Ok(0) => Err("partitions are numbered from 1".to_string()),
        Ok(n) => Ok(n),
        Err(_) => Err(format!("{text:?} is not a partition number")),
    }
}

pub fn parse(args: Vec<String>) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.into_iter();
    let mut only_positional = false;
    while let Some(a) = it.next() {
        if only_positional || !a.starts_with('-') || a == "-" {
            out.positional.push(a);
            continue;
        }
        let mut value = |flag: &str| {
            it.next()
                .ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--" => only_positional = true,
            "--json" => out.json = true,
            "-r" | "--recursive" => out.recursive = true,
            "--offset" => out.offset = Some(parse_size(&value("--offset")?)?),
            "--length" => out.length = Some(parse_size(&value("--length")?)?),
            "--partition" => out.partition = Some(parse_partition(&value("--partition")?)?),
            "--max-bytes" => out.max_bytes = Some(parse_size(&value("--max-bytes")?)?),
            _ => return Err(format!("unknown option {a}\n{USAGE}")),
        }
    }
    if out.partition.is_some() && (out.offset.is_some() || out.length.is_some()) {
        return Err("--partition cannot be used with --offset or --length".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn sizes_have_suffixes_and_refuse_overflow() {
        assert_eq!(parse_size("0"), Ok(0));
        assert_eq!(parse_size("512"), Ok(512));
        assert_eq!(parse_size("2K"), Ok(2048));
        assert_eq!(parse_size("3m"), Ok(3 << 20));
        assert_eq!(parse_size("1G"), Ok(1 << 30));
        for bad in [
            "",
            "K",
            "-1",
            "1.5",
            "0x10",
            "99999999999999999999",
            "17179869184G",
            "1 K",
        ] {
            assert!(parse_size(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn options_may_come_before_or_after_and_unknown_ones_are_refused() {
        let a = parse(s(&["ls", "--json", "img", "-r", "--offset", "1K", "/x"])).unwrap();
        assert_eq!((a.json, a.recursive, a.offset), (true, true, Some(1024)));
        assert_eq!(a.positional, ["ls", "img", "/x"]);
        assert!(parse(s(&["ls", "--frob"])).is_err());
        assert!(parse(s(&["ls", "--offset"])).is_err());
        // after `--` a leading dash is just a file name
        let a = parse(s(&["cat", "img", "--", "-odd name"])).unwrap();
        assert_eq!(a.positional, ["cat", "img", "-odd name"]);
    }

    #[test]
    fn partition_numbers_start_at_1_and_exclude_offset_and_length() {
        let a = parse(s(&["ls", "img", "--partition", "3"])).unwrap();
        assert_eq!(a.partition, Some(3));
        for bad in [
            &["ls", "--partition", "0"][..],
            &["ls", "--partition", "-1"],
            &["ls", "--partition", "1K"],
            &["ls", "--partition"],
            &["ls", "--partition", "1", "--offset", "0"],
            &["ls", "--length", "512", "--partition", "1"],
        ] {
            assert!(parse(s(bad)).is_err(), "{bad:?}");
        }
    }
}
