//! The command line.

use std::ffi::OsString;
use std::path::PathBuf;

use pcapkit::flow::PortFilter;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Info(PathBuf),
    List(PathBuf, PortFilter),
    Convert {
        input: PathBuf,
        output: PathBuf,
        force: bool,
    },
}

/// Reads the arguments after the program name. The error says what is wrong.
pub fn parse(arguments: &[OsString]) -> Result<Command, String> {
    let mut words = Vec::new();
    let mut ports = PortFilter::default();
    let mut force = false;
    let mut options = true;
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        // Anything that is not UTF-8 can only be a path.
        let option = argument
            .to_str()
            .filter(|text| options && text.len() > 1 && text.starts_with('-'));
        match option {
            None => words.push(argument),
            Some("--") => options = false,
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("-V" | "--version") => return Ok(Command::Version),
            Some("--force") => force = true,
            Some(name @ ("--udp-port" | "--tcp-port")) => {
                let value = rest
                    .next()
                    .ok_or_else(|| format!("{name} needs a port number"))?;
                let port: u16 = value
                    .to_str()
                    .and_then(|text| text.parse().ok())
                    .ok_or_else(|| format!("{name}: {value:?} is not a port number"))?;
                if name == "--udp-port" {
                    ports.udp.insert(port);
                } else {
                    ports.tcp.insert(port);
                }
            }
            Some(other) => return Err(format!("unknown option {other}")),
        }
    }
    let Some((command, files)) = words.split_first() else {
        return Err("no command given".to_owned());
    };
    let command = command.to_str().unwrap_or_default();
    if command != "list" && !ports.is_empty() {
        return Err("--udp-port and --tcp-port belong to list".to_owned());
    }
    if command != "convert" && force {
        return Err("--force belongs to convert".to_owned());
    }
    match (command, files) {
        ("info", [file]) => Ok(Command::Info(file.into())),
        ("list", [file]) => Ok(Command::List(file.into(), ports)),
        ("convert", [input, output]) => Ok(Command::Convert {
            input: input.into(),
            output: output.into(),
            force,
        }),
        ("info" | "list", _) => Err(format!("{command} takes one file")),
        ("convert", _) => Err("convert takes an input and an output".to_owned()),
        _ => Err("unknown command".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::parse;

    fn not_utf8() -> OsString {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(vec![0xFF, b'1'])
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            OsString::from_wide(&[0xD800, u16::from(b'1')])
        }
    }

    #[test]
    fn a_port_that_is_not_text_is_not_a_port_number() {
        for option in ["--udp-port", "--tcp-port"] {
            let arguments = ["list".into(), "a".into(), option.into(), not_utf8()];
            let message = parse(&arguments).unwrap_err();
            assert!(message.contains("not a port number"), "{message}");
            assert!(message.starts_with(option), "{message}");
        }
        // A missing value is still a missing value.
        let arguments = ["list".into(), "a".into(), "--udp-port".into()];
        assert!(
            parse(&arguments)
                .unwrap_err()
                .contains("needs a port number")
        );
    }
}
