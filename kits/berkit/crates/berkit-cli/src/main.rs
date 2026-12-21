//! The `berkit` binary: collects the arguments, runs [`berkit_cli::run`] and exits with its code.

use std::io::{self, Write};

fn main() {
    let mut args = Vec::new();
    for a in std::env::args_os().skip(1) {
        if let Ok(s) = a.into_string() {
            args.push(s);
        } else {
            eprintln!("berkit: an argument is not valid UTF-8");
            std::process::exit(berkit_cli::EXIT_USAGE);
        }
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut err = stderr.lock();
    let code = berkit_cli::run(&args, &mut stdin.lock(), &mut out, &mut err);
    let _ = out.flush();
    std::process::exit(code);
}
