//! The `x509kit` binary: arguments and streams in, an exit status out. See the library crate for the work.

use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let stderr = std::io::stderr();
        let mut stdin = stdin.lock();
        let mut stdout = stdout.lock();
        let mut stderr = stderr.lock();
        let status = x509kit_cli::run(&args, &mut stdin, &mut stdout, &mut stderr);
        let _ = stdout.flush();
        status
    }));
    let status = result.unwrap_or_else(|_| {
        let _ = writeln!(
            std::io::stderr(),
            "x509kit: internal error (this is a bug); no input was printed"
        );
        x509kit_cli::EXIT_INTERNAL
    });
    ExitCode::from(u8::try_from(status).unwrap_or(70))
}
