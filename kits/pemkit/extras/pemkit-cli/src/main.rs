//! The `pemkit` binary: a thin shell over [`pemkit_cli::run`].

use std::io::{IsTerminal, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;

fn main() -> ExitCode {
    // A panic message can carry data (an `unwrap` prints the error's `Debug`, a slice index its bounds); the CLI
    // handles keys, so no panic text is ever printed. The hook replaces the default one.
    std::panic::set_hook(Box::new(|_| {
        let _ = writeln!(
            std::io::stderr(),
            "pemkit: internal error (a bug); the details are withheld because they could contain key material"
        );
    }));
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let code = catch_unwind(AssertUnwindSafe(|| {
        let mut stdin = std::io::stdin().lock();
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let tty = std::io::stdout().is_terminal();
        let mut io = pemkit_cli::Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            stdout_is_terminal: tty,
        };
        let code = pemkit_cli::run(&args, &mut io);
        let _ = io.stdout.flush();
        code
    }))
    .unwrap_or(pemkit_cli::EXIT_USAGE);
    ExitCode::from(code)
}
