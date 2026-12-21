//! The `tlskit` command line. All the work is in the `tlskit_cli` library.

fn main() {
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    std::process::exit(tlskit_cli::run(&argv));
}
