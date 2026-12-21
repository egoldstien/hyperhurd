//! `symkit serve` runs the HTTP symbol server; `symkit mcp` runs the MCP server on stdin and stdout.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage:
  symkit serve --cache DIR [--index NAME=DIR]... [--bind 127.0.0.1:8053]
  symkit mcp   --cache DIR [--index NAME=DIR]... [--allow-read DIR]... [--read-only-mcp]";

/// The options of either command.
#[derive(Debug, Default)]
struct Options {
    cache: Option<PathBuf>,
    indexes: Vec<(String, PathBuf)>,
    allow_read: Vec<PathBuf>,
    bind: Option<SocketAddr>,
    read_only: bool,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--cache" => options.cache = Some(value()?.into()),
            "--index" => {
                let text = value()?;
                let (name, dir) = text.split_once('=').ok_or("--index is NAME=DIR")?;
                options.indexes.push((name.to_owned(), dir.into()));
            }
            "--allow-read" => options.allow_read.push(value()?.into()),
            "--bind" => options.bind = Some(value()?.parse().map_err(|_| "--bind is ADDR:PORT")?),
            "--read-only-mcp" => options.read_only = true,
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    Ok(options)
}

fn serve_http(options: Options, cache: PathBuf) -> Result<(), String> {
    if options.read_only || !options.allow_read.is_empty() {
        return Err("--allow-read and --read-only-mcp belong to `mcp`".to_owned());
    }
    let mut config = symkit_net::Config::new(cache);
    if let Some(bind) = options.bind {
        config.bind = bind;
    }
    config.indexes = options
        .indexes
        .into_iter()
        .map(|(name, root)| symkit_net::IndexConfig { name, root })
        .collect();
    let server = symkit_net::Server::bind(config).map_err(|e| e.to_string())?;
    eprintln!("symkit: listening on http://{}", server.local_addr());
    server.serve().map_err(|e| e.to_string())
}

fn serve_mcp(options: Options, cache: PathBuf) -> Result<(), String> {
    if options.bind.is_some() {
        return Err("--bind belongs to `serve`".to_owned());
    }
    let mut config = symkit_mcp::Config::new(cache);
    config.allow_read = options.allow_read;
    config.read_only = options.read_only;
    config.indexes = options
        .indexes
        .into_iter()
        .map(|(name, root)| symkit_mcp::IndexConfig { name, root })
        .collect();
    symkit_mcp::serve(config, io::stdin().lock(), io::stdout().lock()).map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or(USAGE)?;
    let serve: fn(Options, PathBuf) -> Result<(), String> = match command.as_str() {
        "serve" => serve_http,
        "mcp" => serve_mcp,
        _ => return Err(USAGE.to_owned()),
    };
    let mut options = parse(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    let cache = options.cache.take().ok_or(USAGE)?;
    serve(options, cache)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("symkit: {message}");
            ExitCode::FAILURE
        }
    }
}
