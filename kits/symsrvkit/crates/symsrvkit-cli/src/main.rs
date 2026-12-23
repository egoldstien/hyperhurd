//! `symsrvkit serve` runs the HTTP symbol server; `symsrvkit mcp` runs the MCP server on stdin and stdout.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use symsrvkit_net::trust::Anchors;
use symsrvkit_net::upstream::{Settings, SymbolServer};

const USAGE: &str = "usage:
  symsrvkit serve --cache DIR [--index NAME=DIR]... [--bind 127.0.0.1:8053] [UPSTREAM]
  symsrvkit mcp   --cache DIR [--index NAME=DIR]... [--allow-read DIR]... [--read-only-mcp] [UPSTREAM]
  UPSTREAM is --upstream msdl [--ca-bundle FILE] [--redirect-host HOST]..., off unless given; loopback only.
  Using it accepts the Microsoft Public Symbol Server license terms (docs/protocol.md section 7).";

/// Used when `--ca-bundle` is not given and the file exists.
const DEFAULT_CA_BUNDLE: &str = "C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt";

/// Names the folder that is missing, which the library's i/o error does not.
fn check_folders(options: &Options) -> Result<(), String> {
    let indexes = options
        .indexes
        .iter()
        .map(|(name, dir)| (format!("--index {name}"), dir));
    let roots = options
        .allow_read
        .iter()
        .map(|dir| ("--allow-read".to_owned(), dir));
    for (flag, dir) in indexes.chain(roots) {
        if !dir.is_dir() {
            return Err(format!("{flag}: no such folder: {}", dir.display()));
        }
    }
    Ok(())
}

/// The options of either command.
#[derive(Debug, Default)]
struct Options {
    cache: Option<PathBuf>,
    indexes: Vec<(String, PathBuf)>,
    allow_read: Vec<PathBuf>,
    bind: Option<SocketAddr>,
    read_only: bool,
    upstream: Option<String>,
    ca_bundle: Option<PathBuf>,
    redirect_hosts: Vec<String>,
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
            "--upstream" => {
                let name = value()?;
                if name != "msdl" {
                    return Err("--upstream takes msdl".to_owned());
                }
                options.upstream = Some(name);
            }
            "--ca-bundle" => options.ca_bundle = Some(value()?.into()),
            "--redirect-host" => options.redirect_hosts.push(value()?),
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    if options.upstream.is_none()
        && (options.ca_bundle.is_some() || !options.redirect_hosts.is_empty())
    {
        return Err("--ca-bundle and --redirect-host need --upstream".to_owned());
    }
    Ok(options)
}

/// The upstream the operator asked for, or `None` without `--upstream`.
fn upstream(options: &Options) -> Result<Option<Settings>, String> {
    if options.upstream.is_none() {
        return Ok(None);
    }
    let path = match &options.ca_bundle {
        Some(path) => path.clone(),
        None if Path::new(DEFAULT_CA_BUNDLE).is_file() => DEFAULT_CA_BUNDLE.into(),
        None => return Err("--upstream needs --ca-bundle FILE".to_owned()),
    };
    let pem = std::fs::read_to_string(&path)
        .map_err(|e| format!("--ca-bundle {}: {e}", path.display()))?;
    let anchors = Anchors::from_pem(&pem).map_err(|e| e.to_string())?;
    let mut settings = Settings::msdl(anchors);
    settings
        .redirect_hosts
        .extend(options.redirect_hosts.iter().cloned());
    Ok(Some(settings))
}

fn serve_http(options: Options, cache: PathBuf) -> Result<(), String> {
    if options.read_only || !options.allow_read.is_empty() {
        return Err("--allow-read and --read-only-mcp belong to `mcp`".to_owned());
    }
    let upstream = upstream(&options)?;
    let mut config = symsrvkit_net::Config::new(cache);
    if let Some(bind) = options.bind {
        config.bind = bind;
    }
    config.indexes = options
        .indexes
        .into_iter()
        .map(|(name, root)| symsrvkit_net::IndexConfig { name, root })
        .collect();
    config.upstream = upstream;
    let server = symsrvkit_net::Server::bind(config).map_err(|e| e.to_string())?;
    eprintln!("symsrvkit: listening on http://{}", server.local_addr());
    server.serve().map_err(|e| e.to_string())
}

fn serve_mcp(options: Options, cache: PathBuf) -> Result<(), String> {
    if options.bind.is_some() {
        return Err("--bind belongs to `serve`".to_owned());
    }
    let mut config = symsrvkit_mcp::Config::new(cache);
    if let Some(settings) = upstream(&options)? {
        let server = SymbolServer::new(settings).map_err(|e| e.to_string())?;
        config.upstreams = vec![symsrvkit_mcp::UpstreamConfig {
            name: symsrvkit::resolver::Upstream::name(&server).to_owned(),
            host: server.host(),
            user_agent: symsrvkit_net::upstream::USER_AGENT.to_owned(),
        }];
        config.upstream = Some(Arc::new(server));
    }
    config.allow_read = options.allow_read;
    config.read_only = options.read_only;
    config.indexes = options
        .indexes
        .into_iter()
        .map(|(name, root)| symsrvkit_mcp::IndexConfig { name, root })
        .collect();
    symsrvkit_mcp::serve(config, io::stdin().lock(), io::stdout().lock()).map_err(|e| e.to_string())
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
    check_folders(&options)?;
    serve(options, cache)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("symsrvkit: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse, upstream};

    fn args(text: &str) -> impl Iterator<Item = String> {
        text.split(' ').map(str::to_owned)
    }

    #[test]
    fn row_up_disabled_default() {
        let plain = parse(args("--cache c")).unwrap();
        assert!(plain.upstream.is_none());
        assert!(upstream(&plain).unwrap().is_none());
        assert_eq!(
            parse(args("--upstream msdl")).unwrap().upstream.as_deref(),
            Some("msdl")
        );
        for refused in [
            "--upstream https://example.org",
            "--ca-bundle x",
            "--redirect-host example.org",
        ] {
            assert!(parse(args(refused)).is_err(), "{refused}");
        }
    }
}
