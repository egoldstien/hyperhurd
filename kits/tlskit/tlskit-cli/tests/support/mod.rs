//! Shared helpers for the integration tests: run the built `tlskit` binary, start a `tlskit listen` peer on loopback,
//! and a tiny JSON parser (the tool writes JSON; the tests check it parses with a parser that is not the encoder).
//!
//! Starting a process on a loaded machine can take many seconds, so no test lets that time run out a deadline: a test
//! peer lives until the tool has exited, a limit that is not the thing under test is [`HANG`], and a timeout that is
//! the thing under test is timed by the peer, from the connection on.
#![allow(
    dead_code,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation
)]

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const BIN: &str = env!("CARGO_BIN_EXE_tlskit");

/// A limit that only ends a hung test, far above anything a loaded machine needs.
pub const HANG: Duration = Duration::from_secs(120);
/// [`HANG`] as a `--timeout` value.
pub const HANG_SECS: &str = "120";

/// A fixture from `tests/data`.
pub fn data(name: &str) -> String {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests");
    p.push("data");
    p.push(name);
    p.to_string_lossy().into_owned()
}

/// What one run of the tool produced.
#[derive(Debug)]
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs the tool with `args` and `stdin` (an empty stdin when `None`), and waits for it.
pub fn run(args: &[&str], stdin: Option<&[u8]>) -> Run {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tlskit");
    {
        let mut si = child.stdin.take().expect("stdin");
        if let Some(b) = stdin {
            let _ = si.write_all(b);
        }
    }
    let o = child.wait_with_output().expect("wait");
    Run {
        code: o.status.code().expect("exit code"),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// A test peer for the tool: accepts on `l` for as long as `client` runs, and hands each connection to `serve` on a
/// thread of its own. There is no deadline: accepting ends when `client` has returned and nothing is left to accept,
/// which includes connections the tool made and closed before the peer got round to them.
pub fn serve_while<T: Send + 'static, R>(
    l: TcpListener,
    serve: fn(TcpStream) -> T,
    client: impl FnOnce() -> R,
) -> (R, Vec<T>) {
    l.set_nonblocking(true).expect("nonblocking listener");
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let stop = done.clone();
    let accepting = std::thread::spawn(move || {
        let mut served = Vec::new();
        loop {
            // Read before `accept`: if it was set then, an empty backlog now is final.
            let last = stop.load(Ordering::SeqCst);
            match l.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).expect("blocking stream");
                    s.set_read_timeout(Some(HANG)).expect("read timeout");
                    served.push(std::thread::spawn(move || serve(s)));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if last {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
        served
            .into_iter()
            .map(|t| t.join().expect("test peer"))
            .collect::<Vec<_>>()
    });
    let r = client();
    done.store(true, Ordering::SeqCst);
    (r, accepting.join().expect("accepting thread"))
}

/// A running `tlskit listen` (or `dtls listen`), killed on drop.
pub struct Listener {
    child: Child,
    pub addr: SocketAddr,
}

impl Listener {
    /// Starts it. Unless `args` name a `--timeout`, it gets [`HANG`]: the default of 10 s would run while a loaded
    /// machine is still starting the client, and would end a test that waits for the client to give up by itself.
    pub fn start(args: &[&str]) -> Self {
        let mut args = args.to_vec();
        if !args.contains(&"--timeout") {
            args.extend(["--timeout", HANG_SECS]);
        }
        let mut child = Command::new(BIN)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn listener");
        let mut lines = BufReader::new(child.stderr.take().expect("stderr"));
        let mut first = String::new();
        lines.read_line(&mut first).expect("listening line");
        let addr: SocketAddr = first
            .strip_prefix("listening on ")
            .unwrap_or_else(|| panic!("unexpected first line {first:?}"))
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .expect("address");
        // Keep draining so the listener never blocks on a full stderr pipe.
        std::thread::spawn(move || {
            let mut sink = String::new();
            while lines.read_line(&mut sink).unwrap_or(0) > 0 {
                sink.clear();
            }
        });
        Self { child, addr }
    }

    /// A listener with the P-256 fixture.
    pub fn p256(extra: &[&str]) -> Self {
        Self::with("p256", extra)
    }

    pub fn with(kind: &str, extra: &[&str]) -> Self {
        let cert = data(&format!("{kind}.crt.pem"));
        let key = data(&format!("{kind}.pk8.pem"));
        let mut args = vec!["listen", "0", "--cert", &cert, "--key", &key];
        args.extend_from_slice(extra);
        Self::start(&args)
    }

    pub fn target(&self) -> String {
        self.addr.to_string()
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The `sha256:` pin of a fixture certificate, from `tlskit cert` itself.
pub fn pin_of(file: &str, spki: bool) -> String {
    let r = run(&["cert", &data(file)], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let want = if spki {
        "pin:      spki-sha256:"
    } else {
        "pin:      sha256:"
    };
    let line = r
        .stdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with(want.trim_end()) || l.starts_with(want))
        .unwrap_or_else(|| panic!("no pin line in {}", r.stdout));
    line.trim_start_matches("pin:").trim().to_owned()
}

// ---- a tiny JSON parser (strict enough to catch a broken encoder) ----

#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(o) => o.iter().find(|(n, _)| n == k).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn num(&self) -> Option<f64> {
        match self {
            J::Num(n) => Some(*n),
            _ => None,
        }
    }
}

pub fn parse_json(text: &str) -> Result<J, String> {
    let b = text.as_bytes();
    let mut i = 0;
    let v = value(b, &mut i)?;
    ws(b, &mut i);
    if i != b.len() {
        return Err(format!("trailing data at {i}"));
    }
    Ok(v)
}

fn ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
        *i += 1;
    }
}

fn lit(b: &[u8], i: &mut usize, w: &str, v: J) -> Result<J, String> {
    if b[*i..].starts_with(w.as_bytes()) {
        *i += w.len();
        Ok(v)
    } else {
        Err(format!("bad literal at {i}"))
    }
}

fn value(b: &[u8], i: &mut usize) -> Result<J, String> {
    ws(b, i);
    match b.get(*i) {
        None => Err("unexpected end".into()),
        Some(b'n') => lit(b, i, "null", J::Null),
        Some(b't') => lit(b, i, "true", J::Bool(true)),
        Some(b'f') => lit(b, i, "false", J::Bool(false)),
        Some(b'"') => string(b, i).map(J::Str),
        Some(b'[') => {
            *i += 1;
            let mut v = Vec::new();
            ws(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return Ok(J::Arr(v));
            }
            loop {
                v.push(value(b, i)?);
                ws(b, i);
                match b.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b']') => {
                        *i += 1;
                        return Ok(J::Arr(v));
                    }
                    _ => return Err(format!("bad array at {i}")),
                }
            }
        }
        Some(b'{') => {
            *i += 1;
            let mut v = Vec::new();
            ws(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return Ok(J::Obj(v));
            }
            loop {
                ws(b, i);
                let k = string(b, i)?;
                ws(b, i);
                if b.get(*i) != Some(&b':') {
                    return Err(format!("expected : at {i}"));
                }
                *i += 1;
                v.push((k, value(b, i)?));
                ws(b, i);
                match b.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b'}') => {
                        *i += 1;
                        return Ok(J::Obj(v));
                    }
                    _ => return Err(format!("bad object at {i}")),
                }
            }
        }
        Some(c) if *c == b'-' || c.is_ascii_digit() => {
            let s = *i;
            while *i < b.len()
                && (b[*i] == b'-'
                    || b[*i] == b'.'
                    || b[*i] == b'e'
                    || b[*i] == b'E'
                    || b[*i] == b'+'
                    || b[*i].is_ascii_digit())
            {
                *i += 1;
            }
            std::str::from_utf8(&b[s..*i])
                .unwrap()
                .parse()
                .map(J::Num)
                .map_err(|_| "bad number".to_string())
        }
        Some(c) => Err(format!("unexpected {:?} at {i}", *c as char)),
    }
}

fn string(b: &[u8], i: &mut usize) -> Result<String, String> {
    if b.get(*i) != Some(&b'"') {
        return Err(format!("expected string at {i}"));
    }
    *i += 1;
    let mut out = String::new();
    loop {
        let c = *b.get(*i).ok_or("unterminated string")?;
        *i += 1;
        match c {
            b'"' => return Ok(out),
            b'\\' => {
                let e = *b.get(*i).ok_or("bad escape")?;
                *i += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let h = std::str::from_utf8(b.get(*i..*i + 4).ok_or("short \\u")?)
                            .map_err(|_| "bad \\u")?;
                        let n = u32::from_str_radix(h, 16).map_err(|_| "bad \\u")?;
                        *i += 4;
                        out.push(char::from_u32(n).ok_or("surrogate")?);
                    }
                    _ => return Err("bad escape".into()),
                }
            }
            c if c < 0x20 => return Err("raw control character in string".into()),
            c => {
                // Copy the whole UTF-8 sequence.
                let start = *i - 1;
                let len = match c {
                    0..=0x7f => 1,
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    _ => 4,
                };
                let end = start + len;
                out.push_str(
                    std::str::from_utf8(b.get(start..end).ok_or("bad utf8")?)
                        .map_err(|_| "bad utf8")?,
                );
                *i = end;
            }
        }
    }
}

/// Every non-empty line of `text` parsed as JSON.
pub fn json_lines(text: &str) -> Vec<J> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_json(l).unwrap_or_else(|e| panic!("not JSON ({e}): {l}")))
        .collect()
}
