# tlskit-io

Operating-system entropy, a monotonic millisecond clock and blocking TCP and UDP drivers for the sans-I/O engines of
[`tlskit`](https://github.com/b1tninja-labs/tlskit). The core crate moves no octets, reads no clock and draws no
randomness; this crate supplies those three things with `std` and nothing else.

Modules: `os` (the OS CSPRNG, the only `unsafe` in the workspace), `random` (a `tlskit::tls::Random` over it),
`clock`, `store` (a session store behind a `Mutex`), `engine` (what a driver needs from an engine), `tcp` (`TcpDriver`)
and `udp` (`UdpDriver`).

## A TCP connection

The trust decision is yours: `Authenticator` is where a certificate is judged (this one refuses everything; see
`tlskit-pki` for pins). The example is compiled but not run, since it needs a server.

```rust,no_run
use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::tls::{Client, Config};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

struct RefuseAll;
impl Authenticator for RefuseAll {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::BadCertificate)
    }
}

fn main() -> Result<(), tlskit_io::DriveError> {
    let mut builder = Config::builder();
    builder.server_name = Some("example.org".to_owned());
    let config = builder.build().expect("a valid configuration");
    let mut client = Client::new(config, random::boxed(), RefuseAll)?;
    let mut stream = TcpStream::connect(("example.org", 443))?;
    stream.write_all(&client.take_output())?; // the ClientHello
    let mut driver = TcpDriver::new(client, stream, MonotonicClock::new())?;
    driver.handshake(Duration::from_secs(10))?;
    driver.send(b"hello")?;
    let _reply = driver.recv(Duration::from_secs(5))?;
    driver.close()?;
    Ok(())
}
```

## Status and limits

* Rust 1.85 or newer (edition 2024); `unsafe` is forbidden in this crate, except in the one module `os`, which carries a SAFETY argument for each block; no third-party dependency of any kind.
* Not published: `publish = false`, and the name is not cleared (`ROADMAP.md` D1 in the repository).
* There is no third-party peer in the test suite. Interoperability was checked by hand, once, against OpenSSL, Python `ssl`, Schannel and curl (`docs/notes/interop.md` in the repository): agreement, not a conformance certificate. The conformance matrices are in `docs/compliance`. No third-party audit has been done.
* Report a vulnerability privately, see `SECURITY.md` in the repository.

Source, notes and the full test suite: <https://github.com/b1tninja-labs/tlskit>. Apache-2.0.
