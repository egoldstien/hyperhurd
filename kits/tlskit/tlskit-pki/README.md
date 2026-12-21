# tlskit-pki

The adapter between [`tlskit`](https://github.com/b1tninja-labs/tlskit) and the first-party `pemkit` (PEM and private-key
containers) and `x509kit` (the X.509 reader): a private key into tlskit's key types, a certificate's public key into
the material `tlskit::sigverify` checks a handshake signature with, SHA-256 certificate and public-key pins, and a
**display-only** certificate summary.

**This is not a certificate validator.** It checks no chain, name, validity period or revocation; `summary` is for showing
a person what a server sent, never for deciding trust. Encrypted private keys are refused (`Error::EncryptedKey`):
decrypt them first.

## Pin a server

`pin::SpkiPinAuthenticator` (the core's `tlskit::pin`, behind its `pki` feature, re-exported here) is an `Authenticator` that accepts only the server whose leaf public key matches one of the
configured pins and that proves possession of it. It does not check the name, validity dates, revocation or the chain
(the module documentation says what that means). The example is compiled but not run (it reads files).

```rust,no_run
use tlskit_pki::pin::{SpkiPin, SpkiPinAuthenticator};
use tlskit_pki::{key, pem};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A private key (PKCS#8, PKCS#1 or SEC1 PEM) into tlskit's key types, e.g. for a test-peer server.
    let _key = key::from_pem(&std::fs::read_to_string("key.pem")?)?;
    // The pin of a certificate, to print, and a second one for the key that will replace it.
    let cert = pem::parse_one(&std::fs::read_to_string("cert.pem")?)?;
    let current = SpkiPin::of_certificate(&cert.data)?;
    println!("{current}");
    let next: SpkiPin = std::fs::read_to_string("next.pin")?.trim().parse()?;
    // Hand this to `tlskit::tls::Client::new`.
    let _auth = SpkiPinAuthenticator::new([current, next])?;
    Ok(())
}
```

## Status and limits

* Rust 1.85 or newer (edition 2024); `unsafe` is forbidden in this crate; no third-party dependency of any kind.
* Not published: `publish = false`, and the name is not cleared (`ROADMAP.md` D1 in the repository).
* There is no third-party peer in the test suite. Interoperability was checked by hand, once, against OpenSSL, Python `ssl`, Schannel and curl (`docs/notes/interop.md` in the repository): agreement, not a conformance certificate. The conformance matrices are in `docs/compliance`. No third-party audit has been done.
* Report a vulnerability privately, see `SECURITY.md` in the repository.

Source, notes and the full test suite: <https://github.com/b1tninja-labs/tlskit>. Apache-2.0.
