# x509kit

A first-party Rust X.509 certificate and CRL reader with typed extensions (RFC 5280 structures), no I/O and no third-party dependency, built on berkit; reads and displays, never decides trust.

Status: the certificate reader, the typed extension decoders (structure only), the CRL reader, RFC 4514 display
helpers, the algorithm and key accessors, an object identifier table and an optional RFC 5280 profile lint are built and
tested (`ROADMAP.md`). The crate is **not published** (`publish = false`; the name is an owner decision, `ROADMAP.md`
D1). It needs a sibling checkout of `berkit` at `../berkit` (see `AGENTS.md`).

- **`no_std`, no allocation, no `unsafe`**, one first-party dependency (`berkit`). MSRV 1.85 (`docs/msrv.md`).
- **Strict by default.** `x509kit::read` uses `Policy::STRICT`; `read_with(der, &Policy::LENIENT)` accepts the three
  deviations real encoders make and keeps the same limits (`docs/notes/policy.md`).
- **Reads and displays, never decides trust.** No signature check, path validation, name comparison or PEM.

## Use

```
# fn unhex(s: &str) -> Vec<u8> {
#     (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
# }
# // The 324 octet Ed25519 certificate of tests/data/ed25519.der.
# let der = unhex(concat!(
#     "308201403081f3a003020102020108300506032b657030123110300e06035504",
#     "030c0745642054657374301e170d3236313230343231353531395a170d333631",
#     "3230313231353531395a30123110300e06035504030c0745642054657374302a",
#     "300506032b657003210028d6bfbe50043e63239c89a3a746145ace13a2151c00",
#     "6f76716312f81f0c27c6a36e306c301d0603551d0e041604147ccac965b21e72",
#     "52838f460f8c6fd9e20f694377301f0603551d230418301680147ccac965b21e",
#     "7252838f460f8c6fd9e20f694377300f0603551d130101ff040530030101ff30",
#     "190603551d1104123010820e65642e6578616d706c652e636f6d300506032b65",
#     "70034100da5e72350b281bf5c1ff131c2c701a2b364796611740e2b5fcda5c0a",
#     "1bb9a353d16b00e4879c43feac03151752e3435982fd85ba6ab94ac5e1511f11",
#     "94478007",
# ));
use x509kit::display::Rfc4514;
use x509kit::profile::{self, Requirement};
use x509kit::{Decoded, Extension, GeneralName, Policy};

// Strict DER; `x509kit::read_with(&der, &Policy::LENIENT)` accepts the three deviations real encoders make.
let cert = x509kit::read(&der)?;

// Names print as RFC 4514 text. The text is for people: never compare it, never key a lookup on it.
assert_eq!(Rfc4514(cert.tbs.subject).to_string(), "CN=Ed Test");
assert_eq!(cert.tbs.validity.not_after.civil().year, 2036);

// Every extension is returned with its criticality; `decode` types the ones this crate knows.
for extension in &cert.tbs.extensions {
    let Extension::Parsed(ext) = extension else { continue };
    match ext.decode(&Policy::STRICT)? {
        Decoded::BasicConstraints(bc) => assert!(bc.ca && ext.critical),
        Decoded::SubjectAltName(names) => {
            let dns: Vec<_> = names.iter().collect();
            assert_eq!(dns, [GeneralName::DnsName("ed.example.com")]);
        }
        _ => {}
    }
}

// The optional profile lint reports departures from RFC 5280; it never changes what `read` accepts.
// This sample is a CA certificate without a keyUsage extension, which the profile requires of a CA (`Finding::CaWithoutKeyUsage`).
let findings = profile::lint(&cert);
let musts: Vec<_> = findings
    .iter()
    .filter(|f| f.requirement() == Requirement::Must)
    .map(|f| f.id())
    .collect();
assert_eq!(musts, ["ca-without-key-usage"]);
# Ok::<(), x509kit::Error>(())
```

## Command line

`extras/x509kit-cli` is a separate package (`x509kit dump | lint | crl | names`) that reads PEM or DER and prints what
the library reads; see `docs/cli.md`. It is a detached package, so the library's builds never resolve it.

## Develop

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo build
cargo +1.85 build
```

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Publishing preparation:
`docs/publishing.md`, `docs/notes/packaging.md`.
