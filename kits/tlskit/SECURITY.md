# Security policy

tlskit has had **no third-party security audit**. It is a young implementation of TLS and DTLS written from the
specifications, with its own primitives: use it where that is acceptable, and prefer a long-established library where it is not.

## Reporting a vulnerability

Report privately; do not open a public issue. Use GitHub's private vulnerability reporting for the repository
(Security, Report a vulnerability, <https://github.com/b1tninja-labs/tlskit/security/advisories/new>). The owner has to have it
enabled for the repository: **not verified**. If the page is not there, contact the owner of `b1tninja-labs` directly. Say
which crate and version, what input or call reproduces it, and what you expect.

## In scope

A flaw in the record layer, the TLS 1.3, TLS 1.2 and DTLS 1.2 engines, the primitives, `sigverify`, or the
`Authenticator` contract; a panic, an infinite loop or an unbounded allocation reachable from peer-controlled input; a secret
in a log, `Debug`, `Display` or error; a command-line option that takes a secret on the command line.

## Out of scope

* **Side channels beyond D6.** Secret-dependent work is written constant-time at the level of the source and of the
  operation trace (`docs/notes/constant-time.md`, `docs/notes/secret-flow.md`); there is no promise about the compiler's
  output on every target, caches, hardware or fault attacks, and no third-party audit.
* The test-peer servers (`tls13_server`, `tls12_server`, `dtls_server`, `tlskit listen`) used as an internet-facing service:
  they are for tests and labs, not hardened.
* Certificate path validation, revocation and name checking: the crates do none; the certificate summary of `tlskit-pki`
  is display-only and what trusts is public key pinning (`tlskit::pin`, feature `pki`, D27). A server that is trusted because the `Authenticator` you wrote said so is your decision.
* The opt-in legacy and compatibility modes (TLS 1.0 and 1.1, 0-RTT early data, an RSA signature without the NULL
  parameters, externally provisioned PSKs): they are off by default and weaker by design (`README.md`, "Off by default").
* Interoperability gaps: there is no third-party peer in the test suite (`docs/notes/interop.md`).
