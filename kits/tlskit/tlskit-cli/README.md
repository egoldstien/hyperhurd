# tlskit-cli

The `tlskit` command line: a TLS and DTLS client, a lab test-peer server, a server prober and two decoders, built on
[`tlskit`](https://github.com/b1tninja-labs/tlskit), `tlskit-io` and `tlskit-pki`. `std` only, no argument-parsing
crate, no prompt anywhere.

```text
tlskit connect example.org:443 --pin spki-sha256:9f2c...    # report on stderr, data on stdout
tlskit connect lab:4433 --insecure --json                   # one JSON object per line; the last is the result
tlskit listen 4433 --cert chain.pem --key key.pem           # test peer, LAB USE ONLY (alias: serve)
tlskit dtls connect lab:4444 --insecure --send ping
tlskit probe lab:4433                                       # versions, suites, groups, signature schemes accepted
tlskit inspect capture.hex                                  # decode a captured record stream (nothing is decrypted)
tlskit cert chain.pem                                       # display-only summary, fingerprints, the --pin text
tlskit help connect                                         # the help of one command
```

**Trust.** There is no trust store yet: a server is refused unless it matches `--pin sha256:<hex>` or
`--pin spki-sha256:<hex>`, or `--insecure` is given (always with a warning). The handshake signature is verified under the
leaf key in every mode. Names, validity and revocation are never checked.

**Secrets.** No key or password is ever taken from the command line: `--key` names a PEM **file** (unencrypted), and there
is no password flag; `--keylog` and `--session-file` write secrets to the file you name (mode 0600 where the platform has
modes).

**Off by default.** 0-RTT is never offered or accepted. TLS 1.0 and 1.1 need `--legacy-tls`, an RSA signature without the
NULL hash parameters needs `--allow-missing-digest-null`.

**Exit codes.** 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O error or timeout, 5 the peer ended
the transport without `close_notify`.

The reference with every flag and example is `docs/cli.md` in the repository.

## Status and limits

* Rust 1.85 or newer (edition 2024); `unsafe` is forbidden in this crate; no third-party dependency of any kind.
* Not published: `publish = false`, and the name is not cleared (`ROADMAP.md` D1 in the repository).
* There is no third-party peer in the test suite. Interoperability was checked by hand, once, against OpenSSL, Python `ssl`, Schannel and curl (`docs/notes/interop.md` in the repository): agreement, not a conformance certificate. The conformance matrices are in `docs/compliance`. No third-party audit has been done.
* Report a vulnerability privately, see `SECURITY.md` in the repository.

Source, notes and the full test suite: <https://github.com/b1tninja-labs/tlskit>. Apache-2.0.
