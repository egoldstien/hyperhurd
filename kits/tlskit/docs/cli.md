# The `tlskit` command line

Reference for the binary `tlskit` (package `tlskit-cli`, `cargo build --workspace` or `cargo run -p tlskit-cli --
<args>`). The design, the evidence and the manual interop runs are `docs/notes/cli.md`; `tlskit help <command>` prints
the flags of one command with its exit codes and examples (the same text as `<command> --help`).

`std` only, no argument-parsing crate, **no interactive prompt anywhere**. Long flags only (`--flag value` or
`--flag=value`), `--` ends the flags, an unknown or repeated flag, a missing value or a wrong number of positional arguments
is a usage error (exit 2). The human report goes to stderr, data to stdout; with `--json` stdout carries one JSON object
per line and nothing else.

| Command | What |
|---|---|
| `tlskit connect HOST:PORT` | TLS 1.3 and 1.2 client: report, then data from stdin to the peer and the reply to stdout |
| `tlskit listen PORT` (alias `serve`) | the crate's test-peer server, **lab use only, not hardened** |
| `tlskit dtls connect HOST:PORT`, `tlskit dtls listen PORT` | DTLS 1.2 client and test-peer server over UDP |
| `tlskit probe HOST:PORT` | which versions, suites, groups and signature schemes a server accepts |
| `tlskit inspect FILE\|-` | decode a captured TLS record stream or DTLS datagrams (nothing is decrypted) |
| `tlskit cert FILE\|-` | display-only summary and fingerprints of a PEM or DER certificate |
| `tlskit help [COMMAND]`, `--help`, `--version` | help; the version is the package version (no commit hash: that needs a build script) |

## Exit codes

| Code | `connect`, `dtls connect` | `listen`, `dtls listen` | `probe` | `inspect`, `cert` |
|---|---|---|---|---|
| 0 | ok | served; with `--once` the connection succeeded | some handshake succeeded | ok |
| 1 | handshake or peer failure (alert received or sent, protocol error, closed during the handshake, a signature that does not verify) | the connection failed (with `--once`) | no handshake succeeded | `inspect`: the input could not be decoded; `cert`: it is not a certificate |
| 2 | usage | usage (a bad flag, a missing or unreadable `--cert` or `--key`, an encrypted key) | usage | usage |
| 3 | trust failure (the chain is not pinned and not `--insecure`) | | | |
| 4 | I/O error or timeout, also nothing listens, also more than `--max-receive` octets | cannot bind, I/O error | the server cannot be reached | the input could not be read |
| 5 | the peer ended the transport without `close_notify` after the handshake (what arrived is still written) | | | |

With `--json` the last line is `{"event":"result","outcome":...,"exit_code":N,...}`; `outcome` is one of `ok`,
`alert_received`, `protocol_error`, `closed_during_handshake`, `usage`, `trust_failure`, `io_error`, `timeout`,
`truncated_close`.

## `connect`

```text
tlskit connect example.org:443 --pin spki-sha256:<hex>
tlskit connect 10.0.0.5:4433 --insecure --send 'GET / HTTP/1.0\r\n\r\n'
echo hello | tlskit connect lab:4433 --pin sha256:<hex> --alpn h2,http/1.1 --keylog keys.log
tlskit connect lab:4433 --pin sha256:<hex> --session-file lab.session     # run twice: the second run resumes
tlskit connect lab:4433 --pin sha256:<hex> --cert client.pem --key client.key
tlskit connect lab:4433 --pin sha256:<hex> --json | jq -c 'select(.event=="result")'
```

An IPv6 target is `[::1]:443`. `--sni NAME` overrides the name (default the host; **not sent for an IP literal**). Version
range `--min-version`/`--max-version 1.2|1.3`, `--suites`, `--groups`, `--sigalgs`, `--ems`, `--record-versions`,
`--timeout SECONDS` (10), `--idle MS` (1000), `--no-wait`, `--quiet`. Run `tlskit help connect` for every flag.

`--ocsp` sends `status_request` (RFC 6066 section 8, OCSP, no responder IDs, no extensions): a response the server staples (TLS 1.3
in the certificate entry, TLS 1.2 in a `CertificateStatus` message) is counted and shown as `ocsp [entry] N octets (NOT validated:
the tool parses no OCSP response)`, and is the `ocsp` array of the `handshake` event (`entry`, `bytes`). `none stapled` says the
server sent none. Nothing is checked against it: this tool has no OCSP parser, so the line is information, not a trust decision.

**Trust.** No trust store exists yet: the default is to refuse (exit 3) and print the chain and the `--pin` lines that would
admit it. `--pin sha256:<hex>` (the leaf certificate) or `--pin spki-sha256:<hex>` (its public key), comma separated;
`--insecure` accepts any chain, always with a warning (also under `--quiet` and as a `warning` event in `--json`). Whatever
the mode, the handshake signature is verified under the leaf key. Names, validity and revocation are not checked anywhere.

### `connect --json`

One object per line: `warning` (`--insecure`, a legacy version), `connected`, `chain` (on a failure), `handshake`,
`keylog`, `data_sent`, `data_received`, `closed`, and always last `result`. The `handshake` event:

| Field | Meaning |
|---|---|
| `version`, `suite`, `suite_id` | negotiated protocol version and cipher suite |
| `group`, `group_id` | key exchange group (null for a resumed TLS 1.2 session) |
| `signature_scheme`, `signature` | the scheme of the server's handshake signature and whether it `verified`, `unchecked` or `failed` |
| `ems`, `resumed` | extended main secret in use; whether a session was resumed |
| `alpn` | the protocol the server chose, or null |
| `sni` | the name sent in `server_name`, or null (an IP literal sends none) |
| `early_data` | always `"not_offered"`: this tool never offers 0-RTT |
| `trust` | `pinned`, `insecure`, `resumed` or `refused` |
| `client_signature_scheme` | when a client certificate was sent |
| `ocsp` | the stapled OCSP responses, each `{entry, bytes}` (empty unless `--ocsp` was given and the server stapled) |
| `connect_ms`, `handshake_ms` | timings |
| `chain` | the certificates, each with `index`, `sha256`, `spki_sha256`, `subject`, `issuer`, `not_before`, `not_after`, `serial`, `public_key`, `sans` and `display_only: true` |

The `result` line repeats `version`, `suite`, `group`, `signature_scheme`, `alpn`, `sni`, `early_data`, `resumed`, `trust`,
`certificates`, `bytes_sent`, `bytes_received` and `peer` on a success. Application data is counted, never written, in
`--json` mode, and no secret appears. The certificate fields are **display only**, from `tlskit-pki`'s summary, never a trust decision.

### Bounds

* What is sent (stdin, `--send-file`, `--send`) is held in memory: at most 64 MiB (`MAX_SEND`); more is a usage error (exit 2).
  `dtls connect` has the same limit.
* What is received is written as it arrives and counted; at most `--max-receive BYTES` (default 256 MiB) of application data
  is accepted: at the limit the output stops, the connection is dropped and the run ends with exit 4 and the counts.
* A peer that sends nothing is bounded by `--timeout`, a slow one by `--idle`; every record is bounded by the record layer
  (no length from the peer is trusted); `inspect` reads at most 16 MiB.
* The binary is run against scripted hostile servers (noise, an HTTP answer, plaintext alerts, an oversized record, a lying
  handshake length, a truncated record, an unknown content type, an immediate close, silence): it exits 1, 4 or 5 and prints a
  result line, never a panic (`tlskit-cli/tests/mvp.rs`).

### Keys and passwords

Nothing secret is ever given on the command line. `--key PATH` names a PEM **file** (PKCS#8, PKCS#1 or SEC1,
**unencrypted**); there is no password, passphrase, token or key-value flag in any command, and a test enumerates every flag of every
command to keep it so (an external PSK is named by file, `--external-psk-file`, below). An encrypted key (`ENCRYPTED PRIVATE KEY`, or a legacy `Proc-Type: 4,ENCRYPTED` block) is refused
with a usage error that does not print the file. Reading a password from a file, an environment variable or standard input
would be the way to add decryption; it is **not built**: the decryption extra `pemkit-crypt` could be used by `tlskit-pki`
without a crate cycle, but that is a new dependency edge awaiting the owner's decision (`docs/notes/packaging.md`).
Decrypt a key first with a tool of your choice (for example `openssl pkcs8 -in enc.pem -out plain.pem`) and keep the result
mode 0600. `--keylog PATH` and `--session-file PATH` write secrets to the file you name (0600 where the platform has modes).

## CNSA 2.0 and ML-DSA

`connect --cnsa2` and `listen --cnsa2` run the CNSA 2.0 presets of the library (`draft-becker-cnsa2-tls-profile`, an Internet-Draft, work in progress): TLS 1.3, `TLS_AES_256_GCM_SHA384`, `MLKEM1024`, `mldsa87`, no early data. The tool does **not** check the certificate chain or revocation status against the profile: trust is `--pin`, as everywhere in this tool.

* `connect --cnsa2` refuses (exit 2) `--min-version`, `--max-version`, `--legacy-tls`, `--fallback-scsv`, `--suites`, `--groups`, `--sigalgs`, `--ems`, `--insecure`, `--allow-missing-digest-null` and `--session-file`. A `--cert`/`--key` must be ML-DSA-87. A certificate request that cannot be answered with it fails the handshake.
* `listen --cnsa2` needs an ML-DSA-87 `--key` and refuses `--min-version`, `--max-version`, `--suites`, `--groups` and `--request-client-cert` (a requested certificate is required: use `--require-client-cert`).

ML-DSA keys are PKCS #8 PEM files (`seed`, `expandedKey` or both, RFC 9881), named by path, never given on the command line. Without the preset a client must list the schemes (`--sigalgs mldsa87`), and a listener with an ML-DSA key serves TLS 1.3 only. The `dtls` commands speak DTLS 1.2 only: they have no preset, and `dtls listen` refuses an ML-DSA key (DTLS 1.2 has no such scheme).

## An external PSK beside certificates (RFC 9973)

`connect --external-psk-file PATH` and `listen --external-psk-file PATH` use the key in `PATH` **together with**
certificate authentication (`tls_cert_with_extern_psk`): the server still proves its certificate, and the PSK is mixed into
the key schedule beside the ephemeral exchange. It is required on both: no handshake without it, TLS 1.3 only, and no
ticket is issued or kept (`--session-file` is refused). The file has one line `IDENTITY HEXKEY [sha256|sha384]` (blank and
`#` lines aside); the key is at least 16 octets, with `--cnsa2` at least 32 and SHA-384. Give the file the same protection
as a private key. Make the key with a cryptographic generator, one per pair of peers, for example
`openssl rand -hex 32`. The identity goes on the wire in clear. `listen` serves only the cipher suites of the key's hash.
These commands are the only external-PSK options; there is no PSK-only mode in the tool.

## `listen` (alias `serve`) and `dtls listen`

```text
tlskit listen 4433 --cert chain.pem --key key.pem --reply hello
tlskit serve 4433 --cert chain.pem --key key.pem --once --json
tlskit dtls listen 4444 --cert chain.pem --key key.pem --mtu 600
```

The crate's test-peer servers: they echo what they receive, or answer `--reply TEXT`. One connection at a time, bound to
127.0.0.1 unless `--bind`. **Lab use only, not hardened for an untrusted network.** `listen` prints `listening on ADDR:PORT`
on stderr (`0` picks a free port).

`listen --ocsp-file PATH` staples the DER OCSP response in `PATH` (not parsed, not refreshed, an empty file is a usage error)
for the leaf, to a client that sent `status_request`: in the certificate entry in TLS 1.3 and in a `CertificateStatus` message in
TLS 1.2 (`dtls listen` has no such flag; the DTLS 1.2 engines share the TLS 1.2 code and are tested through the library).

## `probe`

```text
tlskit probe lab:4433
tlskit probe lab:4433 --json --concurrency 4 --legacy-tls
```

One handshake attempt per candidate (version, suite, group, signature scheme, certificate status), each offering only that
candidate; no certificate is validated. `--timeout` per attempt (5), `--concurrency` (1, at most 16).

The output is bounded: one line per candidate. Against a server that speaks TLS 1.3 and 1.2 that is 47 attempts (2 versions;
for TLS 1.3 3 suites, 9 groups with `secp521r1` and the five ffdhe groups, 9 signature schemes, 1 status; for TLS 1.2 6 suites,
4 groups, 12 signature schemes, 1 status). `--legacy-tls` adds TLS 1.1 and 1.0 with their four AES-CBC-SHA suites and three groups
(the legacy engine has no `secp521r1`, no `signature_algorithms` and no status request). The signature schemes include
`ecdsa_secp521r1_sha512` and `rsa_pss_pss_sha256/384/512`, and every attempt other than the signature ones offers the whole
list, so that a server with a P-521 or `id-RSASSA-PSS` key is found to speak the version at all. The `certificate status`
attempt sends `status_request` and reports `stapled (N octets, not validated)` when the handshake completed with an OCSP
response, or `rejected (no response stapled)`; the response is never parsed.

## `inspect` and `cert`

```text
tlskit inspect capture.hex            # hex text or raw octets, auto-detected
tlskit inspect datagrams.bin --dtls
tlskit cert chain.pem                 # every certificate, fingerprints, the --pin text
tlskit cert server.der --json
```

## Off by default

The command line never offers or accepts **0-RTT**, and has no flag for it (a test checks every flag name). TLS 1.0 and 1.1
need `--legacy-tls 1.0|1.1` (RFC 8996: MUST NOT be used; a warning is printed when one is negotiated), an RSA PKCS#1 v1.5
signature without the NULL parameters needs `--allow-missing-digest-null`, and `--suites`/`--groups` carry the non-default
suites and groups. Externally provisioned PSKs are library-only.

## What remains

* **No trust store** (no chain validation): pin or `--insecure`. The certificate-path crate is `certpath`, not published.
* Encrypted private keys are refused (above); no password input path exists.
* `listen` serves one connection at a time and is a test peer; `dtls listen` serves one association; the TLS 1.2 test
  server has no ALPN; `listen --groups` serves `secp521r1` (TLS 1.3 and 1.2) and the ffdhe groups (TLS 1.3 only, RFC 10015),
  each only when named (the defaults are unchanged).
* Keys: `--key` of `listen`, `dtls listen` and `connect --cert` reads RSA, **RSASSA-PSS** (`id-RSASSA-PSS` PKCS#8, signed with
  `rsa_pss_pss_*`, and only with the hash its parameters name), P-256, P-384 and **P-521** keys. A leaf with such a key is
  verified by `connect` and `dtls connect` (strictly: an `rsaEncryption` key never goes with `rsa_pss_pss_*`, an `id-RSASSA-PSS`
  key only with them). The default hello does not offer `ecdsa_secp521r1_sha512` or `rsa_pss_pss_*`: name them with `--sigalgs`.
  `listen --require-client-cert` asks over a list that includes both. TLS 1.2 with an `id-RSASSA-PSS` key uses the same
  `rsa_pss_pss_*` values (OpenSSL does too).
* `inspect` names code points only from the RFC that defines them; GREASE values (RFC 8701) are shown as `GREASE(0x0a0a)`; the
  hybrid ML-KEM groups (0x11ec) and the ML-DSA schemes have no RFC in the corpus and stay `unknown_*`.
* `--version` prints the package version only (a commit hash would need a build script).
* No `tlskit connect` reuse of one connection for several requests, no HTTP layer, no client-side `--cert` for DTLS.
* Interop evidence is the hand runs in `docs/notes/cli.md` against OpenSSL, Python `ssl`, Schannel and curl; the polish of
  this change (`--json` fields, `serve`, `help`, the bounds) was tested against the crate's own peers and scripted servers only.
* A man page file is not generated: `tlskit help <command>` is the manual.
