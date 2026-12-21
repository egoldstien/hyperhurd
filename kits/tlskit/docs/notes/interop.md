# Interoperability with real implementations

Until this note, every peer of the crate's clients and servers was written by the same hands as the engines, so a shared
misreading of an RFC would have been invisible. This round drives the crate against implementations it shares no code with.
Everything ran on loopback (127.0.0.1) only; no external host was contacted.

## Peers and versions

| Peer | Version | Role |
|---|---|---|
| OpenSSL `s_server` / `s_client` (Git for Windows, `usr/bin/openssl.exe`) | OpenSSL 3.5.6 (7 Apr 2026) | TLS 1.2/1.3 and DTLS 1.2, both roles |
| Python `ssl` module | Python 3.14.3, linked against OpenSSL 3.0.18 | both roles, 1 MB transfers |
| .NET `SslStream` over Windows SChannel | Windows PowerShell 5.1.26100.9818, .NET Framework 4.8.10008.0, Windows 10.0.26300 | both roles (TLS 1.2 and TLS 1.3) |
| `curl.exe` (Schannel backend) | curl 8.19.0 | client of the crate's servers |

Test certificates and keys (self-signed ECDSA P-256, ECDSA P-384 and RSA-2048, made by that openssl) and the SChannel server
certificate (`New-SelfSignedCertificate` in `Cert:\CurrentUser\My`, removed by the script afterwards; no elevation needed)
lived in a scratch directory outside the repository; nothing secret is committed.

## Harness (kept outside the repository)

A separate cargo project, `D:/temp/claude/interop` (`tlskit = { path = ... }`, `std` only: `TcpStream`, `UdpSocket`,
`std::process`), with `util.rs` (xorshift randomness seeded from the std hasher, a 40-line DER walker that takes the leaf
public key out of the certificate the server sent, an Authenticator that checks the signature with `tlskit::sigverify`
against that key and records scheme and verdict), `client_cases.rs` (facade `tls::Client`), `server_cases.rs`
(`tls13_server`/`tls12_server` driven by the same loop), `dtls_cases.rs` (`dtls::Client`, `dtls_server::Server`, plus a UDP relay
that drops chosen datagrams), `resume_cases.rs` (`tls13::Client`/`tls12::Client` resumption), `schannel_cases.rs` and the helper
scripts `xfer_server.py`, `xfer_client.py`, `schannel_server.ps1`, `schannel_client.ps1`. It was not committed: it is about 2,000
lines and would be a second, unmaintained build in the tree. Run: `cargo run -- client|server|dtls|resume|schannel [name-filter]`
from that directory; each case prints `PASS`/`FAIL` and a failing case leaves the hex of both directions in `out/*.transcript`.
The transfer protocol is `"<n>:"` plus `n` octets from the client, then 1,000,000 octets of a fixed pattern from the server,
then `close_notify`.

## Results (final run, on main after the merge of the strict record version policy)

| Direction | Peer | Cases | Result |
|---|---|---|---|
| tlskit client, TLS 1.3: 3 suites x 3 groups (ECDSA P-256), RSA-PSS, ECDSA P-384, HelloRetryRequest (server only P-256; client X25519 first, and a 3-group list), no common group, no common suite (server alert), 1.2-only server (fallback), 1.3-only client vs 1.2-only server | OpenSSL s_server | 18 | all pass; `close_notify` seen at the end of every `-www` exchange |
| tlskit client, TLS 1.2: ECDHE-ECDSA and ECDHE-RSA with AES-128/256-GCM, ChaCha20-Poly1305 and the four CBC suites, X25519/P-256/P-384, extended master secret on, tolerated, off, and a server without it (client policy Required must refuse) | OpenSSL s_server | 72 | all pass |
| tlskit client, 1 MB each way, TLS 1.3 (3 suites; ECDSA and RSA-PSS) and TLS 1.2 (GCM, ChaCha, CBC; ECDSA and RSA), clean `close_notify` | Python ssl | 13 | all pass |
| tlskit clients resuming: TLS 1.3 ticket (`psk_dhe_ke`), TLS 1.2 ticket, TLS 1.2 session id | OpenSSL s_server | 3 | all pass; second connection resumed, no Authenticator call |
| tlskit server TLS 1.3: 3 suites, 3 groups, ECDSA P-256/P-384, RSA-PSS, HelloRetryRequest from a P-256-only server, HRR with cookie; OpenSSL verified the chain against the test CA and checked the host name | OpenSSL s_client | 10 | all pass (1 MB down, 4 KB up) |
| tlskit server TLS 1.2: ECDSA and RSA keys, GCM and ChaCha, three groups, EMS on/off, EMS required vs a client without it | OpenSSL s_client | 17 | all pass (RSA keys sign PKCS#1 v1.5 and PSS through `rsa`) |
| tlskit server, 1 MB each way, certificate verified | Python ssl | 6 | all pass |
| tlskit server: TLS 1.2 GCM (ECDSA and RSA) and TLS 1.3 (ECDSA and RSA-PSS), 1 MB each way | SChannel client | 6 | all pass |
| tlskit server, HTTP GET of 1 MB, TLS 1.2 and TLS 1.3, ECDSA and RSA | curl.exe (Schannel) | 4 | all pass |
| tlskit client vs SChannel server, TLS 1.2 (GCM, CBC, ECDSA and RSA) and TLS 1.3 (AES-128/256-GCM), each suite alone and the full list, 1 MB each way | .NET SslStream | 20 + 4 expected refusals | all pass |
| `dtls::Client`: ECDSA/RSA, GCM and ChaCha, EMS tolerated, server `-mtu 400` and `-mtu 300` (Certificate fragmented across datagrams), client pmtu 400/300, cookie exchange (HelloVerifyRequest seen every time), loss: first server datagram, first client datagram, two datagrams of the server flight, the client Finished flight, the server's last flight (retransmissions 1 to 2) | OpenSSL s_server -dtls1_2 (plain and `-listen`) | 30 | all pass |
| `dtls_server::Server`: ECDSA and RSA, GCM and ChaCha, EMS on/off, cookie on/off, `-mtu 300` and `-mtu 256` on the client | OpenSSL s_client -dtls1_2 | 28 | all pass |

## Defects found in tlskit

None. No case failed for a reason in the crate. The failures met on the way were all harness or peer behaviour, listed next.

## Peer quirks and harness errors (classified, none is a crate defect)

* **ECDSA certificate and groups (harness bug, peer right).** OpenSSL answers `handshake_failure` when a TLS 1.2 client lists only
  X25519 or P-384 and the server certificate is P-256: RFC 8422 section 5.3 says the certificate's key MUST respect the client's
  choice of curves, and a server that cannot MUST NOT choose an ECC suite. The harness client now always lists P-256 with an
  ECDSA P-256 server. The crate's `tls12_server` does not parse the certificate, so it cannot make this check (an observation,
  not a defect: the server role is a test peer).
* **`s_server -rev` is not available with DTLS** ("Can't use -rev with DTLS"): harness bug, the DTLS cases read `s_server`'s
  stdout instead.
* **Git-for-Windows `s_client` loses stdin** when more than about 8 KB sit in the pipe, or when stdin is a file: it then
  sends `close_notify` straight after the handshake. The 1 MB upload to the crate's servers is therefore made by the Python client; `s_client`
  uploads 4,000 octets and downloads 1 MB.
* **.NET Framework `SslStream.Close` sends no `close_notify`** on SChannel (TCP FIN only). The crate reports `TruncatedClose`, which
  is the correct reading; the harness accepts it for SChannel after the full 1 MB arrived.
* **SChannel has no ChaCha20-Poly1305 suite:** a client offering only ChaCha is refused by dropping the connection, without an alert
  (the 4 "expected refusal" cases).
* **`tls12_server` and `dtls_server` do not offer CBC suites** ("cbc suites in the tls 1.2 server" is `Unsupported`): by design
  (the server roles are AEAD-only test peers); not run.
* `tls::Client::extended_main_secret()` is `None` once the server's `close_notify` has closed the connection (it answers from
  `is_established`); the harness records it at `HandshakeComplete`. A wart of the accessor, not a protocol fault.
* After the server's `close_notify`, the TLS 1.2 client closes at once (`close()` is then `Invalid`), the TLS 1.3 client still
  accepts `close()`. Harmless difference.

## What the strict record version policy met

The default `RecordVersionPolicy::Strict` was in force in the final run for the clients and servers above, against OpenSSL,
Python and SChannel (TLS 1.2 and 1.3, both roles) and for DTLS against OpenSSL: no peer sent or rejected a header the policy
forbids. `docs/notes/record-version.md` and the ROADMAP row call it "untested against Windows SChannel"; it has now been exercised
against SChannel in both roles for TLS 1.2 and TLS 1.3 (SChannel as server with the client, SChannel as client with the crate's server).

## Not run

* Servers' resumption (`tls13_server_resume`, `tls12_server_resume`) against `s_client -sess_out/-sess_in`.
* TLS 1.3 `KeyUpdate` initiated by a peer, post-handshake messages other than tickets, ALPN against a peer that selects one.
* The crate's TLS 1.2 CBC suites on the server role, and any DTLS CBC (not implemented).
* A server that sends a fatal alert after the handshake (OpenSSL gives no way to trigger one on demand; only handshake-time alerts
  were seen: `handshake_failure` for no common suite or group, `protocol_version` for a version mismatch).
* Cross-checking against other TLS libraries (rustls, GnuTLS, NSS, BoringSSL): none installed.
* A real Windows RDP server (SChannel was exercised through `SslStream`, which is the same TLS stack, but no RDP framing).

## Mutation check

No regression test was added because there was no defect, so no mutation was run. The harness results are not part of
`cargo test` (no third-party peer may run at test time).

## Round two (2026-12-04)

Loopback only again. Peers: OpenSSL 3.5.6 (7 Apr 2026, Git for Windows) `s_server`/`s_client`, Python 3.14.3 `ssl` (OpenSSL 3.0.18),
.NET Framework 4.8 `SslStream` over SChannel (Windows PowerShell 5.1, Windows 10.0.26300), curl 8.19.0 (round one). Code under test: main at
`2b3f519` (facade `tls::Client`, `tlskit-cli`) plus the CLI naming fix below. The round-two harness is again outside the repository
(`D:/temp/claude/interop/r2/*.py`, about 900 lines of Python orchestration, plus three subcommands in the round-one cargo project:
`interop r2 sni|export|dtlsbackoff`). It drives the real `tlskit` binary (`listen`, `connect`, `probe`, `inspect`, `cert`, `dtls`) wherever the
CLI can express the case, a TCP/UDP relay that logs both directions (and can corrupt or drop), and the Rust harness only where an engine accessor
is needed (server-side SNI/ALPN, exporter, DTLS back-off with a floor below the CLI's default).

### Results

| Area | Peer | Cases | Result |
|---|---|---|---|
| tlskit **servers** resume (`tlskit listen`): TLS 1.3 ticket, TLS 1.2 ticket, TLS 1.2 session id; ECDSA and RSA | `s_client -sess_out` then `-sess_in` | 6 | all pass (second connection `Reused`) |
| Peer-initiated KeyUpdate to the tlskit TLS 1.3 server: `K` (update_requested) x5, `k` x2, echo checked after each | `s_client -no_ign_eof` stdin commands | 1 (7 updates) | pass; the server answered each `K` with its own KeyUpdate and the data after every update was echoed |
| Peer-initiated KeyUpdate to the tlskit client (OpenSSL server in its own console, `K`/`k` typed through the console input) | `s_server` | 1 (3 updates) | pass: three data lines delivered after the updates, exit 0 |
| TLS 1.2 renegotiation attempt against the tlskit server (`R`, with `-legacy_renegotiation`; without it `s_client` silently does nothing) | `s_client` | 1 | pass: the server's reply is a (protected) warning `no_renegotiation`; `s_client` then closes with its own fatal `handshake_failure` |
| Server-initiated TLS 1.2 renegotiation (HelloRequest, `r`/`R` at the `s_server` console) against the tlskit client | `s_server` | 4 | the client answers with a protected 26-octet alert record at once; OpenSSL then raises `SSL_R_NO_RENEGOTIATION` and closes with a fatal `handshake_failure`, which the client reports. Consistent with a warning `no_renegotiation`; the alert body is encrypted in the capture and was not decrypted |
| Post-handshake fatal alert **from the peer** (a relay flips one bit of the next protected record, so OpenSSL answers `bad_record_mac`): tlskit client vs `s_server`, tlskit server vs `s_client`; TLS 1.2 and 1.3 | both | 4 | all pass: `peer sent a fatal alert: bad_record_mac`, client exit 1, server logs the alert |
| HelloRetryRequest, OpenSSL as the restricting server: P-256 only (client leads with X25519), P-384 only (3 groups), P-384 only with a client lacking P-384 | `s_server -groups` | 3 | pass; HRR seen on the wire (ServerHello with the HRR key_share, second ClientHello with the same random), the last case ends in `handshake_failure` |
| Client certificate request: `-verify 1` (optional) and `-Verify 1` (required); TLS 1.2 and 1.3 | `s_server` | 4 | optional: handshake and data (empty Certificate sent); required: the server rejects (`certificate_required` in 1.3, `handshake_failure` in 1.2), client exit 1 |
| ALPN: the server prefers `http/1.1` over the client's `h2,http/1.1`; no overlap (alert `no_application_protocol`); TLS 1.2 and 1.3 | `s_server -alpn` | 4 | pass |
| ALPN and SNI as seen by the tlskit servers (`tls13_server`: `server_name()`, `client_alpn()`, `alpn()`; `tls12_server`: `client_server_name()`), with and without SNI and ALPN, ECDSA and RSA | `s_client -servername -alpn` | 12 | pass; the 1.3 server selects `http/1.1` and `s_client` reports it; no ALPN and no SNI read as `None` |
| OCSP stapling and SCT extensions | | 0 | **not exercisable**: the clients send no `status_request` and no `signed_certificate_timestamp`, so OpenSSL has nothing to answer (stapling was not configured on the server and not checked on the wire). Unsolicited ones would need a scripted peer |
| `tlskit probe` against servers restricted to one version/suite/group/sigalg (TLS 1.2 P-256 + `ECDSA+SHA256`, TLS 1.3 AES-256 + X25519, TLS 1.3 ChaCha + P-384 on an RSA certificate, TLS 1.2 ChaCha + X25519 + `RSA+SHA256`, both versions unrestricted) and a closed port (exit 4) | `s_server -www` | 6 | all report exactly the accepted set (versions, suites, groups, signature schemes per version) |
| Facade combined hello (`tlskit connect` defaults) against TLS 1.2-only, TLS 1.3-only and dual servers; ECDSA P-256, P-384, RSA | `s_server`; Python `ssl` (RSA/ECDSA, same three) | 15 | all pass, version chosen by the server, signature verified under the leaf key |
| CLI TLS 1.2 CBC suites (0xc023/0xc024) | Python `ssl` (`@SECLEVEL=0`) | 2 | pass |
| Facade resumption through `--session-file`: 1.3 ticket, 1.2 ticket, combined hello, 1.2 session id; ECDSA and RSA; a stored 1.3 ticket meeting a 1.2-only server and a stored 1.2 session meeting a 1.3-only server (full handshakes expected) | `s_server -www` (one process per pair so the ticket key is shared) | 9 | all pass |
| `--keylog` vs the server's `-keylogfile`, same session: TLS 1.3 (ECDSA, RSA) five labels, TLS 1.2 `CLIENT_RANDOM` | `s_server` | 4 | label sets equal and every secret equal byte for byte |
| Exporter, facade client (`export_keying_material`, three label/context combinations incl. absent vs empty context), TLS 1.3 and 1.2 | `s_server` | 2 (+2 oracle checks) | equal to an independent Python HKDF/PRF derivation from the secrets OpenSSL logged; the derivation itself equals `s_client -keymatexport` for the same session in both versions (no OpenSSL-side exporter was available against a tlskit **server**: the servers expose none) |
| `tlskit inspect` on captures made by the harness relay (TLS 1.2, TLS 1.3: SNI, ALPN, groups, suites, the leaf fingerprint equal to `tlskit cert`, `--json` one valid object, hex text input, truncated captures) and on every datagram of a DTLS handshake with `s_server -mtu 300` | relay | 3 | pass |
| `tlskit cert` (PEM and DER; P-256, P-384, RSA) vs `openssl x509`: SHA-256, SPKI SHA-256, serial | OpenSSL | 6 | pass |
| `tlskit dtls listen` (also `-mtu 256` on the client) | `s_client -dtls1_2` | 2 | pass |
| `dtls::Client` record-size back-off: a relay drops client datagrams above 100 octets (the 130-octet ClientHello), pmtu 1200, floor 60: nine retransmissions at 130, then fragments of 75 octets; handshake completes, signature verified; same with `s_server -mtu 300`; with the floor at 400 the budget is spent (`handshake retransmission budget spent`, correct); control run without drops: no retransmission | `s_server -dtls1_2` | 5 | all as expected |
| SChannel **server** with `tlskit connect`: RSA and ECDSA throwaway certificates, TLS 1.2, TLS 1.3 and both; default list, each version alone, AES-256-GCM, the CBC pair; 1 MB received, pattern checked | .NET `SslStream` | 16 | all pass (exit 5 each time: SChannel closes TCP without `close_notify`, as in round one). Versions/suites seen: TLS 1.2 ECDHE-RSA-AES256-GCM and -CBC-SHA384, ECDHE-ECDSA-AES256-GCM and -CBC-SHA384, TLS 1.3 AES-256-GCM; `rsa_pss_rsae_sha256` under TLS 1.2 on an RSA certificate; with both versions allowed SChannel picked TLS 1.3 |
| SChannel **client** to `tlskit listen`, ECDSA and RSA, TLS 1.2 and 1.3, 100 KB echoed | .NET `SslStream` | 4 | pass (the 100,007 octets came back; the script's pattern check is for the other protocol and reads false) |
| Certificate store | | | `Cert:\CurrentUser\My` held no `CN=tlskit-interop*` entry before, after the server runs and after the client runs (checked three times) |

### Strict record version policy: every combination checked

`RecordVersionPolicy::Strict` (the default) was in force in every run above. No peer ever caused a record-version refusal, and no run printed one.
Combinations: tlskit **client** (TLS 1.2 and 1.3, plus the combined hello) against OpenSSL `s_server` (TLS 1.2-only, TLS 1.3-only, both; ECDSA P-256/P-384,
RSA), Python `ssl` server (same three, ECDSA and RSA, plus CBC), SChannel server (TLS 1.2, 1.3, both; RSA and ECDSA); tlskit **servers** (`listen`: TLS 1.2
and 1.3, ECDSA and RSA) against `s_client` (including KeyUpdate, renegotiation, resumption, bad-record alerts) and the SChannel client; DTLS 1.2 client and
server against `s_server`/`s_client` (plain, `-mtu` small, retransmission with back-off). That includes TLS 1.3 records after KeyUpdate and the
compatibility ChangeCipherSpec.

### Defects found

No protocol defect. One cosmetic defect in `tlskit-cli` (fixed here): `names::suite` and `names::extension` knew only the AEAD suites and not
`session_ticket`, so `tlskit connect`, `dtls connect`, `probe`'s table and `inspect` printed `unknown_suite(0xc024)` and `unknown_extension(35)` for a suite
the engine had negotiated and an extension it sends itself (and `--suites` could only take the CBC suites as hex). Found by the SChannel run (SChannel
chose a CBC suite) and by `inspect` on an OpenSSL ClientHello. Fix: the eight CBC suites with the names `tlskit::record_tls12` gives them, and
`session_ticket` as extension 35 (`names.rs`); regression test
`formats::inspect_names_the_cbc_suites_and_session_ticket_of_an_openssl_hello` on the captured ClientHello (provenance in `oracles.md`). Mutation: restoring
the old `names.rs` makes the test fail (see below).

### Peer quirks and harness errors (none a crate defect)

* **`s_server` in its default (interactive) mode never completes a handshake when its stdin is a pipe or a file** (Git for Windows build); `-www`/`-rev`
  work. The `K`/`k`/`r`/`R` console commands therefore ran in a server started with `CREATE_NEW_CONSOLE`, keys injected with `WriteConsoleInputW`
  (`conin.py`); its output went to `-msgfile`.
* **`s_client`'s `K`/`k`/`R` commands discard the rest of the stdin chunk they arrived in**, so the line after a command is lost when the writes coalesce;
  the harness spaces them by a second (a first run that looked like a tlskit failure, "8 of 9 lines echoed", was this).
* `s_client` needs `-no_ign_eof` (and not `-quiet`) to read commands; its `R` does nothing without `-legacy_renegotiation` even though the crate's
  TLS 1.2 server sends `renegotiation_info`.
* OpenSSL turns a client's warning `no_renegotiation` answer to its HelloRequest into its own fatal `handshake_failure`.
* `s_server -dtls1_2` serves one association; a second client from another port gets nothing, so each DTLS case starts a fresh server. A UDP socket on
  Windows reports ICMP port-unreachable as `ConnectionResetError` on the next `recvfrom`, which killed the first relay thread until it was told to continue.
* OpenSSL's `-keymatexport` hashes with the session's PRF/HKDF hash (SHA-384 for the default AES-256 suite): the first derivation mismatch was the harness
  using SHA-256.
* The .NET `SslStream.Close` sends no `close_notify` (exit 5 with all data), as in round one.

### Not run, and why

* The `RecordVersionPolicy::Lenient` and any non-default policy against peers; unsolicited OCSP staples and SCTs (see above); a TLS 1.3 `KeyUpdate` the
  other way from SChannel or Python (neither can trigger one); `post_handshake_auth` and early data (not implemented by the crate).
* The server-side exporter (the servers have none) and DTLS CBC (not implemented), the TLS 1.2 CBC suites in the crate's own server roles, other TLS
  libraries (rustls, GnuTLS, NSS, BoringSSL: not installed), a real RDP server.
* The CLI's `--keylog` was compared with a server log only for clients; a server-side key log is not offered by `tlskit listen`.

### Mutation check

One mutant, `tlskit-cli/src/names.rs` restored to its state on main (no CBC names, no `session_ticket`): `formats::inspect_names_the_cbc_suites_and_session_ticket_of_an_openssl_hello`
fails with `missing TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 (0xc024)`; with the fix it passes. The round-two harness results themselves are not part of `cargo test`.

## Windows Server 2025 (Schannel) and `psk_key_exchange_modes` (2026-12-05, from the rdpkit lab probe)

A read-only probe from the rdpkit session against a lab RDP guest (its table is kept by that session outside this repository): the
facade's default TLS 1.3 hello (no session store) lacked `psk_key_exchange_modes`; Windows logged Schannel 36880 (handshake
completed) and sent alert 80 (`internal_error`) in the same millisecond after our Finished. With the extension added
there was no alert and the server sent a `NewSessionTicket`. RFC 9846 section 4.3.9 (read through `rfc_read`) requires the extension only
beside `pre_shared_key`, so this is a peer's behaviour, not a conformance finding. The facade now always lists `psk_dhe_ke` (`[1, 1]`
on the wire). Test: `tls_facade::resumption_is_off_by_default_and_a_store_alone_enables_nothing` (mutation: removing the push in
`Client::combined_extensions` fails it). The plain `tls13::Client` default hello is unchanged (its tests pin a hello without the
extension); a caller of the engine directly adds `ClientExtension::PskKeyExchangeModes(vec![1])` to `Config::extensions`.

Confirmed 2026-12-05 by the rdpkit session against the real Windows Server 2025 guest: `tools/rdpconnect` built on this change, with its own resumption
workaround switched off, reached the Active state (TLS 1.3, suite 0x1302, CredSSP v6, no errors, the desktop drawn at 1024x768).

## Legacy TLS 1.0 and 1.1 (2026-12-05, one time, outside `cargo test`)

Peer: OpenSSL 3.5.6 (7 Apr 2026, Git for Windows `usr/bin/openssl.exe`, MSYS). **What worked with no provider or build change:** `s_server -tls1` or `-tls1_1` (TLS 1.0 and 1.1 are
compiled in), `-cipher '<suite>@SECLEVEL=0'` (the `@SECLEVEL=0` suffix is what lowers the security level for TLS 1.0, 1.1 and SHA-1 signatures; without it OpenSSL 3 refuses the version),
`-www` for an HTTP answer. No legacy provider was needed (it is for MD2, RC4-40 and the like, not for these suites). Certificates: `openssl req -x509 -newkey rsa:2048` and
`-newkey ec -pkeyopt ec_paramgen_curve:prime256v1`, `-subj /CN=localhost` (set `MSYS2_ARG_CONV_EXCL=*` in Git Bash or the `/CN` is mangled to a path). The client was a scratch program
outside the repository (a `tlskit` and `tlskit-pki` path dependency, `std::net::TcpStream`; its Authenticator verified the `ServerKeyExchange` signature through `sigverify` with the key
read from the certificate by `tlskit-pki`).

| Peer role | Offer | Result |
|---|---|---|
| `s_server -tls1`, RSA cert | engine, `0xC013` `0xC014` `0x002F` `0x0035` | handshake, EMS agreed, `GET /` answered, `close_notify`; signature verified (`MD5 \|\| SHA-1`, 256 octets) |
| `s_server -tls1`, EC cert | engine, `0xC009` `0xC00A` | same, ECDSA over SHA-1 verified |
| `s_server -tls1_1`, RSA and EC certs | engine, all six suites | same, TLS 1.1 |
| `s_server -tls1` / `-tls1_1` | facade, floor 1.0, ceiling 1.3 / 1.2 / 1.1 | `LegacyProtocol(Tls10 or Tls11)` first, data, close. With ceiling 1.3 it needed `0x0302` and `0x0301` in `supported_versions`: before that was added OpenSSL answered `protocol_version`, because it picks only from that extension (RFC 9846 section 4.2.1) |
| `s_server -tls1_2`, `-tls1_3` | facade, floor 1.0 | TLS 1.2 or 1.3 negotiated, no warning event |
| `s_server -tls1`, client floor 1.1 | engine | refused (`server version outside the offered range`) |
| `s_client -tls1` / `-tls1_1` against `tls10_server` | `ECDHE-RSA-AES128-SHA`, `ECDHE-RSA-AES256-SHA`, `ECDHE-ECDSA-AES128-SHA`, `AES128-SHA`, `AES256-SHA` | handshake completes, data both ways, `close_notify` |

OpenSSL sends an empty application record before the data of a TLS 1.0 write (its own BEAST countermeasure); the engine accepts it (a zero-length application record is legal, RFC 2246
section 6.2.1 is not among the sections read: observed, not derived). The extended master secret was agreed in every run. Not run: Windows (Schannel) 7 or Server 2008 R2 guests (the RDP peer
class this exists for; the owner's lab), other TLS libraries, 3DES.

## External PSKs and 0-RTT with OpenSSL (2026-12-05, one time, outside `cargo test`)

Peer: `C:\Program Files\Git\usr\bin\openssl.exe`, OpenSSL 3.5.6 (7 Apr 2026). Harness: a throw-away Rust integration test over
`std::net` TCP (kept outside the repository, deleted after the run) that drove `tls13::Client` and `tls13::Server` against
`openssl s_server` and `openssl s_client` started as child processes (killed by the handle that started them). The server
certificate was made for the key `[0x42; 32]` (`openssl ec` over a hand-built SEC1 DER, `openssl req -x509`, 2 days). All four
runs below passed on the first attempt; nothing here is part of the test suite, and no third-party peer is in the dev set
(`AGENTS.md` invariant 10).

| # | Direction | Command line (abridged) | Result |
|---|---|---|---|
| A1 | tlskit client, external PSK, `psk_dhe_ke` | `s_server -tls1_3 -psk 4242..42 -psk_identity interop-identity -nocert -ciphersuites TLS_AES_128_GCM_SHA256` | connected, `accepted_psk = External`, group X25519, suite 0x1301, "hello from tlskit..." printed by `s_server` |
| A2 | same, client lists `psk_ke` only | adds `-allow_no_dhe_kex` | connected, **no key_share** (`named_group = None`), data delivered: OpenSSL accepts `psk_ke` with an external PSK |
| A3 | same, client lists both modes | `-allow_no_dhe_kex` | connected with X25519 (`psk_dhe_ke` preferred by OpenSSL too) |
| B1, B2 | OpenSSL client, tlskit server with a `MemoryPskStore` | `s_client -tls1_3 -psk 4242..42 -psk_identity interop-identity` (also with `-allow_no_dhe_kex`) | connected, `accepted_psk = External`, X25519, "ping from openssl" received, "pong from tlskit" printed |
| C | tlskit client 0-RTT to `s_server -early_data -max_early_data 16384` | run 1: full handshake, 2 tickets stored, ticket carries `early_data` (16384, suite 0x1301); run 2: `PskConfig::early_data`, `send_early_data` before any server byte | `early_data_status = Accepted`, resumed, early exporter available; `s_server` printed "early hello from tlskit" then "after the handshake" |
| D | OpenSSL client 0-RTT to the tlskit server (`EarlyDataPolicy` with `SingleUseTickets` and a ledger) | run 1: `s_client -sess_out sess.pem` (full handshake); run 2: `s_client -sess_in sess.pem -early_data early.txt` | `early_data_accepted`, `poll_early_data` returned "early hello from openssl", then "second connection" as application data |

What it shows: the `ext binder` label, the zero (EC)DHE input of `psk_ke`, the 0-value `obfuscated_ticket_age`, `early_data` in
both directions, `EndOfEarlyData` and the transcript that includes it all agree with an independent implementation. What it does not
show: OpenSSL's replay handling (it was not attacked), HelloRetryRequest with 0-RTT, ALPN mismatch, an OpenSSL server that
rejects early data. Those paths are covered only by the crate's own tests.

## Round three (2026-12-05): the new features against third-party peers, one run each, outside `cargo test`

Loopback only, nothing left listening, no system setting changed. Code under test: `main` at `14fd17c` (worktree branch `interop3`, release build of `tlskit`,
`tlskit-cli`) plus the one fix below. Peers: OpenSSL 3.5.6 (7 Apr 2026, Git for Windows `usr/bin/openssl.exe`) `s_server`/`s_client`; Python 3.14.3 `ssl` (linked against
OpenSSL 3.0.18, 30 Sep 2025); .NET Framework 4.8 `SslStream` over Windows SChannel (Windows PowerShell 5.1, Windows 10.0.26300). The other command lines
(`pemkit`, `x509kit`, `certpath`, `berkit`) are the `extras/*-cli` and `crates/berkit-cli` packages of the sibling repositories at `pemkit fa01b20`, `x509kit b842a8f`,
`certpath 67ff1f2`, `berkit 636df32`, built read-only with a separate target directory (their trees stayed clean).

Harness (not committed, `D:/temp/claude/i3`): `py/*.py` orchestration (the round-two `h.py` helpers: process, relay, console), `h/` a small cargo project over `tlskit` and
`tlskit-io` by path (`i3h psk-client|psk-server|early-client|early-server|fac-client|srv|dtls-client|dtls-server`) for what the CLI cannot express (external PSKs, 0-RTT, P-521 keys,
certificate_authorities, post-handshake requests, DTLS client certificates), `c/` throwaway certificates (CA `CN=i3-ca`, ECDSA P-256 server and clients P-256, P-384, P-521, RSA-2048
server and client, one RSA-PSS key, one P-521 server; every file public data made for the run), `rw/` the certificate-store comparison. `D:/temp/claude/i3/py/final/*.txt` hold the
raw PASS/FAIL lines of the final run (133 lines). Every "expected" below is stated before the verdict; a line that read FAIL in the raw output and is explained is listed under "peer
behaviour and harness errors", none is a crate defect.

### Results

| # | Area | Peer and command line (abridged) | Cases | Result |
|---|---|---|---|---|
| 1a | client certificate, tlskit **client** (CLI), TLS 1.2 and 1.3 | `s_server -www -CAfile ca.crt -tls1_2\|-tls1_3 -Verify 1` (server cert P-256, signed by the CA); `tlskit connect --cert X.crt --key X.key --min-version V --max-version V`, X = P-256, P-384, RSA-2048 (default list; `--sigalgs rsa_pss_rsae_sha256,ecdsa_secp256r1_sha256`; `rsa_pkcs1_sha256,...` on 1.2; `rsa_pss_rsae_sha384,...` on 1.3) | 10 | all pass: `s_server` printed `depth=0 CN=X`, `verify return:1`, the page came back. The scheme is fixed by the offered list (no scheme trace is available in this OpenSSL build: `-trace` printed nothing) |
| 1b | same, Python `ssl` server (`CERT_REQUIRED`, CA loaded, TLS 1.2 or 1.3 only) | `tlskit connect --cert/--key` | 6 | all pass, `getpeercert()` subject equals the credential |
| 1c | tlskit client through the facade (harness `fac-client`) with credentials of P-256, P-384 and **P-521**, optional `issuers` (certificate_authorities selection) | `s_server -Verify 1 -CAfile ca.crt` | 10 | all pass: P-521 client certificate in TLS 1.2 (client must list secp521r1 in `supported_groups`, otherwise OpenSSL answers `illegal_parameter`, RFC 8422 5.3 reading) and 1.3 (`ecdsa_secp521r1_sha512`); issuers = the CA's DN: sent; issuers = another DN: empty Certificate sent, `s_server -Verify` refuses (TLS 1.2 `handshake_failure`; 1.3 the client completes and the server's alert follows) |
| 1d | client certificate, tlskit **server** (`tlskit listen --require-client-cert`) | `s_client -tls1_2\|-tls1_3 -cert X.crt -key X.key` | 6 pass, 4 limits | P-256, P-384, RSA pass in both versions (the listener names the scheme: `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384` in 1.3, `rsa_pss_rsae_sha256`). **Limits, not defects:** a P-521 client key is refused by the CLI listener (`tlskit-pki` cannot read a P-521 leaf: `Authenticator rejected`, 1.3 `certificate_required`); an `id-RSASSA-PSS` key: `s_client` sends no certificate because the request does not list `rsa_pss_pss_*` |
| 1e | tlskit **server engines** (harness `srv`) with `ClientAuthConfig::required`, `certificate_authorities` = the CA, P-521 listed in the request's schemes | `s_client -cert X` for P-256, P-384, P-521, TLS 1.2 and 1.3 | 6 | all pass; the verifier (the crate's `sigverify`, strict policy except SHA-256 on P-384 in TLS 1.2, `allow_legacy`) saw `0x0403`, `0x0503`, `0x0603`; `s_client` listed `Acceptable client certificate CA names: CN=i3-ca` |
| 1f | Python `ssl` client with a certificate, the tlskit CLI server | `tlskit listen --require-client-cert --once` | 6 | all pass, the client verified the tlskit chain against the CA and the host name |
| 1g | **post-handshake authentication**, tlskit client (CLI `--post-handshake-auth --cert --key`, P-256, P-384, RSA; harness for P-521) | `s_server -tls1_3 -verify 1 -CAfile ca.crt` in its own console, `R` typed into the console after the handshake | 4 | all pass (`depth=0 CN=X` printed by the server after the request; the CLI then waits for data and times out, exit 4, expected) |
| 1h | post-handshake authentication, tlskit **server** (`request_client_authentication` after the handshake, `post_handshake_only`) | `s_client -tls1_3 -enable_pha -cert X -key X` (P-256, P-384, RSA) | 3 | all pass, the engine reports the client scheme afterwards |
| 1i | SChannel client with a throwaway client certificate (RSA and ECDSA, CurrentUser\My, removed) | `tlskit listen --request-client-cert --once`; script `schannel3_client.ps1` | 4 | all pass in TLS 1.2 and 1.3 (the listener printed the client certificate and `rsa_pss_rsae_sha256` or `ecdsa_secp256r1_sha256`; the reply reached the client; the raw "FAIL" line in `schc.txt` is the script's UTF-16 output file read as text) |
| 2a | external PSK, tlskit client (engine `tls13::Client::new_with_psks`) | `s_server -tls1_3 -psk 4242..42 -psk_identity interop-identity -nocert -ciphersuites TLS_AES_128_GCM_SHA256` (`-allow_no_dhe_kex` for `psk_ke`) | 4 | `psk_dhe_ke`: accepted_psk External, X25519; `psk_ke` only: no key share (group None), data delivered; both modes offered: `psk_dhe_ke` chosen; `psk_ke` only against a server without `-allow_no_dhe_kex`: `handshake_failure` received (expected) |
| 2b | external PSK, tlskit server (`with_external_psks`, harness `psk-server`) | `s_client -tls1_3 -psk ... -psk_identity ...` (`-allow_no_dhe_kex`) | 3 | all pass (`psk_dhe_ke`; both; server `psk_ke` only), "ping from openssl" received, reply read |
| 2c | **0-RTT**, tlskit client, ticket from a first connection | `s_server -tls1_3 -early_data -max_early_data 16384` | 1 | `early_data_status = Accepted`, resumed, `s_server` printed the early octets |
| 2d | **0-RTT**, tlskit server (`EarlyDataPolicy`, `SingleUseTickets`, `TicketLedger` from `tlskit-io`) | `s_client -sess_out` then `-sess_in -early_data FILE` | 1 | `Early data was accepted`, `poll_early_data` returned the file |
| 2e | **replay** of a recorded 0-RTT flight (a TCP relay saves the client's octets of the second connection and sends them again as a third) | tlskit server with the single-use ledger; and `s_server` (anti-replay on by default) with the tlskit client | 2 | the replay delivered **no** early data in either direction (tlskit: ticket spent, full handshake attempted, ends `Truncated`; OpenSSL: still exactly one copy of the early text) |
| 2f | **ALPN mismatch** with early data (conn 1 selects `x1`, conn 2 selects `y2`) | tlskit client to `s_server -alpn x1,y2`; `s_client -alpn x1,y2 -early_data` to a tlskit server instance with the same ticket key that prefers `y2` | 2 + 2 controls | early data rejected, PSK still accepted (resumed, no early octets, the 1-RTT data arrived); with equal ALPN accepted |
| 2g | **HelloRetryRequest** with 0-RTT | tlskit client (share X25519 first) to `s_server -groups P-256`; `s_client -groups X25519:P-256 -early_data` to a tlskit server restricted to P-256 | 3 | early data rejected, the second hello omits `early_data`; tlskit server: resumed with the PSK after the HRR; `s_server` (default anti-replay) spends its stateful ticket on the first ClientHello, so the client's second hello is a full handshake (`resumed=false`), with `-no_anti_replay` (stateless) the PSK is accepted after the HRR (`resumed=true`) |
| 2h | `max_early_data_size` overflow | `s_server -recv_max_early_data 8` and a 26-octet early write; a tlskit server instance with max 8 given a ticket issued under max 16384 (same ticket key) and 24 early octets from `s_client`; and the client's own check (17,000 octets against 16,384) | 3 | the OpenSSL server ends with `unexpected_message` (the client reports `AlertReceived(UnexpectedMessage)`); the tlskit server fails the handshake with `Alert(UnexpectedMessage)`; the tlskit client refuses locally (`more than max_early_data_size`) |
| 3a | `secp521r1` and ffdhe groups, tlskit client (CLI `--groups`) | `s_server -www -groups P-521\|ffdhe2048\|ffdhe3072\|ffdhe4096`, TLS 1.3 (and P-521 in TLS 1.2) | 5 + 1 expected refusal | TLS 1.3 all four pass (the report says `group secp521r1` / `ffdhe...`); TLS 1.2 P-521 against the P-256 certificate: OpenSSL's own `-groups P-521` makes it answer `handshake_failure` (RFC 8422 5.3, as in round one), against a P-521 certificate the CLI handshake completes but its signature line says `NOT verified: unsupported: elliptic curve other than secp256r1 and secp384r1` (the CLI cannot read a P-521 leaf; the harness client verifies it, row 3c); `--groups ffdhe2048 --max-version 1.2` is refused before connecting |
| 3b | the same groups, tlskit **server** engines (harness `srv`, `ExtraSecrets`) | `s_client -groups P-521\|ffdhe2048\|ffdhe3072 -CAfile ca.crt -verify_return_error` | 5 + 1 expected refusal | all pass (TLS 1.2 with a P-256 certificate and `-groups P-521` is refused by `s_client` itself: `illegal_parameter`, RFC 8422 5.3), `Verify return code: 0`, the server reports the group (0x0019, 0x0100, 0x0101); TLS 1.2 P-521 passes with the P-521 certificate |
| 3c | **ECDSA P-521 certificates both ways** (harness) | tlskit facade client to `s_server -groups P-521` with a P-521 certificate; tlskit servers with the P-521 certificate to `s_client` | 4 | all pass in TLS 1.2 and 1.3: the client verified `ecdsa_secp521r1_sha512` under a 133-octet key; `s_client` verified chain and signature |
| 4a | legacy TLS 1.0 and 1.1, tlskit client | `s_server -www -tls1\|-tls1_1 -cipher ALL:@SECLEVEL=0` with RSA and EC certificates; `tlskit connect --legacy-tls V [--max-version V]` | 10 | all pass: the version, `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_128_CBC_SHA`, signature verified under the leaf key, the RFC 8996 warning printed; without `--legacy-tls` the server's `protocol_version` alert ends the connection; `probe --legacy-tls` against `-tls1_1` accepts exactly TLS 1.1 |
| 4b | legacy, Python `ssl` server (`maximum_version` TLSv1 or TLSv1_1, `minimum_version` lowered, `SECLEVEL=0`) | `tlskit connect --legacy-tls V --max-version V` | 4 | all pass (Python reports `TLSv1` and `TLSv1.1`; the request arrived complete although the TLS 1.0 client splits the first octet off, the 1/n-1 split) |
| 4c | legacy, **real SChannel server** | .NET `SslStream.AuthenticateAsServer(cert, false, SslProtocols 192\|768\|960)` with a throwaway certificate | 3 | **possible without a system change**: the protocol set is a per-process argument. Accepted TLS 1.0, TLS 1.1, and with both enabled TLS 1.1 was chosen (suite `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA`, group secp384r1), 1,000,000 octets received each time |
| 5 | **Schannel fix** (`psk_key_exchange_modes` always listed) | SChannel server (RSA and ECDSA certificates), TLS 1.3 alone, both versions, TLS 1.2 alone; `tlskit connect` with the default hello | 5 | all pass, 1,000,000 octets received; TLS 1.3 chosen when allowed (TLS_AES_256_GCM_SHA384, x25519); the captured ClientHello (`tlskit inspect` of a relay capture) lists `psk_key_exchange_modes(45): psk_dhe_ke`. Certificate store: count 0 before and after every script (checked in each script's run) |
| 6a | facade option `--fallback-scsv` | `s_server -www`; `--max-version 1.2 --fallback-scsv` | 5 | OpenSSL answers `inappropriate_fallback(86)` when it could speak TLS 1.3; without the SCSV the same server completes TLS 1.2; against `s_server -tls1_2` (its maximum) the SCSV is accepted; at the default ceiling the CLI refuses the flag; `inspect` of the capture shows the value (named only after the fix below) |
| 6b | DigestInfo without NULL | no peer (nothing exotic constructed) | - | Wycheproof only, run now: `cargo test -p tlskit --test wycheproof --test wycheproof_extra`: `rsa_pkcs1_{2048_sha256,3072_sha384,4096_sha512}_accepting_missing_null` ok (31 and 7 tests passed) |
| 7 | the new CLI | `connect --json`: `s_server` (1.2, 1.3), Python (1.2/1.3, 1.2), SChannel (TLS 1.3, 1,000,000 octets, `truncated_close` exit 5); trust failure exit 3 with the chain event; `--pin spki-sha256` accepts and equals OpenSSL's SPKI hash; `probe --json` against `s_server`, Python and SChannel (37 attempts each); `serve --once --json` with Python (verifying chain and host name) and `s_client -verify_return_error -verify_hostname`; `inspect` of captures | 18 | all pass: every `--json` line parses, the last is the `result`; `probe` against SChannel lists the AES-GCM ECDHE-RSA suites, TLS_AES_128/256_GCM, x25519/secp256r1/secp384r1, `rsa_pss_rsae_*`, and against Python all three TLS 1.3 suites and the groups OpenSSL 3.0.18 enables (P-521, ffdhe included) |
| 8 | **DTLS client authentication** | `s_server -dtls1_2 -Verify 1 -CAfile ca.crt` with `dtls::Client` + credential P-256, P-384, P-521; `s_client -dtls1_2 -cert X` to `dtls_server::Server` with required client authentication (certificate_authorities, P-521 allowed) | 6 | all pass (server saw `depth=0 CN=X`; the engine reported `client_authenticated`, schemes 0x0403, 0x0403 (SHA-256 on P-384, `allow_legacy` verifier), 0x0603) |
| 9 | CLIs on real inputs | 74 certificates of `Cert:\LocalMachine\Root` and 7 of `CA`, exported with `Export-Certificate` to a scratch directory (public data, no key); see the next section | 81 | see below |

### Section 9: `x509kit`, `pemkit`, `berkit`, `certpath`, `tlskit cert` over 81 store certificates, compared with OpenSSL 3.5.6

Per certificate: `x509kit dump` (strict, `--policy lenient` only on a refusal) against `openssl x509 -text` (serial, validity, signature algorithm name, key algorithm, RSA size / EC curve,
subject and issuer text against `-nameopt RFC2253`); `x509kit lint --policy lenient` (exit status only); `tlskit cert` SHA-256 and SPKI SHA-256 against OpenSSL's; `pemkit convert --to pem --label CERTIFICATE`
against `openssl x509 -outform PEM`, `pemkit check`, `inspect`, `convert --to der` back to the exported octets; `berkit der-check` and `dump --mode ber`; `certpath anchors`; `certpath validate` of the 7 intermediates
with the 74 roots as anchors (one PEM bundle: the CLI accepts at most 64 files) at the middle of each validity and now, against `openssl verify -CAfile roots.pem -attime`.

* **No crate defect.** Every certificate parsed: `x509kit dump` strict exit 0 for 81 of 81, `berkit der-check` 81 of 81, `pemkit` PEM equal to OpenSSL's for 81 of 81 and DER round trip equal, `tlskit cert` SHA-256 equal 81 of 81,
  `certpath anchors` counted 64 and 10 certificates. Serial, validity, signature algorithm names, key sizes and curves agreed everywhere. `lint` exit status 0 for 64, 1 (a MUST finding) for 17; OpenSSL has no counterpart.
* One certificate (`CN=Root Agency`, 1996, a Microsoft test root, modulus encoded as a negative INTEGER) is **malformed DER** by construction: `x509kit dump` strict says `RSA public key: malformed (integer is zero or negative at octet 22)` and shows the rest;
  OpenSSL reads a 512-bit key; `tlskit cert` shows `key: unsupported`. The SPKI hashes differ for this one certificate only because OpenSSL's `pkey -outform DER` re-encodes the key (positive modulus); `tlskit cert` hashes the SPKI octets as sent
  (verified by hashing those octets directly: equal), which is what a pin means (RFC 7469). Not a defect on either side.
* `x509kit` prints some names differently from OpenSSL's `RFC2253` text by design: attributes without an RFC 4514 short name as `OID=#hex` (emailAddress, serialNumber, businessCategory, jurisdiction*) and a `TeletexString` as `#hex` (`--teletex latin1` reads it as Latin-1). Three certificates are affected; no other text differed.
* `certpath validate` of the 7 intermediates (the `CA` store holds test and vendor certificates; two checks each, mid-validity and now) against OpenSSL: six agree that there is no valid path (`certpath` INVALID `no path` where OpenSSL says `unable to get local issuer certificate` or `self-signed certificate`; CANNOT DECIDE `SignatureUnsupported` for the `md5WithRSAEncryption` one where OpenSSL says `invalid CA certificate`);
  the seventh, a `sha1WithRSAEncryption` VeriSign intermediate (1997 to 2016), is `OK` for OpenSSL at mid-validity and `certificate has expired` now, and `CANNOT DECIDE` for `certpath` until `--allow-sha1` is given, then `VALID` (verdict as documented: SHA-1 needs the flag).
* A **self-signed root as its own target** is `INVALID (no path)` for `certpath` while `openssl verify` accepts a trusted self-signed certificate: a different convention (RFC 5280 6.1 begins at an anchor and a path has at least the target), recorded, not a defect.

### Defects found and fixed

1. **Cosmetic, `tlskit-cli` (fixed, commit `3e1c380` on branch `interop3`, own commit).** `tlskit inspect` of the crate's own `--fallback-scsv` hello printed `unknown_suite(0x5600)`; the report of a TLS 1.0 or 1.1 RSA handshake printed
   `signature unknown_scheme(0xfe01)`. Fix: `names::suite` names `TLS_FALLBACK_SCSV` (0x5600, RFC 7507 section 2) and `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (0x00ff, RFC 5746 section 6), kept out of `suite_from_text` so `--suites` still means suites;
   `names::scheme` names the crate's pseudo-scheme `rsa_md5_sha1`. Test `formats::the_signalling_values_and_the_legacy_rsa_scheme_are_named`; mutation: restoring the old `names.rs` fails it (`left: "unknown_suite(0x5600)"`). Sources recorded in `docs/sources.md`.

No protocol defect in any engine. Observations that are not defects: `tlskit-cli` cannot load a P-521 or `id-RSASSA-PSS` private key and cannot verify a P-521 leaf signature (`--sigalgs` has no `ecdsa_secp521r1_sha512`), so a CLI connection to a P-521-certificate server in TLS 1.3 fails with `handshake_failure` (the engines are fine, 1c and 3c);
`inspect` leaves real-world code points unnamed (`unknown_extension(22)` encrypt_then_mac, `unknown_group(0x11ec)` X25519MLKEM768, `0x081a`..`0x0906` schemes, DHE suites): honest, listed as a gap.

### Peer behaviour and harness errors (all classified, none a crate defect)

* `s_server` in default (console) mode is the only one that prints early data; its stdin must stay open, and a client that drops the TCP connection without `close_notify` makes it **remove the stateful ticket** (anti-replay on): the first harness run lost the PSK that way (the harness now closes cleanly). This is also why HRR + 0-RTT shows `resumed=false` against a default `s_server` (2g).
* `s_client -early_data` sends no early data when its own `-alpn` differs from the session's ALPN ("Early data was not sent"), so the ALPN-mismatch case uses a server that selects differently; `s_client` sends its certificate whatever `certificate_authorities` say when only one is configured, so a tlskit server that lists another CA is still shown the client certificate (the crate's server does not refuse a client certificate whose issuer is not listed; not checked against the RFC text in this round): three raw "FAIL" lines in `cc3.txt` are that expectation.
* The raw `FAIL` lines of the final run, each explained: `cc2` (4): P-521 and RSA-PSS-key limits of the CLI listener (1d); `grp1` (2): TLS 1.2 with `-groups P-521` and a P-256 certificate, RFC 8422 5.3, the peers answer correctly; `leg1` (1) and `leg2` (2): harness predicates (the probe JSON field, Python's `TLSv1` spelling); `cli7b` (2): `inspect` unknown names (a gap, above); `schc` (4): UTF-16 script output.
* OpenSSL's `s_server` DTLS needs a UDP port that is free as UDP (a port picked free for TCP was sometimes unusable for UDP on this host: `Permission denied`; the harness retries).
* A first SChannel-script run left two throwaway certificates in `CurrentUser\My` when a harness error killed the PowerShell process before its `finally`; they were removed by thumbprint and the count was checked: 0 (and 0 after every later run).

### Not run, and why

* TLS 1.0/1.1 against Windows 7 / Server 2008 R2 and the other SChannel versions; the SChannel server with client authentication (needs a trust path or a key in the store); SChannel as 0-RTT or PSK peer (no API); Python `ssl` as PSK or 0-RTT peer (no early-data API; PSK callbacks exist but were not driven).
* 0-RTT with an **external** PSK (the single-use ledger defence refuses it by design: `ReplayDefence::SingleUseTickets`); `ClientHelloRecording` against a third-party replay (the shared store is the caller's); a TLS 1.3 server asking for a P-521 client certificate through the CLI; RSA keys (`id-RSASSA-PSS`, `rsa_pss_pss_*`) end to end; DTLS client authentication with an RSA key (the CLI has no `--cert` for `dtls connect`).
* `certpath` revocation (no CRL or OCSP data on the host), real leaf certificates (none on the host without contacting a server), `x509kit crl`.

## Round four (2026-12-05): P-521 and RSASSA-PSS keys, the groups of `listen`, against OpenSSL 3.5.6 (branch `clikeys`)

Loopback, `target/debug/tlskit` of the branch, Git's `openssl.exe` 3.5.6, throwaway fixtures of `tlskit-cli/tests/data` (`docs/notes/oracles.md`); script `D:/temp/claude/wt11/ck/ic/run*.sh` (not committed).

| # | Case | Result |
|---|---|---|
| A | `tlskit connect --sigalgs ecdsa_secp521r1_sha512` to `s_server` with a P-521 certificate, TLS 1.3 and TLS 1.2 (`--groups secp256r1,secp521r1`) | both pass, `ecdsa_secp521r1_sha512 (verified under the leaf key)` (round three: "NOT verified") |
| B | `connect --sigalgs rsa_pss_pss_*` to `s_server` with `id-RSASSA-PSS` certificates `pss`, `pss256`, `pss384`, TLS 1.3 and 1.2 | all pass; `pss256` verified with `rsa_pss_pss_sha256`, `pss384` (key pinned to SHA-384) only with `rsa_pss_pss_sha384`, in both versions |
| C | `s_client` (TLS 1.3 and 1.2) to `tlskit listen` with the P-521, `pss256` and `pss` keys | all pass; OpenSSL reports `Peer signature type: ecdsa_secp521r1_sha512` / `rsa_pss_pss_sha256` |
| D | `s_client -cert/-key` with P-521, `pss256`, `pss` certificates to `listen --require-client-cert`, TLS 1.3 and 1.2 | all pass; the listener names `ecdsa_secp521r1_sha512` (TLS 1.3; OpenSSL chose SHA-256 on the P-521 key in TLS 1.2, admitted by the TLS 1.2 policy) and `rsa_pss_pss_sha256` |
| E | `listen --groups secp521r1` / `ffdhe2048` / `ffdhe3072` with `s_client -groups`, TLS 1.3; `--groups secp521r1` with a P-521 certificate in TLS 1.2 | all pass |
| F | `connect --cert/--key` P-521 and `pss256` to `s_server -Verify 1`, TLS 1.3 and 1.2 | pass (P-521 in TLS 1.2 only with `--groups secp256r1,secp521r1`: the peer wants the curve listed, as in round three, 1c) |
| G | `dtls connect` to `s_server -dtls1_2`, P-521 leaf (`--groups secp256r1,secp521r1`) | handshake, verified, data reached the server |
| H | `dtls connect --sigalgs rsa_pss_pss_sha256` to `s_server -dtls1_2` with a `pss256` certificate | **fails**: OpenSSL `no shared cipher` (with and without `--suites`). The same key over TCP TLS 1.2 passes (B), and `tlskit dtls listen` with a PSS key is served by the crate's own client. Cause not determined; not investigated further. |

Defect found by this run before it: the TLS 1.2 client refused `rsa_pss_pss_*` in a `ServerKeyExchange` (and the facade offered it), so an `id-RSASSA-PSS` server in TLS 1.2 failed with `illegal_parameter`: fixed in `tls12::scheme_is_rsa`
(test `apigaps::a_tls12_handshake_with_a_pss_pss_signer_completes_and_reports_the_pss_pss_scheme`; `audit_tls12::every_scheme_the_engine_can_verify_may_be_offered` now lists 0x0809 to 0x080b as accepted).

## Round five (2026-12-06): case H explained, and the small fixes (branch `smallfixes`)

Loopback, `target/debug/tlskit` of the branch, Git's `openssl.exe` 3.5.6, the throwaway fixtures of `tlskit-cli/tests/data`; scratch outside the repository.

### Case H of round four: `dtls connect --sigalgs rsa_pss_pss_sha256` to `s_server -dtls1_2` with a PSS certificate

**Not a defect of this crate; OpenSSL does not serve an `id-RSASSA-PSS`-only certificate over DTLS 1.2.** Evidence, each run once:

* The two `ClientHello`s, printed by `s_server -msg` (the DTLS one over UDP, the TLS one over TCP with `connect --max-version 1.2 --sigalgs rsa_pss_pss_sha256`), are the same message apart from the version, the DTLS
  header fields (`message_seq`, fragment offset and length) and the cookie: twelve octets of suites `c02b c02f cca9 cca8 c02c c030`, `extended_master_secret`, `renegotiation_info`, `supported_groups` x25519, secp256r1, secp384r1,
  `ec_point_formats` uncompressed, `signature_algorithms` = `0x0809` only. So the cipher list holds the `ECDHE_RSA` suites and `signature_algorithms` lists `rsa_pss_pss_sha256`.
* OpenSSL's **own** client does the same: `s_client -dtls1_2 -sigalgs rsa_pss_pss_sha256` to `s_server -dtls1_2` with the `pss256` certificate gets `alert handshake failure` with the server logging `no shared cipher`, while
  `s_client -tls1_2` to `s_server -tls1_2` with the same files completes (`Peer signature type: rsa_pss_pss_sha256`).
* The crate's own DTLS client and server complete with the scheme: `apigaps::a_dtls12_handshake_with_a_pss_pss_signer_completes_and_reports_the_pss_pss_scheme` (and the CLI test `connect_to_a_dtls_server_with_a_p521_or_pss_key`).

The likely reason, from memory of OpenSSL's source and **unverified here** (the source is not on this host): `ssl_set_cert_masks` lets a certificate that has only a PSS key provide `RSA` authentication when the negotiated version
is TLS 1.2, by a comparison against the TLS version number, which a DTLS version number never satisfies. The probe cannot say more; the three observations above are what was measured. No change to the crate.

### The small fixes, one run each against OpenSSL 3.5.6 (branch `smallfixes`)

Throwaway P-256 CA, server certificate and one OCSP response (703 octets) as in `docs/notes/oracles.md`; ports on 127.0.0.1; scratch outside the repository.

| # | Case | Result |
|---|---|---|
| I | `tlskit connect --ocsp --insecure --min-version V --max-version V` to `s_server -www -status_file resp.der`, V = 1.2 and 1.3 | both: `ocsp [0] 703 octets`; the same without `--ocsp`: no line. The TLS 1.2 case is OpenSSL's `CertificateStatus` message read by this crate (the Finished verifies, so the message is in the transcript where RFC 6066 section 8 puts it) |
| J | `s_client -status -tls1_2 / -tls1_3` to `tlskit listen --ocsp-file resp.der --once` (P-256 key) | both print `OCSP Response Status: successful` with the response; `s_client` without `-status`: none; the TLS 1.2 server flight is accepted by OpenSSL, so the extension answer and the message order are right |
| K | `tlskit connect --alpn http/1.1,h2 --max-version 1.2` to `s_server -tls1_2 -alpn h2` | `alpn h2` reported; with `--alpn http/1.1` OpenSSL itself answers `no_application_protocol` before any answer outside the list can reach the check |
| L | `tlskit probe` (concurrency 4) to `s_server` with the P-256 certificate and `-status_file`, and to `s_server` with the `pss256` certificate | P-256: `certificate status (TLS 1.3)` and `(TLS 1.2)` both `stapled (703 octets, not validated)`, `ecdsa_secp521r1_sha512` rejected in TLS 1.3 and accepted in TLS 1.2 (OpenSSL signs with the P-256 key under SHA-512 there; round four D saw the same); `pss256`: `rsa_pss_pss_sha256` accepted in both versions, `rsa_pss_pss_sha384` and `_sha512` rejected (the key's parameters name SHA-256), `no response stapled` |

Case H of round four is explained above; DTLS stapling and DTLS ALPN were not run against a third-party peer (the CLI has no `--ocsp` for `dtls connect`; `s_server -dtls1_2 -status_file` would
serve it): they are the crate's own client and server only (`smallfixes::dtls12_staples_through_the_same_messages`).
## ML-KEM against OpenSSL 3.5.6 (one time, 2026-12-06, branch `mlkem`)

Not a TLS handshake: the KEM alone, in both directions, for ML-KEM-512, 768 and 1024 (five keys each): key pair from OpenSSL's printed seed equals OpenSSL's `ek` and `dk`; this crate's ciphertext is decapsulated by `openssl pkeyutl -decap` to this crate's secret; OpenSSL's `pkeyutl -encap` ciphertext is decapsulated by this crate to OpenSSL's secret; a one-bit-flipped ciphertext gives the same implicit-rejection value in both. Procedure, scripts and hashes in `docs/notes/oracles.md`. No TLS group with ML-KEM exists in the engines yet, so no TLS interoperability is claimed (invariant 10: no third-party peer in the dev set).
## ML-DSA, one-time differential against OpenSSL (2026-12-06, branch `mldsa`)

OpenSSL 3.5.6 (7 Apr 2026, `C:\Program Files\Git\mingw64\bin\openssl.exe`) is not a peer of the TLS engines here (neither side negotiates ML-DSA yet); it is an independent implementation of FIPS 204
that was run once against `src/mldsa.rs`, in both directions, over all three parameter sets, a message of 11, 111 and 211 octets and contexts of 0, 11 and 255 octets (nine keys). The files were
made in `D:\temp\claude\wt13\mldsa-interop` by the script below (with `MSYS_NO_PATHCONV=1` for the `-subj`), and the harness test `mldsa::openssl_agrees_on_keys_and_signatures_in_both_directions`
read them (`TLSKIT_MLDSA_INTEROP_DIR`).

```text
hexseed=<64 hex digits, distinct per case>
openssl genpkey -algorithm ML-DSA-<n> -pkeyopt hexseed:$hexseed -out K.key.pem
openssl pkey -in K.key.pem -pubout -outform DER -out K.spki.der ; openssl pkey -in K.key.pem -outform DER -out K.pkcs8.der
openssl pkeyutl -sign -inkey K.key.pem -rawin -in K.msg -out K.sig_det    [-pkeyopt context-string:$ctx] -pkeyopt deterministic:1
openssl pkeyutl -sign -inkey K.key.pem -rawin -in K.msg -out K.sig_hedged [-pkeyopt context-string:$ctx]
# this crate's test writes K.mine_hedged (rnd = 0x77+i repeated) and K.mine_bad (one octet flipped), then:
openssl pkeyutl -verify -pubin -inkey K.spki.der -keyform DER -rawin -in K.msg -sigfile K.mine_hedged [-pkeyopt context-string:$ctx]
openssl req -x509 -new -key 87_0.key.pem -subj "/CN=mldsa-interop" -days 30 -out 87_0.cert.pem   # ML-DSA-87 self-signed
openssl verify -check_ss_sig -CAfile C.pem C.pem
```

| Direction | Check | Result |
|---|---|---|
| OpenSSL to this crate | public key from `hexseed`: `genpkey`'s SPKI ends in the 1312/1952/2592 octets of `MlDsaKey::from_seed` | equal, nine of nine |
| OpenSSL to this crate | the expanded private key of this crate is inside OpenSSL's PKCS #8 (which holds the seed and the expansion) | present, nine of nine |
| OpenSSL to this crate | deterministic signature (`-pkeyopt deterministic:1`) against `sign_deterministic` | **byte for byte equal**, nine of nine, all three contexts |
| OpenSSL to this crate | hedged signature verified by `PublicKey::verify` | verifies, nine of nine |
| OpenSSL to this crate | the signature of an ML-DSA-87 certificate made by `req -x509` verified over its DER `TBSCertificate` with the empty context (RFC 9881 section 3) | verifies |
| this crate to OpenSSL | hedged signature (`sign_with_rnd`) verified by `pkeyutl -verify -rawin`, with and without the context | "Signature Verified Successfully", nine of nine; verification with the wrong context fails |
| this crate to OpenSSL | the same with one octet flipped | `provider signature failure`, nine of nine |
| this crate to OpenSSL | a certificate: the TBS of OpenSSL's ML-DSA-87 certificate signed here, spliced back by a short script (DER `SEQUENCE { tbs, sigalg, BIT STRING }`) and given to `openssl verify -check_ss_sig` | `OK`; with one signature octet flipped: `certificate signature failure` |

Observation: without `-check_ss_sig`, `openssl verify` does not check the signature of a self-signed certificate that is its own trust anchor; the first run of the last row said `OK` for the tampered
certificate for that reason and is not counted.

**Not run:** HashML-DSA against OpenSSL (`pkeyutl` has no pre-hash option for ML-DSA in 3.5.6; the pre-hash evidence is the ACVP vectors, all twelve functions); the external-mu interface against OpenSSL (the ACVP and Wycheproof `mu` vectors cover it); a TLS handshake (no engine here negotiates ML-DSA yet); other peers.

## ML-KEM groups in TLS 1.3 against OpenSSL 3.5.6 (one time, 2026-12-06, branch `tlsmlkem`)

The full table is in `docs/notes/tls-mlkem.md` (section "One-time interop with OpenSSL 3.5.6"): `tlskit listen` and `tlskit connect` against `s_client` and `s_server` for MLKEM512, MLKEM768, MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 in both directions (all six completed), HelloRetryRequest from x25519 to ML-KEM and from ML-KEM to x25519 in both directions, and the group preference cases. The scratch scripts were not committed. After the handshake `tlskit connect` waits for a reply that `s_server -www` does not send and ends with exit 4 (timed out): the key exchange is complete before that.

## ML-DSA handshakes and the CNSA 2.0 preset against OpenSSL 3.5.6 (one time, 2026-12-06, branch `cnsa2`, loopback only, outside `cargo test`)

This is **agreement** between two implementations, not conformance to the drafts. Peer: `C:/Program Files/Git/mingw64/bin/openssl.exe`, OpenSSL 3.5.6 (7 Apr 2026). Harness: a script outside the repository (not committed) driving the debug `tlskit` binary (`listen --once --reply`, `connect --pin`) against `s_client -brief -ign_eof` and `s_server -rev -brief`. Certificates made for the run with OpenSSL: an ML-DSA-87 root, intermediate and leaves (server chain about 20 KB in PEM), and self-signed ML-DSA-44 and -65. OpenSSL verified the tlskit side's chain where a CA file is named; tlskit checks the handshake signature under the leaf and a pin, never the chain.

| # | Case | Result |
|---|---|---|
| 1 | `listen --cnsa2`, `s_client` restricted to `MLKEM1024`, `mldsa87`, `TLS_AES_256_GCM_SHA384`, verifying to the root | both exit 0: TLS 1.3, that suite, group and signature, `Verification: OK`, reply read |
| 2 | the same with `--require-client-cert`, `s_client` with an ML-DSA-87 chain | both exit 0; the listener reports the client certificate with `mldsa87` |
| 3 | `listen --cnsa2`, `s_client -groups X25519:MLKEM1024` | HelloRetryRequest (two ClientHello and two ServerHello messages in `-msg`), then `MLKEM1024`, exit 0 |
| 4 | `listen --cnsa2`, `s_client` with its default groups and signature algorithms | refused, `handshake_failure` |
| 5 | `listen --cnsa2`, `s_client -tls1_2` | refused, `protocol_version` |
| 6 | `listen --cnsa2 --require-client-cert`, `s_client` without a certificate | `certificate_required` |
| 7 | `connect --cnsa2`, `s_server -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384` with the ML-DSA-87 chain | both exit 0: `MLKEM1024`, `mldsa87` verified under the leaf, data echoed; OpenSSL reports the client's `signature_algorithms` as `id-ml-dsa-87` alone |
| 8 | the same with `--cert`/`--key` and `s_server -Verify -client_sigalgs mldsa87` | both exit 0; OpenSSL: `Peer certificate: CN=cli`, `mldsa87`, `Verification: OK` |
| 9 | `connect --cnsa2` without a certificate against `s_server -verify` (an optional request) | tlskit aborts with `handshake_failure` and sends no empty Certificate |
| 10 | `connect --cnsa2` against `s_server -groups X25519` | no connection (`handshake_failure` from OpenSSL) |
| 11, 12 | ML-DSA-44 and ML-DSA-65 server keys without the preset, both directions (`s_client -sigalgs`, `connect --sigalgs`) | all four complete, the signature verified by the receiver |
| 13 | `listen --require-client-cert` with an ML-DSA key, `s_client` with an ML-DSA-65 certificate | exit 0, `mldsa65` accepted |
| 14 | `connect` with an ML-DSA-44 certificate against `s_server -Verify` | exit 0; OpenSSL: `Signature type: mldsa44`, `Verification: OK` |
| 15 | `listen --cnsa2`: `s_client -sess_out`, then `-sess_in` | both complete; the second has no Certificate message (resumed) |

**Not run:** DTLS 1.3 against any other implementation (OpenSSL 3.5.6 has no DTLS 1.3: `s_client` offers `-dtls1` and `-dtls1_2` only), so the DTLS presets, ML-DSA and ML-KEM over DTLS 1.3 have this crate's own two roles as their only evidence. The preset client's resumption against OpenSSL (the CLI refuses `--session-file` with `--cnsa2`). Encrypted private keys. Nothing in `cargo test` runs OpenSSL.

## RFC 9973 and DTLS preset resumption: no peer (2026-12-12, branch `cnsa-psk`, loopback only, outside `cargo test`)

OpenSSL 3.5.6 (the same build) **cannot act as a peer** for either feature: `s_client` and `s_server` have no option for `tls_cert_with_extern_psk` (only `-psk`, `-psk_identity`, `-psk_session`), and no DTLS 1.3. There is no agreement to record for RFC 9973 or for DTLS resumption; the evidence is this crate against itself (`tests/rfc9973.rs`, `tests/cnsa2.rs`).

What was run, as a check of failing closed against an implementation without the extension (TLS 1.3, an ML-DSA-87 server key, the same 32-octet PSK and identity on both sides):

| Case | Result |
|---|---|
| `tlskit connect --external-psk-file` against `s_server -cert ... -psk` | tlskit aborts with `handshake_failure` (no extension in the ServerHello); nothing is exchanged |
| `s_client -psk` against `tlskit listen --external-psk-file` | tlskit refuses the ClientHello with `handshake_failure` (no extension) |
