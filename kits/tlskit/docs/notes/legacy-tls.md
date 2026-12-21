# The opt-in TLS 1.0 and TLS 1.1 client (`tls10`, `md5`, `tls10_server`)

Rows: the `Legacy TLS 1.0 and 1.1` group of `ROADMAP.md` (M9, from the apigaps gap 3). Code: `src/md5.rs`, `src/tls10.rs` (engine, PRF, key
derivation), `src/tls10_msg.rs` (hello, `ServerKeyExchange`, `CertificateRequest`), `src/record_tls10.rs` (record layer),
`src/tls10_server.rs` (test peer), and small changes in `src/auth.rs` (`ProtocolVersion::Tls10`, `Tls11`), `src/sigverify.rs`
(`LEGACY_RSA_MD5_SHA1`, the legacy branch), `src/rsa.rs` (block type 1 without a `DigestInfo`), `src/tls.rs` (the gate and the switch),
`src/tls13.rs` (`LegacyOffer::older_versions`),
`src/record_tls12.rs` (the CBC decryption split so that it takes the IV from the caller). Tests: `tests/md5.rs`,
`tests/legacy_tls.rs`, `tests/legacy_tls_facade.rs`, support in `tests/legacy_support/`; the mutation audit is `docs/notes/audit-legacy-tls.md` and its killing tests are in those files.

## The position, and why it is built anyway

RFC 8996 (BCP 195, status current, read through `rfc_read`) section 4 and 5: TLS 1.0 and TLS 1.1 MUST NOT be used; negotiation of
either from any version of TLS MUST NOT be permitted; clients MUST NOT send a `ClientHello` with `client_version` `{03,01}` or
`{03,02}`, and any party receiving a hello with that version MUST answer `protocol_version`. RFC 2246 (TLS 1.0) and RFC 4346 (TLS 1.1) are
HISTORIC and obsolete by status (`rfc_info`: 2246 obsoleted by 4346, 4346 by 5246, replacement chain ends at RFC 9846); they are still the only
text of these protocols, so they are what the family is built from, and every reading below says so.

The owner decision of 2026-12-05 (D12): full standards compliance is the eventual goal, built first-party; nothing is "excluded", only
prioritised. MS-RDPBCGR names TLS 1.0 for Enhanced RDP Security (`PROTOCOL_SSL`) on old Windows: a real peer class. So the protocols are
built as an **explicit, loudly named opt-in, off by default, never reachable by accident**, and the one place that departs from RFC 8996's
text knowingly is the opt-in: a standalone `tls10::Client` sends `client_version` `{03,01}` or `{03,02}` (the RFC 2246 rule: the newest version
offered), which RFC 8996 section 4 and 5 forbid. A library that is asked for TLS 1.0 and sent anything else would not talk to the peer.

How it is kept from happening by accident:

1. A separate module family. Nothing in `tls12`, `tls13`, `dtls` or the default `tls::Config` path calls it.
2. `tls10::Config` has no `Default`; `Config::deprecated_opt_in()` is the name. `tls10::Client` is a type of its own.
3. `tls::Config::legacy_tls` is `LegacyTls::Refused` by default. A floor below TLS 1.2 is `ConfigError::LegacyTlsNotAllowed` unless it is
   `Allowed`; `ConfigBuilder::with_legacy_tls(floor)` sets both and appends the CBC-SHA suites; allowing it with a TLS 1.2 floor changes nothing
   on the wire (tested).
4. With the default configuration the combined hello lists only `0x0304` and `0x0303` in `supported_versions`, offers no
   `TLS_RSA_WITH_AES_*_CBC_SHA` suite, and a `ServerHello` of `0x0301` or `0x0302` is the TLS 1.2 engine's `protocol_version` alert with no
   warning event.
5. A negotiated legacy version is `tls::Event::LegacyProtocol(Tls10 or Tls11)`, the first event of the connection, before any application data
   (and `tls10::Event::LegacyProtocol` for the engine). `Client::version()` says `Tls10` or `Tls11`; the Authenticator is told the same in
   `ServerAuth::version`.
6. The downgrade rules: a hello that offered TLS 1.2 or later refuses a TLS 1.1 or lower answer whose random ends in `DOWNGRD\x00` or
   `DOWNGRD\x01` (RFC 9846 section 4.2.3: read for `tls12`, `docs/notes/tls12.md`). The combined hello lists `0x0302` and `0x0301` in
   `supported_versions` only when allowed and only down to the floor; without them a server that follows RFC 9846 section 4.2.1 (OpenSSL 3.5.6
   did, found in the interop run) answers `protocol_version` to a hello that lists 1.3 and 1.2 only, so an opt-in without them would not work.
   The client never retries with a lower version by itself, so the fallback SCSV of RFC 7507 (obsoleted by RFC 8996, `rfc_info`) is sent only when
   the caller that retries sets `tls::ConfigBuilder::fallback_scsv` (or `tls10::Config::fallback_scsv`); see `tests/facade_options.rs`.
7. The extended main secret policy of the legacy versions is a setting of its own (`ConfigBuilder::legacy_extended_main_secret`, default `Required`;
   `with_legacy_tls` relaxes it to `OfferedAndTolerated`). It used to be the same setting as the TLS 1.2 one, so allowing TLS 1.0 also made a TLS 1.2
   server without the extension acceptable; that was a defect of the helper and is fixed (`facade_options::legacy_opt_in_keeps_the_tls12_extended_main_secret_policy`).

## Sources read (`rfc_read` unless noted; line ranges are the tool's, `cite:` lines are in `docs/sources.md`)

- RFC 2246 (TLS 1.0): section 4.7 (L525-595: signing, block type 1 or 0 in the text, the 36-octet RSA input, DSS), section 5 (the PRF, all of it),
  section 6.2.3 to 6.3 (L1002-1234: MAC, CBC padding, the IV note, key block order including the IVs), section 7.4.1 to 7.4.1.3 (L1841-2093),
  7.4.3 (L2193-2326), 7.4.4 to 7.4.6 (L2327-2419), 7.4.7 and 7.4.7.1 (L2420-2549), 7.4.8 to 8.1.2 (L2550-2710), appendix E.2 (L3856-3882). A.5 by
  `rfc_grep` (the AES suites are not in this RFC; 3DES `0x000A`, `0x0016` are). Errata read: 3481 (rejected: the leading-zero rule of DH is not in
  2246 but is 4346's, irrelevant for ECDHE), 3482 (held: the `Sender` sentence of 7.4.9 is a draft remainder).
- RFC 4346 (TLS 1.1): section 1.1 (differences), 6.2.3.2 (L1150-1322: explicit IV, the three IV procedures, padding MUST be checked and SHOULD use
  `bad_record_mac`, the timing note), 6.3 (L1323-1358: no IVs in the key block), F.2 and F.3 (explicit IVs). Errata read: 1075 (verified: block
  type 1 only), 1896 (verified: `decryption_failed` MUST NOT be sent in 1.1), 116 and 117 (held, editorial).
- RFC 3268 (AES suites, obsolete by RFC 5246): the code points `0x002F` and `0x0035` (`rfc_grep`). RFC 5246 section 9 (`TLS_RSA_WITH_AES_128_CBC_SHA` is
  mandatory-to-implement there).
- RFC 4492 (ECC suites, INFORMATIONAL, obsolete by RFC 8422 which RFC 8996 updates): section 5.4 (L1060-1140: the `ServerKeyExchange`, the ECDSA
  signature `sha_hash`, the DER encoding), 5.10 (L1455-1490: the premaster secret is the x coordinate at full length, "leading zeros ... MUST NOT be
  truncated"; "as of TLS 1.0 and 1.1 the MD5/SHA-1 PRF serves as a KDF"; the default hash is SHA-1), 6 by `rfc_grep` (the four ECDHE AES CBC SHA code points
  `0xC009`, `0xC00A`, `0xC013`, `0xC014`). Not read: 5.1 to 5.3 (extension layouts: the extensions are the TLS 1.2 ones the engine already sends), 5.7.
- RFC 5746 (current): sections 3.2 to 3.4 (L246-361) and 4.1 (L482-519): the extension, the SCSV `0x00FF`, the client's initial-handshake rules. Section 3.5
  onward (renegotiation) not read: this client never renegotiates.
- RFC 7627 (obsolete by RFC 9846): section 3 (the session hash is `MD5 || SHA-1` for all versions before TLS 1.2), 4, 6.2. Section 5.3 and 5.4 are read below (resumption and exporters).
- RFC 7457 section 2.3: BEAST is named, with its cause (the predictable IV); it does not describe the 1/n-1 split, so **the split is not from any RFC
  read here** (see decisions).
- RFC 7507: status only (`rfc_info`: obsoleted by RFC 8996). RFC 8996 sections 4 and 5 (read), 3 and 6 onward not read.
- RFC 1321: sections 3.1 to 3.5 and A.5 (the test suite) and the `FF`, `GG`, `HH`, `II` constants of the reference implementation (L710-800), erratum list
  (550 to 553 and 585 are editorial or about the reference driver's `printf`).

Not read: RFC 2246 sections 6.1 (connection states), 7.2 beyond 7.2.1 (alerts: the engine uses the TLS 1.2 alert mapping, `decryption_failed` is never sent), 7.4.2,
appendix E.1 (SSL 2.0 hello), F; RFC 4346 7.4.x beyond the sections named under "Resumption, client certificates and exporters" (assumed identical to 2246 where used: unverified except by the
interop run below); FIPS 46-3 and SP 800-67 (3DES not built); [MS-RDPBCGR] 2.2.1.1.1 (the RDP peer class is the owner's statement).

## Decisions

- **Suites.** `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128,256}_CBC_SHA` always (when the caller lists them; the default `Config::deprecated_opt_in` lists them) and
  `TLS_RSA_WITH_AES_{128,256}_CBC_SHA` only with `allow_rsa_key_transport` (decision D9; RFC 10015 deprecates RSA key exchange in 1.2). No 3DES (needs DES-EDE3
  first-party; an open row), no RC4 (`rfc_info` lists RFC 7465 among the updates of RFC 2246 and RFC 4346; its text was not read), no DES, IDEA, export or finite-field DH suite. The two RSA CBC suites are **not** in the TLS 1.2 suite table (an earlier draft added them; other tests pin them as unknown to `tls12`): the facade lists them only behind both opt-ins (`legacy_tls` and `allow_rsa_key_transport`), serves them with the legacy engine only, and a TLS 1.2 server that picks one fails the TLS 1.2 engine with `illegal_parameter` (documented risk of that combination; the remedy is a ceiling of TLS 1.1 for such a peer).
- **Signatures.** The `ServerKeyExchange` signature has no algorithm field. The engine tells the Authenticator `ECDSA_SHA1` (`0x0203`, the real TLS 1.2 code
  point for the same operation) for `ECDHE_ECDSA` and `sigverify::LEGACY_RSA_MD5_SHA1` (`0xFE01`, private use, never sent) for `ECDHE_RSA`; the version in
  `ServerAuth` tells it the rules. PKCS #1 block type 0 is not accepted (erratum 1075). The RSA block has at least eight `FF` octets (the crate's existing EMSA
  layout). ECDSA in these versions is verified over the SHA-1 digest with any curve the key is on (the TLS 1.2 rule for SHA-1 ECDSA).
- **Extended master secret** offered and used when the server agrees; **not required by default** (`require_extended_master_secret` is false in
  `deprecated_opt_in`, and the facade maps its `ExtendedMainSecret::Required` to it): the peers this exists for do not send it, and `with_legacy_tls` relaxes the
  facade policy to `OfferedAndTolerated` for the same reason (documented on the method; it also applies to a TLS 1.2 handshake of the same connection).
- **Renegotiation**: the SCSV `0x00FF` is sent instead of the extension by the standalone engine (RFC 5746 section 3.3: compatibility with TLS 1.0 servers that fail
  on unknown extensions; both together are not recommended); the facade's combined hello carries the extension (it also serves TLS 1.2) and the engine accepts the
  answer to either. A server answer that is not the empty value is `handshake_failure` (RFC 5746 section 3.4). A `HelloRequest` is refused with `no_renegotiation`
  by default, as in `tls12`, and never hashed (RFC 2246 section 7.4.1.1 note).
- **The 1/n-1 split** of TLS 1.0 application data is on by default: no RFC read specifies it (RFC 7457 section 2.3 only names the attack), so it is a documented
  choice of this library, one switch away (`Client::set_split_application_data`). Both OpenSSL 3.5.6 and the crate's own test peer read it. A peer that mishandles a
  one-octet record would need the switch.
- **Record version.** The `ClientHello` record carries the ceiling's version; every record after the `ServerHello` carries exactly the negotiated one (a different
  `{3,x}` is `protocol_version`). RFC 8996 says a server MUST accept any `{03,XX}` on the hello record; the test peer does.
- **Failure.** Every handshake error is a fatal alert queued before the error returns; keys are forgotten; every later call fails; alerts are `&'static str` errors that
  never carry input; `Debug` of the engine, `Event` and keys redacts.
- **The test peer** (`tls10_server`) serves the same suites, picks the lower version, signs as above, treats a malformed RSA premaster or one whose version octets are not the
  client's like a correct one with a random premaster (RFC 2246 section 7.4.7.1 note, read). It is not hardened (D3).
- **Constant time (D6).** `md5` has no data-dependent branch or index. HMAC keys of the PRF are the pre-master and master secrets; the claim is only what the hash code
  gives. The CBC path is the shared one of `record_tls12` (the equal-work argument and its measurement limits are `docs/notes/record.md`); `tests/constant_time.rs` was not
  extended to the legacy receiver.

## Resumption, client certificates and exporters

Read for these (`rfc_read`; status by `rfc_info`): RFC 2246 sections 7.2.1, 7.3, 7.4.4, 7.4.6, 7.4.8; RFC 4346 sections 7.2, 7.4.1.2,
7.4.1.3, 7.4.6, 7.4.8 (appendix D.3 by `rfc_grep`); RFC 7627 sections 5.3 and 5.4; RFC 4492 sections 3.1, 5.5, 5.8; RFC 5705 sections 1, 4,
5; RFC 9266 section 2. Errata read: RFC 2246 (none verified), RFC 4492 (2389, 3652, 4783 verified, none touches these), RFC 5705 (4395,
notation), RFC 7627 (none).

- **Resumption is by session id only** (no RFC 5077 ticket). The session is `tls10::Session { version, state: resume::Session12 }`; the store
  is `resume::SessionStore` (`insert_legacy`, `get_legacy`, `remove_legacy`, no-ops by default). A facade with `resumption` and a store does it
  in all three hello shapes. A hello has one session id: a TLS 1.2 session takes precedence over a legacy one.
- **RFC 7627 section 5.3.** A session without the extended master secret is offered only with `Policy12::allow_legacy_without_ems`, never by
  a client that requires the extension, and never in a combined hello (which carries `extended_master_secret` for TLS 1.2). The test peer
  resumes such a session only with `resume_without_extended_master_secret`.
- **Choices of this library**, not rules read: a server that echoes the id at another version is refused with `illegal_parameter`; the hello of
  a resuming client keeps `client_version` at the ceiling (RFC 4346 appendix D.3 says a client SHOULD use the session's version).
- **A session ends** with any fatal alert, sent or received (RFC 4346 section 7.2.2), and in TLS 1.0 also when the transport ends without
  `close_notify` (RFC 2246 section 7.2.1; TLS 1.1 dropped that rule).
- **Client certificates.** The signer is the caller's: `rsa_sign` is `LEGACY_RSA_MD5_SHA1` over the handshake messages from `ClientHello` through
  `ClientKeyExchange`, `ecdsa_sign` is `ECDSA_SHA1`. The ready-made signers of `signer` do not sign SHA-1. The fixed Diffie-Hellman types and
  `dss_sign` are not offered for. The test peer asks for exactly one of the two signature types.
- **Exporters.** `PRF(master_secret, label, client_random + server_random [+ context_length + context])` over the MD5 + SHA-1 PRF, refused on a
  session without the extended master secret unless `export_keying_material_without_ems` is called.

### Mutations

Each applied alone, `cargo test -p tlskit --test legacy_tls --test legacy_tls_facade` run, the file restored; all 42 are killed: the offered
id dropped; no resumed flight; resumed version, suite, compression or RFC 7627 check removed; offer ignoring name, version floor, ceiling,
suites, age or the extension requirement; the extension always sent; fallback with a session allowed; session not kept; kept after a fatal
error, a peer alert or a TLS 1.0 truncation; dropped after a TLS 1.1 truncation; the server resuming against section 5.3; the store not
expiring, unbounded or ignoring the id; a non-extension session in a combined hello; no legacy session in one; `abort_with_alert` not syncing;
no `CertificateVerify`; its content short of `ClientKeyExchange`; `certificate_types` or authorities ignored; the abort policy ignored; the
server skipping `CertificateVerify`, accepting an empty list when one is required or any signature list; the facade dropping credentials or
policy; the exporter's extension gate (engine and facade), random order, context length or connected check removed.

## Evidence

- Vectors: RFC 1321 A.5 (published), everything else from the independent Python implementation (`docs/notes/oracles.md`): PRF, master secret, extended master secret,
  key block, Finished. An independent reader in the test decrypts the client's protected records (its own padding and MAC check) for both versions and both key sizes.
- Loopback of the engine against `tls10_server` for six suites, two versions; the facade against the same and against `tls12_server`.
- **Interop (one time, 2026-12-05, not part of `cargo test`)**: see `docs/notes/interop.md`, "Legacy TLS". OpenSSL 3.5.6 from Git for Windows: `s_server -tls1` and `-tls1_1`
  with `-cipher '<suite>@SECLEVEL=0'` accept the engine for all six suites in both versions (RSA and EC certificates), the facade with ceilings 1.3, 1.2 and 1.1, and
  `s_client -tls1`/`-tls1_1` completes against `tls10_server` for five suite/version/key combinations. TLS 1.0 and 1.1 are available in this build with seclevel 0 and no legacy
  provider.
- **Interop for the three additions (one time, 2026-12-13, not part of `cargo test`)**: OpenSSL 3.5.6 `s_server -tls1` and `-tls1_1`
  against `tls10::Client`, with no client certificate, an RSA one and a P-256 one (`-Verify 1`): a full handshake then a resumed one
  (`Reused session-id`), and the 20 octets of `-keymatexport` equal to the client's in all twelve. Not run: `s_client` against `tls10_server`
  for these, the facade, a session without the extended master secret.
- Mutation checks: `docs/notes/audit-legacy-tls.md` and above.

## What was not built

3DES, resumption by ticket, `tls-unique`, DTLS 1.0 (decision D4), SSL 3.0, the
SSL 2.0 compatible hello, compression, RC4, finite-field DH. Each is an open row with a stub or a named decision. `tlskit-cli` and `tlskit-io` have no flag for the opt-in
(only arms for the new enum values): the one-time interop used a scratch tool outside the repository.
