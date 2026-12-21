# How `rdpkit` drives `tlskit`

Status: a requirements note written before the engines exist. Method and cite lines: `docs/notes/rdp-needs.md`. Names
below that carry a row marked `[ok]` in `ROADMAP.md` section M9 are the real API (`tls12::Client` and `tls13::Client`);
the others are still **proposed**. The rows in section M9 are the binding part. Rows `[open]` there are the API requirements `tlskit` does not yet meet.

## 1. What RDP asks of the TLS layer, in one paragraph

Enhanced RDP Security runs TLS on the TCP connection after the X.224 negotiation, then either speaks RDP in it
(`PROTOCOL_SSL`), runs CredSSP in it (`PROTOCOL_HYBRID`, `PROTOCOL_HYBRID_EX`), or runs three RDSTLS PDUs in it
(`PROTOCOL_RDSTLS`). The multitransport side channels run TLS over the reliable RDP-UDP mode and DTLS over the lossy
mode, inside RDP-UDP source payloads, after the main connection has Enhanced RDP Security. The documents set no cipher
suite and name no DTLS version beyond RFC 4347 (`docs/notes/rdp-needs.md`); the peer is Windows, whose TLS profile is
[MS-TLSP]: TLS 1.2 on Windows 8 and later, 1.3 on Windows 11 and Server 2022 and later, extended master secret only on
Windows 10 clients and Server 2016 and later.

## 2. The sans-I/O call pattern

`rdpkit` owns the socket, the X.224 and TPKT framing and the timers; `tlskit` owns bytes and state.

    let mut tls = Client::new(config, rng)?;            // config: offer policy (row offer_policy_is_caller_supplied)
    loop {
        for octets in tls.take_output() { socket.write(octets) }   // one buffer per flight (client_final_flight_is_one_buffer)
        match tls.poll_event() {                         // None when it needs input
            Some(Event::AuthenticationNeeded) => ...     // deferred verdict (section 4); answer with
                                                         // tls.resolve_authentication(Verdict) or
                                                         // tls.abort_with_alert(Alert::AccessDenied)
            Some(Event::HandshakeComplete) => break,
            Some(Event::AlertReceived(a) | Event::AlertSent(a)) => ...
            Some(Event::Closed | Event::PeerClosed) => ...       // close_notify seen (1.2 / 1.3 spelling)
            Some(Event::TruncatedClose) => ...           // from tls.transport_closed(), never a clean close
            None => tls.handle_input(&socket.read()?)?,  // any slicing (input_split_at_every_octet)
        }
    // socket EOF or reset: tls.transport_closed()      (row eof_without_close_notify_is_reported)
    }
    tls.write(&tsrequest_der)?;                          // one write, one record (one_write_is_one_record)
    let plain = tls.read();                              // decrypted octets, in order

After the handshake the RDP protocol bytes (the Connect Initial and the rest) are application data. For CredSSP,
`rdpkit` reads one `TSRequest` at a time from the plaintext stream itself (ASN.1 length), and writes each one with a
single `write`; the Windows server needs each in one unfragmented TLS record ([MS-CSSP] 2.2.1 note 8).

**Randomness** is supplied by the caller: `Client::new` takes a `Random` seam (`fill(&mut [u8]) -> Result<()>`) which
`rdpkit` backs with its own CSPRNG seam; a failure is an `Error` (`random_source_failure_is_an_error`). CredSSP's
32-octet nonce is not `tlskit`'s business.

**Time** is not needed by the TLS engines. The DTLS engine takes `now_ms: u64` on every call and reports
`next_deadline() -> Option<u64>`; it never reads a clock. Certificate validity time belongs to the Authenticator, which
`rdpkit` already clocks.

## 3. TCP, TLS 1.2 and 1.3

- Combined client: offers 1.3 and 1.2, continues as the ServerHello says (`client_negotiates_tls12_or_tls13`).
- The client's last TLS 1.2 flight goes out as one buffer: Windows RDP servers want ClientKeyExchange, ChangeCipherSpec
  and Finished in a single frame ([MS-RDPBCGR] 5.4.5.1 note 57).
- No resumption on a CredSSP connection ([MS-CSSP] 3.1.5): `resumption_disabled_per_connection`. Resumption is a
  per-connection switch, off by default, and needs a session store and `Client::new_at`; a configuration without them
  offers and keeps nothing (`docs/notes/tls-facade2.md`).
- No client certificate: CredSSP states the server does not ask; `SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER` is only sent by
  RDP 6.0 servers, which are out of scope (M4 already refuses a CertificateRequest).
- SNI: RDP is usually dialled by address; no SNI for an IP literal. ALPN: not used by any document read.
- Alerts: CredSSP reports failure with fatal alerts 10, 21, 42, 45, 48, 49 and 80 ([MS-RDPBCGR] 5.4.5.2.2), so the
  caller must be able to send one (`caller_can_send_fatal_alert`) and see any received one. 21 (decryption_failed) is
  not a TLS 1.2 alert; it must arrive as `Alert::Unknown(21)`, not as a decode error.
- Windows can fail to send alerts and drops connections; an end of stream without close_notify is a separate event
  (`eof_without_close_notify_is_reported`). A HelloRequest is refused, not ignored
  (`hello_request_is_refused_not_ignored`): `tls12::Client::set_hello_request_policy(HelloRequestPolicy::Ignore |
  RefuseWithNoRenegotiation)`, default refuse (a warning `no_renegotiation`, 100), applied in every state including
  the middle of a handshake, where only the first is answered; the message is never hashed. TLS 1.3 has no HelloRequest (renegotiation is gone), so
  there is no policy there and a handshake message of type 0 is `unexpected_message`.
- Alerts and endings, both versions: `abort_with_alert(Alert)` (fatal alerts only; closure alerts are `close()`),
  `Event::AlertSent` / `Event::AlertReceived` (TLS 1.2 gained the latter), and `transport_closed()`, which raises
  `Event::TruncatedClose` unless the peer's close_notify was already received.

## 4. The Authenticator contract for RDP

`Authenticator::authenticate_server(&ServerAuth)` already gives the chain (opaque DER, leaf first), the scheme, the
signed content and the signature; the engines parse no X.509 (D8). What RDP needs on top:

1. **Windows RDP certificates are usually self-signed or from a private CA** ([MS-CSSP] 3.1.5 and note 24: trusted-CA or
   self-signed). `rdpkit`'s `X509Trust` (`Refuse`, `AcceptUnverified`, `Anchors`) therefore becomes the Authenticator.
   A prompt cannot block a sans-I/O core, so the verdict can be deferred (`authentication_can_be_deferred`): the
   Authenticator returns `Verdict::Defer` (an additive variant; existing Authenticators are unchanged), the client
   stops, sends nothing and raises `Event::AuthenticationNeeded`, and the caller answers with
   `Client::resolve_authentication(Verdict::Accept | Verdict::Reject(alert))` or abandons the connection with
   `Client::abort_with_alert`. Octets that arrive meanwhile are held, not parsed. The Authenticator saw the whole
   `ServerAuth` in the call that deferred, so it keeps the copy it needs (and checks the signature at that point);
   the chain is also in `Client::peer_certificates()`. TLS 1.2 RSA key transport cannot be deferred (its method
   returns a key or an alert at once).
   `AcceptUnverified` still has to verify the CertificateVerify or ServerKeyExchange signature against the leaf's key,
   which the `rsa` and `ecdsa` modules provide.
2. **The chain may be the leaf alone**: Windows omits the root ([MS-TLSP] 2.2.4 note 15) and sets no key-usage
   requirement (note 14).
3. **The leaf's SubjectPublicKey for CredSSP.** v5 and v6 hash the ASN.1 `SubjectPublicKey` of the certificate that was
   used in the handshake with a 32-octet nonce and a magic string; v2 to v4 compare and echo the key
   ([MS-CSSP] 3.1.5). `tlskit` exposes the chain it authenticated (`Client::peer_certificates() -> &[Vec<u8>]` on the front end and on both engines, `peer_certificate_chain_after_handshake`); `rdpkit`
   already has DER reading in `x509.rs` and `credssp.rs` and extracts the key and computes `client_binding_hash` itself.
   `tlskit` returns octets, not a parsed key, so no X.509 enters the crate (without the `pki` feature).
4. **RDSTLS**: the Authenticator compares the leaf octets with the redirection packet's TargetCertificate, and the
   client SHOULD NOT continue on a mismatch ([MS-RDPBCGR] 5.4.5.3.1). A byte compare in the caller's Authenticator,
   (public data, no constant-time compare needed).
5. **Multitransport**: the cookie, not the certificate, authenticates the client ([MS-RDPEMT] 5.1); what the client
   checks about the server certificate is not stated in the pages read. A sensible policy, to be decided (O6), is to
   hand the main connection's leaf to the Authenticator of the side channel.

**Channel binding.** [MS-CSSP] binds NLA to the TLS session only through the server public key (above). It names no
tls-unique or tls-server-end-point value. `rdpkit`'s `NtlmParams.channel_bindings` is a caller decision and [MS-NLMP]
was not read. `tlskit` therefore exposes the leaf (enough for tls-server-end-point, which `rdpkit` would hash itself) and
the exporter of M6; a tls-unique accessor is not planned (O5).

### What the first consumer found, and what changed (`apigaps`)

`rdpkit`'s `tools/rdpconnect` ran TCP + TLS 1.3 and TLS 1.2 + CredSSP + RDP against an in-process server built from
tlskit's own servers and listed the API gaps in its `docs/tlskit-gaps.md`. Each is closed or decided; `docs/notes/apigaps.md`
has the mutation table.

- **The version is told, not guessed.** `ServerAuth::version` (`auth::ProtocolVersion`, one type shared with
  `sigverify::ProtocolVersion` and `tls::ProtocolVersion`) is `Tls13` for a `CertificateVerify` and `Tls12` for a
  `ServerKeyExchange` (DTLS 1.2 included). Pass it to `sigverify::verify`; the tool's workaround (a signed content
  that starts with 64 spaces means TLS 1.3) can go. This is an additive field, but a struct literal of `ServerAuth`
  (only an engine builds one outside tests) needs it.
- **`tls::Client::peer_certificates()`** exists, with the engines' meaning: empty until the `Certificate` is accepted,
  available while a verdict is deferred. A failed TLS 1.3 handshake discards the chain, so an Authenticator that wants
  the chain of a handshake that failed records it itself.
- **A received alert is typed in the error and in an event, in every engine** (TLS 1.2 too: the error text was never
  the only signal, but the TLS 1.2 server and both DTLS engines did not agree with the clients). See `docs/usage.md`
  section 5 for the contract and the level rules.
- **An RSA test peer needs no hand-rolled signer.** `tlskit::signer::{RsaPssSigner, RsaPkcs1Signer, EcdsaSigner}`
  implement the signer traits of `tls12_server` and `tls13_server`. TLS 1.3 needs PSS for an RSA key; TLS 1.2 takes
  PSS or PKCS#1 v1.5 as the client's `signature_algorithms` allow. The PSS salt comes from the caller's `tls::Random`.
  Windows RDP certificates are almost always RSA, so the RSA verification path of the tool can now be exercised by a
  full handshake against an RSA server instead of only by a key-extraction unit test.
- **Randomness.** The whole crate is driven by `tls::Random` or an adapter of it (`docs/usage.md` section 2), including
  how a Windows caller without an OS generator in `std` supplies one. The crate calls no operating-system API; an
  entropy crate shared by the portfolio would be a decision for the owner, not a library change.
- **TLS 1.0 and 1.1 (PROTOCOL_SSL)** were an owner decision (O1) and are now built as an opt-in (2026-12-05, `docs/notes/legacy-tls.md`); the text that follows is the position before that decision.
  RFC 8996 section 4 and 5 say TLS 1.0 and 1.1 MUST NOT be used and their negotiation MUST NOT be permitted, and a
  hello carrying those versions gets a `protocol_version` alert. The lab guests that speak only TLS 1.0 (unpatched
  Windows 7, Server 2008 R2) are therefore unreachable until the owner decides whether a flag-gated opt-in is wanted.

## 5. DTLS over RDP-UDP-L

- Version: [MS-RDPEMT] names RFC 4347 (DTLS 1.0, Historic) only, and [MS-TLSP] has no DTLS row, so what Windows actually
  speaks is unverified. D4 (DTLS 1.2 first, 1.0 on evidence) stands until a trace exists (O3).
- Framing: the DTLS records, handshake included, travel in RDP-UDP source payloads whose size is the negotiated MTU in
  [1132, 1232] ([MS-RDPEUDP] 3.1.1.3). The engine therefore takes a datagram limit (M5 row) and must work at 1132
  (`dtls_handshake_fits_1132_octet_datagrams`); output is a list of datagrams (`Client::take_datagrams()`, or `poll_transmit()` one at a time; each item
  is whole records and becomes one RDP-UDP source payload), input one datagram per `handle_datagram` call; a cut or
  junk datagram is discarded silently, never an error (`dtls_output_is_one_datagram_per_item`).
- Timers: lossy RDP-UDP does not retransmit, so the DTLS flight retransmission is `tlskit`'s; RDP-UDP's own
  retransmit minimum is 500 ms (version 1) or 300 ms (version 2); [MS-RDPEUDP] 1.3.2.1 says only the SYN, SYN+ACK and ACK are retransmitted in this mode. The DTLS
  initial timeout, ceiling and give-up count are settings (`dtls::Config::timer`: `initial_ms`, `max_ms`,
  `max_retransmits`, validated; `dtls_retransmit_timeouts_are_settings`); `rdpkit` calls
  `handle_timeout(now_ms)` when `next_deadline()` passes.
- Order of use ([MS-RDPEMT] 3.1.5.5): RDP-UDP SYN exchange; DTLS handshake to `HandshakeComplete`; only then the Tunnel
  Create Request; no data before the response. That ordering is `rdpkit`'s; `tlskit` only has to say when the handshake
  is done and not accept application data earlier.
- Reliable mode (`requestedProtocol` 1) is ordinary stream TLS over an in-order byte stream; no DTLS needed.

## 6. Not needed from `tlskit` (from what was read)

Client certificates, 0-RTT, session tickets for RDP, TLS 1.0 and 1.1 (built as an opt-in on 2026-12-05, see O1), DTLS 1.3, a server role (see O7), a
certificate parser, a trust store, channel-binding accessors beyond the leaf.

## 7. Owner decisions (not library choices)

- **O1, the oldest Windows to reach.** TLS 1.2 floor excludes Windows Vista, Server 2008 and XP-era servers, which
  speak at most TLS 1.0 by default ([MS-RDPBCGR] 6 note 54). Reaching them means TLS 1.0 and CBC suites in a crate that
  today decided against both (D2). Which servers must `rdpkit` reach? Not derivable from the specifications. RFC 8996 says
  TLS 1.0 and 1.1 MUST NOT be negotiated. **Decided and built 2026-12-05 (D12):** an explicit, off-by-default opt-in
  (`tls::Config::legacy_tls`, `ConfigBuilder::with_legacy_tls`; a connection that negotiates one reports
  `Event::LegacyProtocol` first); AES-CBC-SHA suites only; session-id resumption, client certificates and exporters work as for TLS 1.2; `docs/notes/legacy-tls.md`.
  What the owner still has to say: which real servers it must reach (one-time interop was against OpenSSL only).
- **O2, extended main secret default.** Windows through Server 2012 R2 lacks it ([MS-TLSP] note 5). `required` refuses
  those servers; `offered and tolerated` connects and accepts the weaker binding. Default for RDP?
- **O3, DTLS version evidence.** Who captures a live Windows lossy multitransport handshake to settle DTLS 1.0 versus 1.2
  (D4)? Until then DTLS 1.0 is not built.
- **O4, CBC suites (D2).** Whether any Windows 8 to 2012 R2 server offers only CBC suites for TLS 1.2 is not in the
  documents read; a trace or the MSDOCS suite tables settles it.
- **O5, channel binding.** Whether Windows expects an NTLM channel binding over RDP, and of which kind; needs [MS-NLMP]
  read and a test against a server.
- **O6, multitransport certificate policy.** Pin to the main connection's leaf, or apply the same trust decision again.
- **O7, server role (D3).** Whether `rdpkit` ever hosts RDP; if so the server engines become supported API.
- **O8, SHA-1 signature schemes.** Whether to offer them for old servers (opt-in only). Whether any Windows server
  still needs them is not in the documents read.
- **O9, preference.** Offer 1.3 first against Windows 11 and Server 2022 and later, or 1.2 only until 1.3 has run
  against a live server. The specifications say the server supports it ([MS-TLSP] table) but give no interoperability
  evidence.
