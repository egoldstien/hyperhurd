# What RDP needs from the TLS and DTLS layer (M9)

Written 2026-12-04 for the consumer `rdpkit`. Sources are the Microsoft Open Specifications read through the
`openspecs` tools. **`openspecs_search` did not work** (its index is at schema version 1, the tool wants 2; a human
must run `primarysource openspecs index`), so every page below was read by ref from the outline, and nothing was found
by full-text search. A statement that a document "does not say" X means "not in the pages listed as read".

## Read

| Source | Status | Facts confirmed (cite line as returned) |
|---|---|---|
| [MS-RDPBCGR] 2.2.1.1.1 | read | `PROTOCOL_SSL` is "TLS 1.0, 1.1, or 1.2"; `PROTOCOL_HYBRID` (CredSSP, SHOULD also set SSL), `PROTOCOL_RDSTLS`, `PROTOCOL_HYBRID_EX`, `PROTOCOL_RDSAAD` are separate flags. cite: openspecs:MS-RDPBCGR§2.2.1.1.1¶1-8 |
| [MS-RDPBCGR] 5.4.5.1 | read | "TLS 1.0, 1.1, 1.2, and 1.3" are all `PROTOCOL_SSL`. This disagrees with 2.2.1.1.1 and 2.2.1.2.2 ("1.0, 1.1 or 1.2"). cite: openspecs:MS-RDPBCGR§5.4.5.1 |
| [MS-RDPBCGR] 6 notes 53 to 57 | read | TLS 1.1 and 1.2 are not supported by NT, 2000, XP, 2003, Vista, 2008 (note 54 does not list Windows 7, [MS-TLSP] says 1.2 is "Windows 8 and later" plus updates: **conflict, unresolved**). TLS 1.3 is not supported by Windows 10, Server 2019 and earlier, so only Windows 11 and Server 2022 and later. Note 57: RDP 5.2 to 10.5 servers expect ClientKeyExchange, ChangeCipherSpec and Finished "sent together in a single frame". cite: openspecs:MS-RDPBCGR§6¶48-81 |
| [MS-RDPBCGR] 5.4.5.2, 5.4.5.2.2 | read | CredSSP always runs a TLS handshake first; the fatal alerts CredSSP uses are 10, 21, 42, 45, 48, 49, 80. cite: openspecs:MS-RDPBCGR§5.4.5.2¶1-2; openspecs:MS-RDPBCGR§5.4.5.2.2¶1-2 |
| [MS-RDPBCGR] 5.4.2.1, 5.4.2.3 | read | The negotiation is in the clear, so the protocol choice is replayed after the handshake inside the Core Data; with only an external security protocol there is no Security Exchange PDU. cite: openspecs:MS-RDPBCGR§5.4.2.1¶1-6 |
| [MS-RDPBCGR] 5.4.5.3, 5.4.5.3.1, 1.3.8.1, 2.2.17.1 | read | RDSTLS is TLS plus three PDUs inside it; the certificate in the redirection packet's TargetCertificate "MUST be identical" to the one the server presents, else the client SHOULD NOT continue the handshake. cite: openspecs:MS-RDPBCGR§5.4.5.3.1¶1-9 |
| [MS-RDPBCGR] 2.2.1.2.2, 2.2.13.1.2, 2.2.15.1 | read | Failure codes (`SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER` means certificate-based client authentication and only RDP 6.0 servers send it, note 4). The target certificate is DER inside a container. `Initiate Multitransport Request` carries `requestedProtocol` 1 (reliable) or 2 (lossy, only RDP 8.0 and 8.1 send 2, note 43) and a 16-octet cookie. cite: openspecs:MS-RDPBCGR§2.2.15.1¶1-17 |
| [MS-CSSP] 3.1.5 and note 24 | read | Handshake per RFC 2246 (named), "TLS session resumption is not supported", the server does not request a client certificate, the server's certificate is a trusted-CA one or self-signed. v5/6 binds with SHA-256 over the magic string (with NUL), the 32-octet nonce and the ASN.1 `SubjectPublicKey` of the certificate used in the handshake; v2 to 4 compare the key itself. No channel binding data (tls-unique, tls-server-end-point) is mentioned. cite: openspecs:MS-CSSP§3.1.5¶1-33 |
| [MS-CSSP] 2.2.1, 5.1, 6 | read | `TSRequest` versions 2 to 6; note 8: a TLS-encrypted fragment must contain a whole ASN.1 message and the server expects each `TSRequest` in one unfragmented TLS record. cite: openspecs:MS-CSSP§2.2.1¶1-8; openspecs:MS-CSSP§6¶1-60 |
| [MS-RDPEMT] 1.3.1, 1.4, 1.5, 5.1, 6, 3.1.5.5, 3.2.5.1 | read | Reliable RDP-UDP is secured with TLS (RFC 2246, 4346, 5246 named), lossy with DTLS, and only RFC 4347 (DTLS 1.0) is named. The handshake and payload ride in `RDPUDP_SOURCE_PAYLOAD_HEADER`. Windows clients fail the handshake if Enhanced RDP Security is not in effect on the main connection (note 1). The Tunnel Create Request follows the handshake; the server checks the cookie. cite: openspecs:MS-RDPEMT§1.4¶1-2; openspecs:MS-RDPEMT§5.1¶1-2; openspecs:MS-RDPEMT§6¶1-17 |
| [MS-RDPEUDP] 1.3.1, 1.3.2.1, 1.4, 1.7, 3.1.1.3, 3.1.5.2, 5.1.2 | read | Two modes (R reliable, L best-efforts); SYN, SYN+ACK and ACK are retransmitted persistently in both; versions 1 to 3 differ in minimum retransmit (500, 300 ms) and delayed-ACK timeouts; negotiated payload in [1132, 1232]. None of these pages mentions DTLS. cite: openspecs:MS-RDPEUDP§3.1.1.3¶1-6; openspecs:MS-RDPEUDP§1.7¶1-5 |
| [MS-TLSP] 1.3, 1.6, 1.7, 2.2.1, 2.2.3, 2.2.4, 3.1.5, 5.1, 6 | read | Defers to RFC 8446 and RFC 5246 with "SHOULD" and per-product notes. Support table: TLS 1.3 on Windows 11 and Server 2022 and later, 0-RTT not supported, only psk_dhe_ke; TLS 1.2 Windows 8 and later (Server 2008 SP2 with an update); extended master secret (RFC 7627) not in clients through 8.1 and servers through 2012 R2 (note 5); SNI not sent or received by XP to 7 clients (note 9); ALPN not before Windows 8.1 (notes 2, 12); RFC 5077 server side from 8.1; Windows omits the root from chains and does not require key-usage bits (notes 14, 15); Windows cannot ensure alerts are sent (note 7); Windows does not ignore a HelloRequest, even mid-handshake (note 16); unrequested and duplicate extensions are ignored (note 18). There is no DTLS row in the table. cite: openspecs:MS-TLSP§6¶1-46; openspecs:MS-TLSP§3.1.5 |

## Not read, or not answerable here

- The cipher suites and curves a Windows server offers (note 1 of [MS-TLSP] only points to MSDOCS pages, not in the
  corpus): **unverified**; no suite list in this crate's decisions is derived from Windows.
- Which DTLS version a Windows server speaks on the lossy transport: the specifications read name RFC 4347 only;
  RFC 6347 is not named; **unverified**. Decision D4 (DTLS 1.2 first) stays a decision until a live trace says.
- [MS-RDPEUDP] 2.2.2.x, 3.1.5.1.x (SYN datagram, SYNEX with cookie hash and version 3), [MS-RDPEUDP2],
  [MS-RDPBCGR] 1.3.1.2, 5.4.2.2, 2.2.17.2 to 2.2.17.4 and 5.4.5.4 (RDS AAD), [MS-NLMP] (whether its channel
  bindings value is used by Windows over RDP), [MS-RDPEDYC], [MS-TSGU] (RD Gateway TLS): not read.
- Whether the multitransport server certificate must equal the main-connection certificate: not stated in the pages read.

## Conflicts between the documents

1. `PROTOCOL_SSL` is 1.0 to 1.2 (2.2.1.1.1, 2.2.1.2.2) or 1.0 to 1.3 (5.4.5.1).
2. Windows 7 and TLS 1.2: [MS-RDPBCGR] note 54 does not exclude it; [MS-TLSP] table says Windows 8 and later.
3. [MS-CSSP] names RFC 2246 only for the handshake; the table in [MS-TLSP] says 1.3 exists, so a 1.3 CredSSP is
   neither forbidden nor described.

## Needs (N1 to N17), each one a M9 row

N1 leaf chain after handshake; N2 deferred verdict; N3 one write one record; N4 final client flight in one buffer;
N5 combined 1.2/1.3 client; N6 offer policy; N7 EMS policy and report; N8 no resumption; N9 SNI and ALPN;
N10 caller alerts; N11 EOF event; N12 HelloRequest; N13 randomness seam; N14 arbitrary input slicing; N15 DTLS at
1132; N16 DTLS timers; N17 datagram items. Each N is justified by the cite lines above; none came from memory.

## Verification

The rows are `[open]` stubs. No code was written, so no mutation test applies yet; when a row is filled in, the
mutation (break, watch fail, revert) is recorded here.

### Rows built by the `api-events` branch (N1, N2, N10, N11, N12)

Protocol text read through `rfc_read` for this work: RFC 5246 section 7.4.1.1 (HelloRequest: may be sent at any time;
ignored by the client when it is currently negotiating; MAY be ignored otherwise or answered with `no_renegotiation`;
never in the message hashes), `cite: RFC 5246 section 7.4.1.1`, status obsolete by RFC 9846 (confirmed with
`rfc_info`). Not read: RFC 5246 section 7.2.2 text for the alert code 100 (the existing code already used
`Unknown(100)`; the value is **unverified** by this branch), [MS-TLSP] note 16 (taken from the table above). RFC 9846
was not read for "no HelloRequest in TLS 1.3": that is stated from the absence of the type in the engine's dispatch,
**unverified** against the RFC text.

Choice made: the policy applies in every state including mid-handshake (the row says so), which differs from RFC 5246
section 7.4.1.1 paragraph 5 (ignore while negotiating); `Ignore` gives that behaviour.

Mutation checks (break, watch `rdp_needs::<test>` fail, revert):

| Test | Mutation |
|---|---|
| peer_certificate_chain_after_handshake | tls12 stores an empty chain; tls13 clears the chain in `on_finished` (it did, and the first run of the test failed on it: removed) |
| authentication_can_be_deferred | `Defer` treated as Accept in tls12; tls13 resolve without adding CertificateVerify to the transcript |
| caller_can_send_fatal_alert | `abort_with_alert` does nothing (tls12, tls13) |
| eof_without_close_notify_is_reported | tls13 `transport_closed` raises no event; tls12 forgets that the peer's close_notify arrived |
| hello_request_is_refused_not_ignored | default policy `Ignore`; refusal only after the handshake |

## Records and flights (rows N3, N4, N14), built 2026-12-04

Sources: RFC 5246 section 6.2.1 paragraph 9 and RFC 9846 section 5.1 paragraph 6, seen as `rfc_search` snippets (zero-length
application data MAY be sent); the sections were not read in full. Nothing else new was read.

- `tls12::Client` and `tls13::Client`: `send_application_data` writes at most one record per 2^14 octets and nothing for an
  empty slice; `take_flight()` returns one flight per call that queued output (`new`, `handle_input`,
  `send_application_data`, `close`); `take_output()` is the concatenation. A TLS 1.3 write near the key limit queues a
  KeyUpdate record first, in the same flight.
- Tests: `tests/rdp_needs.rs` (`one_write_is_one_record`, `client_final_flight_is_one_buffer`, `input_split_at_every_octet`).
- Audit result for N14: neither `handle_input` dropped data after the Finished record in the same buffer (both loop until
  the buffer holds less than one record); the tests pin it.
- Mutations, each watched failing and reverted: (1) no flight boundary at the end of `handle_input` (all three fail);
  (2) a 1-octet first record in the TLS 1.2 write (`one_write_is_one_record`); (3) an empty write queues an empty record
  (`one_write_is_one_record`); (4) a flight boundary after the TLS 1.3 compatibility ChangeCipherSpec (all three);
  (5) TLS 1.2 `handle_input` discards the rest of the buffer once established (`input_split_at_every_octet`);
  (6) TLS 1.3 `Action::Complete` clears the input buffer (`input_split_at_every_octet`).

## DTLS rows (N15, N16, N17), built 2026-12-04

Sources read through `rfc_read`: RFC 6347 section 4.1.1 (records fit one datagram, several records may share one, the
first octet of a datagram starts a record, records may not span datagrams; `cite: RFC 6347 section 4.1.1`) and section
4.1.2.7 (invalid records SHOULD be silently discarded; `cite: RFC 6347 section 4.1.2.7`), RFC 6347 obsolete by RFC
9147 (DTLS 1.3 only). Not read again: section 4.2.4.1 (see `dtls-timer.md`). The 1132 to 1232 range is from
[MS-RDPEUDP] 3.1.1.3 as recorded above.

- Engine: `dtls::Config::timer` is validated in `Client::new` (new `validate_timer`); `Client::take_datagrams()` added.
  The pmtu setting, packing and handshake fragmentation already existed (`dtls::path_mtu_and_record_size`); the new test
  adds a 6 kB chain, the RDP limits and the lossy simulator.
- Decision: a datagram that holds one cut record yields no error even if earlier records in it were fine; the earlier
  ones are processed, the cut one is discarded (RFC 6347 section 4.1.2.7 "SHOULD"). Merged datagrams are
  indistinguishable from a datagram of several records and are processed record by record.
- Mutations (each applied alone, only the `rdp_needs` binary unless noted, watched failing, reverted):

| Mutation | Failed |
|---|---|
| pmtu not passed to the record layer | fits_1132 |
| packing ignores the pmtu | fits_1132 (at pmtu 150) |
| handshake fragments 200 octets longer than the room | not caught by `rdp_needs` (the client's own messages are small); caught by `dtls::path_mtu_and_record_size` |
| no zero `initial_ms` check; no ceiling-below-initial check; no zero-count check | retransmit_timeouts_are_settings (each) |
| `Config::timer` ignored (defaults used) | retransmit_timeouts_are_settings |
| `take_datagrams` returns one item | output_is_one_datagram_per_item |
| only the first record of a datagram processed | fits_1132, output_is_one_datagram_per_item |
| cut datagram is an error | output_is_one_datagram_per_item |

Unverified: what a Windows peer does with a merged or cut RDP-UDP payload; the DTLS version Windows speaks (O3).
