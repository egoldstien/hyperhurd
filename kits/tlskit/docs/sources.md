# tlskit sources: the specification spine

Started 2026-12-04. Every entry came through the `primarysource` tools. States:

- **Read**: the text was read (`rfc_read`), and the `cite:` line the tool returned is given.
- **Outline**: `rfc_outline` listed the section numbers the matrix uses; the text is not read. The row's implementer
  reads it first.
- **Status**: `rfc_info` confirmed title, status and the obsoletes/updates graph, nothing more.
- **Unverified**: the tool could not answer; the document is named as the intended source only.

Nothing here quotes a specification. Status was confirmed with `rfc_info` before any RFC was cited.

## Protocol

| Document | Used for | State |
|---|---|---|
| RFC 9846, The Transport Layer Security (TLS) Protocol Version 1.3 (2026-07, PROPOSED STANDARD, current) | TLS 1.3; alerts; exporters; the TLS 1.2 renaming and downgrade rules | **Status:** obsoletes RFC 8446, 5246, 5077, 6961, 7627, 8422; updates RFC 5705 and 6066. **Read:** §1 (cite: `RFC 9846 §1 "Introduction"`, span sha256:8fa0e416594d182d), §1.4 (cite: `RFC 9846 §1.4 "Updates Affecting TLS 1.2"`, span sha256:fbb19fb757d4f31f), §6 (cite: `RFC 9846 §6 "Alert Protocol"`, span sha256:5a8c6f1b8ef56819), §6.1 (cite: `RFC 9846 §6.1 "Closure Alerts"`, span sha256:bfc7e2a73e725b33), §6.2 (cite: `RFC 9846 §6.2 "Error Alerts"`, span sha256:5f09ded8b286789e), §7.5 (cite: `RFC 9846 §7.5 "Exporters"`, span sha256:79d9a9cb04fdae56), Appendix D (cite: `RFC 9846 lines 6238-6262`, span sha256:76c5330001970f8e). **Outline (depth 3):** §2.1 to §2.3, §4.1, §4.2.2 to §4.2.4, §4.3.1 to §4.3.11, §4.4 to §4.7.3, §5.1 to §5.5, §7.1 to §7.4.2, §8, §9.1, Appendices A.1, A.2, B.1 to B.4, C.1, E.1, E.4, F.4. The numbering differs from RFC 8446's: key exchange messages are §4.2 here |
| RFC 8446 (2018-08, OBSOLETE) | TLS 1.3 as first published | **Status:** obsoleted by RFC 9846. Not read. Cite RFC 9846; RFC 8446 matters only because RFC 8448 was written against it |
| RFC 5246, TLS Version 1.2 (2008-08, OBSOLETE) | The TLS 1.2 handshake and record layouts | **Status:** obsoleted by RFC 8446 and 9846; updated by RFC 5746, 5878, 6176, 7465, 7507, 7568, 7627, 7685, 7905, 7919, 8447, 9155, 10015. **Outline (depth 3):** §5, §6.2.1, §6.2.3, §6.3, §7.1, §7.2 to §7.2.2, §7.3, §7.4.1 to §7.4.9, §8.1, Appendix D.4, F.4. **Not read.** RFC 9846 states it obsoletes RFC 5246 but its Appendix D only renames terms, so RFC 5246 remains the only text of the TLS 1.2 layouts |
| RFC 10015, Deprecating Obsolete Key Exchange Methods in TLS 1.2 and DTLS 1.2 (2026-07, PROPOSED STANDARD, current) | The refusal of RSA key transport and finite-field DH (ROADMAP D9) | **Status confirmed.** **Read:** the abstract only (through `rfc_read`; no `cite:` line, `rfc_cite` errored on 2026-12-04). **Outline:** §2 (non-ephemeral DH), §3 (ephemeral FFDH), §4 (RSA), §5.1 to §5.5. The section text did not return (`rfc_read` errors); not read |
| RFC 7627, Session Hash and Extended Master Secret (2015-09, OBSOLETE, superseded by RFC 9846) | The extended (main) secret for TLS 1.2 | **Status:** obsolete. **Outline:** §3, §4, §5.1 to §5.4. Not read. RFC 9846 §1.4 and Appendix D (read) say it is renamed `extended_main_secret` |
| RFC 8422 (2018-08, OBSOLETE) | ECDHE wire layouts for TLS 1.2 | **Status:** obsoleted by RFC 9846; updated by RFC 8996 and 10015. **Outline:** §5.1, §5.2, §5.4, §5.7, §5.8, §5.10, §5.11. Not read |
| RFC 6347, DTLS 1.2 (2012-01, OBSOLETE) | DTLS 1.2 record and handshake | **Status:** obsoleted by RFC 9147 in the RFC Editor graph although RFC 9147 specifies DTLS 1.3, so no current document restates DTLS 1.2; updated by RFC 7507, 7905, 8996, 9146, 10015. **Outline:** §3.1 to §3.3, §4.1 to §4.1.2.7 (§4.1.2.6 Anti-Replay, §4.1.2.7 Handling Invalid Records), §4.2 to §4.2.8, §4.3.1, §4.3.2, §8. Not read |
| RFC 4347, DTLS 1.0 (2006-04, HISTORIC, OBSOLETE) | DTLS 1.0, only if a live peer needs it (ROADMAP D4) | **Status:** obsoleted by RFC 6347. Not read |
| RFC 9147, DTLS 1.3 (2022-04, current) | Later decision (D4) | **Status:** obsoletes RFC 6347; updated by RFC 9853. Not read |
| RFC 8448, Example Handshake Traces for TLS 1.3 (2019-01, informational, current) | The byte-for-byte traces | **Status confirmed.** **Outline:** §2 (private keys), §3 (simple 1-RTT), §4 (resumed 0-RTT), §5 (HelloRetryRequest), §6 (client authentication), §7 (compatibility mode). Not read |
| RFC 5705, Keying Material Exporters (2010-03, current) | The TLS 1.2 exporter | **Status:** updated by RFC 8446, 8447, 9846. **Outline:** §3, §4. Not read; RFC 9846 §7.5 (read) is the TLS 1.3 form |
| RFC 5077 (2008-01, OBSOLETE) | TLS 1.2 session tickets | **Status:** obsoleted by RFC 8446 and 9846. Not read |
| RFC 8996, Deprecating TLS 1.0 and 1.1 (2021-03, BCP 195, current) | Scope: nothing before TLS 1.2 | **Status confirmed.** Not read |
| RFC 6066 (2011-01, current) | server_name and other extensions | **Status:** updated by RFC 8446, 8449, 9325, 9846. Not read |
| RFC 5746 (renegotiation indication), RFC 9325 (TLS recommendations) | TLS 1.2 hardening | **Unverified:** `rfc_info` errored for each on 2026-12-04 |

## Suites

| Document | Used for | State |
|---|---|---|
| RFC 5288, AES-GCM suites (2008-08, current) | TLS 1.2 AES-GCM record nonce and suite definitions | **Status:** updated by RFC 9325 and 10015. **Outline:** §3, §4, §6.1. Not read |
| RFC 5289, ECC suites with SHA-256/384 and GCM (2008-08, current) | The ECDHE AES-GCM suites | **Read:** the abstract (through `rfc_read`; no `cite:`). **Outline:** §3, §4. `rfc_info` errored for it. Not read beyond that |
| RFC 7905, ChaCha20-Poly1305 suites (2016-06, current) | The TLS 1.2 ChaCha20 suites | **Status:** updates RFC 5246 and 6347; updated by RFC 10015. **Outline:** §2. Not read |
| RFC 5116, AEAD interface (2008-01, current) | The AEAD interface shape | **Status confirmed.** Not read |

## Primitives

| Document | Used for | State |
|---|---|---|
| RFC 6234, SHA and SHA-based HMAC and HKDF (2011-05, informational, current) | SHA-1, SHA-2, vectors | **Status confirmed.** **Outline:** §4 to §6 (§4.1, §4.2, §5.1, §5.2, §6.1 to §6.4), §7.1, §8.5 (test driver). Not read |
| RFC 4231, HMAC-SHA-2 test vectors (2005-12, current) | HMAC vectors | **Status confirmed.** **Outline:** §4.2 to §4.8 (test cases 1 to 7). Not read |
| RFC 2202, HMAC-MD5 and HMAC-SHA-1 vectors (1997-09) | HMAC-SHA-1 vectors | **Status confirmed.** Section numbers not listed. Not read |
| RFC 5869, HKDF (2010-05, informational) | HKDF | **Status confirmed.** **Outline:** §2.2, §2.3, Appendix A.1 to A.7. Not read |
| RFC 8439, ChaCha20 and Poly1305 (2018-06, informational, current) | The ChaCha20-Poly1305 AEAD and vectors | **Status:** obsoletes RFC 7539. **Outline:** §2.1.1, §2.2.1, §2.3.2, §2.4.2, §2.5.2, §2.6.2, §2.8.2, Appendix A.1 to A.5. Not read |
| RFC 7748, Elliptic Curves for Security (2016-01, informational) | X25519 | **Status confirmed.** **Outline:** §5, §5.1 (side channels), §5.2 (vectors), §6.1. Not read |
| RFC 8017, PKCS #1 v2.2 (2016-11, informational, current) | RSA verification, and the flagged PKCS#1 v1.5 encryption | **Status:** obsoletes RFC 3447. **Outline:** §3.1, §4.1, §4.2, §5.1.1, §5.1.2, §5.2.1, §5.2.2, §7.2.1, §7.2.2, §8.1.1, §8.1.2, §8.2.1, §8.2.2, §9.1, §9.1.2, §9.2, Appendix B.2.1. Read through `rfc_read`; the sections listed in `docs/notes/audit-rsa.md` were compared with the code step by step (2026-12-04), Appendix B.2.1 was read at merge |
| RFC 8032, EdDSA (2017-01, informational) | Only if ROADMAP D7 says yes | **Status confirmed.** Not read |
| FIPS 180-4, FIPS 197, FIPS 186-5, NIST SP 800-38A, SP 800-38D, SP 800-186 | The defining standards and vectors for SHA, AES, ECDSA and curves, CBC, GCM | **Unverified:** `nist_info` and `nist_search` errored on 2026-12-04, and the server describes its nist corpus as the PIV family. When a row needs one, read the pinned PDF under `D:\reference` with `pdftotext` and record it here |
| ITU-T X.690 (DER) | The DER ECDSA signature form | **Unverified:** the `itu_*` tool was not consulted |

## Tool notes (2026-12-04)

`rfc_info`, `rfc_read`, `rfc_cite` and `rfc_outline` answered for the documents above except where an entry says
otherwise. Calls issued in parallel errored where the same call alone worked; `rfc_read` of RFC 10015 sections and
`rfc_read` of RFC 5289 §3 errored even alone. A repeat issued alone is the remedy.

## Status checks made at merge time (2026-12-04, `rfc_info`)

- RFC 9846 (TLS 1.3, 2026-07) is current; it obsoletes RFC 8446, 5246, 7627, 8422, 5077 and 6961. It defines TLS 1.3
  and, in Appendix D, changes to TLS 1.2; the TLS 1.2 handshake and PRF text is still only in RFC 5246 (OBSOLETE).
- RFC 8448 (example traces) is INFORMATIONAL and current; 0 verified errata, 2 on file and unread.
- RFC 10015 (2026-07) is current: it deprecates RSA and finite-field DH key exchange in (D)TLS 1.2 and discourages
  static ECDH. RSA key exchange stays refused unless the caller sets an explicit flag.
- RFC 6347 (DTLS 1.2) is OBSOLETE, obsoleted by RFC 9147, which specifies DTLS 1.3 only. No current document
  defines DTLS 1.2; the crate reads RFC 6347 for it and says so. Owner-visible, because RDP uses DTLS 1.2.
- RFC 5746 (renegotiation_info) is current.

## Symmetric-cipher sources (merge of `aead`, 2026-12-04)

- The `nist_*` tools errored in the agent's session, so FIPS 197, SP 800-38A and SP 800-38D were read as text files
  under `D:/reference/nist/corpus` (paths in `docs/notes/aead.md`). There is **no `cite:` line** for them.
- RFC 8439 vectors (§2.1.1 to §2.8.2, Appendix A.1, A.3 to A.5) were read through `rfc_read` with cite lines in
  `docs/notes/aead.md`. Appendix A.2 was not read.
- **Unverified source:** the FIPS 197 Appendix C vectors (2001 edition) and the AES-GCM test cases (McGrew-Viega
  cases 1 to 4, 13 to 16) were typed from memory; their expected outputs were produced once with OpenSSL (Python
  `cryptography`) as an oracle, outside the repository. No test depends on Python or OpenSSL at run time and the
  crate has no such dependency. The ROADMAP row for `gcm::gcm_published_vectors` replaces them with a citable source.

## RSA and bignum (merge of `rsa`, 2026-12-04)

- Read through `rfc_read` at merge: RFC 8017 §7.2.1, §8.1.2, §9.1.2 and Appendix B.2.1; the PSS and MGF1 code was
  compared with them step by step. Read in the RSA audit (`docs/notes/audit-rsa.md`): §3.1, §4.1, §4.2, §5.1.1, §5.1.2, §5.2.1, §5.2.2, §7.2.2, §8.1.1, §8.2.1, §8.2.2, §9.2 and `rfc_errata ref=RFC8017 status=all`.
- RFC 10015 §4¶1 (L223): "Clients MUST NOT offer and servers MUST NOT select RSA cipher suites"; read by `rfc_grep`
  (paragraph located, not the whole section).
- No NIST SigVer vectors were available (the nist corpus did not answer): RSA verification is checked against the
  RFC 8448 §3, §6 and §7 signatures and self-signed round trips. Bignum known answers were generated with Python
  integers once, outside the repository; they are not published vectors.
- Constant-time behaviour of the secret ladder is by construction, not measured; there is no blinding and no CRT.

## Elliptic curves (merge of `ec`, 2026-12-04)

- Read through `primarysource`: RFC 7748 §5.2, §6.1; RFC 6979 A.2.5, A.2.6; RFC 5903 §8; RFC 8448 §3, §5 key shares.
  SP 800-186 §3.2.1.3 and §3.2.1.4 and FIPS 186-5 were read as text files under `D:/reference/nist/corpus` because
  the `nist_*` tools errored: no `cite:` line; re-run `nist_cite` later and paste it.
- Unread: X.690 §8.3 and §10.1 (the `itu` index is at schema version 1 and the tool wants 2: a human must run
  `primarysource itu index X.690#2021-02`), RFC 3279 and RFC 5480 ECDSA sections, SEC 1. The strict-DER row says so.
- From memory, validated only by tests: Renes-Costello-Batina formulas, X25519 low-order points. See `docs/notes/oracles.md`.
- Not built: compressed points, X448, SPKI parsing, blinding, A.2.1 key generation with extra bits.

## TLS 1.2 client engine (branch `tls12`, 2026-12-04)

Details and `cite:` lines are in `docs/notes/tls12.md`. Summary:

- Read through `rfc_read` (status by `rfc_info`): RFC 5246 §4.7, §6.3, §7.1 to §7.4.4, §7.4.7, §7.4.9, §8.1 (OBSOLETE,
  obsoleted by RFC 9846; its errata 2865 and 4507 were read); RFC 7627 §3, §4, §5.1, §5.2 (OBSOLETE, obsoleted by RFC
  9846); RFC 5746 §3.2 to §3.4 (current); RFC 8422 §5.1, §5.2, §5.4, §5.7, §5.10, §5.11 (OBSOLETE, obsoleted by RFC
  9846; errata 5703 and 6002 read); RFC 5288 §3, RFC 5289 §3.1, §3.2, RFC 7905 §2, RFC 6066 §3 (all current); RFC 9846
  §1.4, §4.2.3 (the downgrade sentinel), §4.3.1, Appendix D, Appendix E and E.1; RFC 10015 §1.1 to §4 and the §5.2 table.
- TLS 1.2 wire text exists only in RFC 5246 (obsolete by status) with the deltas in RFC 9846 Appendix D; RFC 8422 and RFC
  7627 are likewise obsolete by RFC 9846, whose renamed terms (main secret, extended main secret) the crate uses in
  ROADMAP and keeps the old PRF labels for ("extended master secret", "master secret").
- Not read: RFC 5246 §5, §6.2.3, §7.4.5, §7.4.6, §7.4.8, Appendix A.5; RFC 5077; RFC 9846 §4.2.2, §4.3.3, §9.3. The
  ServerHelloDone empty body is from the message structure in §7.3 and §7.4 (unverified as a text). A NewSessionTicket is
  refused (the engine never offers `session_ticket`), unverified against RFC 5077.
- RFC 10015 §4 says clients MUST NOT offer RSA cipher suites in (D)TLS 1.2; the engine offers them only behind
  `Config::allow_rsa_key_transport` (decision D9), a deliberate opt-in deviation. Finite-field DH is never offered.

## NIST FIPS 180-4 and FIPS 197 (read as corpus text, 2026-12-04)

- The `nist_*` tools fail (`sections.sqlite` is index schema 1, the tool reads 2: a human must run `primarysource nist index`),
  so there is no `cite:` line. The pinned text files under `D:\reference\nist\corpus` were read directly; file hashes and
  the sections read are in `docs/notes/nist-a.md`. FIPS 180-4 is the August 2015 edition; FIPS 197 is the 2001 standard as
  updated 2023-05-09 (FIPS 197-upd1). Re-run `nist_cite` for these sections when the index is rebuilt.
## Published AES-GCM vectors (vector-hunt, 2026-12-04)

- Searched: `D:/reference` (nist/corpus holds the FIPS 197 2023 update and SP 800-38A to G; no CAVP or SHAVS response files, no `.rsp`; 
c2sp holds only XAES-256-GCM.md), `rfc_search`, RFC 4106 §9, RFC 4543 §6 and RFC 5116 (all defer to the GCM specification's Appendix B, which is in no corpus). 
FIPS 197 (sha256 `2e94fd7b8805c45b353ff45841c6f9cd931e6cf7a76be20e787e6463ba999b75`) has Appendix A key expansion and Appendix B; its Appendix C is only a pointer; SP 800-38D has no vectors.
- Used: RFC 7714 (PROPOSED STANDARD, current), §16 and §17, from `rfc7714.txt`; see `docs/notes/oracles.md`.
- Owner: to replace the McGrew-Viega and FIPS 197 (2001) Appendix C unverified tests, place the GCM specification (Appendix B) or NIST CAVP `gcmEncryptExtIV128.rsp`, `gcmEncryptExtIV256.rsp` and the AES KAT files (`ECBVarKey192.rsp` etc.) under `D:/reference/nist/cavp/`.

## ECDSA-Sig-Value DER audit (branch `der-verify`, 2026-12-04)

- Read from files (the `itu` tools were not used): X.690 (02/2021) clauses 8.1.2.4 to 8.1.5, 8.3, 8.9, 9.1, 10.1 and 11, and X.680 (02/2021) Table 1, from `D:\reference\itu\corpus\X.690-2021-02.pdf` and `X.680-2021-02.pdf` (PDF pages in `docs/notes/ec.md`). No cite lines: the tools were bypassed.
- Read through `rfc_grep`/`rfc_read`: RFC 3279 §2.2.2¶15-16 (the ECDSA signature section is 2.2.2, not 2.2.3), RFC 5480 Appendix A¶75, RFC 9846 §4.3.3¶7 and ¶10.
- Not read: RFC 4492 (named by RFC 9846 for the structure, obsolete), X9.62, any published malformed-ECDSA vector set. Whether deployed TLS peers send non-DER signatures is unverified.

## NIST re-read (merge of `nist-b`, 2026-12-04)

- `nist_read`, `nist_cite` and `nist_info` answered for SP 800-38A, SP 800-38D and FIPS 186-5 (`nist_search` still fails on
  the index schema). SP 800-186 §3.2.1.3 and §3.2.1.4 and FIPS 197 §3.4, §4.2, §5.1.1, §5.2 were read with the file reader at the
  pinned paths. File sizes, SHA-256, line ranges, cite lines and the digit-by-digit P-256/P-384 table are in
  `docs/notes/nist-b.md`.
- Corrected: SP 800-38D decryption steps are §7.2 (not §5.2.2); FIPS 197 §4.2 has no {57}.{83} example in the 2023 text;
  the A.2.2 key generation maps differently from FIPS (d = x + 1); the rejection probability for P-384 is about 2^-194.
- SP 800-38A F.1/F.2 vectors in `tests/aes.rs` are confirmed against the text. Still unread: McGrew-Viega GCM cases,
  FIPS 197 Appendix C (2001), SP 800-186 D.1, FIPS 186-5 A.3.3.
## DTLS handshake framing (`dtls_frag`, 2026-12-04)

- Read through `rfc_read`: RFC 6347 §4.2.2, §4.2.3, §4.2.6 (details in `docs/notes/dtls-frag.md`). RFC 6347 is OBSOLETE by
  status, obsoleted by RFC 9147, which is DTLS 1.3 only; no current document restates DTLS 1.2, so RFC 6347 is the
  source for this module. `rfc_errata` was read for RFC 6347: nine reported, none verified; eid 8089 (case order in the
  §4.2.2 struct) changes no wire layout. Unread: §4.1.1 (datagram size), §4.2.4 retransmission, RFC 9147.
## Exporters and channel bindings (branch `exporter`, 2026-12-04)

- Read through `rfc_read`: RFC 5705 §4, §5, §6 (and erratum 4395); RFC 9846 §7.5; RFC 7627 §5.4 (obsolete, superseded by
  RFC 9846); RFC 5929 §3, §4 (updated by RFC 9266; erratum 9041 reported, not adopted); RFC 9266 §2; RFC 8448 §3 (the
  `exporter_secret` only: RFC 8448 has no exporter output).
- Not read: RFC 9846 Appendix D and §F.1.4, RFC 5929 §1, §2, §5. Details in `docs/notes/exporter.md`.
## RDP consumer needs (`rdp-needs`, 2026-12-04)

- Microsoft Open Specifications read through `openspecs_read` (the search tool's index was at the wrong schema
  version): [MS-RDPBCGR], [MS-CSSP], [MS-RDPEMT], [MS-RDPEUDP], [MS-TLSP]; sections and `cite:` lines are in
  `docs/notes/rdp-needs.md`. No RFC section is stated there from memory.
- Unread: the MSDOCS Windows suite tables, [MS-RDPEUDP2], [MS-NLMP]. [MS-RDPEMT] names only RFC 4347 for DTLS.
## DTLS retransmission timer (`dtls_timer`, 2026-12-04)

- RFC 6347 §4.2.4 and §4.2.4.1 read through `rfc_read`; cite lines in `docs/notes/dtls-timer.md`. RFC 6347 is
  OBSOLETE by RFC 9147, which specifies DTLS 1.3 only, so no current document restates DTLS 1.2: this section stays
  the authority for the machine and the obsolescence is a known, accepted state.
- RFC 9293 §3.4.2¶2 (MSL of 2 minutes) located by `rfc_grep`, not read in full. The retransmission budget and the
  duplicate rate limit are this crate's policy and cite nothing.
## Signature helper (`sigverify`, 2026-12-04)

- Read through `rfc_read`: RFC 9846 §4.3.3 (Signature Algorithms) and §4.5.2 (Certificate Verify); RFC 5246 §7.4.1.4.1
  and §7.2.2¶21. The briefing's "section 4.2.3 and 4.4.3" are RFC 8446 numbers; RFC 9846 numbers them 4.3.3 and 4.5.2.
  RFC 5246 is obsolete by status; it gives no curve/hash pair table in §7.4.1.4.1, so the TLS 1.2 ECDSA rule comes from
  RFC 9846 §4.3.3 (any advertised curve). See `docs/notes/sigverify.md`.
## DTLS cookie exchange (`dtls-cookie`, 2026-12-04)

- RFC 6347 §4.2.1 and §4.2.6 read through `rfc_read` (cites in `docs/notes/dtls-cookie.md`). RFC 6347 is obsolete by
  status (RFC 9147); RFC 9147 is DTLS 1.3 only, so no current text restates DTLS 1.2 and this module follows the
  obsolete RFC 6347 text. RFC 5246 §7.4.1.2 (obsolete by RFC 9846) for the ClientHello extensions tail.
- RFC 6347 has 9 reported errata and none verified; the ClientHello grammar omits extensions (eid 3917) and the
  HelloVerifyRequest version rule contradicts itself (eid 4103). Not read: §4.2.2, §4.2.4, §4.1.
## Resumption (`resume`, 2026-12-04)

- Read through `rfc_read` and cited with `rfc_cite`: RFC 9846 §4.3.9, §4.3.11 (with §4.3.11.1 and §4.3.11.2), §4.5.3,
  §4.7.1, §7.1, §8 (to 8.2¶3), §1.4 and Appendix D; RFC 8448 §3 (the NewSessionTicket and the resumption secret) and
  §4 (the resumed trace); RFC 7627 §5.3; RFC 5077 §3 to §3.4; RFC 5246 §7 (items), §7.3¶19 to ¶20 and §7.4.1.3.
- Status: RFC 9846 current; RFC 7627, RFC 5077 and RFC 5246 are obsolete by status and RFC 9846 restates no
  abbreviated-handshake or ticket text for TLS 1.2 (it only renames the extension to `extended_main_secret`,
  Appendix D), so the older RFCs remain the only text for the TLS 1.2 rules.
- Not read: RFC 5077 §4 to §5 (ticket construction and security), RFC 5246 §7.2.2 beyond the one-line search hit
  ("MUST NOT be resumed"), RFC 7627 §5.4, RFC 9846 §8.2¶4 onward and §8.3 (server-side anti-replay).
- The `Anchor` cells use the numbering of RFC 9846 as read (§4.3.9, §4.3.11, §4.7.1), which differs from the
  numbering of the older outline the matrix rows were first written against for some sections.

## TLS 1.3 client engine (merge of `tls13`, 2026-12-04)

- Read through `primarysource` (`rfc_read`), details and `cite:` lines in `docs/notes/tls13.md`: RFC 9846 §4 to §4.5.3
  (extensions §4.3.4 to §4.3.6, §4.3.10 and §4.3.11 not read), §4.7 to §4.7.3, §5 and §5.1 (as an interface only), §6 to §6.2,
  §7.1 to §7.5, §9.1, §9.2, Appendix A.1, B.4, E.4; RFC 6066 §3; RFC 8448 §3, §5, §7 (by script, see below) and its two errata
  (`rfc_errata RFC8448 status=all`: eid 5645 on private-key trimming, eid 5720 on the DSA signature schemes the traces offer).
- RFC 8448 octets were extracted by a Python script run once outside the repository from the RFC text, every
  `(N octets)` length asserted: `tests/common/rfc8448_trace.rs`. See `docs/notes/oracles.md`.
- Not read: RFC 9846 §5.2 to §5.5 (the record layer's), §8, Appendix B.3, C, D, E.1 to E.3 and E.5; RFC 7685 (padding extension: its
  wire form is the extension_data of zero octets, as seen in the RFC 8448 trace; the RFC itself was not read), RFC 8448 §4 and §6.
## Record layer (`record`, branch `record`; reading record in `docs/notes/record.md`)

DTLS 1.2 is RFC 6347, obsolete by RFC 9147, which specifies **DTLS 1.3 only**: no current document restates DTLS 1.2, so the
DTLS 1.2 record layer is built from the obsolete text (read: §3.3, §4.1 with §4.1.1 to §4.1.2.7, §4.3.1). TLS 1.2 records are
likewise only in RFC 5246 (obsolete by RFC 9846; read: §6.2.1, §6.2.3 with §6.2.3.1 to §6.2.3.3, §6.3). Read for TLS 1.3:
RFC 9846 §5, §5.1 to §5.5, §7.2, §7.3, §4.7.3, appendix B.4, appendix E.4, and §4.3.10 paragraphs 15 to 17. Cipher suite and
nonce rules: RFC 5288 §3, RFC 7905 §2, RFC 5289 §3 (read), RFC 8422 §6 (the table lines only, through `rfc_grep`). Vectors: RFC 8448
§3 (lines 154 to 871, read; both errata on file read and irrelevant to records). Not read: RFC 5246 appendices A.6 and E and
§7.2.2, RFC 9147, RFC 8449. `cite:` lines are in `docs/notes/record.md`.

## TLS 1.2 resumption and exporter in the client engine (branch `resume12`, 2026-12-04)

- Read through `primarysource` (`rfc_read`), `cite:` lines in `docs/notes/tls12_resume.md`: RFC 5246 §7.3 (whole; the abbreviated
  flow is figure 2 and ¶19 to ¶22), RFC 5077 §3 to §3.4 (whole), RFC 7627 §5.3 (whole). Status through `rfc_info`: RFC 5077 and
  RFC 5246 and RFC 7627 are obsolete, RFC 9846 (current) lists all three as obsoleted and "specifies new requirements for TLS 1.2
  implementations" in its abstract; RFC 9846 Appendix D was **not** read in this branch, so whether it adds a TLS 1.2 resumption or
  ticket rule is unverified here (the `resume` branch read it and found renames only).
- Not read: RFC 5077 §4 and §5, RFC 5246 §7.2.2 beyond the one-line hit, §7.4.1.3 beyond what `resume` read, RFC 7627 §5.4
  (taken from the `exporter` notes), RFC 9846 Appendix D.

## Project Wycheproof (branch `wycheproof`)

Not an RFC: third-party test vectors, Apache-2.0, <https://github.com/C2SP/wycheproof>, commit
`c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29), fetched 2026-12-04. Read: the `testvectors_v1/*.json` files listed in
`tests/data/wycheproof/MANIFEST.tsv` (cases, flags, comments). Not read: the repository's `doc/`, `schemas/` and README, and the
RFC text behind each decision (see `docs/notes/wycheproof.md`, which states what is unverified). No `rfc_*` tool was needed.
## TLS 1.3 server role (branch `server13`, `docs/notes/tls13-server.md`)

- Read through `rfc_read` (RFC 9846 is current, PROPOSED STANDARD): §4.2.1 to §4.2.4, §4.3 (the extension table), §4.3.1, §4.3.2, §4.3.3, §4.3.7, §4.3.8, §4.3.9, §4.3.10, §4.4.1, §4.5.1, §4.5.2, §4.5.3, §4.7.3, §9.2, Appendix A.2 and E.4; RFC 7301 §3; RFC 6066 §3; RFC 8448 §2 (the RSA private key).
- Not read: RFC 9846 §4.3.11 (so a `pre_shared_key` offer is ignored without parsing it and its position is not enforced), §4.3.4 to §4.3.6, §4.4.2 (no CertificateRequest is sent), §4.6, §8.
- Sections read and not read are in `docs/notes/tls13-server.md`.

## TLS 1.2 CBC-HMAC suites (`tls12_cbc`, branch `cbc12`; reading in `docs/notes/cbc12.md`)

Read: RFC 5289 §3.1 (code points and PRF/MAC of the `_SHA256`/`_SHA384` suites; RFC 5289 is updated by RFC 10015), RFC 8422 §6 (the
`_SHA` code points; RFC 4492 is obsolete by RFC 8422, itself obsolete by RFC 9846, with no later text restating the table), RFC 5246 §5
paragraph 3 (SHA-256 PRF default) and §6.3 (key block, no IV for CBC), RFC 7366 §3 (encrypt-then-MAC, read only to record that it is not
implemented). Not read: RFC 10015 beyond its status line, RFC 7366 §4 onward, the erratum on RFC 7366 §3.

## TLS 1.2 server (`tls12_server`, branch `server12`; details and `cite:` lines in `docs/notes/tls12-server.md`)

- Read through `primarysource` (`rfc_read`): RFC 5246 §7.4.1.2, §7.4.1.3, §7.4.1.4 (with §7.4.1.4.1), §7.4.2, §7.4.3, §7.4.5, §7.4.7.1;
  RFC 7627 §5.2; RFC 5746 §3.6; RFC 8422 §5.1, §5.2, §5.4, §5.11; RFC 6066 §3; RFC 9846 §4.2.3 (the sentinel, lines 1395-1430) and
  Appendix E.2.
- Status: RFC 5246, RFC 7627 and RFC 8422 are obsolete by RFC 9846 by status and RFC 9846 restates no TLS 1.2 server rule apart
  from the downgrade sentinel and the version negotiation of Appendix E.2; RFC 5746 and RFC 6066 are current.
- Not read: RFC 5246 §7.4.4, §7.4.6, §7.4.8, RFC 8422 §5.3, §5.5, §5.6, RFC 5077, RFC 9846 §4.3.1 for the server side.
## Robustness sweeps (`robustness`, branch `robustness`; `docs/notes/robustness.md`)

Protocol text used only for two statements, from search hits (sections not read in full): RFC 9846 §5.1 paragraph 3 (key change
alignment), RFC 9846 Appendix E paragraph 3 (`legacy_record_version` ignored), RFC 5246 §E.1 paragraph 9 (obsolete; ClientHello
record version). The sweeps otherwise assert the crate's own documented bounds. Not read: everything else.

## `tls` (combined client front end)

RFC 6066 section 3 (server_name; no literal addresses), RFC 7301 section 3.1 (ALPN ProtocolNameList), RFC 9846 section
4.2.3, Appendix D and Appendix E.1 (downgrade sentinel, renamed extended main secret, negotiating with an older server),
all read through `rfc_read` on 2026-12-04; cite lines in `docs/notes/tls-facade.md`.

## Server-side resumption and the loopback rows (branch `loopback`, `docs/notes/loopback.md`)

Read through `rfc_read` on 2026-12-04: RFC 9846 §4.3.11 (with §4.3.11.1 to §4.3.11.3), §4.3.9, §4.7.1, §7.1 and §2.2 (current, PROPOSED
STANDARD); RFC 5077 §3 (§3.1 to §3.4) and §4 (obsolete by RFC 8446 and RFC 9846, which restate no TLS 1.2 ticket text: the
extension, the `NewSessionTicket` message and the session id interaction are read from RFC 5077 itself; its §4 ticket format is a
recommendation the server does not follow, it seals with the crate's ChaCha20-Poly1305 instead); RFC 7627 §5.3 (obsolete by RFC 9846;
the abbreviated handshake rules for a server); RFC 5246 §7.3 (obsolete; the abbreviated handshake flow, figure 2). Not read: RFC 9846 §8
(0-RTT anti-replay; 0-RTT is never accepted, decision D5), §4.3.10, Appendix C.4 (when to send tickets), RFC 5077 §5 and the appendices,
RFC 7627 §5.2 and §5.4 beyond what `docs/notes/tls12-server.md` records, RFC 5246 §7.2.2 beyond one search hit.

## Record header version policy (`record`, branch `recver`; `docs/notes/record-version.md`)

Read through `rfc_read` and `rfc_grep` on 2026-12-04: RFC 5246 section 6.2.1, appendix E.1, section 7.2.2 (the
`record_overflow`, `illegal_parameter`, `decode_error` and `protocol_version` entries); RFC 9846 sections 5, 5.1, 5.2, 6,
6.2 (the entries named in the note) and appendix E, E.2, E.4, E.5 (status: current; RFC 5246 and RFC 6347 are obsolete,
RFC 6347 by RFC 9147 which is DTLS 1.3 only); RFC 6347 sections 1, 4.1 (to 4.1.2.1) and 4.2.1 paragraphs 14 to 19. Not read:
RFC 9846 appendix D beyond a grep hit list, RFC 9147, RFC 6347 section 4.1.2.7 and the rest of section 4.2.1. The web
material on other libraries' behaviour was gathered by the coordinator and is unverified here.

## Independent review of DTLS 1.2 and the record layers (branch `reviewdtls`; `docs/notes/review-dtls.md`)

Read through `rfc_read`, `rfc_grep`, `rfc_info` and `rfc_errata` on 2026-12-04: RFC 6347 sections 3 to 3.3, 4.1 to 4.1.2.7, 4.2 to
4.2.8 (Figures 1 to 3 included) and 4.3, and all nine errata on file (none verified); RFC 5246 sections 6.2.3 to 6.2.3.3; RFC 5288
section 3; RFC 7905 section 2 and its erratum 5251; RFC 9846 sections 4.7.3, 5.1 to 5.5, 7.1 to 7.3 and appendix F.2, F.3, F.4 (first
two items). Status lines only: RFC 9147 (DTLS 1.3 only; obsoletes RFC 6347, so no current text restates DTLS 1.2), RFC 7507
(obsolete by RFC 8996), RFC 8996, RFC 9146 and RFC 10015. Not read: RFC 6347 sections 1, 2, 5 to 8, RFC 9846 appendix D, F.1, the
rest of F.4 and F.5, section 8, the text of RFC 9147, RFC 9146 and RFC 10015.

## `dtls_server` (DTLS 1.2 server test peer; `docs/notes/dtls-server.md`)

RFC 6347 §4.2.1 read in full through `rfc_read` on 2026-12-04 (RFC 6347 is obsolete by RFC 9147, which is DTLS 1.3 only, so no
current text restates DTLS 1.2); `rfc_errata` for RFC 6347 read: nine reported, none verified (5186 and 4103 bear on this
module and are described in the notes). Other facts come from the notes of `dtls`, `dtls_cookie`, `dtls_timer`. Not read:
RFC 6347 §3.2.1, §3.2.2 and §4.2.2 here.

## API gaps from the first consumer (branch `apigaps`; `docs/notes/apigaps.md`)

Read through `rfc_read` on 2026-12-04: RFC 8996 section 4 and 5 (BCP, current; TLS 1.0 and 1.1 MUST NOT be used or negotiated); RFC 9846
appendix E, E.1, E.2 (negotiation with older peers; it does not itself forbid TLS 1.0 and 1.1). Not read: RFC 8017, RFC 5246
section 7.2, RFC 9846 section 6 (the alert behaviour recorded is the engines' existing one), [MS-RDPBCGR] 2.2.1.1.1.

## `tlskit-pki` (branches `der`, then `derslim`; `docs/notes/tlskit-pki.md`)

First build (`der`, 2026-12-04), through `rfc_read`, `rfc_grep`, `rfc_info`, `rfc_errata` and `rfc_cite`: RFC 7468 (PROPOSED STANDARD, current) §2 to §4, §10, §11, §13,
§14, Appendix A and B and erratum 4508; RFC 4648 §10 (and §3.5 as a search hit); RFC 5280 §4.1 to §4.1.2.9, §4.2.1.6, §4.2.1.9, A.1; RFC 5958 §2
(obsoletes RFC 5208, whose text was therefore not read) and errata; RFC 8017 A.1, A.1.1, A.1.2 and Appendix C; RFC 5480 §2.1 to §2.2; RFC 5915 §3,
§4 and errata; RFC 4514 §2 to §2.4 and the §3 short names. X.690 and X.680 (02/2021) clauses from `D:\reference\itu\corpus` with `pdftotext`
(the `itu` index was not used). Not read: RFC 4519, RFC 5208, the RFC 5280 extension sections other than 4.2.1.6 and 4.2.1.9; the
`RSA PRIVATE KEY` label has no RFC source here (OpenSSL convention).

Rewrite as an adapter (`derslim`, 2026-12-04): the PEM, base64, key-structure, certificate, name and time rules moved to the sibling repositories
`pemkit` and `x509kit`, which record their own sources (`pemkit/docs/sources.md`, `x509kit/docs/sources.md`); they were not re-read here. Re-read
for the adapter's own checks: RFC 5915 §3 (scalar length, `publicKey` a convenience) and its verified erratum 3962 (no effect), RFC 5480 §2.2
(compressed form optional, hybrid forbidden, any other first octet rejected), RFC 8017 A.1.1 (`RSAPublicKey`).

## DTLS conformance matrices (branch `comp6347`, 2026-12-05)

- Read through `rfc_read view=normative`: all of RFC 6347 and RFC 9147, RFC 9146, RFC 9853, RFC 8996 and RFC 10015; RFC 9147
  section 4 and 4.2.3 in plain text; `rfc_errata` for RFC 6347 (9 reported, none verified) and RFC 9147 (1 verified,
  editorial; 8 reported). Status checks with `rfc_info`: RFC 6347 OBSOLETE (obsoleted by RFC 9147, DTLS 1.3 only, so the
  DTLS 1.2 text is still only in RFC 6347 and its updates RFC 7507, 7905, 8996, 9146, 10015); RFC 7507 OBSOLETE (RFC 8996);
  RFC 9147 current, updated by RFC 9853; RFC 9146 current; RFC 8996 current. Rows and the reading record: `docs/compliance/`,
  `docs/notes/compliance-dtls.md`. Not read: the RFC 9147 text outside sections 4 and 4.2.3 (rows carry paraphrases of the
  normative paragraphs only), RFC 9853 and RFC 9146 outside their normative paragraphs.
RFC 9846 conformance matrix (`compliance`, 2026-12-05), through `rfc_info`, `rfc_errata` and `rfc_read`: RFC 9846 (PROPOSED STANDARD, 2026-07, current) sections 1 to 9 and 11 and Appendix B to F with 
`view=normative` (every paragraph that has a BCP 14 keyword), the plain text of §9.2, Appendix B.3.1.3, B.3.1.4, D and E.1, and the errata list (one verified, eid 9040 on 
Appendix E.2, applied). Not read: the plain text of §4.1 to §8 outside the paragraphs above (the earlier `review13` pass read §4.3, §4.5.2 and §7), RFC 7250, RFC 6066, 
RFC 6960, RFC 7919, RFC 9963. The matrix is `docs/compliance/rfc9846.tsv`; `docs/notes/compliance-rfc9846.md` has the details.
RFC 5246 conformance matrix (`comp5246`, 2026-12-05), through `rfc_read` (`view=normative` over the whole text of each document),
`rfc_info`, `rfc_errata` and `rfc_grep`: RFC 5246 (PROPOSED STANDARD, state OBSOLETE, obsoleted by RFC 8446 and RFC 9846, still the only
text of the TLS 1.2 handshake and record layer; all 10 verified errata read) with appendix A.5 in plain text; the updates RFC 5746, RFC 7627
(OBSOLETE, RFC 9846), RFC 7507 (OBSOLETE, RFC 8996; §2, §3 in plain text), RFC 7905 (no BCP 14 keyword), RFC 5288, RFC 5289, RFC 8422 (OBSOLETE,
RFC 9846; §6 in plain text), RFC 7919, RFC 8996, RFC 10015, RFC 7465, RFC 7685, RFC 6066; and from RFC 9846 §1.4, §4.2.3 and §9.3. Suite code points from
RFC 5246 A.5, RFC 4492 §6 (OBSOLETE, RFC 8422), RFC 5288 §3 and RFC 5289 §3 by `rfc_grep`; extension types from RFC 6066 §1.1. The rows, their
statuses and the tests are in `docs/compliance/`; what was and was not read is in `docs/notes/compliance-rfc5246.md`. Not read in plain text: the
explanatory text around most rows, RFC 7905 §2, RFC 5077, RFC 8446.
## Legacy TLS 1.0 and 1.1 (`md5`, `tls10`, `tls10_msg`, `record_tls10`, `tls10_server`; branch `legacytls`; `docs/notes/legacy-tls.md`)

Status first (`rfc_info`, 2026-12-05): RFC 2246 (TLS 1.0) HISTORIC and OBSOLETE (obsoleted by RFC 4346; updated by 3546, 5746, 6176, 7465, 7507, 7919); RFC 4346 (TLS 1.1)
HISTORIC and OBSOLETE (obsoleted by RFC 5246, the chain ends at RFC 9846; two verified errata); RFC 8996 (BCP 195, current; obsoletes RFC 5469 and RFC 7507);
RFC 4492 INFORMATIONAL and obsolete by RFC 8422; RFC 3268 obsolete by RFC 5246; RFC 5746 current; RFC 7507 obsolete by RFC 8996; RFC 7457 INFORMATIONAL current;
RFC 7627 obsolete by RFC 9846; RFC 1321 INFORMATIONAL current (updated by RFC 6151). The two protocol RFCs are obsolete by status and **still the only text** of TLS 1.0 and 1.1.

Read through `rfc_read` (ranges are the tool's line ranges): RFC 2246 sections 4.7 (525-595), 5, 6.2.3 to 6.3 (1002-1234), 7.4.1 to 7.4.1.3 (1841-2093), 7.4.3 (2193-2326), 7.4.4 to 7.4.6
(2327-2419), 7.4.7 and 7.4.7.1 (2420-2549), 7.4.8 to 8.1.2 (2550-2710), appendix E.2 (3856-3882); RFC 4346 sections 1.1 (241-263), 6.2.3.2 (1150-1322), 6.3 (1323-1358), F.2 and F.3
(4424-4470); RFC 8996 sections 4 and 5; RFC 3268 and RFC 4492 code points by `rfc_grep`; RFC 4492 sections 5.4 (1060-1140) and 5.10 (1455-1490); RFC 5746 sections 3.2 to 3.4 (246-361) and 4.1
(482-519); RFC 7627 sections 3, 4 and 6.2 (260-312, 595-608); RFC 7457 section 2.3; RFC 5246 section 9; RFC 1321 sections 3.1 to 3.5 (134-300), the reference constants (726-800 and the
`rfc_grep` list for 710-725) and A.5 (1150-1170). Errata read through `rfc_errata`: RFC 4346 (116, 117 held; 1075, 1896 verified), RFC 2246 (3481 rejected, 3482 held), RFC 1321 (550 to
553 and 585 verified, editorial or about the reference driver). Not read: RFC 2246 sections 6.1, 7.2 beyond 7.2.1, 7.4.2, appendix E.1 and F; RFC 4346 section 7.4
beyond the parts named below; RFC 4492 sections 5.1 to 5.3 and 5.7; RFC 5746 sections 3.5 on; RFC 7465; FIPS 46-3 and SP 800-67; [MS-RDPBCGR].

Added for resumption, client certificates and exporters (2026-12-13): RFC 2246 sections 7.2.1, 7.3, 7.4.4, 7.4.6, 7.4.8; RFC 4346 sections
7.2 (with 7.2.1 and 7.2.2), 7.4.1.2, 7.4.1.3, 7.4.6, 7.4.8, and appendix D.3 by `rfc_grep`; RFC 7627 sections 5.3 and 5.4; RFC 4492 sections 3.1,
5.5 and 5.8; RFC 5705 sections 1, 4 and 5; RFC 9266 section 2. Errata through `rfc_errata`: RFC 4492 (2389, 3652, 4783 verified, none touches
the client signature), RFC 5705 (4395, notation), RFC 7627 (none).

## secp521r1 and the RFC 7919 groups (branch `groups`, 2026-12-05; reading record `docs/notes/groups.md`)

- Read through `primarysource`: RFC 9846 §4.3.8.1, §4.3.8.2, §7.4.1 (`cite:` RFC 9846 §4.3.8.1 "Diffie-Hellman Parameters"; status
  PROPOSED STANDARD, current); RFC 7919 §2, §5.2 and Appendix A (`cite:` RFC 7919 §A.1 "ffdhe2048"; PROPOSED STANDARD, current;
  `rfc_errata` read: eid 4908 held, eid 7579 verified, neither changes a constant); RFC 6979 §A.2.7 (`cite:` RFC 6979 §A.2.7 "ECDSA,
  521 Bits (Prime Field)"). The P-521 domain parameters are SP 800-186 §3.2.1.5, read as text from
  `D:/reference/nist/corpus/sp800-186.txt` lines 879-955 because `nist_search` indexes only the appendix mention (`cite:` NIST SP
  800-186 §G.1.4 "Curve P-521" is the nearest section it knows).
- The five RFC 7919 primes were extracted by a script from the primarysource mirror text of Appendix A (lines 1033-1610 of
  `rfc7919.txt`), not typed; `q` of each group is test data (`tests/data/rfc7919_q.txt`), and the structure, `q = (p-1)/2` and
  primality are tests (`tests/ffdhe.rs`).
- Wycheproof, same pinned commit as the rest (`c0cfeee0654850a5f407628a00381e6e685227cd`): `ecdh_secp521r1_ecpoint_test`,
  `ecdsa_secp521r1_sha512_test`, `ecdsa_secp521r1_sha512_p1363_test` (`tests/data/wycheproof/README.md`). Untrusted data.
- Not read: RFC 7919 §3, §4, §5.1, §5.3 (TLS 1.2 behaviour, never negotiated here; RFC 10015 and D9), RFC 8422 §5.4 (obsoleted by RFC
  9846 per `rfc_info`; the P-521 point rules are those of RFC 9846 §4.3.8.2, read), SEC 1.

## Client certificate authentication (branch `clientauth`, 2026-12-05; `docs/notes/clientauth.md`)

Through `rfc_info`, `rfc_errata` and `rfc_read`: RFC 9846 (PROPOSED STANDARD, current) section 4.3.4 (L1968-1999), 4.3.5 (L2000-2053), 4.3.6
(L2054-2066), 4.4.2 (L2673-2721), 4.5 and Table 2 (L2722-2783), 4.5.1 to 4.5.1.3 (L2783-3009), 4.5.2 (L3010-3108), 4.5.3 (L3109-3169), 4.7.2
(L3315-3341); RFC 5246 (OBSOLETE, superseded by RFC 8446 and RFC 9846, whose text is still the only TLS 1.2 wire text) section 7.4.4 (L2981-3087),
7.4.6 (L3110-3207), 7.4.8 (L3484-3540) and erratum 2865 (verified, applied); RFC 8422 (OBSOLETE, obsoleted by RFC 9846) section 5.5 (L1107-1158,
`ecdsa_sign(64)`) and 5.6 (L1159-1209): RFC 9846 does not restate the code point, so the only source is an obsolete document; RFC 6066 section 8
(L765-877, `CertificateStatus`) with its errata (4817, editorial); RFC 8448 section 6 (client authentication; errata 5645 and 5720 read, neither
changes a value used). Not read: RFC 5246 sections 7.3 and 7.4.1.4.1, RFC 6960, RFC 6347 for this change, RFC 7250, RFC 8773.

## DTLS 1.3 record layer (branch `dtls13rec`, 2026-12-05; reading record `docs/notes/dtls13-record.md`)

- Read through `primarysource` (`rfc_info`: RFC 9147 PROPOSED STANDARD, current, updated by RFC 9853; RFC 9846 PROPOSED STANDARD, current): RFC 9147 section 4 and its
  subsections (L347-963; `cite:` RFC 9147 §4 "The DTLS Record Layer"), section 5.9 (L1732-1740), section 6.1 (L1853-1966), section 8 (L2132-2226); RFC 9846
  sections 5.2 (L3540-3650), 5.3 (L3651-3683), 5.4 (L3684-3736), 5.5 (L3737-3755) and 7.3 (L4211-4250); RFC 9001 section 5.4.4 (L1344-1361, the little-endian
  ChaCha20 counter). `rfc_errata RFC9147 status=all` read in full: eid 8100 (verified, editorial) and the eight reported ones, of which 8141 and 8050 touch the record layer.
- RFC 9853: `rfc_info` and a `rfc_grep` for the record-layer terms only; no record-layer change found. Not read in full (unverified).
- Not read: RFC 9147 sections 5 (except 5.9), 7, 9, 10 to 14 and the appendices (handshake, ACK, Connection ID, appendix B AEAD analysis); RFC 9146; RFC 4303 section 3.4.3.
- Taken from RFC 9846 and not restated for DTLS by RFC 9147 (unverified for DTLS 1.3): the 2^14 + 256 ciphertext limit, no empty handshake or alert content, the zero
  padding scan. RFC 6347 is obsolete by RFC 9147 and says nothing here; no current text restates DTLS 1.2.
- The record known answers are an independent computation outside the repository (`docs/notes/oracles.md`), not a published vector.
## Facade options, DTLS client authentication and the CLI opt-ins (branch `facadeopts`, 2026-12-05; `docs/notes/mutations-facade-options.md`)

Through `rfc_info`, `rfc_read` and `rfc_errata`: RFC 7507 (PROPOSED STANDARD, OBSOLETE, obsoleted by RFC 8996; `rfc_errata`: none) section 4,
lines 209-274 of the tool's text (`cite:` RFC 7507 §4 "Client Behavior"): the SHOULD to add the value after the suites of a hello whose
`client_version` is below the client's highest, the MUST NOT in a resumption at the negotiated version, the MUST NOT in a hello at the highest
version, and the note that a version the client has disabled is not "supported". RFC 5246 (OBSOLETE) section 4.7 (lines 634-751; paragraph 5
is the DigestInfo rule: `parameters` MUST be NULL for the hashes without parameters, "but implementations MUST accept both without parameters
and with NULL parameters"); `rfc_errata` RFC 5246: ten verified, none on section 4.7. RFC 6347 (OBSOLETE, obsoleted by RFC 9147, which is DTLS 1.3
only, so there is no current text of DTLS 1.2) section 4.2.4 (lines 1114-1374; Figure 1 gives flight 5 as `Certificate*`, `ClientKeyExchange`,
`CertificateVerify*`, `[ChangeCipherSpec]`, `Finished`, and the rules that the flight is retransmitted whole and that the node sending the last
flight answers a repeat of the peer's last flight); RFC 5246 sections 7.4.4, 7.4.6 and 7.4.8 as in the clientauth entry above. Wycheproof: the
RSASSA-PKCS1-v1_5 files already pinned (`tests/data/wycheproof/`, `tests/data/wycheproof_extra/`), now run in both `RsaVerifyPolicy` modes.
Not read: RFC 8017 section 9.2 and Appendix A.2.4 (the DigestInfo encoding is cited by `src/rsa.rs` from the earlier pass; the absent-parameters
prefixes were derived from the ASN.1 shape and are checked by an independent DER builder in `tests/rsa.rs`), RFC 8996 beyond the status line,
RFC 6347 section 4.2.3 (the reordering rule was taken from the section 4.2.4 text and from the engine's existing reassembly tests).
## External PSKs, `psk_ke` and 0-RTT early data (branch `pskearly`, 2026-12-05; `docs/notes/psk-early.md`)

Through `rfc_info` (RFC 9846 PROPOSED STANDARD, current), `rfc_errata` and `rfc_read` (line numbers of the RFC 9846 text the tool printed):
section 2.2 (L639-721), 2.3 (L722-794), 4.2.2 (L1170-1230, the ClientHello-after-HelloRetryRequest rules; L1310-1345, paragraph 10: early
data while waiting for the ServerHello), 4.3.9 (L2296-2335), 4.3.10 (L2336-2458), 4.3.11 to 4.3.11.3 (L2459-2642), 4.4.2 paragraph 6
(L2706-2730), 4.6 (L3170-3185), 4.7.1 (L3192-3314), 7.1 (L4034-4189, figure 5 with `ext binder`, `res binder`, `c e traffic`, `e exp master`),
7.3 (L4211-4250), 7.5 (L4299-4333), 8 to 8.3 (L4334-4532), 9.2 (L4552-4613), appendix B.3.4 (L5966-5975), C.4 (L6181-6213), E.3 (L6352-6371),
E.4 (L6372-6404), F.1 to F.1.4 (L6453-6724), F.5 and F.5.1 (L6852-6943), F.8 (L6971-6983). RFC 9846 errata: 4 reported, 1 verified (9040,
appendix E.2, not touched here). RFC 8446 errata (all 49 read): 6204 and 6205 (held for document update: external PSKs and certificates,
`CertificateRequest` after an external PSK; RFC 9846 4.4.2 paragraph 6 and F.1 paragraph 9 carry the corrected text and are what the rows
follow), 8794 (held, the figure of section 2.3 and `EndOfEarlyData`: the text of 4.6 is followed), 6126, 6127 and 7003 (not applicable).
RFC 8448 section 4 (the "Resumed 0-RTT Handshake" trace, L872-1616; errata 5645 and 5720 read: neither changes a value used) is replayed
byte for byte in `tests/traces.rs`. RFC 9257 and RFC 9258 (external PSK guidance and importers): searched for test vectors, none, so no
external PSK vector is published; the external PSK evidence is the independent chain in `tests/psk_early.rs` and the OpenSSL runs of
`docs/notes/interop.md`. Not read: RFC 9257 and RFC 9258 beyond that search (importers are not built), RFC 8773 (certificates with external
PSKs), RFC 8470 (HTTP over 0-RTT, an application profile), RFC 7301 beyond what 4.3.10 says of ALPN, and RFC 9846 4.2.4 and 4.3.1 for this change
(read for the earlier work).

Interop round three (2026-12-05), `tlskit-cli/src/names.rs`: the two signalling cipher suite values `inspect` now names. RFC 7507 section 2
(read through `rfc_read` on 2026-12-05; RFC 7507 is OBSOLETE, superseded by RFC 8996, the value is unchanged): `TLS_FALLBACK_SCSV {0x56, 0x00}`,
"it can never be selected by the server". RFC 5746 section 6 (a `rfc_search` hit, paragraph 2 of the section, read as a snippet only; RFC 5746 is
current): "cipher suite number 0x00,0xFF with name TLS_EMPTY_RENEGOTIATION_INFO_SCSV". 0xFE01 (`rsa_md5_sha1` in the report) is not a
registered code point: it is the crate's own `sigverify::LEGACY_RSA_MD5_SHA1`.
DTLS 1.3 handshake engines (`dtls13d`, 2026-12-05), through `rfc_info`, `rfc_read`, `rfc_errata`, `rfc_grep`, `rfc_outline` (cite lines are the
`RFC 9147 lines a-b` the tool returns): RFC 9147 (PROPOSED STANDARD, 2022-04, current, obsoletes RFC 6347, updated by RFC 9853) read in plain
text at L754-834 (section 4.4, PMTU), L991-1340 (5.1 to 5.6: cookie exchange, handshake header, ClientHello and ServerHello, fragmentation),
L1344-1790 (5.7 to 5.11: flights, timeout and retransmission, label prefix, alerts, new associations), L1786-2230 (6, 6.1, 7 to 8: the example, epochs,
ACK, KeyUpdate) and L2792-2862 (appendix A.2 and A.3); section 4 and 4.2.3 were read for the record layer (`docs/notes/dtls13-record.md`). All ten
(nine reported, one verified) errata read (`rfc_errata status=all`): 8100 (verified, editorial) and, as reported text followed where it only tightens the RFC, 8047 (no new keys
before the KeyUpdate and the messages before it are acknowledged), 8048 (message_seq never wraps), 8050 (the sender's epoch limit), 8066 (an empty
legacy_session_id_echo, the client aborts otherwise), 8067 (legacy_session_id), 8107 (ACK epoch), 8108 (an ACK may not name an epoch above its own),
8051 and 8141 (no effect). RFC 9853 (return routability check, PROPOSED STANDARD, 2026-03, updates RFC 9146 and RFC 9147): `rfc_info` and `rfc_grep`
only; the update concerns the Connection ID and the `rrc` subprotocol, which are later rows, and changes nothing in the handshake built here. RFC
9846 (current) for the Handshake messages, the key schedule (section 7.1), the traffic secrets and the Finished, as read for the TLS 1.3 engines.
RFC 8448 (the SIMPLE trace values) for the test-side key schedule. Not read: RFC 9146 (Connection ID), RFC 9853 beyond the lines above, RFC 9147
sections 9 to 14 beyond the normative view read for the matrix. No third-party DTLS 1.3 peer: Git's OpenSSL 3.5.6 has no `-dtls1_3` option
(`s_server -dtls1_3` is "Unknown option"), recorded in `docs/notes/dtls13-handshake.md`.
## TLS 1.3 extensions of M12: B10, B6, B8, B5, B9 (branch `tls13ext`, 2026-12-05; `docs/notes/tls13-ext.md`)

Through `rfc_info`, `rfc_errata` and `rfc_read`. B10: RFC 9846 (PROPOSED STANDARD, current) 4.3 (L1504-1704, table 1: the extensions of each message,
`client_certificate_type` and `server_certificate_type` are CH and EE, `status_request` CH, CR, CT, `signature_algorithms_cert` CH, CR), 9.2 (L4552-4613,
paragraphs 7 and 8: a server MAY require `server_name`), 4.5.1 and 4.5.1.1 to 4.5.1.3 (L2783-3009, the Certificate structure with `X509(0)` and
`RawPublicKey(2)`, certificate selection by `server_name` and the offered algorithms); RFC 6066 (PROPOSED STANDARD, current, updated by RFC 8446 and 9846;
errata 3283 and 4817 verified, neither changes a rule used) section 3 (L292-412, paragraph 7: the unrecognised name, paragraph 13: the empty
acknowledgement) and section 8 (L765-877) and 9 (L878-934). Not read for this step: RFC 6066 sections 4 to 7.
B6: RFC 9846 4.3.3 (L1799-1967, paragraphs 1, 2, 6 to 10) and 4.5.1.2 (inside L2783-3009: paragraphs 7 to 11, certificate selection), 4.3.4 not re-read.
B8: RFC 9846 4.5.1 and 4.5.1.1 (L2783-3009), RFC 6066 8 and 9 (L765-934) and the verified errata 3283 and 4817; RFC 6961 (OBSOLETE, status only) and RFC 6960 not read.
B5: RFC 7250 (PROPOSED STANDARD, current; one erratum held for document update, 5013, on the IANA text) sections 1 to 7 (L121-766: structure, client and server behaviour, the three examples, security considerations and IANA); RFC 9846 4.3 (L1504-1704, table 1) and 4.5.1 (L2783-3009). Not read: RFC 7250 Appendix A (L919-975) and RFC 6091.
B9: RFC 9846 4.3.1 (L1705-1764), 4.2.3 (L1329-1443) and Appendix E.2 (L6332-6351), `rfc_errata` RFC 9846 (4 reported, 1 verified: 9040; reported 9042 and 9043 on the TLS 1.1 sentinel, 9157 and 9161 not touched). RFC 8446 `rfc_errata` read in full (not applicable).

## Private keys and certificate keys for P-521 and RSASSA-PSS, and code point names (branch `clikeys`, 2026-12-05; `docs/notes/mutations-cli-keys.md`)

Through `rfc_read`, `rfc_grep`, `rfc_search`, `rfc_info`. RFC 9846 4.3.3 (L1799-1967; status PROPOSED STANDARD, current): the `SignatureScheme` enum and the paragraphs on RSASSA-PSS RSAE and PSS algorithms (a PSS
scheme's certificate key MUST use the RSASSA-PSS OID, an rsae scheme's `rsaEncryption`; "the keys found in certificates MUST also be of appropriate type"), and the TLS 1.2 bullets (RSASSA-PSS MUST be accepted when TLS 1.2 is negotiated).
RFC 4055 1.2 (L127-252: an `id-RSASSA-PSS` key MUST only be used for RSASSA-PSS and, if its parameters are present, with the hash, MGF and trailer they name) and 3.3 (L536-555: a signature's parameters must match the key's except
`saltLength`, which must be at least the key's); RFC 8017 A.2.3 and RFC 5756 not re-read here (x509kit's `PssParams::check` applies them). RFC 5915 3 and RFC 5480 2.1.1 (as in `docs/notes/tlskit-pki.md`) for the 66-octet P-521 scalar and
the `secp521r1` OID. **Not read:** RFC 8017 itself for the `RSAPrivateKey` of a PSS key (pemkit's walk, the same structure as for `rsaEncryption`), RFC 4055 3.1 beyond what x509kit cites.
Code point names, each from the RFC that defines it: RFC 7366 5 (encrypt_then_mac 22); RFC 6066 1.1 (L145-147: 1 to 4); RFC 6961 2.1 (status_request_v2 17); RFC 6962 6 (signed_certificate_timestamp 18, OBSOLETE, replaced by RFC 9162);
RFC 4492 5.1.1 (L625-665, OBSOLETE: named curves 1 to 22 and 0xFF01, 0xFF02; RFC 8422 5.1.1 keeps 23 to 25, 29, 30); RFC 7027 2 (brainpoolP256r1 26, 384r1 27, 512r1 28); RFC 8734 3 and 4 (the tls13 curves 31 to 33 and the
schemes 0x081A to 0x081C); RFC 9963 3 (rsa_pkcs1_*_legacy 0x0420, 0x0520, 0x0620, CertificateRequest only); RFC 8998 2 (sm2sig_sm3 0x0708, curveSM2 41, TLS_SM4_GCM_SM3 0x00C6, TLS_SM4_CCM_SM3 0x00C7); RFC 8701 2 (GREASE);
cipher suites: RFC 5246 A.5 (L4245-4301), RFC 5288 3, RFC 4492 6 (OBSOLETE), RFC 5289 3.1 and 3.2, RFC 7905 2, RFC 9846 B.4 (CCM 0x1304, 0x1305). RFC 8870 7.3 (value 39) was already named. **Not named, because no RFC read defines the
value:** X25519MLKEM768 (0x11EC) and the other hybrid groups (RFC 9794 gives terminology only), ML-DSA signature schemes, `application_settings`; the IANA registries themselves are not a tool here.

## ALPN answers and the TLS 1.2 CertificateStatus (branch `smallfixes`, 2026-12-06; `docs/notes/smallfixes.md`)

Through `rfc_info`, `rfc_errata`, `rfc_read`, `rfc_grep`. RFC 6066 (PROPOSED STANDARD, current, updated by RFC 8446, 8449, 9325 and 9846; errata 4817 verified and one reported, neither changes a
rule used) section 8 (L765-877, all paragraphs) for the `status_request` extension, the `OCSPStatusRequest`, the server's empty answer, the `CertificateStatus` message (placed immediately after
the `Certificate`, before a `ServerKeyExchange` or `CertificateRequest`), the "MAY skip", the "MUST NOT send unless both hellos carried the extension" and the client's duty to abort with
`bad_certificate_status_response`; section 2 (L254, by `rfc_grep`) for `certificate_status(22)`. RFC 6961 (OBSOLETE, obsoleted by RFC 8446 and 9846): status only, `status_request_v2` is not built.
RFC 7301 section 3.1 (L143-257, all paragraphs) for the `ProtocolNameList` and the exactly-one-name answer; it names no alert for an answer outside the client's list (the crate sends
`illegal_parameter`, as the TLS 1.3 engine does; RFC 9325 3.8 paragraph 4, read in `docs/notes/review-wave3.md`, is the SHOULD). **Not read:** RFC 6960, RFC 7301 sections 3.2 and 4,
RFC 6066 sections 3 to 7 again. **Unverified:** why OpenSSL does not serve a PSS-only certificate over DTLS 1.2 (case H; the OpenSSL source is not on this host, the three measured
observations are in `docs/notes/interop.md` round five).
FIPS 202, SHA-3 Standard (2015-08, final; `nist_info fips202`, file `D:/reference/nist/corpus/fips202.txt`, sha256 `3b690db50b7bff483657b7c048e3fec25883268ff50ec549f61d8052c319f16a`) for `sha3` (`docs/notes/sha3.md`). **Read:** section 3.1.2 (lines 592-700), 3.2.1 to 3.2.5 and Algorithms 1 to 6 (723-881), 3.3 Algorithm 7 (883-906), 4 Algorithm 8 (925-977), 5.1 Algorithm 9 (990-1003), 6.1 and 6.2 (1031-1060), Appendix B.1 and B.2 with Table 6 (1290-1406). **Not read:** 3.4, Appendix A, section 7, Appendix C. No `cite:` lines (corpus text read directly). Round constants and rho offsets are generated from Algorithms 5, 6 and 2; Table 2 is compared in a test. Vectors are an oracle (hashlib), `docs/notes/oracles.md`; Wycheproof has no SHA-3 files.

FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (2024-08, final; `nist_info fips203`, sha256 `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac`, text in `D:/reference/nist/corpus/fips203.txt`) for `mlkem` (`docs/notes/mlkem.md`). **Read:** section 4.1 (PRF, H, J, G, XOF), 4.2.1 and 4.2.2 with Algorithms 5 to 8, 4.3 with Algorithms 9 to 12, section 5 with Algorithms 13 to 15, section 6 with Algorithms 16 to 18, section 7 with Algorithms 19 to 21 and the input checks of 7.2 and 7.3, section 8 Tables 2 and 3, Appendix A (the two NTT tables, compared by a test). **Not read in full:** sections 1 to 3, Appendix B (cited for the public loop bound only), Appendix C. No `cite:` lines (corpus text read directly; `nist_cite fips203§7.3` gave the heading). The extracted text loses mathematical italics, so index conventions (`rho || j || i`, the counter `N`) are confirmed by the NIST ACVP and Wycheproof vectors and the OpenSSL differential, not by the glyphs. Vectors: `tests/data/acvp/README.md`, `tests/data/wycheproof_mlkem/README.md`, `docs/notes/oracles.md`. The TLS text for ML-KEM groups is a draft and not read here.
## DTLS 1.3 PSK, resumption and 0-RTT (branch `dtls13rest`, 2026-12-06; `docs/notes/dtls13-rest.md`)

Through `rfc_info`, `rfc_read`, `rfc_grep`, `rfc_errata`; cite lines are the `RFC a lines b-c` the tool returns. RFC 9147 (PROPOSED STANDARD, 2022-04, current, updated by
RFC 9853): section 5.1 paragraphs 13 to 15 (RFC 9147 lines 1095-1125, cookie exchange and its skip for PSK), sections 5.2 paragraphs 4 to 8 through 5.6 (lines 1182-1346,
transcript without DTLS fields, dual-stack MUST, ClientHello and ServerHello, EndOfEarlyData omitted), section 5.7 figures 7 to 10 (lines 1400-1500, the flights of a
PSK and a zero-RTT handshake), section 5.9 (lines 1732-1740, the `dtls13` prefix), section 6.1 (lines 1853-1966, epoch 1 for early data), section 11 paragraphs 8 to 11
(lines 2405-2432), the errata (`rfc_errata RFC9147 status=all`, 8107 on ACKs in epoch 1). RFC 9846 (PROPOSED STANDARD, 2026-07, current): section 4.3.10 (lines 2336-2458),
sections 4.3.11 to 4.3.11.3 (lines 2459-2642), section 4.7.1 paragraph 11 (lines 3284-3296). Not re-read this session: RFC 9846 sections 4.2.9, 8 and appendix F.1
(the TLS 1.3 engines' reading, `docs/notes/psk-early.md`, is relied on; unverified here). No third-party DTLS 1.3 peer exists (OpenSSL 3.5.6 has none).

DTLS 1.3 caller-side association table (branch `dtls13rest`, 2026-12-06): RFC 9147 section 5.11 (RFC 9147 lines 1759-1785), read through `rfc_read`; section 5.1 paragraph 14 for the
amplification limit (lines 1095-1125, above). `docs/notes/dtls13-rest.md` section 4.

DTLS 1.3 client certificates and post-handshake authentication (branch `dtls13rest`, 2026-12-06): RFC 9147 section 5.8.4 (RFC 9147 lines 1679-1731) and section 7.1
paragraphs 3 to 6 (lines 2036-2075); RFC 9846 sections 4.3.6 (lines 2054-2066), 4.4.2 (2673-2721), 4.5 and 4.5.1 (2722-3011) and 4.7.2 (3315-3341). Not re-read: RFC 9846
4.5.2 and 4.5.3 (the TLS engines' reading is relied on). `docs/notes/dtls13-rest.md` section 2.

DTLS 1.3 Connection IDs (branch `dtls13rest`, 2026-12-06): RFC 9146 (PROPOSED STANDARD, 2022-03, current, updated by RFC 9853, no errata) sections 1 to 6 (RFC 9146 lines 102-340 and 402-451,
`rfc_info`, `rfc_errata`), RFC 9147 section 4 paragraph 13 (lines 505-520), section 5.1 paragraphs 16 and 17 (1126-1137), section 9 and 9.1 (2227-2343), appendix A.4 (2863-2879). Not read: RFC 9146
sections 7 to 9. `docs/notes/dtls13-rest.md` section 5.

DTLS dual-stack client and server (branch `dtls13rest`, 2026-12-06): RFC 9147 section 5.2 paragraphs 4 to 8 (RFC 9147 lines 1182-1237) and section 5.3 (1238-1312), read through
`rfc_read`; DTLS 1.2 is RFC 6347 (obsolete by RFC 9147, which restates none of it: the DTLS 1.2 engines' own notes are relied on). `docs/notes/dtls13-rest.md` section 3.

DTLS 1.3 return routability check (branch `dtls13rest`, 2026-12-06): RFC 9853 (PROPOSED STANDARD, 2026-03, current, no errata, updates RFC 9146 and RFC 9147) sections 2 to 5 (RFC 9853 lines 131-410),
section 6 (410-511) and section 8 up to 8.1.2 (544-660), through `rfc_info`, `rfc_errata` and `rfc_read`. Not read: sections 7, 8.1.2.1 onward, 9, 10. `docs/notes/dtls13-rest.md` section 6.
FIPS 204, Module-Lattice-Based Digital Signature Standard (2024-08, final; `nist_info fips204`, file `D:/reference/nist/corpus/fips204.txt`, 3234 lines, sha256 `c74ecd0006140564e91028a9ec2b18566357247633549f443eab1eacef0f7e5e`) for `mldsa` (`docs/notes/mldsa.md`). **Read:** sections 3.4 to 3.7 (lines 926-1108), 4 with Tables 1 and 2 (1112-1181), 5.1 to 5.4 and Algorithms 1 to 5 (1197-1481), 6.1 to 6.3 and Algorithms 6 to 8 (1498-1805; 6.2 also by `nist_read`, `cite: NIST FIPS 204 §6.2`), 7.1 to 7.6 and Algorithms 9 to 48 (1812-2817), Appendix A (Algorithm 49), B (zetas), C (loop bounds, Table 3) and D.1 to D.2 (2970-3234). **Not read:** sections 1 to 3.3, the notation of section 2, Appendix D.3. The corpus text prints the symbols as private-use glyphs and Table 1 with interleaved columns; the parameters were recovered from it and checked against Table 2 with the size formulas. The zetas are evaluated at compile time from `zeta = 1753`, not typed. FIPS 204 prints no worked example; the evidence is NIST ACVP, Wycheproof and a one-time OpenSSL differential (`docs/notes/oracles.md`).

RFC 9881 (ML-DSA in X.509, PROPOSED STANDARD, 2025-10; `rfc_info`) sections 2, 3 and 4 and its two verified errata (`rfc_errata`), section 8.3 (HashML-DSA MUST NOT be used) by search and its first paragraph only; sections 5 to 7, 8.1, 8.2 and 9 and RFC 9882 not read. `draft-ietf-tls-mldsa-06` (Internet-Draft, "Use of ML-DSA in TLS 1.3", 2026-09-11, IESG state RFC Ed Queue; **cited as work in progress**, read in the browser pane at `datatracker.ietf.org/doc/draft-ietf-tls-mldsa/`, sections 1 to 5): `mldsa44` 0x0904, `mldsa65` 0x0905, `mldsa87` 0x0906, pure ML-DSA with the empty context in a `CertificateVerify`, TLS 1.3 only. Pre-hash OIDs `2.16.840.1.101.3.4.2.n`: RFC 5754 section 2 (SHA-224 4, SHA-256 1, SHA-384 2, SHA-512 3), RFC 8017 appendix B.1 (SHA-512/224 5, SHA-512/256 6), RFC 9688 section 2 (SHA3-224 7 to SHA3-512 10), RFC 8702 appendix A (SHAKE128 11, SHAKE256 12), each read with `rfc_grep` or `rfc_read`. IANA SignatureScheme registry mirror `D:/reference/iana/tls-parameters.xml` for the code points (`docs/notes/cnsa2.md`).

`draft-ietf-tls-mlkem-11` (Internet-Draft, D. Connolly, 2026-09-17, datatracker state RFC Ed Queue; **work in progress**, not an RFC; read in full from `https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/`, no `cite:` lines because `rfc_search` does not know it) for the pure ML-KEM groups in `tls13_kem` (`docs/notes/tls-mlkem.md`): sections 4.1 (code points 0x0200 to 0x0202), 4.2 (shares, the server's section 7.2 check and `illegal_parameter`, the client's ciphertext length check, `internal_error` otherwise, no reuse of ciphertexts), 4.3, 5 and 6. RFC 10024 (PROPOSED STANDARD, 2026-08, no errata) `rfc_read RFC10024:77-320` (sections 1 to 7, the hybrids: 4.1 to 4.3 at lines 137-228, 5 at 229-265, 7 at 312-356) and RFC 9954 (INFORMATIONAL, 2026-07, erratum 9136 verified and unrelated) `rfc_read RFC9954:333-510` (3.1 to 3.3) for the hybrid layouts and the shared-secret concatenation; RFC 9846 `rfc_read RFC9846:2067-2295` (4.3.7, 4.3.8 with its subsections) for the key share rules. **Not read:** RFC 9954 sections 1, 2, 4 to 6, SP 800-56C, SP 800-227, RFC 9847. One-time third-party evidence: OpenSSL 3.5.6 (`docs/notes/interop.md`).
RFC 8554, Leighton-Micali Hash-Based Signatures (2019-04, INFORMATIONAL, current; errata 7409 verified, 7994 held, 8907 rejected), RFC 9858, Additional Parameter Sets for HSS/LMS (2025-10, INFORMATIONAL, current; erratum 8749 verified, 8896 reported) and NIST SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes (2020-10; `D:/reference/nist/corpus/sp800-208.txt`) for `lms` (`docs/notes/lms-xmss.md`). **Read:** RFC 8554 sections 3.1 to 3.3 (lines 354-690), 4 to 6.4 (691-1895, Algorithms 0 to 8), 7 (1899-1960), 8 (IANA tables through `rfc_grep`), Appendix A to D (2515-2742), Appendix F as text; RFC 9858 sections 2 to 7 (114-427) and Appendix A (596-1141); SP 800-208 sections 4 to 9 (lines 700-1620). **Not read:** RFC 8554 sections 8 (beyond the typecode tables), 9, 10 and Appendix E (reference code), RFC 9858 sections 7 (comparison tables) to 9, SP 800-208 sections 1 to 3 and Appendix A (the XDR extensions; its LMS identifiers are "TBD", RFC 9858 assigns them). No `cite:` lines (the RFC reads print line ranges; the SP 800-208 reads printed `cite: NIST SP 800-208, lines 700-1100` and `lines 1260-1620`). Test vectors: RFC 8554 Appendix F (2), RFC 9858 Appendix A (4), RFC 9802 Appendix A, NIST ACVP `LMS-sigVer-1.0`, `LMS-sigVer-SP800-208`, `LMS-keyGen-1.0` (`tests/data/lms/README.md`).

RFC 8391, XMSS: eXtended Merkle Signature Scheme (2018-05, INFORMATIONAL, current; nine verified errata, three held for document update, one rejected: `rfc_errata ref=RFC8391 status=all`), RFC 9802, Use of the HSS and XMSS Hash-Based Signature Algorithms in Internet X.509 PKI (2025-06, PROPOSED STANDARD, current; one verified erratum) and NIST SP 800-208 section 5 (the XMSS parameter sets, Tables 9 to 17; the 192-bit and SHAKE256 functions; sections 6, 7.2.1 and 8) for `xmss` (`docs/notes/lms-xmss.md`). **Read:** RFC 8391 sections 2.4 to 2.7 and 3.1 (lines 467-1112, Algorithms 1 to 6), 4.1 and 4.2 (1113-2269, Algorithms 7 to 17), 5 (2269-2750, the instantiations and the three parameter tables), 8 (2817-3056, the IANA registries); RFC 9802 sections 4 and 5 (185-345) and Appendix A and B (755-1144; Appendix C by script only). **Not read:** RFC 8391 sections 6, 7 and 9, Appendix A to C (the XDR formats), RFC 9802 sections 6 to 12 and the ASN.1 module, SP 800-208 Appendix B (XDR additions). The numbering of the brief ("Algorithm 14" for `XMSS_rootFromSig`) is off by one: `XMSS_rootFromSig` is Algorithm 13, `XMSS_verify` 14 and `XMSSMT_verify` 17 (there is no Algorithm 18). The only outside XMSS signatures are the RFC 9802 certificates of Appendix B and C (`tests/data/xmss/README.md`).

RFC 10033, Hash-Based Signatures: State and Backup Management (2026-09, INFORMATIONAL, current; no errata) for the state store of `lms` and `xmss` (`docs/notes/lms-xmss.md`). **Read:** section 2 (lines 196-310), section 4 (420-515), section 6 (862-970). **Not read:** sections 1, 3, 5 (the state management approaches: multiple public keys, distributed multi-trees, sectorization, key transfer, time-based and interval-based states) and 7 beyond the outline, so none of those approaches is implemented or claimed; the `StateStore` trait is the minimal durable counter that section 4 asks for, and the rest is the caller's architecture.

CNSA 2.0 in the handshake (branch `cnsa2`, 2026-12-06, `docs/notes/tls-cnsa2.md`): `draft-becker-cnsa2-tls-profile-07` (Internet-Draft, 2026-12-06, Independent Submission; **work in progress**, no IETF consensus; read in full in the browser pane from `https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/`) and `draft-ietf-tls-mldsa-06` (Internet-Draft; **work in progress**; read again in full from `https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/`). RFC 9881 sections 5, 6 and 8.2 and RFC 9147 sections 5.1 and 7.1 (`rfc_read`). RFC 9973 outline only (`rfc_read RFC9973`), not implemented.

RFC 9973 beside certificates and DTLS 1.3 preset resumption (branch `cnsa-psk`, 2026-12-12, `docs/notes/tls-cnsa2.md`):

- RFC 9973, TLS 1.3 Extension for Using Certificates with an External Pre-Shared Key (PROPOSED STANDARD, 2026-07, current, obsoletes RFC 8773; `rfc_info`; `rfc_errata`: none), `rfc_read` sections 1 to 8 (lines 72-569): the extension and its companions (4), `Empty` and the messages it may appear in, `tls_cert_with_extern_psk(33)` (5), `psk_dhe_ke`, external PSKs only and `illegal_parameter` for a bad binder (5.1), certificate authentication (5.2), 128 bits and never the PSK alone (7).
- IANA TLS ExtensionType Values (`iana_lookup tls-extensiontype-values 33`, registry file updated 2026-11-30): 33, ClientHello and ServerHello, RFC 9973.
- RFC 9846 section 4.3.11 paragraphs 8 to 11 (`rfc_read`), again.
- `draft-becker-cnsa2-tls-profile-07` (Internet-Draft; **work in progress**, no IETF consensus): sections 7 to 10, 12 and 13 read again, first-hand by a web fetch of `https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-07.txt` and the datatracker page (`primarysource` holds no copy); -07 is still the latest revision.
- 2026-12-12, second pass through `primarysource`: `draft-becker-cnsa2-tls-profile-07` sections 4 to 13 (`draft_read`; `draft_info`: active, latest revision; **work in progress**). Cite: A. Becker and M. J. Jenkins, "Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3", Work in Progress, Internet-Draft, draft-becker-cnsa2-tls-profile-07, 6 December 2026. The requirement table is in `docs/notes/tls-cnsa2.md`.
- Not read: RFC 9257, RFC 9258 (importers are not built), NIST SP 800-90C.

## TLS 1.2 client authentication audit and `max_fragment_length` (branch `w18-tls12-auth`, 2026-12-13)

- Read through `rfc_read`: RFC 5246 §6.2.1, §7.4.1.4 (with §7.4.1.4.1), §7.4.4, §7.4.6, §7.4.8 (OBSOLETE, RFC 9846);
  RFC 8422 §3, §5.6 (OBSOLETE, RFC 9846); RFC 6066 §1.1, §4 (current); RFC 8449 §5 (current).
- `rfc_errata`: RFC 5246 §7.4.4 (2865, verified, the signature-list bounds, already applied by the codec); RFC 6066 (two
  verified, 3283 and 4817, neither on §1.1 or §4; one reported, on server_name).
- `iana_lookup tls-extensiontype-values 1`: `max_fragment_length` is extension type 1 (file updated 2026-11-30).
- RFC 6066 §4 gives 805 octets as the longest record at 2^9 and does not count the explicit CBC IV of TLS 1.1 and 1.2;
  the receiver here counts it (IV, then content, MAC and up to 256 octets of padding in whole blocks).
- Not read: RFC 8449 beyond §5 (`record_size_limit` is not built here).
DTLS 1.3 engine options and the peer address update (branch `w18-dtls13`, 2026-12-13; details and `cite:` line ranges in `docs/notes/dtls13-rest.md`
sections 7 and 8), through `rfc_read`, `rfc_grep`, `rfc_info` and `rfc_errata`: RFC 9147 sections 5.8, 5.9, 7 and 11 paragraph 7 (errata 8100 verified;
8047, 8048, 8050, 8051, 8066, 8067, 8107, 8108, 8141 reported); RFC 9846 sections 7.1 (Figure 5) and 7.5; RFC 9146 section 6 (current, updated by
RFC 9853, no errata); RFC 9853 section 5 (current, no errata).

DTLS 1.2 PMTU and new associations (branch `w18-dtls12`, 2026-12-13): RFC 6347 sections 4.1.1.1 (record size, `set_pmtu`, the back-off of paragraph 17) and 4.2.8 (the association table), `rfc_read`; `rfc_info`: PROPOSED STANDARD, state OBSOLETE, obsoleted by RFC 9147 (DTLS 1.3 only); `rfc_errata status=all`: nine reported, none verified, none on either section. The documents that update RFC 6347 were not re-read for this.

Unprotected records after a DTLS 1.2 handshake (2026-12-13): RFC 6347 section 4.1 (paragraph 11 and section 4.1.2.7), section 4.2.4 (paragraph 27, `rfc_grep`) and section 4.2.7, `rfc_read`; RFC 5246 section 7.2 (obsolete, the text DTLS 1.2 builds on); RFC 9147 section 5.10 (current, DTLS 1.3 only: no rule for DTLS 1.2 taken from it).

## Platform capabilities (ROADMAP M15; `docs/notes/platform.md`)

Microsoft pages through `primarysource` (`msdocs`, retrieved 2026-12-13). The hash is the document's.

| Ref | Used for | State |
|---|---|---|
| `msdocs:nf-wincrypt-certopensystemstorew` (sha256:b13605048c16606e) | the `ROOT` and `CA` system stores; "current user" only | read |
| `msdocs:local-machine-and-current-user-certificate-stores` (sha256:c8e91942a9f49f5a) | current user stores inherit the machine's, except Personal | read |
| `msdocs:nf-wincrypt-certopenstore` (sha256:676c7b10a78f5635) | the general way to open a store | first paragraphs read; the location flags are not |
| `msdocs:certificate-trust` (sha256:6da2b5b1fe84dc69) | trusted and untrusted certificate trust lists | first section read |
| `msdocs:automatic-root-certificates-update` (sha256:ba1f34362020de4b) | a missing root is added on demand | read; **historical** (Windows Server 2008 R2) |
| `msdocs:ns-schannel-sch_credentials` (sha256:f4b4b083b3cfafb4) | `SCH_CRED_MANUAL_CRED_VALIDATION`, client only | the flag's entry read |

Read from the vendor pages on 2026-12-12, not through `primarysource` (no `cite:` line, no hash):

| Page | Used for | State |
|---|---|---|
| Microsoft Learn, `win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore` | enumeration frees the previous context | read; now also `msdocs:nf-wincrypt-certenumcertificatesinstore` |
| Microsoft Learn, `win32/secauthn/creating-an-schannel-security-context` | the client and server token exchange | read |
| Microsoft Learn, `win32/api/ncrypt/nf-ncrypt-ncryptsignhash` | signing with a key handle | read; now also `msdocs:nf-ncrypt-ncryptsignhash` |
| Apple, `documentation/security/sectrustcopyanchorcertificates(_:)` | the macOS anchor certificates, macOS 10.3+ | read |
| Unix trust store locations | the bundle paths | **unverified** here |

## SPKI pinning and the ALPN names of DNS clients (branch `spki-pin`, 2026-12-13)

- `rfc_read`: RFC 7858 §4.2 (PROPOSED STANDARD, current, updated by RFC 8310): the pin is the SHA-256 of the DER SPKI,
  base64 MUST be supported, a backup pin SHOULD be deployed. It matches pins against the keys of the *validated* chain or
  a raw public key; `SpkiPinAuthenticator` validates no chain and so matches the leaf only, and refuses raw keys.
- `rfc_grep`: RFC 8310 (current) hits on `pin set`, §6.4 paragraph 2: with both a name and a pin set a client SHOULD
  match both. The authenticator checks the pin only. The rest of RFC 8310 was not read.
- `rfc_read`: RFC 7469 §2.4 (current; `cite: RFC 7469 §2.4 "Semantics of Pins"`): the SPKI fingerprint.
- `rfc_read`: RFC 9846 §6.2 for the alerts (`bad_certificate`, `unsupported_certificate`, `certificate_unknown`,
  `illegal_parameter`, `decrypt_error`). No document read names the alert for a pin that does not match;
  `certificate_unknown` is this crate's choice (`tlskit connect` sends `bad_certificate`).
- `rfc_read`: RFC 7301 §3.2 (`cite:` span sha256:4af984a923016b9a): the server SHOULD choose its most preferred
  protocol the client offers, and answers `no_application_protocol` when there is none.
- `iana_search` and `iana_cite`, "TLS Application-Layer Protocol Negotiation (ALPN) Protocol IDs" (file updated
  2026-11-30): `dot` (RFC 7858; span sha256:7f29804f4b69b8f6), `http/1.1` (RFC 9112; span sha256:b65061cd250277b0),
  `h2` (RFC 9113; span sha256:98679e284ec6cd9e).

## The pin's base64 in the core (feature `pki`, 2026-12-13)

- `rfc_read`: RFC 4648 (PROPOSED STANDARD, current) §4: the base 64 alphabet (table 1) and padding; §3.5 ¶1-2: encoders
  MUST set the pad bits to zero and a decoder MAY reject others (`src/base64.rs` rejects them); §10: the test vectors.
  `rfc_errata` for §3.5: one verified editorial erratum (grammar), no effect.
