# Record layer: TLS 1.2, TLS 1.3 and DTLS 1.2

Branch `record`. Files: `src/record.rs` (public surface, framing, `HandshakeBuffer`), `src/record_tls12.rs` (TLS 1.2 and
the shared protection of DTLS 1.2), `src/record_tls13.rs`, `src/record_dtls.rs` (private modules, re-exported from
`record`), tests in `tests/record.rs` and unit tests beside the code. No dependency, no `unsafe`, no `std`.

DTLS 1.2 is RFC 6347, **obsolete by RFC 9147**, which specifies DTLS 1.3 only: no current text restates DTLS 1.2, so that
part is built from the obsolete document (also noted in `docs/sources.md`). RFC 5246 (TLS 1.2) is obsolete by RFC 9846
too, and its record text is likewise the only text of the TLS 1.2 layouts.

## Sources read, with the tool's `cite:` line

Status checked with `rfc_info` (RFC 5246, RFC 6347) or by the status line `rfc_read` prints (all others).

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 9846 §5 "Record Protocol" (cite: `RFC 9846 §5 "Record Protocol"`, span sha256:414771cec8a1d737) | read | dummy `change_cipher_spec` (single octet 0x01) is dropped at any time after the first ClientHello and before the peer's Finished, detected before deprotection; any other value or a protected one is `unexpected_message`; unexpected record type is `unexpected_message` |
| RFC 9846 §5.1 "Record Layer" (span sha256:45c904e5c783fdc4) | read | 2^14 limit, `record_overflow`; handshake messages coalesce or fragment, not interleaved with other types, not across key changes (alignment check, `unexpected_message`); no zero-length handshake fragments; one alert per record; application data always protected; `legacy_record_version` 0x0303 (0x0301 allowed for the initial ClientHello), ignored on receipt |
| RFC 9846 §5.2 "Record Payload Protection" (span sha256:e442e627cbd4703e) | read | `TLSInnerPlaintext`, `TLSCiphertext` with opaque_type 23 and version 0x0303; additional data is the 5-octet header; ciphertext limit 2^14 + 256, `record_overflow` as soon as the length is seen; decrypt failure is `bad_record_mac` |
| RFC 9846 §5.3 "Per-Record Nonce" (span sha256:71f3e12a8b53bbae) | read | 64-bit sequence number per direction, zero at every key change, wrap is not allowed (rekey or close); nonce = IV XOR sequence number left-padded to iv_length; iv_length is max(8, N_MIN) |
| RFC 9846 §5.4 "Record Padding" (span sha256:d372cb8a6acfeb83) | read | padding is zero octets after the type, scan from the end within the AEAD output, no non-zero octet is `unexpected_message`; zero-length handshake or alert content is `unexpected_message`; inner plaintext at most 2^14 + 1 |
| RFC 9846 §5.5 "Limits on Key Usage" (span sha256:dfcd79a0ab075a24) | read | sender must close or key update before the limit; 2^24.5 full-size records for AES-GCM; ChaCha20-Poly1305's sequence number wraps first; receivers SHOULD NOT enforce |
| RFC 9846 §7.2 "Updating Traffic Secrets" (span sha256:d5fd303c229dd22e) | read | `HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)`; old secret and keys SHOULD be deleted |
| RFC 9846 §7.3 "Traffic Key Calculation" (span sha256:6f860b259b2576f3) | read | write key and IV by `HKDF-Expand-Label(Secret, "key" / "iv", "", length)`; alerts go under the then-current sending key |
| RFC 9846 §4.7.3 "Key and Initialization Vector Update" (span sha256:23e1c49590632ec1) | read | KeyUpdate under the old keys, receiver updates on receipt, no new-key record accepted before the KeyUpdate; sender MUST NOT exceed 2^48-1 updates, receiver MUST NOT enforce; `update_requested` handling |
| RFC 9846 appendix B.4 "Cipher Suites" (span sha256:d50f9497914a1923) | read | code points 0x1301, 0x1302, 0x1303 (the two CCM suites are listed and not implemented) |
| RFC 9846 appendix E.4 "Middlebox Compatibility Mode" (span sha256:27d87a1501a4eda3) | read | where the dummy change_cipher_spec goes (client before its second flight, server after its first message) |
| RFC 5246 §6.2.1 "Fragmentation" (span sha256:7cb2882ad2e5912c) | read | 2^14, no zero-length Handshake, Alert or ChangeCipherSpec fragments, zero-length application data allowed |
| RFC 5246 §6.2.3 "Record Payload Protection", with §6.2.3.1, §6.2.3.2, §6.2.3.3 (span sha256:fc6124c557eacc53) | read | ciphertext limit 2^14 + 2048; MAC input; CBC layout with explicit IV, padding rules, `bad_record_mac` for padding errors, the implementation note on timing; AEAD layout, additional data `seq_num + type + version + length`, expansion at most 1024, `bad_record_mac` |
| RFC 5246 §6.3 "Key Calculation" (span sha256:6e692febebda2ad8) | read | key block order: client MAC key, server MAC key, client key, server key, client IV, server IV; the AES_256_CBC_SHA256 note (128 octets) |
| RFC 5288 §3 "AES-GCM Cipher Suites" (span sha256:b610ff73a65a96ba) | read | 4-octet salt from the write IV and 8-octet explicit nonce that MAY be the sequence number; bad_record_mac for every GCM failure |
| RFC 7905 §2 "ChaCha20 Cipher Suites" (span sha256:8603211fca197427) | read | 12-octet nonce = IV XOR (4 zero octets, 8-octet sequence number); no explicit nonce; in DTLS the 64-bit value is epoch concatenated with the 48-bit sequence number; code points 0xCCA8 (ECDHE_RSA) and 0xCCA9 (ECDHE_ECDSA) |
| RFC 5289 §3 "Cipher Suites" (span sha256:7ee7532c647c8c84) | read | code points of the ECDHE GCM and CBC-SHA256/384 suites (0xC02B, C02C, C02F, C030; C023, C024, C027, C028); MAC is HMAC with the suite's SHA-2 hash |
| RFC 8422 §6 "Cipher Suites" (span sha256:4e0a45057b0dfcf7) | read by `rfc_grep` of the table lines only | code points of the ECDHE CBC-SHA suites (0xC009, C00A, C013, C014); the surrounding text was not read |
| RFC 6347 §4.1 "Record Layer" with §4.1.1, §4.1.1.1, §4.1.2 to §4.1.2.7 (span sha256:b4251fe51b929bb5) | read | header with epoch and uint48 sequence, version {254,253}; sequence numbers per epoch from zero; epoch increments at each ChangeCipherSpec, old-epoch records accepted until the handshake completes, MAY be kept for the MSL; sequence number and epoch must not wrap; one record per datagram at least, several allowed, none spans datagrams; PMTU guidance; MAC/nonce use epoch+sequence; bad records SHOULD be silently discarded; replay window procedure (minimum 32, 64 preferred, check first, update only after the MAC verified) |
| RFC 6347 §3.3 "Replay Detection" (span sha256:c1e366a454846fc5) | read | bitmap window, too-old and repeated records silently discarded |
| RFC 6347 §4.3.1 "Record Layer" (span sha256:9737b545de593c9f) | read | the DTLSCiphertext structures: same fields as DTLSPlaintext with the AEAD or block fragment |
| RFC 8448 §3 lines 154-871 "Simple 1-RTT Handshake" (cite: `RFC 8448 lines 154-871`, span sha256:353035b9ad848032) | read | the traffic secrets, the server handshake record, the client Finished record, NewSessionTicket, application data and alert records, all with the keys that protect them |
| RFC 9846 §4.3.10 "Early Data Indication" ¶15 to ¶17 (span sha256:f1910c9267c656ac) | read, those paragraphs only | an accepted early_data whose 0-RTT record fails to decrypt is `bad_record_mac`; a rejection lets the client resend |
| RFC 8448 errata (`rfc_errata RFC8448 status=all`) | read | eid 5645 (X25519 private keys in the traces are not the ones used) and eid 5720 (the traces offer DSA signature schemes): neither touches record protection, which uses the published traffic secrets and records only |

**Not read:** RFC 5246 Appendix A.6 (`mac_key_length`; the MAC key length equals the hash output by the §6.3 implementation
note, which was read), Appendix E (record version of a ClientHello), §7.2.2 (which alert for which record error), RFC 8422
beyond the table, RFC 9147, RFC 8449 (`record_size_limit`), RFC 9325 and RFC 10015 (they restrict TLS 1.2 key exchange and are
the handshake engines' business), the AEAD usage limits of TLS 1.2 (no text read), RFC 8446 (obsolete).

**Unverified claims, marked as such in the code and here**

- The alert for a record header with an undefined content type (`unexpected_message`, taken from RFC 9846 §5 for TLS 1.3)
  and for a major version other than 3 (`protocol_version`) in TLS 1.2 is a design choice, not read from RFC 5246.
- The TLS 1.2 suites for CBC with AES-256 and SHA-256, or AES-128 and SHA-384, are expressible in `Tls12Protection` but
  have no code point (no RFC read defines them), so no `Tls12Suite` exists for them.
- No `Tls12Suite::prf_hash`: the PRF hash of the SHA-1 CBC suites was not read; the TLS 1.2 engine owns that.

## Vectors and oracles

- **TLS 1.3: published vectors.** RFC 8448 section 3, byte for byte, both directions: the server handshake record (679
  octets: EncryptedExtensions, Certificate, CertificateVerify, Finished), the client Finished record, the
  NewSessionTicket record (server application key, sequence 0), the application data records and alert records (sequence
  1 and 2 for the server, 0 and 1 for the client), each opened and re-created by the crate. They fix the nonce (IV XOR
  sequence number), the additional data, the inner type and the traffic key/IV derivation.
- **TLS 1.2 (GCM, ChaCha20-Poly1305, CBC), DTLS 1.2: no published record vector.** RFC 5288, RFC 7905, RFC 5246 and RFC 6347
  contain none. The tests use an *independent construction in the test file*, written from the RFC text with the crate's
  own AES, GCM, ChaCha20-Poly1305, CBC and HMAC primitives (never with the record module's code), and compare the sender's
  output byte for byte. That tests the record layer's composition; it cannot catch a misreading shared by the
  construction and the code. Nothing was produced by an outside tool, so `docs/notes/oracles.md` has no new entry.
- KeyUpdate: RFC 8448 contains no KeyUpdate (`rfc_grep` found none), so the ratchet is checked against an independent
  `HKDF-Expand-Label(…, "traffic upd", …)` computed in the test. No published vector exists in the sources read.

## What the CBC record does and does not do (`Lucky13`)

Done: on receive, after CBC decryption the padding scan covers a fixed 255 positions (`cbc::check_tls12_padding`), and the
MAC is computed for *every* content length the padding could imply (up to 256 candidates, a function of the public record
length) by one running HMAC that is cloned and finalised at each candidate end; the true candidate is picked with masks
and the MAC octets are gathered from the decrypted buffer with masks over all candidate positions. The MAC header (which
holds the content length) is built from the length the padding claims, as data, not as control flow. Invalid padding
means "assume zero padding" (RFC 5246 §6.2.3.2). The padding verdict and the MAC verdict are combined with `&` and a failure
of either, or of both, is the one error `Alert(BadRecordMac)`; so are all length-based rejections (not a block multiple,
too short for the MAC). The number of hash absorbed octets and finalisations is a function of the record length only:
a unit test (`record_tls12::tests::cbc_work_does_not_depend_on_the_padding`) counts them with an instrumented hash for
many padding lengths, valid and invalid, and the counts are equal.

Not done: nothing is claimed about the *timing* of AES, SHA and the mask code on a real CPU; Rust has no constant-time
semantics, and `ct::eq` and the mask helpers are best effort (`src/ct.rs`); the optimiser may rewrite any of it; nothing
was measured. The cost is about 256 extra hash finalisations per record (hash clones, which are cheap but not free),
which is the price of having no block-level access to the hash; `Hmac` exposes `Clone` and `finalize` only. A record
longer than 2^14 after verification is `record_overflow`, decided only after the MAC verdict. The record-length check
(`record_overflow` from the header) is on public data. AEAD suites and TLS 1.3 do not have the problem; the engines should
prefer them.

## Decisions

- **Compression is not implemented**; `TLSCompressed` is the plaintext. A ClientHello offering only null compression is the
  engine's concern.
- **One receiving half per direction, sticky failure** (TLS): after any error other than `Truncated` every later `read`
  returns the same error.
- **`Truncated` is the only recoverable error**: the caller keeps the input. The over-length check (`record_overflow`) is made
  as soon as the 5 header octets are in, before the body is awaited.
- **Zero-length fragments**: refused on send for every type except application data (RFC 5246 §6.2.1, RFC 9846 §5.1/5.4),
  accepted on receive in TLS 1.2 (the engine may reject), refused on receive in TLS 1.3 for handshake and alert (RFC 9846 §5.4).
- **TLS 1.3 key limit**: `hard_limit` is the integer 23,726,566 (2^24.5 rounded down) for AES-GCM and `u64::MAX` for
  ChaCha20-Poly1305; `needs_key_update()` is true 1024 records before it, so the engine can send its `KeyUpdate`, which is a
  record under the old key. Counting records, not octets: every record counts as a full-size one, which is the
  conservative reading of "full-size records". The receiver does not enforce it (RFC 9846 §5.5 SHOULD NOT).
- **TLS 1.2 limits**: only the sequence number wrap is enforced (`u64::MAX` is never used). No GCM usage limit for TLS 1.2
  (nothing read); TLS 1.2 has no key update, so an engine should close or renegotiate (not offered) long before.
- **DTLS**: a sender keeps one state per epoch (retransmission of a flight that spans epochs); `retire_epochs_before` wipes
  old ones. The receiver keeps old epochs until retired. The replay window is per epoch, 64 by default, configurable from 64 to 65536
  (the RFC's minimum is 32; this crate does not offer 32). Duplicates, too-old, wrong-epoch, malformed and
  authentication-failed records are discarded; `open_datagram` never fails and the module cannot produce an alert.
- **Epoch 0 of DTLS is unauthenticated plaintext** by definition; a record whose epoch field is flipped to 0 is delivered as such.
  The engine must treat epoch-0 content as untrusted (it is the handshake's job). **Epoch 0 has no replay window in effect**
  (`dtlsfix`): the window never moves there, so a forged record cannot make genuine ones `TooOld`; a repeated epoch-0 number
  (last 64) is delivered flagged `DtlsReceived::repeat` and the engines use the flag only to avoid answering a duplicate as a
  retransmitted flight. Authenticated epochs keep the window (64 default).
- **DTLS record size**: DTLS records are not fragmented by the record layer; `max_plaintext_len(epoch)` tells the handshake
  layer how much fits within `pmtu - 13 - expansion`, and `write` refuses a record that would not fit.
- **CBC padding is always minimal on send** (`fragment_len` is exact); the receiver accepts any legal padding length.
- **Entropy**: only for CBC explicit IVs, through `Entropy` (a closure is enough), held by the sender (`set_entropy`).
- **Not implemented**: server-side skipping of undecryptable early data records after a rejected 0-RTT (RFC 9846 §4.3.10
  "Early Data Indication" was read only as far as ¶15 to ¶17, which say an *accepted* early_data must fail with bad_record_mac and
  say nothing about a skip budget; the rule for a rejection was not located): row `tls13_skip_rejected_early_data` in
  `ROADMAP.md`; `CCM` suites; DTLS 1.3.

## API for the handshake engines

All in `tlskit::record`. Everything is sans-I/O: bytes in, bytes out, no clock, no randomness (except the CBC IV source).
Errors: `tlskit::Error`; `Error::Alert(a)` means "send fatal alert `a` and close" for TLS; `Error::Truncated` means "append
more input and call again".

### Common

```rust
pub enum ContentType { ChangeCipherSpec, Alert, Handshake, ApplicationData }   // from_u8, to_u8
pub struct Received { pub content_type: ContentType, pub version: u16, pub data: Vec<u8> }
pub trait Entropy { fn fill(&mut self, out: &mut [u8]); }                      // blanket impl for FnMut(&mut [u8])
pub fn parse_tls_header(buf: &[u8]) -> Result<RecordHeader>                    // 5 octets; Truncated if shorter
pub const MAX_PLAINTEXT_LEN: usize;  TLS_HEADER_LEN; DTLS_HEADER_LEN;  TLS12_VERSION; DTLS12_VERSION; ...
```

### Handshake reassembly (TLS 1.2 and TLS 1.3 only)

```rust
let mut hb = HandshakeBuffer::new();                 // or with_limit(max_message_octets_including_header)
// for every Received with content_type == Handshake:
hb.push(&rec.data)?;                                  // Err(TooLong) over the cap, at the header if announced too long
while let Some(m) = hb.next_message()? { m.msg_type; m.encoded /* header+body, hash this */; m.body() }
// for every Received that is NOT Handshake:  hb.reject_interleaving(rec.content_type)?;   // unexpected_message
// before installing / ratcheting read keys:  hb.require_aligned()?;                       // unexpected_message
```

### TLS 1.2

```rust
// Key block: ask the PRF for suite.protection().key_block_len() octets (RFC 5246 6.3), then
let kb = suite.protection().split_key_block(&key_block)?;     // Tls12KeyBlock { client, server: Tls12WriteKeys }
// Suites: Tls12Suite::{EcdheEcdsaAes128GcmSha256, ..., EcdheRsaChaCha20Poly1305Sha256, EcdheRsaAes128CbcSha, ...}
//         .code() / ::from_code(u16) / ::ALL / .protection()
let mut tx = Tls12Sender::new();     tx.set_entropy(Box::new(my_rng));       // entropy only needed for CBC suites
let mut rx = Tls12Receiver::new();
tx.set_max_fragment(n)?;  tx.set_plaintext_version(0x0301);                  // optional
tx.write(ContentType::Handshake, &msg, &mut out)?;      // fragments to <= 2^14, plaintext until install
tx.write(ContentType::ChangeCipherSpec, &[1], &mut out)?;  // sent under the OLD state ...
tx.install(&kb.client)?;                                 // ... then switch (client role: client keys; server: server keys)
rx.install(&kb.server)?;                                 // on receiving the peer's ChangeCipherSpec
let (rec, consumed) = rx.read(&input)?;                  // Err(Truncated): keep input; Err(Alert(..)): fatal, sticky
```

The engine decides when a `ChangeCipherSpec` is acceptable and processes the `Finished` that follows under the new keys.
`next_sequence()`, `is_protected()` are for inspection.

### TLS 1.3

```rust
let mut tx = Tls13Sender::new();  let mut rx = Tls13Receiver::new();
tx.set_plaintext_version(0x0301);                         // only for the very first ClientHello (optional)
tx.write(ContentType::Handshake, &client_hello, &mut out)?;           // plaintext until a key is installed
tx.write_compat_change_cipher_spec(&mut out);                          // dummy CCS, never protected (RFC 9846 E.4)
rx.set_compat_ccs_allowed(true);   // after the first ClientHello is sent/received; false once the peer's Finished is processed
tx.install(Tls13Suite::Aes128GcmSha256, &traffic_secret)?;            // handshake secret, later application secret
rx.install(suite, &peer_traffic_secret)?;                              // call hb.require_aligned()? first
tx.write(ContentType::ApplicationData, data, &mut out)?;               // fragments; Handshake/Alert protected
tx.write_padded(ct, data, padding_octets, &mut out)?;
let (rec, n) = rx.read(&input)?;   // rec: Option<Received>; None = a dummy CCS was dropped; Err(Truncated)/Err(Alert(..))
// KeyUpdate (RFC 9846 4.7.3): write the KeyUpdate handshake message FIRST, then:
tx.key_update()?;                  // ratchet the sending secret ("traffic upd"), sequence restarts at 0
// on receiving a KeyUpdate message (seen in a record under the old key):  hb.require_aligned()?; rx.key_update()?;
tx.needs_key_update()              // true shortly before the usage limit: send a KeyUpdate now
```

`Tls13Suite::{Aes128GcmSha256, Aes256GcmSha384, ChaCha20Poly1305Sha256}`: `code()`, `from_code()`, `hash_len()` (the traffic
secret length), `key_len()`. A plaintext record after `install` is refused (`unexpected_message`) except the dummy CCS;
plaintext application data is refused always; the sender never writes application data unprotected.

### DTLS 1.2

```rust
let mut tx = DtlsSender::new();   tx.set_pmtu(Some(1200));   tx.set_entropy(..);   // pmtu = datagram payload budget
let mut rx = DtlsReceiver::new();                                                   // or with_window_size(n)
tx.write(0, ContentType::Handshake, &fragment, &mut datagram)?;   // ONE record in the given epoch; epoch 0 is plaintext
tx.write(0, ContentType::ChangeCipherSpec, &[1], &mut datagram)?;
let epoch = tx.advance_epoch(&kb.client)?;                         // after the CCS: epoch 1, sequence 0 (keys as for TLS 1.2)
tx.write(epoch, ContentType::Handshake, &finished, &mut datagram)?;
tx.max_plaintext_len(epoch)?;  tx.record_len(epoch, n)?;           // size handshake fragments against the PMTU
tx.write(0, ..)  // retransmission of an epoch-0 record is still possible until tx.retire_epochs_before(1)
let out = rx.open_datagram(&datagram);                             // never fails; out.records, out.discarded
rx.advance_epoch(&kb.server)?;                                     // on the peer's ChangeCipherSpec
rx.retire_epochs_before(e);                                        // when old-epoch records are no longer wanted
// out.records: DtlsReceived { epoch, sequence, content_type, version, data }
// out.discarded: DiscardReason::{Malformed, FutureEpoch, StaleEpoch, Overflow, Replay, TooOld, AuthenticationFailed}
```

`FutureEpoch` is the signal to buffer the datagram until `advance_epoch` has run. Also public: `parse_dtls_header`,
`split_datagram` (iterator over `(DtlsHeader, fragment)`), `ReplayWindow` (`check`, `mark`, `highest`, `size`). The DTLS
handshake layer (message fragmentation and reassembly, retransmission timers) is the DTLS engine's.

## Tests and the mutations that were run

Every mutation was applied, the named test run and seen to fail, and the mutation reverted (scripts outside the repository).

| Mutation | Killed by |
|---|---|
| `header13` without the sequence number; GCM explicit nonce `seq + 1`; ChaCha nonce without XOR; MAC header without the type | `tls12_gcm_chacha_record`, `tls12_cbc_hmac_record`, `dtls12_epochs_and_sequence` |
| CBC ignores the claimed padding length; CBC ignores the padding verdict (the record with a wrong length byte and a MAC valid under zero padding is accepted); short AEAD fragment gives a different error | `tls12_cbc_hmac_record`, `tls12_gcm_chacha_record` |
| CBC MAC loop runs only to the real candidate (work depends on the padding) | `record_tls12::tests::cbc_work_does_not_depend_on_the_padding` only (the integration tests cannot see work) |
| scan of 254 padding positions; early return on a padding failure (in `open_cbc` or on an oversized claim in `check_tls12_padding`); scan that stops at the first mismatch (`dtlsfix`, SHA-1, SHA-256 and SHA-384, success against failure paths, padding 255 and its farthest octet, oversized claims, a `cfg(test)` probe counting scanned positions) | `record_tls12::tests::cbc_work_does_not_depend_on_the_padding`; the 254 scan also `review_dtls::known_gap_cbc_equal_work_covers_success_sha1_sha384_and_oversized_claims` |
| fragment size `+ 1`; overflow checked after the body; TLS 1.2 failure not sticky; TLS 1.3 limit off by one | `record_limits_and_fragmentation` |
| TLS 1.3 nonce without sequence; plaintext accepted after keys; plaintext application data accepted; inner type taken from the last octet; CCS always dropped; AAD fixed; inner limit off by one | `tls13_record_protection` |
| label `"traffic upd"` misspelt; ratchet without sequence reset | `tls13_key_update` |
| key limit `>` for `>=`; update margin; generation limit | `record_tls13::tests::*` |
| DTLS nonce/AAD without epoch (send and receive); sequence not advanced; PMTU without header; retirement removed; future epoch classified as stale | `dtls12_epochs_and_sequence` |
| window marked before authentication or never; boundary off by one; slide not clearing; big jump not clearing | `dtls_replay_window` |
| handshake buffer without cap; announced length not checked; no interleaving check; message boundary off by one | `handshake_buffer_reassembly` |

## Open points and owner decisions

1. **Window size**: 64 by default, matching the RFC's preferred value; the owner may want 128 for lossy links.
2. **`Tls12Suite` for the RSA key exchange and DHE** are not offered (RFC 10015 deprecates them); only ECDHE suites exist here.
3. **Early-data skipping** (server, rejected 0-RTT) and the `record_size_limit` arithmetic are left to the TLS 1.3 engine and
   a ROADMAP row.
4. The CBC cost (256 hash finalisations per record) is acceptable for a legacy option; the owner kept D2.
