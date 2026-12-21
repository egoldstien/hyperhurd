# dtls13: the DTLS 1.3 record layer

`src/dtls13.rs` (public) and `src/dtls13_keys.rs` (private), tests in `tests/dtls13.rs` (the record-layer rows; the rows of the
handshake, ACK, KeyUpdate and Connection ID keep their ignored stubs there). Matrix: `docs/compliance/rfc9147.tsv`; plan rows: the P1
rows of `ROADMAP.md` section M-DTLS. Sans-I/O: the caller supplies traffic secrets and epoch numbers and moves the octets.

## Status of the sources

RFC 9147 (DTLS 1.3, 2022-04): PROPOSED STANDARD, state current, obsoletes RFC 6347, updated by RFC 9853 (`rfc_info`). RFC 9846 is the
current TLS 1.3 (obsoletes RFC 8446). `rfc_errata RFC9147 status=all`: nine records, one verified (8100, editorial: ack(26) is
allocated) and eight reported; all read. The ones that touch this layer: 8141 (reported: the AEAD nonce uses the 64-bit sequence number
only, which the text of section 4 paragraph 16 itself says; implemented as that) and 8050 (reported: the sender epoch limit 2^48-1,
which the text of section 8 paragraph 6 already says; implemented). 8047, 8048, 8051, 8066, 8067, 8107 and 8108 concern KeyUpdate,
`message_seq`, the epoch table, the handshake and ACK: not this layer.

## Read (through `rfc_read`; line ranges of the mirror text)

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 9147 section 4, L347-963 (paragraphs 1 to 16, 4.1 to 4.5.3) | read | the unified header bits (`001CSLEE`), the optional connection ID, 8- or 16-bit sequence number, optional length, the whole header as AEAD additional data before record number encryption, the 64-bit sequence number (no epoch) as the AEAD sequence number, demultiplexing by the first octet, epochs, the reconstruction rule, record number encryption, transport mapping, anti-replay, invalid records, AEAD limits |
| RFC 9147 section 5.9, L1732-1740 | read | the label prefix is `dtls13`, no trailing space |
| RFC 9147 section 6.1, L1853-1966 | read | epoch values 0, 1 (early data), 2, 3, 4 and up; no cipher state for an epoch is a failed deprotection; the epoch never wraps |
| RFC 9147 section 8, L2132-2226 | read | the sender never lets the epoch exceed 2^48-1, a receiver does not enforce it; old receive keys are kept until a new-key record decrypts (the engine's call) |
| RFC 9846 sections 5.2 (L3540-3650), 5.3 (L3651-3683), 5.4 (L3684-3736), 5.5 (L3737-3755), 7.3 (L4211-4250) | read | the inner plaintext, the nonce (IV xor the sequence number padded on the left), zero padding scanned from the end, the key usage limit 2^24.5 for AES-GCM, `key` and `iv` labels |
| RFC 9001 section 5.4.4, L1344-1361 | read | the ChaCha20 header protection takes the first four octets of the sample as a little-endian counter (cited only to settle the byte order that RFC 9147 section 4.2.3 leaves unsaid) |
| RFC 9853 | `rfc_info` and a `rfc_grep` for unified, record number, epoch, replay | nothing in it changes the record layer; the only hit (section 8) is about replay of `path_response`. Not read in full |
| RFC 9147 sections 5 (except 5.9), 7, 9, 10 to 14 and appendices; RFC 9146; RFC 4303 section 3.4.3 | not read | handshake, ACK, Connection ID, the AEAD analysis of appendix B |

## What the module is

- `classify_first_octet`, `parse_record`, `split_datagram`: the demultiplexing (21, 22, 26 plaintext; `001xxxxx` ciphertext; 20, 23, 24, 25
  named `Legacy` for a caller that shares a port with DTLS 1.2, rejected like every other value), `PlaintextRecord`, `CiphertextRecord`.
- `reconstruct_epoch`, `reconstruct_sequence`: the rebuild of the 64-bit epoch and sequence number.
- `Dtls13Sender` (per-epoch keys and sequence numbers, `write_plaintext`, `write`, `needs_key_update`), `Datagram` (a record without a length
  field ends the datagram), `SealOptions` (S bit, L bit, padding).
- `Dtls13Receiver` (per-epoch keys, `ReplayWindow` and forgery counter; `open_datagram` returns accepted records, a reason per discarded
  record and `close_required`).
- `dtls13_keys::Protection`: key, IV and `sn_key` from a traffic secret with the `dtls13` prefix, the nonce and the record number mask.

## Decisions

- **The CID is a hook.** `set_connection_id` on both halves puts the value in the header and checks it on receipt (a different value
  discards the rest of the datagram, 4 paragraph 13). Negotiation, `NewConnectionId`, lookup and the matrix rows 4-13a to c, 9.x and 9.1-4 stay with the
  Connection ID row. RFC 9146 was not read, so the 255-octet bound is an assumption.
- **Epoch 0 has no window.** Nothing in epoch 0 is authenticated; a forged record with a huge sequence number would otherwise make the
  genuine ones too old (same reasoning as `record_dtls`). Plaintext records are returned as they come; the handshake reassembler absorbs duplicates.
- **The duplicate check follows deprotection** (4.5.1 paragraph 2) and the window moves only for a record that authenticated (paragraph 5). A
  damaged copy of a received record is `AuthenticationFailed`, not `Replay`, and counts as a forgery.
- **Forgery limit.** 2^36 for the three suites (4.5.3 paragraph 5), counted per key per epoch, lowerable with `set_forgery_limit` and never
  raisable. "Close" is `close_required` plus a receiver that stops: the caller closes. A key update advised at half the limit is this crate's choice (the
  RFC says "before" without a number). After a key update was initiated the engine may retire the old epoch (`retire_epochs_before`) instead.
- **Send limit.** The TLS 1.3 values (RFC 9846 section 5.5): 23,726,566 records for AES-GCM, none for ChaCha20-Poly1305 before the
  sequence wraps; the key update is due 1024 records early. They are constants in `dtls13_keys.rs`, equal to those of `record_tls13` (a unit test fixes the figures; the
  two copies are not linked in code because `record_tls13` is not ours to edit in this change).
- **ChaCha20 mask byte order.** RFC 9147 4.2.3 says "the first 4 bytes as the block counter". The counter is read little-endian
  (as RFC 8439 serialises the state, and as RFC 9001 5.4.4 says for QUIC); the independent computation (OpenSSL `enc -chacha20`, IV = the 16 sample octets) agrees.
- **Half-window tie.** The RFC says "numerically closest"; a tie takes the higher number (RFC 9000 appendix A.3 does the same). Not stated in RFC 9147.
- **Sequence numbers.** A plaintext record never carries more than 2^48-1; a protected epoch uses all of 64 bits but the sender stops at the key limit
  or at `u64::MAX` and never wraps. A sender never installs an epoch above 2^48-1; a receiver accepts any.
- **Epochs need not be consecutive** (epoch 1 is skipped without early data). Early data is never offered (D5), so epoch 1 is never installed.
- **Inner plaintext.** The type is the last non-zero octet; an all-zero plaintext, an unknown type (including 24, heartbeat), an empty alert or
  handshake content or more than 2^14 octets is a discard (RFC 9846 sections 5.4, applied to DTLS by analogy: unverified for DTLS 1.3; section 4 of RFC 9147 says the
  record formats are those of TLS 1.3 except where stated).
- **Ciphertext length.** At most 2^14 + 256 (RFC 9846 5.2), refused before decryption. RFC 9147 does not restate it: unverified for DTLS.
- **Secrets.** `Protection` has a redacting `Debug`, wipes its IV and `sn_key` on drop (best effort, `ct::zeroize`; the AEAD and AES keys wipe themselves), keeps no
  traffic secret; `Dtls13Received` shows only the length of its data. The record number mask is applied without a branch on a secret.

## Rows closed and rows left

Closed (`ok`): 4-2, 4-6a, 4-6b, 4-8a, 4-12a, 4-12b, 4.1-2a to c, 4.2.1-1b, 4.2.1-2a, 4.2.1-4, 4.2.1-5, 4.2.2-1 to 3, 4.2.3-10a, 4.2.3-10b, 4.3-2a,
4.3-2b, 4.5.1-1, 2a, 2b, 3, 5, 4.5.2-1a, 1c, 1d, 4.5.3-1a, 4a, 4b, 6.1-4, 6.1-5, 11-9. `partial`: 4.2.1-1a (the engine calls `retire_epochs_before`),
4.5.3-1b and 4c (the KeyUpdate that answers the signal is a later row). Left with their stubs: handshake framing, ACK, retransmission, cookie, KeyUpdate, post-handshake, alerts,
PMTU (4.3-1a/b, 4.4.x: no datagram size limit is given to `Datagram`), Connection IDs, RFC 9853. 4.2.1-3 (retransmit under the original epoch) is only made possible
by the per-epoch sender state; the retransmission engine is the ACK row.

## Evidence

`docs/notes/oracles.md` (the independent computation), `docs/notes/mutations-dtls13-record.md` (fifty mutants, all killed), the sweeps in
`tests/dtls13.rs` (every truncation and bit flip of a three-record datagram, 3,000 pseudo-random datagrams, a 256-value first-octet sweep,
all under `catch_unwind`). No third-party peer exists in the dev set (AGENTS.md invariant 10): the oracle is an independent computation, not an
interoperating implementation, and nothing here claims interoperability with another DTLS 1.3 stack.
