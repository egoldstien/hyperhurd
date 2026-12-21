# dtls_frag: DTLS 1.2 handshake framing

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 6347 §4.2.2 (L995-1072) | read | Header is msg_type, uint24 length, uint16 message_seq, uint24 fragment_offset, uint24 fragment_length; first message has seq 0, +1 per new message, retransmission reuses seq; next_receive_seq: equal processed, lower MUST be discarded, higher SHOULD be queued but MAY be discarded |
| RFC 6347 §4.2.3 (L1073-1113) | read | Ranges contiguous, each not larger than the maximum fragment size, SHOULD NOT overlap; same message_seq, `length` repeated in every fragment; receiver MUST buffer and MUST handle overlapping ranges (PMTU change) |
| RFC 6347 §4.2.6 (L1389-1400) | read | Hashes include message_seq, fragment_offset, fragment_length, but the Finished MAC is computed as if each message were one fragment; initial ClientHello and HelloVerifyRequest are excluded |
| RFC 6347 errata (`rfc_errata status=all`) | read | 9 reported, 0 verified; eid 8089 reorders the §4.2.2 select cases only |
| RFC 6347 §4.1.1, §4.2.4, §4.2.5 | not read | datagram size rule, retransmission, flight definition: unverified here; the caller passes PMTU and record overhead |
| RFC 9147 | not read | DTLS 1.3 only; obsoletes RFC 6347 in the RFC Editor graph, so no current text restates DTLS 1.2 |

cite: RFC 6347 §4.2.2 "Handshake Message Format" (2012-01, PROPOSED STANDARD, OBSOLETE by RFC9147), https://www.rfc-editor.org/rfc/rfc6347.html#section-4.2.2, span sha256:f788bfc1a8de00d4. (§4.2.3 and §4.2.6 were read with the same tool; their cite lines were not requested separately.)

## Decisions

- The RFC says nothing about overlapping fragments with different bytes. Decision: refuse the fragment with `Error::Invalid` and keep what is buffered (the check runs before any write). Rationale: an attacker able to inject into the handshake cannot overwrite already received octets.
- Stale (below next_receive_seq) is `Accepted::Stale`, not an error (MUST discard). Beyond the window, over the byte cap or over the range cap is `Accepted::Dropped` (MAY discard).
- Memory: each partial message is charged at its declared length when its first non-empty fragment arrives (the buffer is allocated at once), so total memory is at most `max_buffered_bytes` plus 4 KiB of range bookkeeping per message. The awaited message evicts the farthest future messages to fit; a future message never evicts anything. A zero-length-body fragment of a non-empty message allocates nothing.
- `length`, `msg_type` changes between fragments of one message_seq are errors; `max_message_len` is checked before allocation.
- Sequence comparison is modular (distance below 0x8000 is "ahead"), so message_seq wrap is safe; `max_future_messages` must be below 0x8000.
- `max_fragment` counts the 12-octet header; `max_fragment_for_mtu(pmtu, record_overhead)` only subtracts. The caller decides what overhead contains.
- The ROADMAP row `DTLS handshake header with message_seq ...` stays `[open]` because its stub `dtls::handshake_message_format_and_reassembly` lives in `tests/dtls.rs`, which belongs to the handshake agent; five `[ok]` rows with `dtls_frag::` tests record what is built. The engine decides how to use them (packing messages into one record is not done here).

## Mutation checks (each applied once, the named tests failed, then reverted)

- conflict comparison disabled: `conflicting_overlap_is_refused_and_changes_nothing`
- step = max_fragment (header not subtracted): `fragments_fit_and_cover_for_every_size`, `mtu_arithmetic`, `flight_buffer_...`
- stale threshold 0x8000 -> 0xffff: `delivery_waits_for_next_receive_seq`, `memory_caps`
- window `>` -> `>=`: `memory_caps`
- length-change check disabled: `length_type_and_range_changes_are_refused`; msg_type check likewise
- buffered accounting removed: nine tests
- transcript form with message_seq 0: `transcript_form_ignores_fragmentation`
- range cap off by one: `many_disjoint_ranges_are_bounded`
- parse-time past-length check removed: `header_layout_and_round_trip`
- eviction loop removed, future byte-cap check removed, max_message_len check removed: `memory_caps`
- range merge not joining adjacent ranges: seven tests
