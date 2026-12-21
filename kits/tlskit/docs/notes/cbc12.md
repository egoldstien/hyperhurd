# TLS 1.2 CBC-HMAC suites in the client (`tls12_cbc`)

Row: `tls12_cbc::cbc_hmac_suites` (ROADMAP M3). Code: `src/tls12_cbc.rs` (code points, parameters, `Config::with_cbc_suites`,
the shared random source), with small edits in `src/tls12_msg.rs` (`Bulk` gains four CBC variants and `mac_key_len`) and
`src/tls12.rs` (`TrafficKeys::mac_key`, key block split, `write_keys_of`, `Client::new` entropy hand-off).

## Sources read (tools returned these `cite:` lines' documents)

- RFC 5289 §3.1 (PROPOSED STANDARD, current, updated by RFC 10015): `_SHA256` / `_SHA384` code points C023, C024, C027, C028; the
  PRF is the TLS PRF with SHA-256 for `_SHA256` and SHA-384 for `_SHA384`, the MAC is HMAC with the same hash.
- RFC 8422 §6 table 3 (obsolete, superseded by RFC 9846; RFC 4492 is obsolete by it): `_CBC_SHA` code points C009, C00A, C013, C014.
- RFC 5246 §5 paragraph 3: the SHA-256 PRF is used for every suite defined before it, so the `_SHA` suites use SHA-256.
- RFC 5246 §6.3: key block order (client MAC, server MAC, client key, server key, client IV, server IV); the fixed IVs exist only
  for implicit-nonce AEADs, so CBC has none: every record carries an explicit IV (record layer, RFC 5246 §6.2.3.2, read for the
  record module in `docs/notes/record.md`).
- RFC 7366 §3: encrypt-then-MAC. **Not implemented.** The client never sends the `encrypt_then_mac` extension, so a server may not
  agree to it; a `ServerHello` carrying it is refused as an unsolicited extension (`unsupported_extension`). Not read: §4, the
  verified erratum on §3. Implementing it needs the MAC over the ciphertext in the record layer: a future row if a peer demands it.

Not from memory: every code point above was read through `rfc_read` / `rfc_grep` in this session.

## Design

- CBC suites are opt-in: not in `Config::default`; `Config::with_cbc_suites()` appends the eight after every present suite
  (SHA-256/384 MAC first, ECDSA before RSA, AES-128 before AES-256), so they are offered last. A caller may also list them by hand.
- Explicit IVs: `Client` draws them from the one `Random` the caller gave the handshake engine: for each record it lends that source to the
  sender (`Tls12Sender::write_with_entropy`, `tls12_cbc::Lent`), so no second owner and no `Rc<RefCell<..>>` is needed (that sharing made the
  engine `!Send`; `docs/notes/send.md`). The draws happen in the same order as before.
- Server `ServerHello` suite selection already requires the suite to be in the offered list.

## Mutation checks (each made the named tests fail; reverted)

1. `_SHA384` suite 0xC024 PRF Sha384 -> Sha256: key-block, handshake, tamper tests fail.
2. Client and server MAC key slices swapped in `derive_key_block`: handshake, key-block, tamper tests fail.
3. `write_keys_of` passing an empty MAC key: handshakes fail (`Tls12WriteKeys::new` length error).
4. Explicit-IV entropy replaced by zeros: `cbc_hmac_explicit_iv_is_fresh_per_record` fails.
5. `with_cbc_suites` inserting at the front: `cbc_hmac_offered_last_and_only_when_enabled` fails.
6. Record layer `mac_ok = true` (MAC verdict ignored): both tamper tests fail.
7. ServerHello unknown-extension arm accepting everything: `cbc_hmac_encrypt_then_mac_is_never_accepted` fails.

Tamper tests: the server-to-client direction flips every bit of every octet of a record on a full handshake (suite 0xC009; every
fifth bit for 0xC027 and 0xC024, a handshake per bit being the cost) and requires exactly `bad_record_mac` for the fragment, a fatal
alert 20 out, no data; header bits only require that nothing is delivered. The client-to-server direction flips every bit of
the fragment for all eight suites against an independently keyed `Tls12Receiver` at the right sequence number (the untampered
record is asserted accepted first, so the sweep cannot pass vacuously).

## Unverified / limits

The scripted server derives keys with the test-side PRF but uses the crate's `record` layer for CBC records (independently built
in `record::tls12_cbc_hmac_record`); there is no published TLS 1.2 CBC handshake trace here. Lucky13 is not fixed at the
instruction level (see `docs/notes/record.md`).
