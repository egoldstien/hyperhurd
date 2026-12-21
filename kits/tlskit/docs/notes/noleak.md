# noleak: no key, secret, ticket, pre-master or plaintext octet in Debug, Display or an Error

Row: M8 "No Debug output, Display text or Error payload contains a key, secret, ticket, pre-master or plaintext
octet; key and secret types have redacting Debug and are zeroised on drop where Rust allows". Test:
`noleak::no_secret_in_debug_or_error` in `tests/noleak.rs`, with the guards `noleak::the_inventory_covers_every_public_type_that_holds_octets`
and `noleak::every_type_that_owns_key_material_is_wiped_on_drop`.

## Sources

| Source | Status | What it gave |
|---|---|---|
| RFC 9846 Appendix C.1 (`RFC9846§C.1`) | read | It is "Random Number Generation and Seeding": nothing about diagnostics. The row's old anchor named it from an outline only; it does not state this obligation, which is `AGENTS.md` invariant 5 and the brief's rule 3, and the row anchor now says so |
| `rfc_search` for a rule against logging secrets in TLS | read (5 hits) | No hit in an RFC the project relies on states one. RFC 9850 (the SSLKEYLOGFILE format) is the opposite case, a deliberate export of secrets: `tls13::Secrets` and its accessors are that explicit export and are not `Debug` |

No protocol fact is used by the test; the wire values are the crate's own and the scripted peers of `tests/common/tls13_peer.rs` and
`tests/tls12_support/mod.rs`.

## Method

1. **Marked values.** `marked(seed, n)` gives `n` distinctive octets (none 0x00, 0xff or below 0x21, no equal neighbours). Each
   secret a test builds is marked, and every secret the scripted peer derives (traffic secrets, master secret, pre-master, write keys
   and IVs, verify_data both expected and received) is a mark too.
2. **The detector** (`leak_of`) looks, for every 5-octet window of a mark, for: the contiguous hex string (either case, any
   separators removed), a run of consecutive numbers in decimal (`[1, 2, 3]` and `{:#?}` one per line), a run in hex (`0xA5, ...`,
   `{:x?}`, `{:X?}`, `\xA5`), and the literal text when the window is printable. Each value is rendered with `{:?}`, `{:#?}`,
   `{:x?}` and `{:X?}`. `the_detector_finds_every_rendering_of_a_marked_value` proves the detector sees each form.
3. **Types.** `INVENTORY` is the reviewed list of every public type found in `src/` that owns octets (`Vec<u8>`, `[u8; N]`, a
   `Secret`, boxed state) or whose name or fields say key, secret, ticket, psk, cipher, cookie, session, plaintext, random, mac, salt,
   seed, token, entropy, sender, receiver, exporter, generator, store, keys or engine. The scan
   (`the_inventory_covers_every_public_type_that_holds_octets`) reads `src/*.rs` without comments or `#[cfg(test)]` items and fails
   for a type that is missing from the table and for an entry the scan no longer finds. Macro-generated types are listed by their
   `$name`. A type is classed Secret, Plaintext, NoDebug or Public.
4. **Secret and Plaintext** entries are built (many through a whole scripted handshake) and their Debug checked; `Coverage` fails the
   test if a classified entry was never exercised. **NoDebug** entries (`Hmac`, `Sha1`, `Sha2` family) are checked by a compile-time
   probe, so adding a `Debug` to one fails until it is classed and tested. **Public** entries are wire values or configuration and
   may print; each has a reason in the table.
5. **Errors.** `Error` is `Copy`, so a payload cannot own text (`error_payloads_are_static_by_type`; a `String` variant would not
   compile); `Alert` and `DiscardReason` likewise. Display and Debug of every `Error` shape and all 256 alert codes are checked for
   fixed text. Error paths are driven with a secret-bearing context and every Display and Debug of the error, of the engine and of
   the queued actions is searched (engines covered: TLS 1.3 client and server, TLS 1.2 client and server, each at message level and over records;
   the server's own draws are recorded so its ephemeral secrets and the pre-master are marks too; a client that offers a TLS 1.3 ticket to a server
   that ignores it, a ticket for another server name): a TLS 1.3 Finished mismatch (three octet positions), a TLS 1.2 Finished mismatch at message level
   and over records, a forged TLS 1.2, TLS 1.3 and DTLS record (the receiver fails closed and repeats the same error), a wrong PSK
   binder (`verify_psk_binder`: the resumption with a wrong ticket), a wrong-length resumption secret, key and scalar errors.
6. **Zeroise on drop.** Wiping is not observable from outside the crate, so `every_type_that_owns_key_material_is_wiped_on_drop`
   checks the source: each Secret, NoDebug and Plaintext entry has a verdict: its own `impl Drop` whose body wipes, or ownership
   only through a named holder that has one (the owner's declaration must name it), or a stated reason it is not key material.
   Behaviour of the wiping guards themselves is covered by the unit tests in `src/ct.rs` (`observe`) and `tests/wipe.rs`.

## Leaks found and fixed (minimal `src` changes)

Each was found by the test failing first (red), then fixed with a hand-written `Debug` that shows lengths only.

| Type | What printed | Fix |
|---|---|---|
| `resume::Offer12` | the cached session id and the ticket as decimal arrays | `Debug` shows the lengths |
| `resume::PskIdentity`, `OfferedPsks`, `DecodedOfferedPsks` | ticket identities and binders | `Debug` shows lengths and counts |
| `record::Received`, `record::DtlsReceived` | the decrypted fragment: application data | `Debug` shows `data_len` |
| `tls12::Event`, `tls13::Event` | `ApplicationData(Vec<u8>)`: application data | `Debug` shows `ApplicationData(N octets)` |
| `record::HandshakeBuffer`, `HandshakeMessage`, `tls13::MessageBuffer` | decrypted handshake octets, which include a TLS 1.3 `NewSessionTicket` | `Debug` shows lengths |

Not leaks: every other Secret-class type already had a redacting Debug (the existing per-type assertions in `tests/resume.rs`,
`tests/tls13.rs`, `tests/tls12.rs` and `tests/dtls_cookie.rs` are kept; this file covers all of them in one place and the engines'
error paths).

## Owner decisions

* **DTLS handshake containers print.** `dtls_frag::{Message, Reassembler, FlightBuffer}` and `dtls_cookie::Transcript` keep a derived
  `Debug` over handshake message octets. In DTLS 1.2 (as in TLS 1.2) a `NewSessionTicket` precedes `ChangeCipherSpec`, so a ticket in
  these containers is on the wire in the clear, and the Finished `verify_data` is not key material; they are classed Public. If the
  owner wants them redacted like `HandshakeBuffer` it is a one-line `Debug` each (the DTLS rows are being edited concurrently, so it
  was not done here).
* **`wire::Writer`** (generic octet builder) is classed Public: it is a container the caller fills. The crate never puts a secret in one.
* **Plaintext is not wiped on drop.** `Received`, `DtlsReceived` and the `Event`s hand the caller an owned `Vec<u8>`; the caller owns
  it. The row says "where Rust allows".
* **Handshake messages in `Action::SendHandshake` and `Output::Handshake`** print (the client's own Finished and key shares are
  protocol output). They carry no secret.

## Types that landed while this was written

The branch was merged with `main` three times; each merge brought engines (`tls12_server`, `tls13_server`, `tls13_resume`). The
inventory test failed at once for each new public type, which is its purpose: the owner must add every later engine type to
`INVENTORY` (and `WIPES`) with a class, and give a secret-holding one a case in `tests/noleak.rs`.

## Classified after merge

`tls12_resume::Resume12` (resume12) is Secret and covered by `tls12_resumption`: a full handshake issued a ticket, then a resumed
handshake against the scripted abbreviated flight (and one with a corrupted server Finished), with the main secret, ticket, write keys
and exported value as marks. Later types of that module need the same treatment.

The combined client `tls::Client` is covered against the TLS 1.3 and TLS 1.2 servers with every draw of its `Random` seam as a mark
(a failing source gives a fixed-string error).

## Limits of the scan

The scan is a heuristic on declarations: a secret-holding type whose name and fields carry none of the listed words and own no byte
buffer would not be flagged. The word list was widened after the first run showed `DtlsReceiver` slipping through (its fields are
epochs, not keys); the name words (`sender`, `receiver`, `exporter`, `generator`, `store`, `keys`, `engine`) catch that shape. A type
re-exported from a private module is scanned in its defining file. An enum is scanned by its variants' payloads.

## Inventory

| File | Type | Class | Holds |
|---|---|---|---|
| `tls12_resume.rs` | `Resume12` | Secret | a cached Session12: main secret, ticket |
| `tls.rs` | `Client` | Secret | the combined client over the TLS 1.2 and TLS 1.3 engines |
| `tls.rs` | `Config` | Public | caller configuration: versions, suites, names, ALPN |
| `tls.rs` | `ConfigBuilder` | Public | caller configuration before validation |
| `tls.rs` | `ConfigError` | Public | a fixed reason |
| `tls.rs` | `Event` | Plaintext | ApplicationData |
| `tls.rs` | `ExtendedMainSecret` | Public | a policy name |
| `tls.rs` | `RandomError` | Public | a unit error |
| `tls12.rs` | `Offered` | Public | what a ClientHello offered: extension types |
| `tls13.rs` | `LegacyOffer` | Public | TLS 1.2 suite code points |
| `tls13_resume.rs` | `ResumeConfig` | Secret | a Ticket13 and the clock |
| `tls13_server.rs` | `Server` | Secret | the engine over the record layer |
| `tls13_server.rs` | `ServerConfig` | Public | caller configuration: names, ALPN, the retry cookie as sent |
| `tls13_server.rs` | `ServerExtension` | Public | EncryptedExtensions choices, as sent |
| `tls13_server.rs` | `ServerHandshake` | Secret | the key schedule |
| `tls13_server.rs` | `ServerInputs` | Secret | the ephemeral private keys |
| `tls13_server.rs` | `ServerSecrets` | Secret | every traffic secret |
| `aes.rs` | `Aes` | Secret | expanded round keys |
| `bignum.rs` | `Uint` | Secret | RSA private exponent, ECDSA scalars |
| `chacha.rs` | `ChaCha20Poly1305` | Secret | key |
| `chacha.rs` | `Poly1305` | Secret | one-time key |
| `dtls_cookie.rs` | `CookieGenerator` | Secret | the cookie secrets |
| `dtls_cookie.rs` | `ClientHelloFields` | Public | borrowed wire fields of a ClientHello |
| `dtls_cookie.rs` | `CookieExchange` | Public | a counter and the cookie the server sent in the clear |
| `dtls_cookie.rs` | `HelloVerifyRequest` | Public | the cookie, sent in the clear |
| `dtls_cookie.rs` | `Transcript` | Public | handshake messages of the first flights, as on the wire |
| `dtls_cookie.rs` | `Verdict` | Public | a HelloVerifyRequest body or Proceed |
| `dtls_frag.rs` | `FlightBuffer` | Public | outgoing handshake fragments, as on the wire |
| `dtls_frag.rs` | `Message` | Public | a reassembled DTLS handshake message (owner decision, see the note) |
| `dtls_frag.rs` | `Reassembler` | Public | DTLS handshake fragments (owner decision, see the note) |
| `error.rs` | `Alert` | Public | a one-octet code point |
| `exporter.rs` | `Tls12Exporter` | Secret | master secret |
| `exporter.rs` | `Tls13Exporter` | Secret | exporter_secret |
| `gcm.rs` | `$name` | Secret | Aes128Gcm and Aes256Gcm: round keys and hash subkey |
| `hash.rs` | `Digest` | Secret | a hash or MAC output, which may be a binder or a verify_data |
| `hmac.rs` | `Hmac` | NoDebug | the keyed inner and outer states |
| `record.rs` | `ContentType` | Public | a code point |
| `record.rs` | `HandshakeBuffer` | Plaintext | decrypted handshake records, which may hold a TLS 1.3 NewSessionTicket |
| `record.rs` | `HandshakeMessage` | Plaintext | one decrypted handshake message |
| `record.rs` | `Received` | Plaintext | a decrypted record: application data |
| `record_dtls.rs` | `DtlsReceived` | Plaintext | a decrypted record: application data |
| `record_dtls.rs` | `DtlsReceiver` | Secret | per-epoch read keys |
| `record_dtls.rs` | `DtlsSender` | Secret | per-epoch write keys |
| `record_tls12.rs` | `MacAlg` | Public | a hash name |
| `record_tls12.rs` | `Tls12KeyBlock` | Secret | both directions' write keys |
| `record_tls12.rs` | `Tls12Protection` | Public | a suite description |
| `record_tls12.rs` | `Tls12Receiver` | Secret | read keys |
| `record_tls12.rs` | `Tls12Sender` | Secret | write keys |
| `record_tls12.rs` | `Tls12WriteKeys` | Secret | MAC key, encryption key, fixed IV |
| `record_tls13.rs` | `Tls13Receiver` | Secret | traffic secret, key, IV |
| `record_tls13.rs` | `Tls13Sender` | Secret | traffic secret, key, IV |
| `resume.rs` | `DecodedOfferedPsks` | Secret | ticket identities and binders |
| `resume.rs` | `MemorySessionStore` | Secret | tickets and sessions |
| `resume.rs` | `NewSessionTicket` | Secret | ticket and nonce |
| `resume.rs` | `Offer12` | Secret | session id and ticket |
| `resume.rs` | `OfferedPsks` | Secret | ticket identities and binders |
| `resume.rs` | `PskIdentity` | Secret | a ticket |
| `resume.rs` | `PskKeyExchangeMode` | Public | a code point |
| `resume.rs` | `Secret` | Secret | a PSK or resumption secret |
| `resume.rs` | `Session12` | Secret | main secret, session id, ticket |
| `resume.rs` | `Ticket12` | Secret | ticket |
| `resume.rs` | `Ticket13` | Secret | PSK and ticket |
| `rsa.rs` | `RsaPrivateKey` | Secret | d |
| `rsa.rs` | `RsaPublicKey` | Public | n and e |
| `sha1.rs` | `Sha1` | NoDebug | a hash state: absorbs the HMAC key pads and secret inputs |
| `sha2.rs` | `$name` | NoDebug | Sha224 to Sha512_256: hash states |
| `sigverify.rs` | `PublicKeyMaterial` | Public | a public key |
| `tls12.rs` | `Client` | Secret | the engine over the record layer |
| `tls12.rs` | `Config` | Public | caller configuration: names, suites, a session id as sent |
| `tls12.rs` | `Event` | Plaintext | ApplicationData |
| `tls12.rs` | `Handshake` | Secret | master secret, pre-master, keys |
| `tls12.rs` | `Output` | Secret | handshake messages and TrafficKeys |
| `tls12.rs` | `TrafficKeys` | Secret | write key and fixed IV |
| `tls12_msg.rs` | `CipherSuite` | Public | a code point |
| `tls12_msg.rs` | `Bulk` | Public | a cipher name |
| `record_tls13.rs` | `Tls13Suite` | Public | a suite name |
| `tls12_msg.rs` | `ClientHelloParams` | Public | ClientHello fields as sent |
| `tls12_msg.rs` | `EcdheServerKeyExchange` | Public | the server's ephemeral public key and signature |
| `tls12_msg.rs` | `KeyExchange` | Public | a name |
| `tls12_msg.rs` | `ServerHello` | Public | ServerHello fields as received |
| `tls12_msg.rs` | `SuiteParams` | Public | a suite description |
| `tls12_server.rs` | `Credential` | Secret | the RSA decryption key and the caller's signer |
| `tls12_server.rs` | `Server` | Secret | the engine over the record layer |
| `tls12_server.rs` | `ServerConfig` | Secret | credentials |
| `tls12_server.rs` | `ServerHandshake` | Secret | master secret, pre-master, keys |
| `tls13.rs` | `Action` | Secret | handshake messages and TrafficKeys |
| `tls13.rs` | `CipherSuite` | Public | a code point |
| `tls13.rs` | `ClientExtension` | Public | ClientHello extension choices, as sent |
| `tls13.rs` | `ClientInputs` | Secret | the ephemeral private keys |
| `tls13.rs` | `Config` | Public | caller configuration |
| `tls13.rs` | `Handshake` | Secret | the key schedule |
| `tls13.rs` | `Secrets` | Secret | every traffic secret |
| `tls13.rs` | `TrafficKeys` | Secret | secret, key, IV |
| `tls13_client.rs` | `Client` | Secret | the engine over the record layer |
| `tls13_client.rs` | `Event` | Plaintext | ApplicationData |
| `tls13_keys.rs` | `Secret` | Secret | a traffic secret or key |
| `tls13_msg.rs` | `MessageBuffer` | Plaintext | decrypted handshake records |
| `weier.rs` | `PublicKey` | Public | a curve point |
| `weier.rs` | `SecretKey` | Secret | the P-256 and P-384 private scalars |
| `weier.rs` | `SharedSecret` | Secret | the ECDH output |
| `wire.rs` | `Writer` | Public | a generic octet builder; the crate never writes a secret into one |
| `x25519.rs` | `SecretKey` | Secret | the X25519 private key |
| `x25519.rs` | `SharedSecret` | Secret | the X25519 output |

## Mutation checks

Each was applied to the library, the test run, and the change reverted. Every one failed the test named.

| Mutation | Failed with |
|---|---|
| `x25519::SecretKey` Debug prints its octets | `x25519::SecretKey leaks x25519 secret` |
| `tls13_keys::Secret` Debug prints its octets | `tls13_keys::Secret leaks secret` |
| `Tls12WriteKeys` Debug adds the encryption key | `Tls12WriteKeys gcm128 leaks enc key16` |
| `Ticket13` Debug adds the ticket | `Ticket13 leaks ticket` |
| `tls12::Event` Debug prints the data | `tls12::Event::ApplicationData leaks plaintext` |
| `tls13::Event` Debug prints the data | `tls13::Event::ApplicationData leaks plaintext` |
| `Received` Debug prints the data | `Received (TLS 1.2) leaks plaintext` |
| `tls12::Handshake` Debug prints the expected server verify_data | `tls12::Client leaks expected verify_data` |
| a new `pub struct Leaky { pub secret_key: Vec<u8> }` after a `#[cfg(test)]` module in `ct.rs` | `ct.rs::Leaky ... not in INVENTORY` (the first version of the scan stopped at the test module and missed it; fixed) |
| `Offer12` with its original derived Debug (before the fix) | `Offer12 leaks ticket12` |
| `Ticket13`'s `Drop` stops wiping | `not wiped on drop as claimed` |
| `tls13_server::ServerInputs` Debug prints the X25519 secret | `ServerInputs leaks server x25519` |
| `tls13_server::ServerHandshake` Debug prints the master secret | `ServerHandshake leaks master` |
| `ResumeConfig` Debug prints the PSK of its ticket | `ResumeConfig leaks psk` |
| `tls::Event` Debug prints the data | `tls::Event leaks plaintext` |

## The legacy TLS 1.0 and 1.1 family (2026-12-05)

`md5::Md5` (`NoDebug`, wiped on drop), `tls10::Client`, `tls10::Event`, `tls10_server::{Server, ServerConfig, Credential, ServerKey}` are in the inventory; `tls10::Config` and `tls10::Offered`
are public configuration. The probe (`tls10_family` in `tests/noleak.rs`) completes handshakes of both versions with marked RSA and ECDSA keys, the master secret and marked application data,
and checks the `Debug` of the client, the server, their configuration, credential and key, every event, and the error and server state after a corrupted record. The server types got redacting `Debug`
impls for this (their keys have none of their own). Not marked: the ephemeral ECDH secrets and the pre-master secret (the random source of this probe is not logged, unlike the TLS 1.2 probe's).
