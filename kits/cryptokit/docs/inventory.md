# Inventory: where the primitives live today

Read on 2026-12-12 from `tlskit` at `cea4ff9` (clean tree), `rdpkit` at `83f83f4` and the siblings' checked-out trees.
Line counts are whole files, comments and unit tests included. None of these crates has a third-party dependency.

**A record from before the move, not the present state.** The `tlskit` modules below have since moved here, and Ed25519
has been built. The title and the sections are as read on that day.

What the crate still lacks against the protocols' algorithm lists (2026-12-16, owner's rule that it implements
everything a protocol supports) is in `docs/notes/protocol-coverage.md`; the "What sshkit needs that does not exist"
section at the end of this file is superseded there.

## tlskit: modules that move

"Uses" is what the module imports from its own crate. "Protocol callers" are the `tlskit` modules that stay. Test files
are under `tlskit/tests/`; data is under `tlskit/tests/data/`.

| Module | Lines | Uses | Protocol callers | Tests and vectors |
|---|---|---|---|---|
| `ct` | 293 | nothing | nearly all engines and record layers | `ct`, `constant_time`, `wipe`, `timing` |
| `error` | 197 | nothing | all (stays; `cryptokit` gets its own) | `error` |
| `hash` | 172 | `ct` | `tls*`, `resume`, `exporter`, `record_tls12`, `dtls_cookie` | `hash`, `audit_hash`, `hash_speed` |
| `sha1` | 135 | `ct`, `hash` | `record_tls10`, `record_tls12`, `tls10`, `tls10_server` | `hash`, `wycheproof` |
| `sha2` | 559 | `ct`, `hash` | TLS 1.2, 1.3 and DTLS keys, records and resumption | `hash`, `audit_hash`, `wycheproof` |
| `sha3` | 468 | `ct` | none | `sha3` (`sha3_oracle.txt`) |
| `md5` | 218 | `ct`, `hash` | `tls10`, `tls10_server` | `md5` |
| `hmac` | 72 | `ct`, `hash` | `tls13_keys`, `record_tls12`, `resume`, DTLS cookies | `hmac`, `wycheproof` (`hmac_sha*`) |
| `hkdf` | 146 | `ct`, `error`, `hash`, `hmac` | `tls13_keys`, `record_tls13`, `resume`, `exporter`, DTLS 1.3 | `hkdf`, `wycheproof` (`hkdf_*`) |
| `aead` | 79 | `error` | record layers, `dtls13_keys` | `aead` |
| `aes` | 745 | `ct`, `error` | `dtls13_keys`, `record_tls10`, `record_tls12` | `aes`, `aes_speed`, `audit_aead` |
| `cbc` | 231 | `aes`, `ct`, `error` | `record_tls10`, `record_tls12` | `audit_record`; protocol tests |
| `gcm` | 433 | `aead`, `aes`, `ct`, `error` | record layers, `dtls13_keys` | `gcm` (`rfc7714_gcm.txt`), `wycheproof` (`aes_gcm`), `audit_aead` |
| `chacha` | 534 | `aead`, `ct`, `error` | record layers, `dtls13_keys` | `chacha`, `wycheproof` (`chacha20_poly1305`), `audit_aead` |
| `mont` (private) | 399 | `ct` | none | through its users |
| `bignum` | 1063 | `ct`, `error`, `mont` | none | `bignum`, `audit_rsa`, `wipe` |
| `rsa` | 796 | `bignum`, `ct`, `error`, `mont` | `auth`, TLS 1.0 and 1.2 engines | `rsa`, `audit_rsa`, `wycheproof` (`rsa_*`), `wycheproof_extra` |
| `ffdhe` | 477 | `bignum`, `ct`, `error`, `mont` | `tls`, `tls13` | `ffdhe` (`rfc7919_q.txt`) |
| `x25519` | 165 | `ct`, `error`, `mont` | TLS and DTLS engines | `ec_x25519`, `audit_ec`, `wycheproof` (`x25519`) |
| `weier` (private) | 526 | `ct`, `error`, `mont` | none | through the curves |
| `p256`, `p384`, `p521` | 52 | `mont`, `weier` | TLS and DTLS engines | `ec_nist`, `ec_p521`, `wycheproof` (`ecdh_*`) |
| `ecdsa` | 584 | `ct`, `error`, `mont`, `weier` | `tls10_server` | `ec_ecdsa`, `audit_ec`, `audit_der`, `wycheproof`, `wycheproof_extra`, `pk_speed` |
| `mlkem` | 1311 | `ct`, `error`, `sha3`, **`tls::Random`** | `tls13_kem` | `mlkem` (`acvp/ML-KEM-*`, `wycheproof_mlkem/`) |
| `mldsa` | 2427 | `ct`, `error`, `hash`, `sha2`, `sha3` | none (through `signer`, `sigverify`) | `mldsa` (`acvp/ML-DSA-*`, `wycheproof_mldsa/`) |
| `lms` | 1499 | `ct`, `error`, `hash`, `sha2`, `sha3`, **`tls::Random`** | none | `lms`, `lms_sign` (`lms/rfc_vectors.txt`, `lms/acvp/`) |
| `xmss` | 1529 | `ct`, `error`, `hash`, `lms`, `sha2`, `sha3` | none | `xmss`, `xmss_sign` (`xmss/rfc9802_certs.txt`) |

About 15,000 of `tlskit`'s 61,000 lines, unit tests included. The mixed test files (`noleak`, `constant_time`,
`robustness`, `second_reader`) have to be split between the two repositories. Wycheproof files carry an Apache-2.0
licence file and ACVP files NIST's; both travel with the data.

**Couplings to cut:** `tls::Random` (used by `mlkem`, `lms`, `signer`) moves to a `random` module; the `Alert` variant
of `Error` stays behind; `record_tls12` has a unit test that reads `cbc`'s crate-private probe.

**Stay although they look like primitives:** `prf`, `sigverify` (TLS `SignatureScheme`), `signer` (the TLS servers'
`Signer` traits), `wire`, `auth`.

## Who calls tlskit from outside

| Caller | What it takes |
|---|---|
| `tlskit-pki` (published) | `ct`, `p256`, `p384`, `p521`, `sha2`, `rsa`, `mldsa`, `signer` |
| `tlskit-io`, `tlskit-cli` (published) | the engines, `error` |
| `pemkit/extras/pemkit-crypt`, `pemkit-cli` | `aes`, `cbc`, `hmac`, `sha1`, `sha2` |
| `certpath/extras/certpath-tlskit` | `sigverify`, hashes |
| `certpath/extras/certpath-fetch`, `rdpkit/tools` | TLS itself |

## Copies elsewhere

| Where | What | Note |
|---|---|---|
| `rdpkit/src/credssp.rs`, `mod crypto` | MD4, MD5, HMAC-MD5, RC4, CRC-32, SHA-256 | public API of the published `rdpkit` 0.1.0 |
| `rdpkit/src/kerberos.rs`, `mod crypto` | AES with its own tables, HMAC-SHA1-96, the Kerberos AES modes | public API; a second AES |
| `rdpkit/src/security.rs` | SHA-1, HMAC-SHA1, raw RSA `mod_pow`, DES | public API |
| `pemkit/extras/pemkit-crypt` | MD5, PBKDF2 | the rest comes from `tlskit` |
| `wimkit/src/sha1.rs` | SHA-1 | integrity checks only |
| `wasihost/crates/wasihost/src/sha1.rs` | SHA-1 | WebSocket accept only |
| `pekit/pekit-cli`, `sbkit/sbkit-cli` | SHA-1, SHA-256 | command-line tools; the libraries take a caller's hash |
| `vcxtoolkit/src/hash.rs` | SHA-256, MD5 | |
| `berkit/crates/berkit/tests/common` | SHA-256 | test helper |

`x509kit`, `berkit` and `certpath` hold no primitive of their own in their libraries. Not examined: crates of other product lines, upstream checkouts, and the Python projects
(`sigprim`, `aiossh` and the rest).

This table was built by searching for known constants and function names; a primitive written under another name would
not show.

## What sshkit needs that does not exist

From `sshkit/ROADMAP.md` (D3, D4) and its rows: Ed25519; AES-CTR; the RFC 3526 MODP groups (`ffdhe` has the TLS groups);
`bcrypt_pbkdf` with Blowfish. Also check when building: the `chacha20-poly1305` construction of SSH uses a different
nonce layout from RFC 8439, which `chacha::chacha20_block` may or may not express.
