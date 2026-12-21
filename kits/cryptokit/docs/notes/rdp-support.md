# What `rdpkit` calls in `cryptokit` (round 12)

Written 2026-12-19 for the RDP, CredSSP and PKINIT support gaps listed in `rdpkit-needs-from-cryptokit.md`. Function names
only; the specification text stays in the specifications (`docs/sources.md` records what was read). Not FIPS validated; every
function below except the `credssp` ones is refused in the `fips-mode`.

## Call map

| Protocol step | Specification | `cryptokit` call |
|---|---|---|
| Standard Security: encrypt the client random for the Security Exchange | MS-RDPBCGR 5.3.4.1 | `rdpsec::encrypt_client_random(modulus_le, exponent_le, random)`; wire buffer is `bits/8 + 8` octets (`exchange_buffer_len`) |
| Server: recover the client random | 5.3.4.1 | `rdpsec::decrypt_client_random(modulus_le, exponent_le, private_exponent_le, wire)` (a plaintext above 32 octets is an error) |
| Session keys, MAC, key update (40, 56, 128 bit) | 5.3.5, 5.3.6, 5.3.7 | `rdpsec::session_keys`, `mac_signature`, `update_key` (RC4 from the caller through `StreamCipher`) |
| FIPS level | 5.3.5.2, 5.3.6.2 | `rdpsec::fips_keys`, `fips_mac_signature`, `FIPS_IV`, `des::TripleDes`, `cbc::encrypt_in_place` / `decrypt_in_place` (the caller keeps the IV chain across packets) |
| Proprietary certificate: hash and signature | 5.3.3.1.2, 5.3.3.1.3 | `rdpsec::proprietary_certificate_hash`, `signature_block`, `sign_proprietary_certificate`, `verify_proprietary_certificate`; the Terminal Services key of 5.3.3.1.1 is the caller's constant (public exponent 0xC0887B5B) |
| Little-endian conversions | 5.3.3.1, 5.3.4.1 | `rdpsec::reverse_octets` |
| Policy forms | | each of the above has an `_under_policy` variant (`Alg::RdpStandardSecurity`, `Alg::RsaNoPadding`) |
| Licensing: session keys | MS-RDPELE 5.1.2 | `rdplic::licensing_keys(client_random, server_random, premaster)` -> `LicensingKeys { mac_salt_key, encryption_key }` |
| Licensing: encrypt or decrypt a blob | 5.1.3, 5.1.4 | `rdplic::apply_rc4(&key, make_rc4, data)` / `crypt_rc4` (the caller's RC4; a fresh state per blob) |
| Licensing: MAC | 5.1.5 | `rdplic::mac`, `rdplic::verify_mac` (16 octets) |
| CredSSP: public-key binding (versions 5 and 6) | MS-CSSP 3.1.5 | `credssp::client_server_hash`, `server_client_hash`, `verify_*` |
| CredSSP: versions 2 to 4 | 3.1.5 | `credssp::legacy_server_echo`, `verify_legacy_server_echo` |
| CredSSP: `Encrypt` of the public key and credentials | 3.1.5 | `ntlm` sign and seal, or `kerberos` encryption (existing) |
| PKINIT: AS reply key from Diffie-Hellman | RFC 4556 3.2.3.1 | `kerberos::pkinit_dh_reply_key(dh_shared_secret, client_nonce, server_nonce, enctype)`; the shared secret from `dh`, `ffdhe` or `ecc` (the DH value is already padded to the modulus length, ECDH is the x coordinate, RFC 5349 4) |
| PKINIT: general | | `kerberos::octetstring2key`, `octetstring2key_seed`, `kerberos_camellia::octetstring2key` |

## Caller side (not in `cryptokit`, on purpose)

- TSRequest, NegoData, SPNEGO and every other DER; extracting the `SubjectPublicKey` octets from the TLS certificate.
- CMS `SignedData` and `KeyTransport` of PKINIT, X.509 path building, the RFC 8636 `OtherInfo` (the one-step hash KDF itself is `sp80056c`).
- RDS-TLS and RDSTLS framing, RDP-UDP and its DTLS (`tlskit`), the RDSAAD JWS, bulk compression.
- RC4 (the crate has none; `streamcipher::StreamCipher` is the plug), the CBC IV chain across FIPS packets.
- The `rc4-hmac` PKINIT seed length (RFC 4757 states none).

## Corrections to the gap analysis

- The Terminal Services public exponent is `5b 7b 88 c0` little-endian (0xC0887B5B), not 65537; a generated test key uses 65537.
- The 5.1.2 second pass uses the labels A, BB, CCC (not X, YY, ZZZ) with the randoms swapped.
- `cbc` needs no feature of its own: it is compiled under any block-cipher feature.
- The MS-RDPELE 4.4 and 4.5 dumps cannot test the schedule (they come from other sessions than 4.1 and 4.2).

## Mutation table

Each row: one hand-made change, the named test targets run with `--features full`, then reverted. 38 mutants, 38 killed, none
survived. `rsa-verify-no-beyond-check` was killed only by `a_signature_whose_decryption_has_a_64th_octet_does_not_verify`,
which was added for it (the first review found no test of the 64th octet). Driver: not in the repository (scratch).

| Mutation | Killed by |
|---|---|
| `rdplic`: second pass randoms not swapped | `the_keys_of_5_1_2`, `the_mac_of_5_1_5`, `rc4_of_licensing_data` |
| `rdplic`: first pass randoms swapped | the same three |
| `rdplic`: labels X, YY, ZZZ | the same three |
| `rdplic`: MAC pad1 0x36 -> 0x37 | `the_mac_of_5_1_5` |
| `rdplic`: MAC pad2 0x5c -> 0x5d | `the_mac_of_5_1_5` |
| `rdplic`: length prefix big-endian | `the_mac_of_5_1_5` |
| `rdplic`: length prefix omitted | `the_mac_of_5_1_5` |
| `rdplic`: salt key from the second block | `the_keys_of_5_1_2`, `the_mac_of_5_1_5` |
| `rdplic`: encryption key randoms swapped | `the_keys_of_5_1_2`, `rc4_of_licensing_data` |
| `rdplic`: encryption key from the third block | `the_keys_of_5_1_2`, `rc4_of_licensing_data` |
| `rdplic`: RC4 key length check inverted | `rc4_of_licensing_data` |
| `rdplic`: `verify_mac` compares 15 octets | `the_mac_of_5_1_5` |
| `rdplic`: policy checks the wrong `Alg` | `policy_and_debug` |
| `rdpsec`: buffer `bits/8 + 4` | `the_client_random_of_4_8_encrypts_and_decrypts`, `signing_the_hash_reproduces_the_published_signature`, `the_sample_of_4_9_signs_and_verifies`, `reverse_octets_is_an_involution`, `a_generated_512_bit_key_signs_and_exchanges_raw` |
| `rdpsec`: block last octet 0x01 -> 0x00 | `the_signature_block_layout`, `the_certificate_of_4_1_4_verifies_under_the_ts_key`, `signing_the_hash_reproduces_the_published_signature`, `the_sample_of_4_9_signs_and_verifies` |
| `rdpsec`: block 17th octet 0x00 -> 0xff | the same four |
| `rdpsec`: hash copied at offset 1 | the same four |
| `rdpsec`: client random not reversed | `the_client_random_of_4_8_encrypts_and_decrypts`, `the_policy_variants_apply_the_rules` |
| `rdpsec`: encrypt output not padded | `the_client_random_of_4_8_encrypts_and_decrypts` |
| `rdpsec`: decrypt without the tail check | `the_server_refuses_what_is_not_a_client_random` |
| `rdpsec`: verify without the beyond-63 check | `a_signature_whose_decryption_has_a_64th_octet_does_not_verify` |
| `rdpsec`: verify ignores the hash octets | `a_changed_certificate_or_signature_does_not_verify` |
| `rdpsec`: signature not padded to 72 | `signing_the_hash_reproduces_the_published_signature`, `the_sample_of_4_9_signs_and_verifies` |
| `rdpsec`: policy without `RsaNoPadding`, without `RdpStandardSecurity`, without the key check (3 rows) | `the_policy_variants_apply_the_rules` |
| `kerberos`: counter starts at 1 | `rfc_4556_appendix_b`, `the_other_enctypes_take_their_seed_length`, `the_reply_key_from_a_shared_secret_and_nonces` |
| `kerberos`: counter after `x` | the same three |
| `kerberos`: des3 seed 24 octets | `the_other_enctypes_take_their_seed_length` |
| `kerberos`: maximum seed off by one | `seed_lengths_are_bounded` |
| `kerberos`: nonces in the wrong order | `the_reply_key_from_a_shared_secret_and_nonces` |
| `kerberos`: AES seed half the key size | `rfc_4556_appendix_b`, `the_other_enctypes_take_their_seed_length`, `the_reply_key_from_a_shared_secret_and_nonces` |
| `credssp`: magic loses its NUL (first attempt did not compile; redone as NUL -> space) | `the_binding_hashes`, `the_magic_strings` |
| `credssp`: nonce and key swapped | `the_binding_hashes` |
| `credssp`: directions swapped | `the_binding_hashes`, `the_hashes_bind_every_input_and_differ_by_direction`, `verification_is_exact` |
| `credssp`: echo adds 2 | `the_echo_of_versions_2_to_4` |
| `credssp`: echo changes the last octet | `the_echo_of_versions_2_to_4` |
| `credssp`: server verifier uses the client hash | `verification_is_exact` |
| `credssp`: nonce not hashed | `the_binding_hashes`, `the_hashes_bind_every_input_and_differ_by_direction` |

Equivalent mutants: none found. Not mutated: the `_under_policy` wrappers beyond the three policy rows, `Debug` of
`LicensingKeys` (covered by `policy_and_debug` and `tests/noleak.rs`, not mutated).

## Not verified

The licensing and CredSSP values are oracle data written by the same author from the same text, not independent
implementations of the protocol; no live RDP server or client was used. The `unsafe`-free, constant-time claims rest on
`tests/secret_flow.rs` and review (`docs/notes/secret-flow.md`), not on measurement.
