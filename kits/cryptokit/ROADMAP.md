# cryptokit obligation matrix

`Status | Obligation | Anchor | Test`. `[ok]` means the test it names passes and would fail if the behaviour
regressed; `[open]` means unbuilt, with an `#[ignore]` stub. `tests/roadmap_rows.rs` checks both. Anchors name the
document; the section citations travel with the moved code and are recorded in `docs/sources.md` as each row is built.

## Crate rules

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `crate.no_deps`: the manifest declares no dependency of any kind | AGENTS.md invariant 2 | `tests/smoke.rs::manifest_declares_no_dependency` |
| [ok] | `crate.no_unsafe`: the lint table forbids `unsafe` | AGENTS.md invariant 7 | `tests/smoke.rs::manifest_forbids_unsafe` |
| [ok] | `crate.no_std`: the library is `no_std` | AGENTS.md invariant 7 | `tests/smoke.rs::library_is_no_std` |
| [ok] | `crate.api_paths`: every public path of the `tlskit` 0.1.0 primitive modules exists at the same path here, so that `tlskit` can re-export it (M3) | `tlskit` 0.1.0 `src/lib.rs` | `tests/api_paths.rs::paths_of_tlskit_0_1_exist` |

## Base and hashes (M1)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `base.ct`: constant-time comparison and selection, and best-effort wiping | AGENTS.md invariant 5 | `tests/base.rs::ct` |
| [ok] | `base.error`: the crate's error type carries no TLS alert and no input octet | AGENTS.md invariant 6 | `tests/base.rs::error` |
| [ok] | `base.random`: randomness comes through a caller's `Random`, and its failure fails the operation | AGENTS.md invariant 8 | `tests/base.rs::random` |
| [ok] | `hash.sha1`: SHA-1, one-shot and streaming | FIPS 180-4; RFC 3174 | `tests/hash.rs::sha1` |
| [ok] | `hash.sha2`: SHA-224, SHA-256, SHA-384, SHA-512 | FIPS 180-4 | `tests/hash.rs::sha2` |
| [ok] | `hash.sha3`: SHA3-224 to SHA3-512, SHAKE128, SHAKE256 | FIPS 202 | `tests/hash.rs::sha3` |
| [ok] | `hash.md5`: MD5, legacy and opt-in | RFC 1321 | `tests/hash.rs::md5` |
| [ok] | `hash.md4`: MD4, legacy and opt-in (feature `md4`); the NTOWFv1 vector of MS-NLMP | RFC 1320; RFC 6150; MS-NLMP 4.2.2.1.2 | `tests/hash.rs::md4` |
| [ok] | `hash.md2`: MD2, legacy and opt-in (feature `md2`), with erratum 555 | RFC 1319 | `tests/hash.rs::md2` |
| [ok] | `hash.sha512t`: SHA-512/t for any t below 512 but 384, any bit length | FIPS 180-4 5.3.6 | `tests/hash.rs::sha512_t` |
| [ok] | `hash.blake2`: BLAKE2b and BLAKE2s, any output length, keyed (feature `blake2`) | RFC 7693 | `tests/hash.rs::blake2` |
| [ok] | `hash.sp800_185`: cSHAKE, KMAC, KMACXOF, TupleHash, TupleHashXOF at 128 and 256 (feature `cshake`); the KMAC KDF | SP 800-185; SP 800-108 Rev. 1 4.4 | `tests/hash.rs::sp800_185` |
| [ok] | `mac.hmac`: HMAC over any hash of the crate | RFC 2104; FIPS 198-1 | `tests/hash.rs::hmac` |
| [ok] | `kdf.hkdf`: HKDF extract and expand | RFC 5869 | `tests/hash.rs::hkdf` |
| [ok] | `kdf.pbkdf2`: PBKDF2 over HMAC of any hash and PBKDF1; the iteration cap is a `Policy` (feature `pbkdf2`) | RFC 8018 5.1, 5.2; SP 800-132 | `tests/hash.rs::pbkdf2` |
| [ok] | `kdf.kbkdf`: SP 800-108 counter, feedback and double-pipeline modes over any `Prf` (feature `kbkdf`) | SP 800-108 Rev. 1 4.1 to 4.3; RFC 8009 | `tests/hash.rs::kbkdf` |
| [ok] | `kdf.prf_plus`: IKEv2 `prf+` over any `Prf` (feature `ikeprf`) | RFC 7296 2.13 | `tests/hash.rs::prf_plus` |
| [ok] | `kdf.tls_prf`: the TLS 1.0 to 1.2 pseudorandom functions, generic over the hash (feature `tlsprf`) | RFC 5246 5; RFC 2246 5 | `tests/hash.rs::tls_prf` |
| [ok] | `kdf.ssh_kdf`: the SSH key derivation, generic over the hash (feature `sshkdf`) | RFC 4253 7.2 | `tests/hash.rs::ssh_kdf` |
| [ok] | `kdf.bcrypt_pbkdf`: the OpenSSH private key derivation (feature `bcrypt-pbkdf`, over Blowfish and SHA-512; **no served source**; held to Python `bcrypt.kdf` over 23 parameter sets and to four real `ssh-keygen` key files, `tests/ssh_ciphers.rs`) | OpenSSH `bcrypt_pbkdf.c`; no standard, unverified | `tests/hash.rs::bcrypt_pbkdf` |

## Symmetric ciphers (M2)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `cipher.aes`: AES-128, AES-192, AES-256 block encryption and decryption without secret-indexed tables | FIPS 197 | `tests/cipher.rs::aes` |
| [ok] | `cipher.blockcipher`: the `BlockCipher` trait (8 and 16 octet blocks, batch entry points, a key schedule wiped on drop), implemented by AES, DES and Triple DES; the modes below are generic over it | FIPS 197; FIPS 46-3 | `tests/cipher.rs::blockcipher` |
| [ok] | `cipher.cbc`: CBC mode, generic over the cipher | SP 800-38A | `tests/cipher.rs::cbc` |
| [ok] | `cipher.ctr`: CTR mode with a counter of any width from 1 to the block size, a counter that would wrap refused (M4) | SP 800-38A section 6.5 and appendix B.1; RFC 3686; RFC 4344 | `tests/cipher.rs::ctr` |
| [ok] | `cipher.cts`: CBC with ciphertext stealing, CBC-CS1, CBC-CS2 and CBC-CS3 (Kerberos) | SP 800-38A addendum; RFC 3962 section 5 | `tests/cipher.rs::cts` |
| [ok] | `cipher.cmac`: CMAC over AES and Triple DES, truncated tags, AES-CMAC-PRF-128 | SP 800-38B; RFC 4493; RFC 4615 | `tests/cipher.rs::cmac` |
| [ok] | `cipher.ccm`: CCM with every nonce length (7 to 13) and tag length (4 to 16, even) of the specifications; a bad tag releases no plaintext | SP 800-38C; RFC 3610; RFC 5116 section 5.3; RFC 6655 | `tests/cipher.rs::ccm` |
| [ok] | `cipher.keywrap`: AES key wrap and key wrap with padding; a bad integrity value releases no key | SP 800-38F; RFC 3394; RFC 5649 | `tests/cipher.rs::keywrap` |
| [ok] | `cipher.gcm`: AES-GCM; a bad tag releases no plaintext | SP 800-38D | `tests/cipher.rs::gcm` |
| [ok] | `cipher.chacha20poly1305`: ChaCha20, Poly1305 and the AEAD; a bad tag releases no plaintext | RFC 8439 | `tests/cipher.rs::chacha20poly1305` |
| [ok] | `cipher.rc4`: RC4 (feature `rc4`, legacy, in `full`, refused in `fips-mode`), keys of 1 to 256 octets, the keystream, `StreamCipher`, optional discard of RC4-drop[n]; **the algorithm is in no served source**: it was moved from `rdpkit`'s `credssp.rs` and is held to the 252 RFC 6229 vectors and to OpenSSL, not read from a text | RFC 6229 section 2 (vectors); RFC 4345 section 4 (discard 1536) | `tests/cipher.rs::rc4` |
| [ok] | `cipher.rc4_oracle`: RC4 against OpenSSL for every key length 1 to 256 and the discards 1, 255, 256, 768, 1536, 3072, 4096 (312 rows, oracle data) | `tests/data/ossl_sym_rc4.tsv` | `tests/rc4.rs::rc4_matches_openssl_for_every_key_length_and_discard` |
| [ok] | `cipher.rc4_stream`: the stream keeps its position across calls, a clone continues it, encrypt equals decrypt, `with_discard(1536)` lands on RFC 6229 offset 1536, key length rules (0 and 257 refused) | RFC 6229 section 2; RFC 4345 section 4 | `tests/rc4.rs::the_stream_keeps_its_position` |
| [ok] | `cipher.rc4_policy`: `Alg::Rc4` is allowed by `PERMISSIVE`, refused by `FIPS` and `CNSA2`; every constructor and keystream function refuses in `fips-mode` | `docs/notes/policy.md` (round 12) | `tests/rc4.rs::the_policy_decides_whether_rc4_may_be_keyed` |
| [ok] | `cipher.rc4_fips`: in `fips-mode` the constructors return `Error::Fips` and the keystream functions panic; the data is untouched | `docs/notes/fips-selftests.md` | `tests/fips_mode.rs::rc4_is_refused` |
| [ok] | `cipher.rc4_wipe`: the state is a `ct::Secret` (wiped on drop; the unit test `the_state_is_wiped` in `src/rc4.rs` counts one wipe per key, two with a clone); `Debug` prints no state (`tests/noleak.rs`) | `docs/notes/secret-flow.md` | `tests/noleak.rs::every_type_that_owns_key_material_is_wiped_on_drop` |
| [ok] | `cipher.blowfish`: Blowfish (feature `blowfish`, legacy, in `full`), keys of 4 to 56 octets, `BlockCipher` of 8 octets so `cbc`, `ctr`, `ecb`, `cfb`, `ofb` run over it; the 1042 constant words are **computed** from pi (`tests/data/blowfish_pi.py`); **the algorithm is in no served source**; oracle data from two libraries that agree (OpenSSL and pycryptodome): ECB over every key length, CBC and SDCTR at the SSH sizes | RFC 4253 6.3 (`blowfish-cbc`); RFC 4344 4 (`blowfish-ctr`) | `tests/ssh_ciphers.rs::oracle_rows_ecb_cbc_and_sdctr_over_every_key_length` |
| [ok] | `cipher.twofish`: Twofish (feature `twofish`, in `default`), keys of 128, 192 and 256 bits, 16-octet blocks; **no served source**; oracle data from GNU Nettle (ECB, CBC, SDCTR; one implementation) | RFC 4253 6.3 (`twofish*-cbc`); RFC 4344 4 (`twofish*-ctr`) | `tests/ssh_ciphers.rs::twofish_oracle_rows` |
| [ok] | `cipher.serpent`: Serpent (feature `serpent`, in `default`), keys of 16 to 32 octets, bitsliced, little-endian word order of the reference code; **no served source**; oracle data from GNU Nettle (one implementation) | RFC 4253 6.3 (`serpent*-cbc`); RFC 4344 4 (`serpent*-ctr`) | `tests/ssh_ciphers.rs::serpent_oracle_rows` |
| [ok] | `cipher.idea`: IDEA (feature `idea`, legacy, in `full`), 128-bit key, branch-free multiplication modulo 2^16 + 1; **no served source**; oracle data from OpenSSL (legacy provider): ECB, CBC, SDCTR and the zero and all-ones edges | RFC 4253 6.3 (`idea-cbc`); RFC 4344 4 (`idea-ctr`) | `tests/ssh_ciphers.rs::idea_oracle_rows` |
| [ok] | `cipher.ssh_chacha20_poly1305`: `chacha20-poly1305@openssh.com` as a type (feature `ssh-chacha`): two keys, the encrypted 4-octet length, the 64-bit sequence number as nonce, the tag checked before the payload is decrypted; **no served source**; the key-file path (`aad_len` 0) is checked against a real `ssh-keygen` key, the packet path (`aad_len` 4, the header key) **by composition only, unverified against OpenSSH** | OpenSSH `PROTOCOL.chacha20poly1305`, not served | `tests/ssh_ciphers.rs::oracle_rows_of_the_composition` |
| [ok] | `cipher.ssh_chacha20_poly1305_rejects`: a bad tag, another sequence number, a flipped bit or a short packet never opens and leaves the buffer as it was | `docs/notes/ssh-ciphers.md` | `tests/ssh_ciphers.rs::a_bad_tag_leaves_the_packet_untouched_and_nothing_is_decrypted` |
| [ok] | `cipher.ssh_legacy_policy`: `Alg::Blowfish`, `Twofish`, `Serpent`, `Idea`, `BcryptPbkdf` and `SshChaCha20Poly1305` are allowed by `PERMISSIVE` and refused by `FIPS` and `CNSA2`; every constructor and `bcrypt_pbkdf` refuses with `Error::Fips` in `fips-mode`, a cipher keyed before the mode panics when used | `docs/notes/policy.md`, `docs/notes/fips-selftests.md` | `tests/fips_mode.rs::ssh_legacy_ciphers_are_refused` |
| [ok] | `cipher.ssh_ciphers_wipe`: the key schedules and the ChaCha20 keys are `ct::Secret`s wiped on drop (unit tests `the_key_schedule_is_wiped_on_drop` in each module), `Debug` prints no key (`tests/noleak.rs`) | `docs/notes/secret-flow.md` | `tests/ssh_ciphers.rs::debug_is_redacted_and_the_policy_refuses` |
| [ok] | `cipher.ssh_ciphers_fuzz`: random key lengths, modes, policies, `bcrypt_pbkdf` shapes and mutated SSH packets never panic and round-trip or refuse | `tests/common/fuzz.rs` | `tests/fuzz_ssh_ciphers.rs::ciphers_take_random_keys_without_panicking_and_round_trip` |
| [ok] | `kdf.x963`: the ANSI X9.63 KDF (hash of Z, then the counter, then SharedInfo) and the RFC 5753 `ECC-CMS-SharedInfo` DER (feature `x963kdf`); 144 OpenSSL rows (`X963KDF` and `X942KDF-CONCAT`), no published vector | RFC 8418 section 2.1; RFC 5753 section 7.2; SP 800-135 Rev. 1 section 5.1 | `tests/x9kdf.rs::the_x9_kdfs_match_openssl` |
| [ok] | `kdf.x963_der`: `ecc_cms_shared_info` writes the DER of RFC 5753 section 7.2 byte for byte (AES-256 wrap gives `00 00 01 00`, `ukm` present, empty and over 127 octets) and refuses a `keyInfo` that is not one SEQUENCE | RFC 5753 section 7.2 | `tests/x9kdf.rs::ecc_cms_shared_info_is_the_der_of_rfc_5753_section_7_2` |
| [ok] | `kdf.x942`: the ANSI X9.42 ASN.1 KDF (hash of ZZ then the DER of OtherInfo, the counter inside `keyInfo`) and the `OtherInfo` DER (feature `x942kdf`); 118 OpenSSL rows (`X942KDF-ASN1`; tags [1] and [3] are oracle-only), no published vector | RFC 2631 section 2.1.2 (erratum 5897); RFC 3565 section 2.3.2; SP 800-135 Rev. 1 section 5.1 | `tests/x9kdf.rs::the_x9_kdfs_match_openssl` |
| [ok] | `kdf.x942_der`: `OtherInfo::der` equals the hand-written bytes (counter 1 and 2, `partyAInfo`, all four optional fields, empty fields) and an object identifier that cannot be one is refused | RFC 2631 section 2.1.2 | `tests/x9kdf.rs::other_info_is_the_der_of_rfc_2631_section_2_1_2` |
| [ok] | `kdf.x9_policy`: `Alg::X963Kdf` and `Alg::X942Kdf` are allowed by `PERMISSIVE` and `FIPS`, the derived-key floor and the hash set apply | `docs/notes/policy.md` (round 12) | `tests/x9kdf.rs::the_policy_switches_and_floors_apply` |
| [ok] | `kdf.x9_fips`: in `fips-mode` both need an approved hash, a secret of 14 octets or more and their CAST; the CASTs pass | SP 800-135 Rev. 1 section 5.1; `docs/notes/fips-selftests.md` | `tests/fips_mode.rs::x9_kdfs_in_the_mode` |
| [ok] | `kdf.hkdf_short_prk`: `hkdf::expand` accepts a PRK of any length; the RFC 5869 section 2.3 floor is `Policy::hkdf_prk_at_least_hash_len` in `expand_under_policy` (on in `FIPS`) and `Policy::hkdf_min_prk_len`; `fips-mode` still refuses | RFC 5869 section 2.3 | `tests/audit_hash.rs::expand_prk_length_boundary` |
| [ok] | `cipher.des`: DES and Triple DES (two and three keys), legacy and opt-in, with a constant-time bitsliced S-box evaluation; refused in the FIPS mode (M5) | FIPS 46-3 (withdrawn); SP 800-67 Rev. 2 (withdrawn); SP 800-20 appendix A | `tests/cipher.rs::des` |
| [ok] | `cipher.camellia`: Camellia with 128, 192 and 256-bit keys on the `BlockCipher` trait; the S-box is scanned, never indexed by a secret (feature `camellia`) | RFC 3713 | `tests/blockciphers.rs::rfc3713_appendix_a` |
| [ok] | `cipher.aria`: ARIA with 128, 192 and 256-bit keys (feature `aria`) | RFC 5794 | `tests/blockciphers.rs::rfc5794_appendix_a` |
| [ok] | `cipher.seed`: SEED (feature `seed`) | RFC 4269 | `tests/blockciphers.rs::rfc4269_appendix_b` |
| [ok] | `cipher.kuznyechik`: Kuznyechik, the 128-bit block cipher of GOST R 34.12-2015, with a constant-time S layer and a bit-matrix L (feature `kuznyechik`) | RFC 7801 (errata 6928 and 9234 applied) | `tests/blockciphers.rs::rfc7801_section_5_5` |
| [ok] | `cipher.magma`: Magma, the 64-bit block cipher of GOST R 34.12-2015 (feature `magma`) | RFC 8891 | `tests/blockciphers.rs::rfc8891_appendix_a` |
| [ok] | `cipher.mgm`: MGM, the AEAD of RFC 9058, over a 64- or 128-bit block cipher; a bad tag releases no plaintext (feature `mgm`) | RFC 9058 | `tests/blockciphers.rs::rfc9058_appendix_a` |
| [ok] | `cipher.rc2`: RC2 with keys of 1 to 128 octets and effective lengths of 1 to 1024 bits, legacy, `full` only (feature `rc2`) | RFC 2268 | `tests/blockciphers.rs::rfc2268_section_5` |
| [ok] | `cipher.cast128`: CAST-128 with keys of 5 to 16 octets, legacy, `full` only (feature `cast128`) | RFC 2144 | `tests/blockciphers.rs::rfc2144_appendix_b1` |
| [ok] | `cipher.rc5`: RC5-32/R/b with 0 to 255 rounds and keys of 1 to 255 octets, legacy, `full` only; RC5-64 and RC5-16 are not built (feature `rc5`) | RFC 2040 | `tests/blockciphers.rs::rfc2040_section_9` |
| [ok] | `cipher.block_modes_over_new`: CBC, CTR, CMAC, CCM and GCM (`gcm::GcmWith`) over Camellia and SEED and CBC, CTR and CMAC over CAST-128, against oracle data | SP 800-38A to D; RFC 3610; oracle `tests/data/oracle_blockciphers_modes.tsv` | `tests/blockciphers.rs::camellia_and_seed_modes_match_the_oracle` |
| [ok] | `policy.block_ciphers`: `Alg::{Camellia, Aria, Seed, Rc2, Cast128, Rc5, Kuznyechik, Magma, Mgm}` are refused by `Policy::FIPS` and allowed by `Policy::PERMISSIVE`; the bitset is 64 bits wide | SP 800-131A Rev. 2 | `tests/blockciphers.rs::policy_refuses_the_new_algorithms_under_fips_only` |
| [ok] | `fips.block_ciphers_refused`: the nine new algorithms are refused in the FIPS mode: constructors return `Error::Fips`, block functions panic, modes return the refusal | SP 800-131A Rev. 2 | `tests/fips_mode.rs::the_other_block_ciphers_and_mgm_are_refused` |

## Public key (M3, M4)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `pk.bignum`: bounded unsigned integers, with a secret-exponent modular exponentiation | RFC 8017 | `tests/public_key.rs::bignum` |
| [ok] | `pk.rsa`: RSASSA-PKCS1-v1_5 and RSASSA-PSS sign and verify; RSAES-PKCS1-v1_5 for the callers that need it | RFC 8017 | `tests/public_key.rs::rsa` |
| [ok] | `pk.rsa.oaep`: RSAES-OAEP encrypt and decrypt for every hash and MGF1 hash, labels, one error for every malformed block and ciphertext (Manger), and raw RSA as a primitive; refused in the FIPS mode | RFC 8017 7.1.1, 7.1.2 | `tests/rsa_ext.rs::every_malformed_oaep_block_gives_the_same_error` |
| [ok] | `pk.rsa.oaep.oracle`: OAEP ciphertexts of OpenSSL decrypt, and ours equal OpenSSL's for the same seed, for every hash OpenSSL offers | RFC 8017 7.1 | `tests/rsa_ext.rs::oaep_encryption_reproduces_the_oracle_ciphertext_from_its_seed` |
| [ok] | `pk.rsa.crt`: private keys from `p`, `q`, `dP`, `dQ`, `qInv` or recovered from `(n, e, d)`; the private operation takes the CRT path and checks its result before releasing it | RFC 8017 5.1.2; SP 800-56B Rev. 2 C.1 | `tests/rsa_ext.rs::the_crt_path_equals_the_plain_path_on_edge_inputs` |
| [ok] | `pk.rsa.keygen`: probable primes by Miller-Rabin from caller random octets, any size from 16 bits, any odd exponent; pair-wise test | FIPS 186-5 A.1.3, B.3.1 | `tests/rsa_ext.rs::keygen_at_many_sizes_and_exponents` |
| [ok] | `pk.rsa.hashes`: PKCS #1 v1.5 and PSS with MD2, SHA-224, SHA-512/224, SHA-512/256, SHA-3 and (PSS only) SHAKE | RFC 8017 9.2; RFC 8692 4.1.1; RFC 9688 2 | `tests/rsa_ext.rs::every_digest_info_matches_the_one_built_from_the_oids` |
| [ok] | `pk.ed25519.ctx`: Ed25519ctx and Ed25519ph, and Ed448ph, with the RFC vectors; separate from the pure forms | RFC 8032 2, 5.1, 5.2, 7.2, 7.3, 7.5 | `tests/eddsa_variants.rs::ed25519ctx_vectors_of_rfc_8032_section_7_2` |
| [ok] | `pk.x25519`: X25519, an all-zero result refused | RFC 7748 | `tests/public_key.rs::x25519` |
| [ok] | `pk.ecdh`: P-256, P-384, P-521 key agreement with the peer point validated | SP 800-186 | `tests/public_key.rs::ecdh` |
| [ok] | `pk.ecdsa`: ECDSA sign (deterministic) and verify, raw and DER | FIPS 186-5; RFC 6979 | `tests/public_key.rs::ecdsa` |
| [ok] | `pk.ffdhe`: the TLS finite-field groups | RFC 7919 | `tests/public_key.rs::ffdhe` |
| [ok] | `pk.modp`: the Oakley, MODP and RFC 5114 groups as named constants, the peer value range-checked and, for a small subgroup, tested in it (M4) | RFC 2409 6; RFC 3526; RFC 5114 2; RFC 8268 4; RFC 6989 2 | `tests/public_key.rs::modp` |
| [ok] | `pk.dh`: finite-field DH over any `(p, g, q)`: structure, `validate` and `validate_strong`, private exponents by candidate testing, peer value rules (length, open or closed interval, subgroup), shared secret with leading zeros and RFC 4419 confinement | SP 800-56A 5.6.1.1.4, 5.6.2.3; RFC 9846 4.3.8.1; RFC 4419 3; RFC 8268 4 | `tests/dh.rs::peer_values_are_validated` |
| [ok] | `pk.dh.named`: the named constants equal the formulas of their RFCs, the groups are safe primes or have a prime-order subgroup | RFC 2409 6; RFC 3526; RFC 5114 2 | `tests/dh.rs::the_named_primes_are_the_rfc_formula` |
| [ok] | `pk.dh.rfc5114`: the key agreement test data of the three RFC 5114 groups, the leading zeros of `Z` kept | RFC 5114 appendix A | `tests/dh.rs::rfc5114_appendix_a_key_agreement` |
| [ok] | `pk.dh.gex`: SSH group exchange rules at the level of the group: request sizes, reply check, choice, validation | RFC 4419 3; RFC 8270 3 | `tests/dh.rs::group_exchange_rules` |
| [ok] | `pk.dsa`: DSA sign (a caller's nonce, or deterministic) and verify over any `(p, q, g)`, raw and DER signatures, key pair consistency | RFC 6979 2.4, 3.2, A.2.1, A.2.2; RFC 6955 5.3, appendix C | `tests/dsa.rs::rfc6979_dsa_vectors` |
| [ok] | `pk.dsa.dns`: the DSA KEY and SIG record layouts, `T` from 0 to 8 | RFC 2536 2, 3 | `tests/dsa.rs::rfc2536_layouts` |
| [open] | `pk.dsa.paramgen`: DSA domain parameter generation and validation from the seed | FIPS 186-4 A.1 (not served) | `tests/dsa.rs::paramgen` |
| [open] | `pk.dlsig.expand`: the digest expansion of the discrete-log signature | RFC 6955 5.1 | `tests/dsa.rs::dlsig_expand` |
| [ok] | `pk.ed25519`: Ed25519 (PureEdDSA) keys from a seed, signing and cofactored verification; a public key of small order refused | RFC 8032 5.1; RFC 8463 3 | `tests/public_key.rs::ed25519` |
| [ok] | `pk.ed448`: Ed448 (PureEdDSA, empty or given context) keys from a seed, signing and cofactored verification; a public key of small order refused | RFC 8032 5.2 | `tests/public_key.rs::ed448` |
| [ok] | `pk.weier_any_a`: complete projective formulas for any curve coefficient `a` beside those for `a = -3`, which the NIST curves keep | Renes, Costello, Batina 2016 (algorithms 1, 3, 4, 6; the paper is not served, `docs/sources.md`) | `src/weier.rs::general_a_formulas_agree_with_the_a_minus_3_formulas` |
| [ok] | `pk.p224`: P-224 ECDH and ECDSA (RFC 6979 A.2.4 and Wycheproof included) | SP 800-186 3.2.1.2 | `tests/ec_curves.rs::ecdsa_with_a_nonce_matches_the_oracle_in_raw_and_der_form` |
| [ok] | `pk.p192`: P-192 ECDH and ECDSA, legacy, feature `ecc-p192` | RFC 5114 2.4; SP 800-186 3.2.1.1 | `tests/ec_curves.rs::ecdh_matches_the_oracle_and_is_symmetric` |
| [ok] | `pk.brainpool`: brainpoolP224r1, P256r1, P320r1, P384r1, P512r1, ECDH and ECDSA; the order `n` is the specification's | RFC 5639 3.3 to 3.7 | `tests/ec_curves.rs::the_domain_parameters_are_the_specifications` |
| [ok] | `pk.x448`: X448, an all-zero result refused | RFC 7748 5, 6.2 | `tests/ec_x448.rs::rfc7748_6_2_diffie_hellman` |
| [ok] | `pk.sec1_forms`: compressed SEC1 points (decompression with the square root, parity, `x < p`) and the bare `X` then `Y` octets on every prime curve; non-canonical and off-curve points refused | SP 800-186 D.1.1.1, D.2.1, E.3; RFC 6605 4 | `tests/ec_curves.rs::points_that_are_not_public_keys_are_refused` |
| [ok] | `pk.ecdsa_rfc6979`: the 50 vectors of RFC 6979 A.2.3 to A.2.7: the nonce, the derivation, the verification | RFC 6979 | `tests/ec_curves.rs::the_vector_file_has_the_fifty_vectors_of_the_appendix` |
| [ok] | `pk.ecdsa_dnssec`: the DNSSEC forms: a DNSKEY's bare `X` then `Y` and an RRSIG's raw `r` then `s`, RFC 6605's two examples verify | RFC 6605 4, 6; RFC 4034 3.1.8.1 | `tests/ec_curves.rs::the_dnssec_examples_of_rfc_6605_verify_from_raw_xy_and_raw_rs` |
| [ok] | `pk.ec_fips`: in the FIPS mode P-224 is approved with its own self-test, P-192 only verifies, the Brainpool curves and X448 are refused | FIPS 186-5 table 1; SP 800-131A rev. 2 table 2; SP 800-56A rev. 3 table 24 | `tests/fips_curves.rs::p224_is_approved_and_signs_with_the_module_hmac` |
| [ok] | `hash.streebog`: GOST R 34.11-2012 "Streebog", 256 and 512 bits, through the `Hash` trait, the S-box applied without a secret-indexed table (feature `streebog`) | RFC 6986 6 to 10 | `tests/streebog.rs::rfc_6986_section_10_examples` |
| [ok] | `mac.hmac_streebog`: `HMAC_GOSTR3411_2012_256` and `_512`, the TLS PRF and IKEv2 `prf+` over them | RFC 7836 4.1 and appendix B; RFC 9385 | `tests/streebog.rs::rfc_7836_appendix_b_hmac` |
| [ok] | `pk.gost3410.params`: the eight parameter sets (RFC 7836 256A, 512A to 512C and the CryptoPro sets and test set of RFC 4357), extracted from the served text by script; `p` and `q` prime, base point on the curve, `q G = O`, the Hasse interval, the cofactor, the Edwards maps | RFC 7836 appendix A; RFC 4357 11.4; RFC 7091 7.1 | `tests/gost3410.rs::every_parameter_set_is_a_curve_of_prime_order_subgroup` |
| [ok] | `pk.gost3410.edwards`: the two sets RFC 7836 gives as twisted Edwards curves map to the Weierstrass constants the crate uses | RFC 7836 2.4, appendix A | `tests/gost3410.rs::edwards_forms_map_to_the_weierstrass_constants` |
| [ok] | `pk.gost3410.sign`: GOST R 34.10-2012 and -2001 signing (a caller's nonce) and verification, every set; the RFC 7091 section 7 example | RFC 7091 6, 7 | `tests/gost3410.rs::rfc_7091_section_7_example` |
| [ok] | `pk.gost3410.differential`: 48 signatures from an independent Python implementation, every set, with the key and signature wire forms | RFC 7091 6 | `tests/gost3410.rs::differential_table_from_the_python_oracle` |
| [ok] | `pk.gost3410.dnssec`: the RFC 9558 example: key tag, DNSKEY `x` then `y` little-endian, RRSIG `s` then `r`, the signature and the DS digest reproduced | RFC 9558 2.2, 3.1, 4.1; RFC 4034 B | `tests/gost3410.rs::rfc_9558_dnssec_example` |
| [ok] | `pk.gost3410.vko`: `VKO_GOSTR3410_2012_256` and `_512`, the shared `x` of IKEv2 | RFC 7836 4.3 and errata 6197 to 6201; RFC 9385 | `tests/gost3410.rs::rfc_7836_appendix_b_vko` |
| [ok] | `pk.gost3410.kdf`: `KDF_GOSTR3411_2012_256` and `KDF_TREE_GOSTR3411_2012_256` | RFC 7836 4.4, 4.5, appendix B | `tests/gost3410.rs::rfc_7836_appendix_b_kdf` |
| [ok] | `pk.gost3410.keg`: `KEG` of the TLS 1.2 profile on a 256-bit and a 512-bit cofactor-4 set | RFC 9189 8.3.1, appendix A.1.3 | `tests/gost3410.rs::rfc_9189_appendix_a_keg` |
| [ok] | `pk.gost3410.subgroup`: a public key outside the subgroup of order `q` (the points of order 2, 4 of the cofactor-4 sets) is refused | RFC 7836 4.3 erratum 6201 | `tests/gost3410.rs::small_subgroup_public_keys_are_refused` |
| [ok] | `pk.gost3410.refusals`: a zero or oversized nonce, scalar, `r` or `s`, a short or long digest, an off-curve key, coordinates above `p` | RFC 7091 6 | `tests/gost3410.rs::bad_inputs_are_refused` |
| [ok] | `pk.gost3410.fips`: Streebog and GOST R 34.10 are refused in the FIPS mode and by `Policy::FIPS` | docs/notes/gost.md | `tests/fips_mode.rs::streebog_and_gost3410_are_refused` |
| [ok] | `hash.gost94`: GOST R 34.11-94 (test and CryptoPro sets) and the 28147-89 cipher with the RFC 4357 S-boxes; DNSSEC 12 and DS 3 end to end (deprecated) | RFC 5831 7.3; RFC 5830; RFC 4357 11; RFC 5933 | `tests/gost3410.rs::gost_r_34_11_94_and_28147_89` |
| [ok] | `hash.gost94.vectors`: the two digests of RFC 5831 7.3 and the `s[1..4]` step values, with erratum 2863 | RFC 5831 7.3.1, 7.3.2 | `tests/gost341194.rs::rfc_5831_section_7_3_1` |
| [ok] | `pk.gost3410.dnssec12`: the RFC 5933 DNSKEY (key tag 59732), RRSIG (verified) and DS type 3 (key tag 40692) examples | RFC 5933 2.2, 3.1, 4.1 | `tests/gost_dnssec.rs::rfc_5933_ds_digest_type_3` |
| [ok] | `cipher.gost28147`: CNT with CryptoPro meshing, `CNT-IMIT`, `KEG_28147`, `CPDivers`, `KExp28147` | RFC 9189 A.2.1, A.2.2; RFC 4357 | `tests/gost28147.rs::rfc_9189_a2_1_records` |
| [ok] | `cipher.gost28147.counter`: the CNT counter arithmetic (modulo `2^32 - 1` with the end-around carry) against a model | RFC 5830 6.1 | `tests/gost28147.rs::cnt_counter_arithmetic_matches_a_model_across_the_carry` |
| [open] | `pk.gost3410.asn1`: the ASN.1 key and signature structures | RFC 4491; RFC 5832 | `tests/gost3410.rs::gost_asn1_forms` |
| [ok] | `pk.gost.key_export`: KExp15 and KImp15 over Kuznyechik and Magma, KExp28147, CPDivers, CTR-OMAC, CNT-IMIT | RFC 9189 8.2, A.1.3, A.2 | `tests/gost3410.rs::gost_key_export_and_ctr_omac` |
| [ok] | `gostsym.acpkm`: ACPKM and CTR-ACPKM (RFC 8645 AES-256 vector; the section keys) | RFC 8645 6.2, A.2.1 | `tests/gostsym.rs::rfc_8645_a2_1_ctr_acpkm_aes_256` |
| [ok] | `gostsym.omac_acpkm_master`: ACPKM-Master and OMAC-ACPKM-Master (the AES-256 vector; the partial final block against a model, no RFC vector) | RFC 8645 6.3, A.2.2 | `tests/gostsym.rs::rfc_8645_a2_2_omac_acpkm_master_aes_256` |
| [ok] | `gostsym.tlstree_ctr_omac`: TLSTREE (14 keys) and the Magma and Kuznyechik CTR_OMAC records across the section boundaries | RFC 9189 8.1, A.1.1, A.1.2 | `tests/gostsym.rs::rfc_9189_a1_1_tlstree` |
| [ok] | `gostsym.ktree`: the KTREE keys, nonce, IV and ICV of the eight RFC 9227 examples | RFC 9227 4, A | `tests/gostsym.rs::rfc_9227_appendix_a` |
| [ok] | `gostsym.tls13`: the TLS 1.3 records of both RFC 9367 examples, the table 1 constants, the little-endian CertificateVerify signature | RFC 9367 4.1, 5.3, A | `tests/gost_tls13.rs::rfc_9367_a1_kuznyechik_mgm_s_records` |
| [ok] | `gostsym.ike`: RFC 9385 appendix A.1.1: public keys, shared key, SKEYSEED, prf+, KTREE keys, the protected IKE_AUTH message | RFC 9385 6, A.1.1 | `tests/gost_ike.rs::rfc_9385_a1_1_ike_sa_init_and_protected_ike_auth` |
| [ok] | `gost.fips`: GOST 28147-89, GOST R 34.11-94, the GOST symmetric protocols and the Camellia Kerberos types are refused in the FIPS mode | docs/notes/gost-symmetric.md | `tests/fips_mode.rs::gost_symmetric_and_kerberos_camellia_are_refused` |
| [ok] | `pk.sm2.sign_verify`: SM2 signatures (Z_A with the identity, e = SM3(Z_A then M), r, s of GB/T 32918.2) for 12 keys, identities (default, `TLSv1.3+GM+Cipher+Suite`, empty, others) and messages: 12 signatures OpenSSL made verify here and 12 made here from a chosen nonce are reproduced bit for bit and were accepted by OpenSSL (**oracle**, `tests/data/sm2_oracle.tsv`; the curve is the **published** one of RFC 8998 3.2.1, the algorithm is in no served document) | RFC 8998 3.2.1; GB/T 32918.2 (not served) | `tests/sm2.rs::signatures_match_the_oracle_in_both_directions` |
| [ok] | `pk.sm2.encrypt`: SM2 public-key encryption, `C1, C3, C2` order and the first-edition `C1, C2, C3` order, 9 ciphertexts OpenSSL made decrypt here and 9 made here from a chosen nonce are reproduced and were decrypted by OpenSSL; every flipped bit of C2 and C3 is refused (**oracle**) | GB/T 32918.4 (not served) | `tests/sm2.rs::encryption_matches_the_oracle_in_both_directions_and_both_layouts` |
| [ok] | `pk.sm2.validation`: private key in [1, n-2], nonce in [1, n-1], points on the curve, identity of 8191 octets at most, out-of-range signatures false | GB/T 32918.2 6.1, 7.1 | `tests/sm2.rs::keys_nonces_and_points_are_validated` |
| [ok] | `pk.sm2.policy`: `Alg::Sm2` is named by the policy and refused by `Policy::FIPS`; `SecretKey` prints no key | docs/notes/policy.md | `tests/sm2.rs::the_policy_names_sm2_and_the_debug_output_hides_the_key` |
| [open] | `pk.sm2.key_exchange`: the SM2 key exchange protocol (GB/T 32918.3) is not built: no served text and no oracle (OpenSSL implements only signature and encryption); RFC 8998 3.4 does not use it in TLS 1.3 | GB/T 32918.3 (not served) | `tests/gost3410.rs::sm2_sm3_sm4` |
| [ok] | `sym.xchacha.hchacha20`: HChaCha20 for 25 keys and nonces, derived from the pre-addition state of OpenSSL's ChaCha20 (**oracle**: the draft is not served, its A.3.1 example as recalled is one row and the generator asserts OpenSSL reproduces it) | draft-irtf-cfrg-xchacha (not served) | `tests/xchacha.rs::hchacha20_matches_the_oracle` |
| [ok] | `sym.xchacha.stream_aead`: XChaCha20 keystream at counters 0, 1, 2 and near the wrap, and XChaCha20-Poly1305 for 41 cases (seal, open, tamper), against OpenSSL's ChaCha20 and ChaCha20-Poly1305 under the HChaCha20 subkey (**oracle**) | draft-irtf-cfrg-xchacha (not served) | `tests/xchacha.rs::the_aead_matches_the_oracle_and_opens_it` |
| [ok] | `sym.xchacha.fips`: XChaCha20 and its AEAD are refused by `Policy::FIPS` and by the FIPS mode | docs/notes/policy.md | `tests/fips_mode.rs::round_13_algorithms_in_the_mode` |
| [ok] | `sym.xts.oracle`: AES-XTS-128 and AES-XTS-256 for every data-unit length 16 to 80, 127 to 129, 511, 512 and 1024 octets (ciphertext stealing at every partial length), against OpenSSL (**oracle**: IEEE 1619 is not served; SP 800-38E does not state the algorithm) | SP 800-38E 3 to 5; IEEE 1619 (not served) | `tests/xts.rs::matches_the_oracle_for_every_length_and_both_key_sizes` |
| [ok] | `sym.xts.swapped_order`: the alternative ordering of the last two blocks of SP 800-38E section 5 and its inverse | SP 800-38E 5 | `tests/xts.rs::the_swapped_ordering_of_sp800_38e_section_5_round_trips` |
| [ok] | `sym.xts.policy`: equal key halves and a data unit over 2^20 blocks are accepted by the primitive and refused by `Policy::FIPS` (`xts_distinct_key_halves`, `xts_max_data_unit_blocks`) and, for the halves, by the FIPS mode | SP 800-38E 4; FIPS 140-3 IG C.I | `tests/xts.rs::equal_halves_and_long_units_are_policy_not_primitive` |
| [ok] | `hash.sm3`: SM3 for 0 to 300 octets and a million `a`, against OpenSSL and `hashlib` (**oracle**: GB/T 32905 is not served; RFC 8998 and RFC 9563 name SM3 without defining it) | GB/T 32905 (not served) | `tests/sm.rs::matches_the_oracle_for_every_length_and_a_million` |
| [ok] | `sym.sm4.oracle`: SM4 for 2000 random keys and blocks in both directions, against OpenSSL (**oracle**: GB/T 32907 is not served; the S-box was typed from memory and every entry is checked by these rows) | GB/T 32907 (not served) | `tests/sm.rs::ecb_matches_the_oracle_over_2000_keys` |
| [ok] | `sym.sm4.rfc8998_gcm`: the SM4-GCM vector of RFC 8998 appendix A.1 through `GcmWith<Sm4>` (**published**) | RFC 8998 3.5.1, A.1 | `tests/sm.rs::rfc8998_a1_sm4_gcm` |
| [ok] | `sym.sm4.rfc8998_ccm`: the SM4-CCM vector of RFC 8998 appendix A.2 through `Ccm<Sm4>` (**published**) | RFC 8998 3.5.2, A.2 | `tests/sm.rs::rfc8998_a2_sm4_ccm` |
| [ok] | `sym.sm4.modes`: SM4-CBC and SM4-CTR over the generic mode modules against OpenSSL (**oracle**) | GB/T 32907 (not served) | `tests/sm.rs::cbc_and_ctr_over_sm4_match_the_oracle` |
| [ok] | `sym.sm.fips`: SM3 and SM4 (and the RIPEMD family, Whirlpool, AES-XTS with equal keys) are refused by the FIPS mode; `Policy::FIPS` names them out | docs/notes/policy.md | `tests/fips_mode.rs::round_13_algorithms_in_the_mode` |
| [ok] | `hash.ripemd160`: HMAC-RIPEMD160 of the seven test cases of RFC 2286 section 2 (**published**, through the generic HMAC), and 139 digests against OpenSSL and `hashlib` (**oracle**) | RFC 2286 2; ISO/IEC 10118-3 (not served) | `tests/ripemd.rs::rfc2286_hmac_ripemd160_every_case` |
| [ok] | `hash.ripemd128`: HMAC-RIPEMD128 of the seven test cases of RFC 2286 section 3 and the 96-bit truncation (**published**) | RFC 2286 3 | `tests/ripemd.rs::rfc2286_hmac_ripemd128_every_case` |
| [open] | `hash.ripemd256_320`: RIPEMD-256 and RIPEMD-320 are built and agree with the empty-string and "abc" digests **as recalled** from the designers' page, but no served document and no oracle (OpenSSL, `hashlib`, `cryptography` have neither) gives a vector; open until one is | RIPEMD papers (not served) | `tests/ripemd.rs::ripemd256_and_320_against_a_published_vector` |
| [ok] | `hash.whirlpool`: Whirlpool for 0 to 300 octets and a million `a`, against OpenSSL's legacy provider (**oracle**: ISO/IEC 10118-3 and the designers' text are not served) | ISO/IEC 10118-3 (not served) | `tests/whirlpool.rs::matches_the_oracle_for_every_length` |
| [ok] | `pk.secp256k1`: secp256k1 ECDH and ECDSA on `weier` (`a = 0`); `p` from RFC 9380, `n` from RFC 9591, `G` derived from RFC 9591 appendix E.5 (SEC 2 is not served); refused by the FIPS mode | RFC 9380 8.7; RFC 9591 6.5 and appendix E.5; SP 800-186 H.2 | `tests/ec_curves.rs::secp256k1_generator_reproduces_the_rfc_9591_appendix_e_5_points` |
| [open] | `pk.secp_small_curves`: secp160r1, secp160r2, secp160k1, secp192k1, secp224k1 (the same reason) | SEC 2 (not served) | `tests/ec_curves.rs::secp_small_koblitz_curves` |
| [ok] | `pk.sect_binary`: K-233, K-283, K-409, K-571, B-233, B-283, B-409, B-571 over GF(2^m): ECDH, ECDSA (nonce, RFC 6979, DER), SEC1 uncompressed and compressed, full public-key validation; constant-time multiplier; refused by the FIPS mode (feature `ecc-binary`) | SP 800-186 3.3, A.2.1, D.1.4, D.2.2, E.1, E.2; RFC 6979 A.2.9 to A.2.12, A.2.14 to A.2.17 | `tests/binary_curves.rs::the_rfc_6979_vectors_of_appendix_a_2_hold` |
| [ok] | `pk.sect_binary.cofactor_ecdh`: `ecdh_cofactor` (and `_under_policy`) on the eight binary curves: the x coordinate of `h d Q`, `h` = `COFACTOR` (4 for K, 2 for B), as RFC 5656 4 requires of SSH; `ecdh` keeps `d Q` and is documented as the other primitive. Evidence is an OpenSSL oracle (`-pkeyopt ecdh_cofactor_mode:1`), not a published vector | RFC 5656 4; SP 800-56A rev. 3 5.7.1.2 | `tests/binary_curves.rs::cofactor_ecdh_matches_openssl_and_differs_from_the_plain_primitive` |
| [ok] | `pk.ecdsa_sign_with_public`: `sign_deterministic_with_public`, `sign_with_nonce_with_public` (and the policy form) on every ECDSA curve: the `sign-verify` check verifies under the caller's public key instead of deriving it (one multiplication of about three, `docs/notes/performance.md`); the signature is bit-identical, a faulty signature is still withheld, a wrong public key is an error | FIPS 186-5 6.4 | `src/ecdsa.rs::signing_with_the_public_key_in_hand_is_bit_identical_and_keeps_the_fault_check` |
| [ok] | `pk.sect_binary.group_law`: the Lopez-Dahab formulas (derived here from the affine law) agree with the affine law of SP 800-186 A.2.1 for every pair of points, doubling, the identity and the inverse, on all eight curves | SP 800-186 A.2.1 | `src/gf2m.rs::the_projective_group_law_agrees_with_the_affine_law_of_the_specification_on_every_curve` |
| [open] | `pk.sect163_193_239`: sect163k1, sect163r1, sect193r1, sect193r2, sect239k1 (their parameters are in no served specification; SP 800-186 says "see FIPS 186-4") | FIPS 186-4, SEC 2 (not served) | `tests/binary_curves.rs::sect163_sect193_sect239` |
| [open] | `pk.wycheproof_secp256k1_sect`: Project Wycheproof's `ecdh_secp256k1*`, `ecdsa_secp256k1_*`, `ecdh_sect283k1` to `ecdh_sect571r1` files (listed in `UPSTREAM.tsv`, not vendored: fetching them needs the owner's permission) | `tests/data/wycheproof/UPSTREAM.tsv` | `tests/binary_curves.rs::wycheproof_secp256k1_and_sect_files` |

## Post-quantum (M3)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `pq.mlkem`: ML-KEM-512, -768, -1024 | FIPS 203 | `tests/pq.rs::mlkem` |
| [ok] | `pq.mldsa`: ML-DSA-44, -65, -87 | FIPS 204 | `tests/pq.rs::mldsa` |
| [ok] | `pq.lms`: LM-OTS, LMS and HSS verification, and signing only through a state store that reserves before it signs | RFC 8554; SP 800-208 | `tests/pq.rs::lms` |
| [ok] | `pq.xmss`: XMSS and XMSS^MT, with the same rule for state | RFC 8391; SP 800-208 | `tests/pq.rs::xmss` |
| [ok] | `pq.slhdsa`: SLH-DSA, all twelve parameter sets, pure and pre-hash (the RFC 9909 SHA2-128s key and certificate signature; the other eleven sets against an independent oracle, `docs/notes/slhdsa.md`) | FIPS 205; RFC 9909 | `tests/slhdsa.rs::the_oracle_table_is_reproduced_bit_for_bit` |

## Hybrid and composite (`hybrid`, `composite` features, `docs/notes/hybrid.md`)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `hybrid.tls`: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024: code points, share and secret layout and order (no published vector: self-consistency) | RFC 10024 | `tests/hybrid.rs::x25519mlkem768_puts_mlkem_first_in_the_shares_and_the_secret` |
| [ok] | `hybrid.tls_nist`: the NIST-curve groups put the curve first | RFC 10024 section 4 | `tests/hybrid.rs::the_nist_groups_put_the_curve_first` |
| [ok] | `hybrid.ssh`: mlkem768x25519-sha256 layout, `K` and the exchange hash (self-consistency) | RFC 10042 | `tests/hybrid.rs::ssh_mlkem768x25519_is_laid_out_and_hashed_as_rfc_10042_says` |
| [ok] | `hybrid.ssh_nist`: the two NIST methods, SHA-256 and SHA-384, compressed points | RFC 10042 | `tests/hybrid.rs::ssh_nist_methods_hash_with_sha256_and_sha384` |
| [ok] | `hybrid.openpgp_kem`: ML-KEM-768+X25519 and ML-KEM-1024+X448 decapsulate the RFC samples to the printed KEKs and session keys | RFC 9980 section 4, appendices A.3 and A.4 | `tests/hybrid_rfc9980.rs::rfc9980_samples_decapsulate_to_the_rfc_intermediate_values` |
| [ok] | `composite.openpgp_sig`: the RFC 9980 detached signatures verify and the secret keys expand to the published public keys | RFC 9980 section 5, appendices A.3 and A.4 | `tests/composite_rfc9980.rs::rfc9980_detached_signatures_verify` |
| [ok] | `composite.both_halves`: both halves must verify and the digest must be at least 256 bits | RFC 9980 section 5 | `tests/composite_rfc9980.rs::both_halves_must_verify_and_the_digest_must_be_long_enough` |
| [ok] | `hybrid.policy`: a hybrid needs `HybridKem`, ML-KEM and the classical half's own member; FIPS refuses X25519 groups; CNSA 2.0 lists none | this crate; SP 800-227 section 4.6.2 | `tests/hybrid.rs::tls_policy` |

Not built, nothing served: X-Wing, `sntrup761x25519-sha512`, `MLKEM512X25519`, `SecP256r1MLKEM512`, `MLKEM1024X448`, `curveSM2MLKEM768`, IKEv2 ML-KEM, X.509 composite signatures (`docs/notes/protocol-coverage.md`).

## Self-tests (`selftest` feature, `docs/notes/fips-selftests.md`)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `selftest.kats`: a known-answer test for every approved algorithm of the build, run one at a time or all at once | FIPS 140-3 IG 10.3.A | `tests/base.rs::selftest` |
| [ok] | `selftest.detects`: a wrong bit in any input or expected value of a test is a failure | FIPS 140-3 IG 10.3.A; ISO/IEC 19790 AS10.01, AS10.02 as quoted there | `src/selftest.rs::a_corrupted_public_key_vector_is_detected_and_latched` |
| [ok] | `selftest.error_state`: a failure latches, names the failed test, and no later test runs; without `fips-mode` nothing outside the module is gated | SP 800-140 section 6.10; FIPS 140-3 IG 10.3.D | `src/selftest.rs::the_error_state_latches_the_most_recent_failure_and_runs_nothing_more` |

## FIPS mode (`fips-mode` feature, `docs/notes/fips-selftests.md`)

**Not a FIPS 140-3 validation**: no certificate, no software integrity test.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `fips.switch`: the feature alone changes nothing; the mode is entered at run time and cannot be left | this crate | `src/selftest/fips_tests.rs::without_the_switch_the_feature_changes_nothing` |
| [ok] | `fips.first_use`: each approved service runs the self-tests of its algorithm before it first produces output | FIPS 140-3 IG 10.3.A GeneralNote4, GeneralNote8 | `src/selftest/fips_tests.rs::each_service_runs_its_self_test_before_first_use` |
| [ok] | `fips.error_state`: after a failure no gated operation produces output | SP 800-140 section 6.10 (AS10.07); AS03.07 as cited in FIPS 140-3 IG 1.B (on hybrid modules) | `src/selftest/fips_tests.rs::a_failed_pair_wise_test_blocks_every_operation` |
| [ok] | `fips.pct`: a generated key pair passes a pair-wise consistency test before it is returned | FIPS 140-3 IG 10.3.A Additional Comment 1 | `src/selftest/fips_tests.rs::every_generated_key_pair_is_tested_before_it_is_returned` |
| [ok] | `fips.refusals`: algorithms, sizes and caller-chosen randomness that are not approved are refused | SP 800-131A r2; FIPS 186-5; FIPS 203; FIPS 204; FIPS 140-3 IG C.H, C.K, C.N, D.G | `tests/fips_mode.rs::uses_that_are_not_approved_are_refused` |

## Test vectors (M1 to M3, `docs/vectors.md`)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `vectors.wycheproof_files`: every upstream file at the pinned commit is run or listed with its reason | Wycheproof `c0cfeee` | `tests/vectors.rs::wycheproof_every_file_accounted` |
| [ok] | `vectors.wycheproof_cases`: every case of a file that is run is executed, with the counts asserted and none thinned | Wycheproof `c0cfeee` | `tests/vectors.rs::wycheproof_no_case_dropped` |
| [ok] | `vectors.tlskit`: every vector set `tlskit` runs for a moved module runs here before `tlskit` deletes its copy | `tlskit` `tests/data` | `tests/vectors.rs::tlskit_vector_sets_carried` |
| [ok] | `vectors.drift`: a scheduled check reports upstream changes to the pinned vectors | `tlskit` `wycheproof-drift.yml` | `tests/vectors.rs::drift_check_names_the_pinned_commit` |

## Key derivation and legacy protocol functions (round 8, `docs/notes/kdf-round8.md`)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `kdf.scrypt`: scrypt over PBKDF2-HMAC-SHA-256 with a memory bound and a `Policy` floor and ceiling (feature `scrypt`) | RFC 7914 sections 6, 8, 11, 12 | `tests/scrypt.rs::rfc7914_vector_3` |
| [ok] | `kdf.argon2`: Argon2d, Argon2i and Argon2id with the secret value and associated data (feature `argon2`) | RFC 9106 sections 3 and 5.1 to 5.3 | `tests/argon2.rs::rfc9106_argon2id` |
| [ok] | `kdf.sp800_56c`: one-step (hash, HMAC, KMAC), two-step (HMAC, AES-CMAC) and the Concat KDF (feature `sp80056c`) | SP 800-56C rev 2 section 4 and 5; RFC 7518 appendix C | `tests/sp80056c.rs::rfc7518_appendix_c` |
| [ok] | `kdf.pkcs12`: the PKCS #12 key, IV and MAC derivation and the MAC (feature `pkcs12`) | RFC 7292 appendix B | `tests/pkcs12.rs::bmp_password_beavis` |
| [ok] | `kdf.pbes2`: PBES1 key and IV, PBES2 and PBMAC1 parameter helpers, no ASN.1 (feature `pbes`) | RFC 8018 6; RFC 9879 appendix A | `tests/pbes.rs::rfc9879_a1_pbmac1` |
| [ok] | `kdf.crc32`: CRC-32 of NTLM signing (feature `crc32`) | RFC 1952 appendix 8; MS-NLMP 4.2.2.4 | `tests/crc32.rs::ms_nlmp_example` |
| [ok] | `kerberos.nfold_dr_dk`: n-fold, DR and DK of RFC 3961 and the des3 `random-to-key` (feature `kerberos`, legacy) | RFC 3961 5.1, 6.3.1, appendix A.1, A.3 | `tests/kerberos.rs::rfc3961_a3_dr_dk` |
| [ok] | `kerberos.string_to_key`: des3, AES-SHA1 and AES-SHA2 string-to-key | RFC 3961 A.4; RFC 3962 appendix B; RFC 8009 4 | `tests/kerberos.rs::rfc3962_string_to_key` |
| [ok] | `kerberos.aes_sha2`: the encryption, checksum and PRF of the AES-SHA2 types | RFC 8009 appendix A | `tests/kerberos.rs::rfc8009_encryption_checksum_prf` |
| [ok] | `kerberos.simplified_profile`: encryption and checksum of des3 and AES-SHA1 (oracle data) | RFC 3961 5.3; RFC 3962 | `tests/kerberos.rs::oracle_simplified_profile` |
| [ok] | `kerberos.rc4_hmac`: RC4-HMAC with a caller-supplied stream cipher | RFC 4757 with errata 2628 and 1646 | `tests/kerberos.rs::rc4_hmac` |
| [ok] | `kerberos.camellia`: camellia128/256-cts-cmac and cmac-camellia128/256 (feature `kerberos-camellia`, legacy) | RFC 6803 3 to 7, 10 | `tests/round8_open.rs::kerberos_camellia` |
| [ok] | `kerberos.camellia.vectors`: every string-to-key, key derivation, encryption and checksum sample of RFC 6803 section 10 | RFC 6803 10 | `tests/kerberos_camellia.rs::rfc_6803_encryptions` |
| [open] | `kerberos.simplified_prf`: the PRF of the des3 and AES-SHA1 types | RFC 3961 5.3; RFC 3962 | `tests/round8_open.rs::kerberos_simplified_prf` |
| [ok] | `ntlm.v1_v2`: the one-way functions, responses, session and key exchange keys, signing and sealing keys, MAC (feature `ntlm`, legacy) | MS-NLMP 3.3, 3.4, 4.2 | `tests/ntlm.rs::v2_values_and_wrap_ex` |
| [ok] | `rdp.standard_security`: the session keys, MAC, key update and the FIPS variant (feature `rdpsec`, legacy) | MS-RDPBCGR 5.3.5, 5.3.6, 5.3.7 | `tests/rdpsec.rs::non_fips_keys_mac_and_update` |
| [ok] | `rdp.licensing_keys`: the MS-RDPELE 5.1.2 session key blob (labels A, BB, CCC, randoms swapped), the MAC salt key and the licensing encryption key (feature `rdplic`, legacy; computed oracle data, the 4.4 and 4.5 dumps do not reproduce) | MS-RDPELE 5.1.2, 5.1.3, 5.1.4 | `tests/rdplic.rs::the_keys_of_5_1_2` |
| [ok] | `rdp.licensing_mac`: the 16-octet licensing MAC with the length prefix (MD5 over SHA-1) and the RC4 wrapper | MS-RDPELE 5.1.5, 5.1.3 | `tests/rdplic.rs::the_mac_of_5_1_5` |
| [ok] | `rdp.proprietary_certificate_signature`: the MD5 hash, the 63-octet signature block, signing and verification under the Terminal Services signing key; the 4.1.4 certificate verifies and re-signs byte for byte | MS-RDPBCGR 5.3.3.1.1 to 5.3.3.1.3, 4.1.4 | `tests/rdpsec_rsa.rs::the_certificate_of_4_1_4_verifies_under_the_ts_key` |
| [ok] | `rdp.security_exchange_rsa`: the client random as a little-endian integer, `c = r^e mod n` in a buffer of `bits/8 + 8` octets, the 4.8 and 4.9 sample keys, a generated 512-bit key | MS-RDPBCGR 5.3.4.1, 4.8, 4.9 | `tests/rdpsec_rsa.rs::the_client_random_of_4_8_encrypts_and_decrypts` |
| [ok] | `kerberos.pkinit_octetstring2key`: `octetstring2key` and the reply key from the Diffie-Hellman secret and the two nonces (the CMS and ASN.1 stay with the caller) | RFC 4556 3.2.3.1, appendix B; RFC 5349 4 | `tests/pkinit.rs::rfc_4556_appendix_b` |
| [ok] | `credssp.binding_hashes`: the version 5 and 6 SHA-256 binding hashes with the two magic strings and the version 2 to 4 echo (feature `credssp`, in `default`; computed oracle data, MS-CSSP prints no example) | MS-CSSP 3.1.5 | `tests/credssp.rs::the_binding_hashes` |
| [ok] | `rdp.fips_chain`: the FIPS Standard Security chain and the Security Exchange give both sides the same keys | MS-RDPBCGR 5.3.4.1, 5.3.5, 5.3.6 | `tests/rdp_support.rs::the_fips_level_chain_client_to_server` |
| [ok] | `policy.round12`: the new `Alg::RdpLicensing`, the FIPS refusals of the RDP, PKINIT and licensing functions, and CredSSP working in the mode | `docs/notes/rdp-support.md` | `tests/fips_mode.rs::rdp_licensing_rdp_rsa_and_pkinit_are_refused_and_credssp_binding_works_in_the_mode` |
| [open] | `kerberos.pkinit_kdf_agility`: the RFC 8636 SP 800-56A hash KDFs (id-pkinit-kdf-ah-sha1 to sha512); read, not built: the section 8 vectors use an OtherInfo that carries the pre-publication `ticket` field (erratum 8638) and 8.4.2 is corrected by erratum 8642 | RFC 8636 6, 8 | `tests/pkinit.rs::rfc_8636_kdf_vectors` |
| [ok] | `policy.round8`: the new `Alg` variants, the memory knobs and the FIPS profile refusals | `docs/notes/policy.md` | `tests/fips_mode.rs::scrypt_argon2_sp80056c_pkcs12_pbes_and_the_legacy_protocols_in_the_mode` |
| [ok] | `hash.ascon`: Ascon-Hash256, XOF128, CXOF128 and the permutation, against Table 12 (post-initialization states), Table 6 (S-box) and a bit-string transcription of the pseudocode; the AEAD likewise (round 10; the SP has no example input and output) | SP 800-232 Tables 5, 6, 12, 14, equations 7 to 12, Algorithms 1 to 4 | `src/ascon.rs::initialization_matches_table_12` |
| [open] | `aead.ascon_vectors`: Ascon-AEAD128 against published vectors (Wycheproof `ascon_sp800_232_aead128_test.json`, 252 cases, is in the pin and not vendored) | Wycheproof pin | `tests/ascon.rs::wycheproof_ascon_sp800_232_aead128` |
| [ok] | `mac.umac`: UMAC-32/64/96/128 (RFC 4418): every row of the appendix, the errata-corrected `a*2^25` row, the derived keys and layer outputs | RFC 4418 sections 3 to 5 and the appendix, errata 3507 | `tests/umac.rs::rfc_4418_appendix_rows_up_to_a_megabyte` |
| [ok] | `hash.blake3`: BLAKE3 hash, keyed hash, derive-key and the XOF, against the specification's traces and a 84-row oracle table | C2SP BLAKE3 at 09f3e51 | `tests/blake3.rs::oracle_table_all_modes_and_lengths` |
| [ok] | `aead.xaes256gcm`: XAES-256-GCM, the two worked examples and the 10 000- and 1 000 000-iteration accumulated hashes | C2SP XAES-256-GCM at 09f3e51 | `tests/xaes.rs::the_two_worked_examples` |

## Open decisions for the owner

- **D1, the breaking change.** Decided 2026-12-12 by the owner: `tlskit` goes to 0.2.0 and depends on this crate
  (`PLAN.md`, "Moving tlskit to 0.2.0").
- **D2, tlskit's no-dependency rule.** Decided with D1: the rule is amended to allow `cryptokit`, a first-party
  sibling, and nothing else. The amendment lands in `tlskit` with the dependency.
- **D3, the split.** Recommended: one crate with a feature per primitive (`PLAN.md`). The alternative is a workspace of
  hash, cipher, public-key and post-quantum crates.
- **D4, the name.** Decided 2026-12-12 by the owner: `cryptokit` (`docs/names.md`), knowing that Apple and OCaml have
  libraries of that name and that PyPI and npm hold it. Trademarks are unchecked. The crates.io name is taken by the
  published 0.1.0.
- **D5, when to move.** Agreed with the `tlskit` session on 2026-12-12: copy from `3e0632a`. Nothing needs to land
  first, and it has no unfinished or planned work on the moving modules.
- **D6, legacy primitives.** MD4, RC4 and DES come from `rdpkit`, whose published 0.1.0 exposes them and has no
  dependency. Recommended: they live here behind their features; `rdpkit` adopting them is a later decision of its own.
  RC4 landed in round 12 (feature `rc4`), from `rdpkit`'s copy, with the algorithm unread (no served source states it).
- **D7, new primitives.** Recommended: Ed25519, AES-CTR, the MODP groups and `bcrypt_pbkdf` are written here, not in
  `tlskit`. This answers `sshkit`'s D3 and D4.
- **D8, tier, wave and arrows.** Registered untiered and unsequenced with no dependency arrow. The arrow from
  `tlskit` lands in `projecthub` with the dependency itself.
- **D9, backends.** Decided in part by the owner (2026-12-12): the default is the fully native, first-party
  implementation; another backend is something a consumer names. The interface itself (`docs/backends.md`: separate
  backend crates behind provider traits, written once a CNG prototype exists, outside `tlskit` 0.2.0) is recommended and
  not decided.
- **D10, AES-GCM encryption in the FIPS mode.** The mode refuses `seal`, because the caller gives the nonce (IG C.H), so
  nothing approved encrypts with GCM. A sealing type that owns the nonce (a protocol rule or a module counter) has to be
  designed with `tlskit`. Not decided.
- **D11, seeds and randomness in the FIPS mode.** Seed expansion (`generate_from_seed`, `MlDsaKey::from_seed`) is
  refused although FIPS 203 and FIPS 204 allow keeping seeds, and the crate has no DRBG. Not decided.
- **D12, a software integrity test.** Not built: it needs a module boundary and a built artifact
  (`docs/notes/fips-selftests.md`). Nothing here is FIPS 140-3 validated.
- **D13, scope of the primitives (owner, 2026-12-16).** `cryptokit` is an implementation, not a preference: any
  algorithm, parameter or encoding that a protocol supports (DNSSEC, TLS, SSH, IPsec/IKE, X.509/CMS/PKCS, Kerberos,
  Windows/RDP, WebAuthn/FIDO and the rest) belongs here, and restrictions belong in policy layers, not in the
  primitives. `docs/notes/protocol-coverage.md` (2026-12-16) inventories what is missing, with the specification text
  each needs and a recommended order. No matrix rows were added for it yet: each needs an `#[ignore]` stub and a Miri
  shard entry, and the policy and Ed448 work in progress touches the same files. Open for the owner: whether ASN.1 key
  containers (PKCS #1/#8, SEC1) and the TLS PRF stay out (`PLAN.md`), and the sources the note lists as not served.
