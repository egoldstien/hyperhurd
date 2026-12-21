# Key derivation and legacy protocol functions (round 8, 2026-12-19)

What was built, what was not, the decisions behind it and the evidence. Sources are in `docs/sources.md`, vectors in
`docs/vectors.md`, the rows in `ROADMAP.md` ("Key derivation and legacy protocol functions"), the secret-flow review in
`docs/notes/secret-flow.md`. `cryptokit` is an implementation, not a preference: every refusal here is in `policy` or
`fips-mode`, never in a primitive. Nothing here is "FIPS validated" and none of it has been reviewed or audited.

## What is built

| Feature | Module | In `default` | Notes |
|---|---|---|---|
| `scrypt` | `scrypt` | yes | RFC 7914; `Params::memory_bytes`, `scrypt_bounded`, `scrypt_under_policy` |
| `argon2` | `argon2` | yes | RFC 9106, d, i and id, secret value and associated data; `argon2_bounded`, `argon2_under_policy` |
| `sp80056c` | `sp80056c` | yes | one-step (hash, HMAC, KMAC), two-step (HMAC, AES-CMAC), Concat KDF and the JWA `OtherInfo` |
| `pkcs12` | `pkcs12` | yes | RFC 7292 appendix B for any hash (`v` from `Hash::BLOCK_LEN`, `derive_with_block_len` for MD2) |
| `pbes` | `pbes` | yes | PBES1 key and IV, PBES2 key, PBMAC1 of PKCS #12, parameter level, no ASN.1 |
| `crc32` | `crc32` | yes | not cryptographic; NTLM signing needs it |
| `kerberos` | `kerberos`, `streamcipher` | no (`full`) | RFC 3961 n-fold, DR, DK, des3; RFC 3962; RFC 8009; RFC 4757 |
| `ntlm` | `ntlm` | no (`full`) | MS-NLMP one-way functions, responses, keys, signing and sealing |
| `rdpsec` | `rdpsec` | no (`full`) | MS-RDPBCGR 5.3.5 to 5.3.7 including the FIPS variant |

RC4 is not in the crate (no served text gives the algorithm, `docs/notes/protocol-coverage.md`). `streamcipher::StreamCipher`
is the one-method trait the caller implements; the tests carry a test-only RC4 whose output is checked against the oracle values.

## What was not built

* **Ascon** (SP 800-232): the served text loses its mathematical symbols (replacement characters); the permutation and the
  padding could not be read, and no vector was found. Open row `hash.ascon`.
* **Kerberos Camellia** (RFC 6803): another agent builds Camellia and this module does not depend on it. Open row.
* **The PRF of the des3 and AES-SHA1 types**: no vector was read. Open row. The AES-SHA2 PRF is built and has RFC 8009 vectors.

## Decisions

* **The password of PBMAC1 is UTF-8.** RFC 9579 is obsolete; RFC 9879 section 6 changes the encoding from BMPString to UTF-8 and the
  A.1 file only verifies and decrypts that way. `pbmac1_pkcs12` takes the octets the caller encoded.
* **Spec discrepancies in MS-NLMP** are recorded in `docs/sources.md`; the code follows the worked examples.
* **RFC 4757 errata** 2628 and 1646 are applied; the RFC's `T` (message type) is a parameter, not the key usage.
* **Weak DES keys in des3 random-to-key**: RFC 3961 says to XOR the last octet with 0xF0; the weak-key list is SP 800-67r2 3.3.2
  (the DES text is not served). `des` itself checks nothing.
* **The primitives set no floor.** scrypt takes N = 2, Argon2 takes 8 KiB; `Policy` and the `*_bounded` functions set the limits.
* **fips-mode** refuses every new function with a message saying there is no self-test (`tests/fips_mode.rs`); NTLM is refused by
  the MD4 and DES it is built on. The `FIPS` profile of `policy` removes all but `Sp80056c`.

## SP 800-132 note

SP 800-132 section 5.1 says the salt is at least 128 bits and "shall" be random; section 5.2 recommends at least 1000 iterations
(a recommendation, not a "shall"); the derived key length is at least 112 bits. `Policy::FIPS` turns the recommendation into a
floor (`docs/notes/policy.md`). `pbes` follows the profile of RFC 8018 and applies `check_kdf` only through
`pbes2_key_under_policy`; PBES1 (PBKDF1) and the PKCS #12 derivation are not SP 800-132 constructions and are refused in the
FIPS mode. SP 800-132 approves PBKDF2 with HMAC, which `pbkdf2` already has; scrypt and Argon2 are not in it.

## Evidence

Published vectors: RFC 7914 (four), RFC 9106 (three), RFC 7518 appendix C, RFC 7292 "Beavis", RFC 9879 A.1, RFC 3961 A.1, A.3, A.4,
RFC 3962 B, RFC 8009 A, RFC 4757 `"foo"`, MS-NLMP 4.2 (every value), MS-RDPBCGR key expansion. Oracle tables (labelled in the tests):
scrypt, Argon2id, Concat KDF, PKCS #12 and PBES1 files made by OpenSSL, RDP keys and MACs, Kerberos des3 and AES-SHA1 encryptions,
RFC 4757 encryptions and checksum, CRC-32. Counts and the oracle of each are in `docs/vectors.md`.

Wipe and leak checks: each module has a guard-count unit test (the temporaries and keys are `ct::Secret`), `tests/noleak.rs`
has the new types in `INVENTORY` with a `Debug` check of every key type and every error they provoke, and the new files have
rows in `docs/notes/secret-flow.md`. Honest limits: the memory-hard functions index memory by secret-dependent values by design
(scrypt `Integerify`, Argon2d and the second half of Argon2id), and (until round 9) the CRC-32 table was indexed by plaintext; the CRC is now bit by bit.

## Mutation table

Each row is a hand-made change to the new code, run against the test file named for it (`cargo test --all-features --test X`,
`D:\temp\...\mutate.py`, not in the repository). CAUGHT means a test failed; SURVIVED rows were given a test and re-run.

| # | File | Change | First run | After the added test |
|---|---|---|---|---|
| 0 | `src/kerberos.rs` | `k[7] ^= 0xf0 * weak; to k[7] ^= 0xf1 * weak;` | CAUGHT |  |
| 1 | `src/kerberos.rs` | `(q + 2 * m - s - 1) % m to (q + 2 * m - s) % m` | CAUGHT |  |
| 2 | `src/kerberos.rs` | `let r = (13 * copy) % (8 * m); to let r = (14 * copy) % (8 * m);` | CAUGHT |  |
| 3 | `src/kerberos.rs` | `derive(0xaa, ke_bits)? to derive(0xab, ke_bits)?` | CAUGHT |  |
| 4 | `src/kerberos.rs` | `derive(0x55, other_bits)? to derive(0x56, other_bits)?` | CAUGHT |  |
| 5 | `src/kerberos.rs` | `derive(0x99, other_bits)? to derive(0x98, other_bits)?` | CAUGHT |  |
| 6 | `src/kerberos.rs` | `b"signaturekey\0" to b"signaturekey"` | CAUGHT |  |
| 7 | `src/kerberos.rs` | `k1[7..].fill(0xab); to k1[8..].fill(0xab);` | CAUGHT |  |
| 8 | `src/kerberos.rs` | `b"fortybits\0" to b"fortybit\0"` | CAUGHT |  |
| 9 | `src/kerberos.rs` | `saltp.push(0); to saltp.push(1);` | CAUGHT |  |
| 10 | `src/kerberos.rs` | `{ 256 } else { 128 } to { 128 } else { 128 }` | CAUGHT |  |
| 11 | `src/kerberos.rs` | `if !ct::eq(&want.as_bytes()[..h], tag) { to if false {` | SURVIVED | CAUGHT |
| 12 | `src/kerberos.rs` | `if !ct::eq(want.as_bytes(), checksum) { to if false {` | CAUGHT |  |
| 13 | `src/kerberos.rs` | `weak \|= u8::from(ct::eq(k, w)); to weak = u8::from(ct::eq(k, w));` | CAUGHT |  |
| 14 | `src/kerberos.rs` | `let lcm = m / gcd(m, n) * n; to let lcm = m * n;` | CAUGHT |  |
| 15 | `src/crc32.rs` | `let mut c = crc ^ 0xffff_ffff; to let mut c = crc;` | CAUGHT |  |
| 16 | `src/rdpsec.rs` | `const PAD1: [u8; 40] = [0x36; 40]; to const PAD1: [u8; 40] = [0x37; 40];` | CAUGHT |  |
| 17 | `src/rdpsec.rs` | `const PAD2: [u8; 48] = [0x5c; 48]; to const PAD2: [u8; 48] = [0x5d; 48];` | CAUGHT |  |
| 18 | `src/rdpsec.rs` | `out.copy_from_slice(&md[..8]); to out.copy_from_slice(&md[1..9]);` | CAUGHT |  |
| 19 | `src/rdpsec.rs` | `m.update(&encryption_count.to_le_bytes()); to m.update(&encryption_count.to_be_bytes());` | CAUGHT |  |
| 20 | `src/rdpsec.rs` | `*o = (r & 0xfe) \| (u8::from(ones % 2 == 0)); to *o = (r & 0xfe) \| (u8::from(ones % 2 == 1));` | CAUGHT |  |
| 21 | `src/rdpsec.rs` | `0x78, 0x90, 0xab to 0x78, 0x91, 0xab` | CAUGHT |  |
| 22 | `src/ntlm.rs` | `let magic = *b"KGS!@#$%"; to let magic = *b"KGS!@#$&";` | CAUGHT |  |
| 23 | `src/ntlm.rs` | `[0xbdu8; 7] to [0xbcu8; 7]` | CAUGHT |  |
| 24 | `src/ntlm.rs` | `k[7] = 0xa0; to k[7] = 0xa1;` | CAUGHT |  |
| 25 | `src/ntlm.rs` | `sig[8..12].copy_from_slice(&crc.to_le_bytes()); to sig[8..12].copy_from_slice(&crc.to_be_bytes());` | CAUGHT |  |
| 26 | `src/ntlm.rs` | `client-to-server signing key magic constant\0"; to client-to-server signing key magic constant";` | CAUGHT |  |
| 27 | `src/ntlm.rs` | `(acc >> (49 - 7 * i)) & 0x7f to (acc >> (49 - 7 * i)) & 0x3f` | CAUGHT |  |
| 28 | `src/pkcs12.rs` | `let mut carry = 1u16; to let mut carry = 0u16;` | CAUGHT |  |
| 29 | `src/pkcs12.rs` | `carry = sum >> 8; to carry = 0;` | CAUGHT |  |
| 30 | `src/scrypt.rs` | `x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7); to x[4] ^= x[0].wrapping_add(x[12]).rotate_left(8);` | CAUGHT |  |
| 31 | `src/argon2.rs` | `.rotate_right(63) to .rotate_right(62)` | CAUGHT |  |
| 32 | `src/argon2.rs` | `const VERSION: u32 = 0x13; to const VERSION: u32 = 0x10;` | CAUGHT |  |
| 33 | `src/argon2.rs` | `(slice + 1) * plan.segment_len to slice * plan.segment_len` | CAUGHT |  |
| 34 | `src/argon2.rs` | `Variant::Argon2id => pass == 0 && slice < SLICES / 2, to Variant::Argon2id => pass == 0 && slice < SLICES / 2 + 1,` | CAUGHT |  |
| 35 | `src/sp80056c.rs` | `info.extend_from_slice(&bits.to_be_bytes()); to info.extend_from_slice(&bits.to_le_bytes());` | CAUGHT |  |
| 36 | `src/sp80056c.rs` | `b"KDF" to b"KDG"` | CAUGHT |  |
| 37 | `src/sp80056c.rs` | `h(&i.to_be_bytes(), z, fixed_info, &mut block); to h(&i.to_le_bytes(), z, fixed_info, &mut block);` | CAUGHT |  |
| 38 | `src/pbes.rs` | `is_some_and(\|n\| n != out.len()) to is_some_and(\|n\| n > out.len())` | SURVIVED | CAUGHT |
| 39 | `src/pbes.rs` | `if len == 0 \|\| len < min_key_len { to if len < min_key_len {` | CAUGHT |  |
| 40 | `src/pbes.rs` | `if ct::eq(tag.as_bytes(), expected) { to if true {` | CAUGHT |  |
| 41 | `src/pbes.rs` | `policy.check_mac_hash(params.prf.hash_id())?; to let _ = policy.check_mac_hash(params.prf.hash_id());` | CAUGHT |  |

42 mutations, 40 caught at once, 2 survived and each got a test: mutation 11 (the MAC comparison of the des3 and AES-SHA1
`decrypt` replaced by `false`; the tampering test covered only AES-SHA2, now `tests/kerberos.rs::every_enctype_binds_every_octet`) and
mutation 38 (`keyLength != len` weakened to `>`; now both directions in `tests/pbes.rs::prf_dispatch_and_key_length`). There is no
equivalent mutant in the table. Not mutated: `policy.rs` additions beyond the checks in `tests/fips_mode.rs` and the policy tests of
each module, the unit-test-only code, the Salsa20/8 and BLAKE2b rounds other than the one rotation shown (the vectors would catch
any, but that was not tried), the Argon2 `W` set order beyond the three RFC vectors, and the `mac`/`mac_ess_encrypted` branches of `ntlm`
other than those in the table.
