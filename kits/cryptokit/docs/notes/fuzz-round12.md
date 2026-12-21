# Round 12: the soak of the round-10 fuzz layer, and its extension (`tests/fuzz_round12_*.rs`)

Dependency-free, deterministic, no `unsafe`, the harness of `tests/common/fuzz.rs` unchanged. Every new test is
`#[cfg_attr(miri, ignore)]`. Two things were done: the seven round-10 targets were soaked at counts and seeds far beyond
the defaults, and the layer was extended to everything added since it was written.

## The soak

Release profile, one binary per target (`cargo test --release --all-features --no-run`, the executables copied out so that a
rebuild cannot disturb a running soak), six processes at a time, each under `timeout 1500`:

    CRYPTOKIT_FUZZ_SEED=<s> CRYPTOKIT_FUZZ_ITERS=<k> timeout 1500 ./<target>.exe --test-threads=3
    cat jobs.txt | xargs -P 6 -L 1 ./run.sh        # lines "<target> <seed> <iters>"

Seeds 1 to 8 on every target. `CRYPTOKIT_FUZZ_ITERS=50` on all of them; `CRYPTOKIT_FUZZ_ITERS=200` on the targets that finish
inside the limit at that count (`fuzz_kdf`, `fuzz_aead`, `fuzz_pq`, `fuzz_round12_sym`, `fuzz_round12_proto`,
`fuzz_round12_rsa`; `fuzz_misc` at 200 took 850 to 1050 s on a machine running six of them, inside the limit; `fuzz_round12_pq` was added at 200 once
the first batch had finished). `fuzz_ec`, `fuzz_props` and `fuzz_rsa` take 5 to 16 minutes per seed at 50 on a loaded machine and
`fuzz_round12_ec` 16 to 25, so 200 would not finish in 20 minutes; they ran at 50.

Final state, after the changes below (every run is one `target seed iters` line of the job files; exit 0 unless stated):

| Target | ITERS=50, seeds 1 to 8 | ITERS=200, seeds 1 to 8 |
|---|---|---|
| `fuzz_aead` | 8 of 8 | 8 of 8 |
| `fuzz_rsa` | 8 of 8 (seeds 1 to 5 on the first binary, 6 to 8 after the fix of defect 1) | not run |
| `fuzz_ec` | 8 of 8 | not run |
| `fuzz_pq` | 8 of 8 | 8 of 8 |
| `fuzz_kdf` | 8 of 8 | 8 of 8 |
| `fuzz_props` | 8 of 8 | not run |
| `fuzz_misc` | 8 of 8 | 8 of 8 (850 to 1050 s each) |
| `fuzz_round12_sym` | 8 of 8 | 8 of 8 |
| `fuzz_round12_ec` | 8 of 8 (950 to 1500 s each on the loaded machine) | not run |
| `fuzz_round12_proto` | 8 of 8 | 8 of 8 |
| `fuzz_round12_pq` | 8 of 8 | 8 of 8 (210 to 320 s each) |
| `fuzz_round12_rsa` | 8 of 8 | 8 of 8 |

In total 56 runs of the round-10 targets on the old tests (21 failed, all of them the four findings below), 131 runs on the fixed
tests and the new targets, 16 more of `fuzz_round12_proto` after the test fix of the second pass. Every failure of the final state was a
failure of a test or the one library defect, none a panic or a hang of a library function.

### What the first pass found (round-10 binaries, ITERS=50, seeds 1 to 8)

`fuzz_ec` 8 of 8 seeds passed, `fuzz_props` 8 of 8, `fuzz_kdf` 8 of 8; `fuzz_rsa` 5 of 8, `fuzz_aead` 4 of 8, `fuzz_misc` 2 of 8,
`fuzz_pq` 0 of 8. The failures were four, three of them defects of the test code that only a long run reaches, one a defect
of the library:

| # | Target and test | Input class | Verdict |
|---|---|---|---|
| 1 | `fuzz_aead::gmac_verify_rejects_every_mutation` | a valid tag of a GMAC length extended by one octet: the extension is the true longer tag one time in 256 | test bug. The oracle now computes the real tag of the mutated length |
| 2 | `fuzz_misc::gost_symmetric_protocols_reject_every_mutation` | KTREE and TLS 1.3 MGM records with an empty message and empty AAD (one case in 2400): MGM refuses it ("MGM needs associated data or a message", documented) | test bug. The case adds one octet of AAD |
| 3 | `fuzz_pq::lms_and_hss_reject_every_mutation_and_hostile_header` | more than 32 signatures from one `H = 5` LMS key: `SignError::Exhausted` | test bug. The loop stops at `Exhausted` |
| 4 | `fuzz_rsa::key_import_never_panics_on_hostile_components`, label `factors`: 27 s against the 20 s limit | `from_be_bytes_with_factors` on a junk `(n, e, d)` with `n` up to 520 octets | **library defect, below** |

### What the second pass found (fixed binaries and the new targets)

One more failure, in a new test: `fuzz_round12_proto::argon2_and_scrypt_under_a_bounding_policy_on_hostile_parameters` asserted that
two scrypt passwords that differ give different keys, and `mutate` had appended or turned a trailing zero octet (seeds 8 at 50,
2, 4 and 7 at 200). The password is the HMAC key of PBKDF2-HMAC-SHA256, and a key is zero-padded to the block (RFC 2104), so
`pw` and `pw || 0x00` are one key. Not a defect of the library; the test now expects equality exactly when the passwords agree after
removing trailing zero octets. After the change `fuzz_round12_proto` passed on seeds 1 to 8 at counts of 50 and 200.

### Defect 1 (library): `RsaPrivateKey::from_be_bytes_with_factors` on a junk `d` ran a hundred exponentiations

`with_factors_recovered` (SP 800-56B Rev. 2 appendix C.1) tries `g = 2, 3, ..., 101`, one `g^r mod n` each, and reports
"prime factors not found" when none reveals a factor. For an `(n, e, d)` that cannot be a key every `g` that is a unit fails the
same way, so the hundred exponentiations were a hundred times the necessary work. Measured on random `n`, `d` with the top
and bottom bit set and `e = 65537`, release profile, a machine running six other processes: 128 octets 0.08 s, 256 octets
0.5 s, 512 octets 3.9 s, 520 octets 4.7 s, 1024 octets 30 s, 2048 octets (the 16384-bit maximum) 276 s. The round-10 note had
recorded "about 22 s for 16384 bits" for this call, which was the cost of one particular junk, not of the worst one. The
function is a one-time import step, but a certificate-sized hostile input must not cost minutes.

* Test, failing first (committed as a regular test, seed pinned): `fuzz_round12_rsa::factor_recovery_on_a_junk_d_costs_one_exponentiation_not_a_hundred`.
  Before the change: `factors: took 28.68s, limit 6s`. After: 1.6 s for both sizes.
* Fix (`src/rsa/crt_key.rs`, 8 lines): when `g` is a unit modulo `n` and the squaring chain from `g^r` neither reaches 1 nor
  reaches `-1`, `g^(de - 1) != 1` for a unit `g`, which no `d` with `d e = 1` modulo `lambda(n)` allows. Every key this function
  can return passes `from_parts`, which checks exactly that congruence modulo `p - 1` and `q - 1`, so no key that was accepted
  before is refused now, and the function stops with the same error ("prime factors not found") after one exponentiation.
  `tests/rsa_ext.rs` (valid keys, a wrong `d`, a prime in place of `n`, `d = 2`) and `tests/crosscheck_rsa.rs` pass unchanged.
* The `n.len() <= 520` guard of `fuzz_rsa` is left in place.

## What was added

| File | Tests | Covers |
|---|---|---|
| `fuzz_round12_sym` | 9 | UMAC (tags of every length class around the 1024-octet L1 chunk and the block, every nonce length, tag and key length grid, every mutation of tag, message and nonce, `new_under_policy` and `verify_under_policy` against the plain forms and against floors above the key and the tag); Ascon hash, XOF and CXOF streaming and squeeze at random splits, CXOF customization lengths to and past 256, Ascon-AEAD128 with and without nonce masking (round trip with random AAD lengths, every mutation, failed open leaves the buffer, `detached` against combined, tag floor); BLAKE3 streaming at random splits on the chunk and tree edges in all three modes, the XOF seeked against read-all-then-slice, filled in random pieces, cloned, and a seek to the far end of the stream; XAES-256-GCM; CRC-32 streaming and its affinity over GF(2); the `_under_policy` constructors of RC2, RC5, CAST-128, Kuznyechik, Magma and MGM against the plain ones |
| `fuzz_round12_ec` | 21 | decompression on every Weierstrass curve (P-192/224/256/384/521, Brainpool 224 to 512, secp256k1) and every sect curve: both prefixes of a random abscissa decompress or neither does, the parity of the prefix picks the root, `y1 + y2` is one constant across abscissas (it is `p`) and `y1 ^ y2 = x` on a binary curve, compressed and uncompressed encodings of a point agree, hybrid forms and unknown prefixes are refused, a random ordinate is refused unless it is a root, `x = 0` and `x` of full width; ECDH against the scalar one (`1 * P` is the abscissa of `P`), ECDH both ways, ECDSA sign and verify on all eight sect curves with every mutation of the raw and DER signature and a bit flip, through the compressed and the uncompressed key, and the `_under_policy` forms of `ecdh`, `verify`, `verify_der` and `sign_deterministic`; `Uint` identities at limb boundaries (`2^k`, `2^k - 1`, `2^k + 1`, runs of ones with a hole) for add, sub, mul, shl, shr, divrem, the encodings; `mod_mul` against product-then-reduce, `mod_exp` against `mod_mul` for exponents 0 to 3, `a^(e1 + e2) = a^e1 a^e2` on the 4-bit-window path, `mod_exp_secret` against `mod_exp`, `mod_inverse`, an even modulus refused |
| `fuzz_round12_proto` | 6 | NTLM (`ntowf_v1`/`v2`, the LM hash, DES helpers on every key length, the v1, ESS and v2 responses and their lengths, the signing and sealing functions over an arbitrary `StreamCipher` against each other); RDP Standard Security (the session keys of the two sides agree, the MAC signature with and without the encryption count, key update, the FIPS keys and the expansion `expand_168_to_192` against a bit-stream reference written from MS-RDPBCGR 5.3.5.2); the Kerberos string-to-key on passwords and salts of any length, key usage and checksum on every enctype, every wrong key length; PBES2, PBMAC1 and PKCS #12 under a bounding policy with iteration counts of 0 to 2^64 - 1 and output lengths of 0 to `usize::MAX`; Argon2 and scrypt under a bounding policy on hostile parameters |
| `fuzz_round12_pq` | 3 | ML-DSA pre-hash (12 hashes), internal and `mu` verifiers, `sign_internal` of the formatted message equals the pure signature, `sign_mu` equals it too; SLH-DSA pre-hash and internal verifiers with truncations at the ends, `opt_rand` lengths; mutated private keys; the `_under_policy` forms of the TLS, SSH and OpenPGP hybrid KEMs and of the composite signatures |
| `fuzz_round12_rsa` | 1 | the regression of defect 1, seed pinned |

Not added, because the round-10 targets already cover it and a second sweep would be a copy: the AEADs behind the trait, the
streaming of every `Hash`, the block-cipher round trips, the SLH-DSA, LMS and XMSS mutation and truncation sweeps, ML-KEM and
ML-DSA malformed encodings, the Argon2 and scrypt parameter grids. `gf2m` and `mont` are `pub(crate)`: their identities
(`a * a^-1 = 1`, `(a + b)^2 = a^2 + b^2`, trace linearity) cannot be called from an integration test. They are reached through the
public API instead: decompression runs the inverse, the square root and the half-trace on every abscissa, and `y1 ^ y2 = x` holds
only if the quadratic solver is right; a unit test inside the module would be the place for the field identities themselves.

Timings at the default counts (test profile): `fuzz_round12_sym` 0.6 s, `fuzz_round12_proto` 0.4 s, `fuzz_round12_pq` 3 s,
`fuzz_round12_rsa` 1.6 s (release), `fuzz_round12_ec` 13 s (the largest single test is the sect571 curve).

## Observations that are not defects

* `PERMISSIVE` floors an AEAD tag at 4 octets, so `AsconAead128::new_under_policy` refuses a 1-octet tag even there; the plain constructor
  accepts 1 to 16.
* `Uint::mod_exp` takes an odd modulus only (`Unsupported("even modulus")`) and an exponent no longer than the modulus
  (`Invalid("exponent longer than the modulus")`); `mod_mul` and `mod_inverse` take any modulus.
* The 168-bit to 192-bit expansion of MS-RDPBCGR 5.3.5.2 discards the low bit of each group of seven (the odd-parity step toggles
  the least significant bit of each octet): 24 of the 168 key bits do not reach the Triple DES key. The implementation does what the
  section's own example does (`0x51 0x3D 0x10 0x76 0x26`); the test compares it to the step list.
* `aes_sha1_string_to_key` with the four-octet parameter `0` runs `2^32` iterations; `*_under_policy` is the bounded form (round 10).
* `rdpsec::mac_signature` takes the length of the data as a `u32` with `expect`; a caller with 4 GiB of data panics. Not reachable from a
  hostile peer in any real framing and not exercised.

## Mutation check of the new differential tests

One mutation each, applied to the source, one test run, restored. All caught.

| # | Mutation | Test that caught it |
|---|---|---|
| M1 | `AsconXofReader::squeeze` forgets the rest of the block when called with fewer than 5 octets | `ascon_hash_xof_and_cxof_streaming_and_squeeze_splits` |
| M2 | `Blake3Reader::seek` drops the low bit of the position | `blake3_streaming_xof_seek_and_modes` |
| M3 | `crc32::update` starts from the raw CRC instead of its complement | `crc32_update_is_streaming_and_linear` |
| M4 | binary-curve decompression ignores the tilde bit | `binary_sectk233` |
| M5 | Weierstrass decompression ignores the requested parity | `weierstrass_p256_decompression` |
| M6 | `Uint::shl` loses the final carry limb | `uint_identities_at_limb_boundaries` |
| M7 | `Uint::mod_exp` window loop drops the top partial window | `modular_arithmetic_identities_montgomery_against_plain` |
| M8 | RDP key expansion makes the parity even instead of odd | `rdpsec_keys_signatures_and_the_parity_of_the_expansion` |
| M9 | `ntlm::seal_ess` encrypts the signature half when no key exchange was negotiated | `ntlm_signing_and_sealing_agree_with_each_other` |
| M10 | `Umac::new_under_policy` drops the tag floor | `umac_under_policy_is_the_plain_form_or_a_refusal` |
| M11 | `Uint::mod_inverse` returns 1 for operands of more than 130 bits with bit 129 set | `modular_arithmetic_identities_montgomery_against_plain` |
| M12 | `PublicKey::verify_mu` zeroes the last octet of `mu` | `mldsa_prehash_internal_and_mu_verifiers_refuse_every_mutation` |
| M13 | the early exit of defect 1 removed | `factor_recovery_on_a_junk_d_costs_one_exponentiation_not_a_hundred` (28.7 s against the 6 s limit) |

M10 was a survivor of the first version of the test: a consistency check ("the policy form is the plain form or a policy refusal")
cannot see a policy form that stops checking. The test now also demands a refusal for a tag floor above the tag and a key floor above
the key.

## Miri

All tests of the five new targets are ignored under Miri (`#[cfg_attr(miri, ignore)]`); nothing in them is meant for Miri.
