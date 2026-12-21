# Self-tests and the FIPS mode

**This crate is not FIPS 140-3 validated.** It has no CMVP certificate, no accredited laboratory has tested it, it has
no CAVP algorithm certificate and it has no software integrity test. FIPS 140-3 validation applies to one specific
built module with a defined boundary and operating environment, not to a source library. Enabling the features
described here, and entering the mode, does not make a product compliant and must not be presented as if it did.

What is here is modelled on NIST's *Implementation Guidance for FIPS 140-3 and the Cryptographic Module Validation
Program*, last updated 3 December 2026 (`docs/sources.md`). "IG x" below is a section of that document.

| Feature | What it adds | What changes for a program that does nothing |
|---|---|---|
| `selftest` (in `full`, not in `default`) | `cryptokit::selftest`: the tests, run on demand, and a latched error state | nothing |
| `fips-mode` (in neither; implies `selftest`) | `cryptokit::fips`: a one-way switch that gates the operations | nothing until it calls `fips::enable` |

## The self-tests

One function per test, `selftest::run(Test)`, `selftest::run_all()` (the on-demand test) and `selftest::status()`. The
module compares each result itself (ISO/IEC 19790 AS10.01 and AS10.02 as quoted in IG 10.3.A). A failure latches: every
later call returns the failed test and runs nothing, for the life of the program. **A test whose code panics latches
too** (2026-12-19): `run` holds a guard that records the test as failed if the comparison function unwinds, so a CAST that
panics leaves the module in the error state and not merely with a dead thread. The IG says nothing about a panic;
AS10.07 (a failed self-test puts the module in an error state in which no cryptographic service is offered) is the
reading taken, because an unwinding CAST is a CAST that did not pass. Without `std` (no unwinding to catch) the guard is
inert and costs nothing. Tests: `selftest::tests::a_panicking_test_latches_the_error_state` and, with a real CAST made to
panic through the test-only fault hook (`selftest::fault::arm`),
`selftest::fips_tests::a_self_test_that_panics_latches_the_error_state`.

Every expected value comes from somewhere other than this crate; `src/selftest/vectors.rs` records the source beside
each constant.

| IG 10.3.A Resolution | Test (`selftest::`) | What it does | Where the expected value comes from |
|---|---|---|---|
| 1.a, 1.b, 1.c: AES encrypt and decrypt, forward and inverse cipher | `aes_encrypt`, `aes_decrypt` | AES-128, one block each way | FIPS 197 appendix B |
| 1.d (i): an authenticated mode, both directions | `gcm_encrypt`, `gcm_decrypt` | AES-128-GCM with AAD | RFC 7714 section 16.1.1 |
| 1.d (i) by analogy, **IG text not read** for CMAC, CCM and key wrap: a MAC and two more authenticated or wrapping modes | `cmac_aes`, `ccm_encrypt`, `ccm_decrypt`, `kw_wrap`, `kw_unwrap` | AES-128-CMAC of 40 octets; AES-128-CCM with a 20-octet AAD and an 8-octet tag, both directions; KW (128-bit key, 128-bit KEK) and KWP (20 octets, 192-bit KEK), each direction (the KWP vector rides in the same two tests) | RFC 4493 section 4; SP 800-38C appendix C.3; RFC 3394 section 4.1 and RFC 5649 section 6 |
| 2: SHA-1, SHA-256, SHA-512 (which cover SHA-224, SHA-384) | `sha1`, `sha256`, `sha512` | a digest | `hashlib` |
| 3: one FIPS 202 function | `shake256` | SHAKE256, 32 octets | `hashlib` |
| 4: HMAC with one underlying hash | `hmac` | HMAC-SHA-256 (SHA-1 in a build without SHA-2) | RFC 4231 section 4.2; RFC 2202 case 1 |
| 5: HSS key generation, signing, verification (HSS covers LMS) | `lms_keygen`, `lms_sign`, `lms_verify` | two levels, SHA-256/192, height 5 | key generation: the seed and `I` of RFC 9858 appendix A with two levels, computed by an independent implementation of RFC 8554 that reproduces the RFC 9858 signature; signing: the same implementation; verification: RFC 8554 appendix F test case 1 |
| 5: XMSS^MT key generation, signing, verification (XMSS^MT covers XMSS) | `xmss_keygen`, `xmss_sign`, `xmss_verify` | XMSSMT-SHA2_20/4_256 for the first two, 20/2_256 for verification | key generation and signing: an independent implementation of RFC 8391 and SP 800-208, itself checked against an RFC 9802 certificate; verification: RFC 9802 appendix C |
| 8 (KDA, two-step) | `hkdf` | extract and expand | RFC 5869 appendix A |
| 8 (PBKDF; added 2026-12-19) | `pbkdf2` | PBKDF2-HMAC-SHA-256, 8-octet password, 16-octet salt, 4096 iterations, 16 octets | Wycheproof `pbkdf2_hmacsha256_test.json` tcId 6 |
| 8 (KBKDF, one mode and one PRF) | `kbkdf` | counter mode, HMAC-SHA-256, 8-bit counter before the label | RFC 8009 appendix A, Kc |
| 8 (KDA one-step, with a hash as the auxiliary function) | `kdf_one_step` | Concat KDF, SHA-256, 16 octets | RFC 7518 appendix C |
| 8 (KDA two-step, HMAC as the auxiliary function) | `kdf_two_step` | extraction with HMAC-SHA-256, then counter-mode expansion | **independent computation** (no published vector found) |
| 11 Note19 (TLS 1.2 KDF has its own) | `tls12_prf` | PRF with P_SHA256, 100 octets | **independent computation** (RFC 5246 has none) |
| 11 (IKEv2 KDF, by analogy with Note19) | `ike_prf_plus` | `prf+` over HMAC-SHA-256, 100 octets (four blocks) | **independent computation** (RFC 7296 has none) |
| 10 (DSA verification only) | `dsa_verify` | 2048/256, SHA-256 | RFC 6979 appendix A.2.2 |
| 10: RSA generation and verification (Note13: `e` and `d` correspond) | `rsa_sign`, `rsa_verify` | RSASSA-PKCS1-v1_5, 2048 bits, SHA-256 | Wycheproof `rsa_pkcs1_2048_sig_gen_test.json` (Apache-2.0, `tests/data/wycheproof`) |
| 10: ECDSA generation and verification (Note17: one NIST prime curve) | `ecdsa_sign`, `ecdsa_verify` | P-256, given nonce | RFC 6979 appendix A.2.5 |
| 10, Note9, Note10: deterministic ECDSA has its own | `ecdsa_sign_deterministic` | P-256 with HMAC-SHA-256 | RFC 6979 appendix A.2.5 |
| 10 (EdDSA): generation and verification each (Note11, Note12: HashEdDSA is not built) | `ed25519_sign`, `ed25519_verify` | Ed25519: the key from its seed, then the signature; verification of the same signature | RFC 8032 section 7.1, TEST 3 |
| 10 (EdDSA, Ed448): the same | `ed448_sign`, `ed448_verify` | Ed448 (SHAKE256) under the empty context: the key from its seed, then the signature; verification of the same signature | RFC 8032 section 7.4, "1 octet" |
| 10, 11: the smaller prime curves, whose constants the P-256 tests do not reach (added 2026-12-18) | `ec_small` | P-224: ECDSA verification, deterministic signing (HMAC-SHA-256) and ECDH; with `ecc-p192`, P-192 ECDSA verification | ECDSA: RFC 6979 appendix A.2.4 (P-224) and A.2.3 (P-192), message "sample", SHA-256; ECDH: Wycheproof `ecdh_secp224r1_ecpoint_test.json` case 1 |
| 11, IG D.F: the shared secret, one ECC and one FFC | `ecdh`, `ffdh` | P-256; ffdhe2048 | ECDH: RFC 5903 section 8.1; FFDH: the RFC 7919 appendix A.1 prime with fixed exponents, computed with Python `pow` |
| 14: ML-KEM key generation, encapsulation, decapsulation (Note21: both paths) | `mlkem_keygen`, `mlkem_encaps`, `mlkem_decaps` | ML-KEM-512; a valid and a modified ciphertext | NIST ACVP keyGen and encapDecap vectors |
| 15: ML-DSA key generation, signing, verification (Note23: rejection paths) | `mldsa_keygen`, `mldsa_sign`, `mldsa_verify` | ML-DSA-44; the signing input takes all four rejection checks | NIST ACVP keyGen and sigVer; signing: row 0 of Table 1 of the ACVP ML-DSA specification |
| 15 (SLH-DSA, FIPS 205): key generation, signing, verification, for the SHA-2 and the SHAKE family | `slhdsa_sha2_sign`, `slhdsa_sha2_verify`, `slhdsa_shake_sign`, `slhdsa_shake_verify` | SLH-DSA-SHA2-128f and SHAKE-128f: the key from three seeds and a deterministic signature, held as SHA-256 of the signature; verification of SHA2-128s (the RFC 9909 certificate signature) and of SHAKE-128s | signing: the independent Python oracle (`tests/data/slhdsa_oracle.py`), **not a standard**; SHA2 verification: RFC 9909 Appendix C; SHAKE verification: the oracle. A pair-wise test follows each generation |
| GeneralNote7: a hash used to compare is tested first | `mldsa_sign`, `lms_sign`, `xmss_sign` | the answer is held as SHA-256 of the signature; the SHA-256 test runs inside first | |

**No published vector** was found for HSS signing, XMSS^MT key generation and signing, or FFDH over ffdhe2048. Their
expected values are from an independent computation as described above, not from a standard.

Each test can fail: `src/selftest.rs` flips a bit in every input and expected value of every test and requires the
failure and the latch. Two faults were also put into the algorithms by hand (a changed SHA-256 round constant; the
`ct0` rejection check of ML-DSA removed) and the tests failed.

### Time taken

Release build, one x86-64 Windows machine, median of 15, in milliseconds. These are the cost of the on-demand test, and
in the mode of the first use of each algorithm.

| Test | ms | Test | ms |
|---|---|---|---|
| SHA-1, SHA-256, SHA-512, SHAKE256 | under 0.001 each | ECDH P-256 | 0.11 |
| HMAC, HKDF | under 0.002 each | DH ffdhe2048 | 0.42 |
| AES, AES-GCM | under 0.005 each | ML-KEM-512 (three) | 0.02, 0.03, 0.07 |
| AES-CMAC, AES-CCM (two), key wrap (two), measured 2026-12-18 | see `docs/notes/cipher.md`, "Timing": 11.6 us (key wrap, 32 octets), 4.1 us (CCM seal, 64 octets), about 0.5 ms per 16 KiB of CMAC | | |
| RSA sign, verify | 3.9, 0.04 | ML-DSA-44 (three) | 0.07, 0.45, 0.09 |
| ECDSA sign, deterministic, verify | 0.11, 0.13, 0.14 | HSS (keygen, sign, verify) | 56, 107, 2.5 |
| Ed25519 sign, verify (measured separately) | 0.13, 0.13 | XMSS^MT (keygen, sign, verify) | 50, 195, 1.4 |
| Ed448 key from a seed, sign, verify (a 100-octet message; 2026-12-16, same kind of machine) | 0.28, 0.36, 0.71 | | |

All 50 (`full` build) together: about 400 ms, of which the four HSS and XMSS^MT generation and signing tests are nearly
all. The seven added 2026-12-19 are small: PBKDF2 (4096 iterations of HMAC-SHA-256) and the DSA verification (a 2048-bit
modular exponentiation pair) are the two that are not microseconds; see "Round 10" below for the measured figures.

## The FIPS mode

`cryptokit::fips::enable()` enters it, for the whole program, with no way out. In the mode:

* each approved operation first runs the self-tests of its algorithm, and of the hashes under it, if they have not run
  (IG 10.3.A GeneralNote4 and GeneralNote8);
* after a failed test nothing gated produces output (a failed self-test puts the module in an error state: AS10.07 in
  SP 800-140 section 6.10; data output is inhibited there: AS03.07 as cited in IG 1.B, on hybrid modules);
* what is not approved is refused;
* a generated key pair passes a pair-wise consistency test before it is returned.

The self-tests reach the operation under test through crate-private ungated functions. What that operation rests on
(a hash under HMAC, HKDF, LMS or ML-DSA, SHA-3 under ML-KEM, the AES block cipher under GCM) is reached through the
gated functions, which run its own self-test first. There is no global "tests are running" flag, which another thread
could slip through.

**Atomics.** The switch, the record of passed tests and the error state are only loaded and stored (8 and 32 bits), so a
target needs `target_has_atomic_load_store` for those widths and no compare-and-swap. A thread that was already inside an
operation when another latched the error state finishes it. Two threads that first use an algorithm at once may both run
its test. A call that is running while another thread calls `enable` may finish as outside the mode, or be refused (or
panic) at a check inside it.

**Values made before `enable`.** A key or a streaming state can be made with the mode off and used in it. The use is
checked, not the making: an HMAC keyed with a short key or an outside hash, a ChaCha20-Poly1305 key and an XMSS verifier
of a set outside SP 800-208 are refused when they are used. A key pair generated before has had no pair-wise consistency
test and is treated as an imported one, also one made from a seed by a function the mode refuses.

### How a refusal reaches the caller

A function that can fail returns `Error::Fips`, `MlKemError::Fips`, or `SignError::Unsupported` (LMS and XMSS key
generation and signing). **These functions cannot fail and panic** with a message starting `cryptokit: FIPS mode:`, in
the error state or, where marked "always", on every call in the mode:

| Function | When |
|---|---|
| `sha1::sha1`, `sha2::sha224` to `sha512`, `Hash::finalize` and `Hash::digest` of those | error state |
| `sha3` one-shots and `finalize`, SHAKE one-shots, `finalize_xof`, `Xof::squeeze` | error state |
| `Hmac::new`, `finalize`, `verify`, `mac` | error state; a key under 14 octets or a hash that is not approved |
| `ecdsa::Hmac::mac` of `fips::HmacSha256`, `HmacSha384`, `HmacSha512` | error state; a key under 14 octets |
| `rsa::RsaHasher::digest` of `fips::ModuleHasher` | error state |
| `hkdf::extract` | error state; input keying material under 14 octets or a hash that is not approved |
| `Aes::encrypt_block`, `encrypt_blocks`, `decrypt_block`, `decrypt_blocks` | error state |
| `p256`, `p384`, `p521`, `ffdhe` and `dh` `SecretKey::public_key` | error state |
| `mldsa::PublicKey::tr` | error state |
| `ed25519::SecretKey::from_seed`, `sign` | error state; `from_seed` also when its pair-wise consistency test fails |
| `ed448::SecretKey::from_seed`, `sign`, `sign_with_context` | the same |
| `md5::md5` and `Md5` `finalize` | always |
| `des::Des` and `des::TripleDes` `encrypt_blocks`, `decrypt_blocks` (and so `encrypt_block`, `decrypt_block`) | always, also for a key made before the mode was entered |
| `camellia::Camellia`, `aria::Aria`, `seed::Seed`, `kuznyechik::Kuznyechik`, `magma::Magma`, `rc2::Rc2`, `cast128::Cast128`, `rc5::Rc5`: `new` (returns `Error::Fips`), the block functions (panic) and so every mode over them; `mgm::Mgm::new`, `seal_detached`, `open_detached`; `gcm::GcmWith::new` over such a cipher | always; none is in SP 800-131A Rev. 2 and none has a self-test. Test: `tests/fips_mode.rs::the_other_block_ciphers_and_mgm_are_refused` |
| `chacha::chacha20_block`, `Poly1305::new`, `Poly1305::finalize`, `poly1305`, `poly1305_key_gen` | always |
| `x25519::x25519`, `x25519::SecretKey::public_key` | always |
| `rsa::RsaPrivateKey::decrypt_pkcs1_v15_fixed` | always |
| `mlkem::generate_from_seed`, `mlkem::encapsulate_with_message` | always |
| `mldsa::MlDsaKey::from_seed` | always |
| `xmss::keyed_hash` | always |

A fallible function panics too if a hash that it uses inside fails its self-test at that moment (RSASSA-PSS with a
module hash other than SHA-256, for one), or if another thread latches the error state while it runs.

### What is refused, and why

| Refused in the mode | Ground |
|---|---|
| ChaCha20, Poly1305, ChaCha20-Poly1305 | not an approved algorithm; the IG does not mention it |
| DES and Triple DES: the key (`Des::new`, `TripleDes::new` return `Error::Fips`), the block functions, and every mode over them (`cbc`, `ctr`, `Cmac::new`, `cts` and the rest return it through `BlockCipher::mode_gate`) | SP 800-67 Rev. 2 is withdrawn; SP 800-131A Rev. 2 section 2, Table 1: two-key TDEA encryption disallowed, three-key TDEA encryption disallowed after 2023, decryption "legacy use" only. Not built: a decrypt-only Triple DES key, which that legacy allowance would need, and a self-test for it |
| MD5, and HMAC or HKDF over it | not a hash of FIPS 180-4 or FIPS 202 |
| X25519 | IG C.K: not compliant with SP 800-56A r3 |
| X448 | the same ground as X25519: SP 800-56A r3 appendix D table 24 lists no Curve448 (no later revision is served) |
| every operation on a Brainpool curve (`bp224r1` to `bp512r1`): ECDSA, ECDH, key generation | not on the list of this crate's mode: SP 800-56A r3 table 24 has no Brainpool curve. SP 800-186 appendix H.1 *allows* them "for interoperability reasons"; the refusal is the owner's brief (`docs/notes/ec-curves.md`) |
| P-192: ECDSA signing, key generation, public-key derivation and ECDH (verification stays) | SP 800-131A r2 table 2: generation needs `len(n) >= 224`, verification with `160 <= len(n) < 224` is legacy use; SP 800-186 3.2.1.1 |
| AES-GCM encryption (`seal`) | IG C.H: the IV must be made under the module's control; here the caller gives the nonce |
| an AES-GCM tag shorter than 128 bits | this crate's choice, stricter than needed |
| RSAES-PKCS1-v1_5 encryption and decryption | IG D.G: the key transport allowance ended 31 December 2023 |
| RSA signing with a modulus under 2048 bits, or of an odd number of bits | SP 800-131A r2 section 3, Table 2 (1024 bits and up still verify: legacy use, IG C.M); FIPS 186-5 section 5.1 |
| RSA signing with `e` not in `(2^16, 2^256)` | FIPS 186-5 section 5.4 (e) |
| RSA PKCS#1 v1.5 without a `DigestInfo` (the `_raw` functions) | FIPS 186-5 section 5.4 (c): the hash is then not checked |
| a PSS salt longer than the digest | FIPS 186-5 section 5.4 (g) |
| SHA-1 to generate a signature | SP 800-131A r2 section 9 (verification stays) |
| RSASSA-PSS with a `RsaHasher` from outside the crate (use `fips::ModuleHasher`) | the hash would be outside the module |
| `ecdsa::sign_with_nonce` | FIPS 186-5 section 6.3: the per-message secret is not the caller's to choose |
| deterministic ECDSA with an `Hmac` from outside the crate (use `fips::HmacSha256`, `HmacSha384`, `HmacSha512`) | the HMAC would be outside the module |
| ECDSA signing of a digest shorter than the curve order (P-521: under 64 octets) | FIPS 186-5 section 6.4.1 |
| deterministic ECDSA with an HMAC whose length is not that of the digest | FIPS 186-5 appendix A.3.3: the HMAC_DRBG uses the hash of the message |
| ECDSA verification of a digest under 20 octets | no approved hash is that short |
| HMAC keys under 14 octets, also to verify | SP 800-131A r2 section 10 (stricter than needed: it leaves verification as legacy use) |
| HKDF input keying material under 14 octets | SP 800-131A r2 section 8 |
| ML-KEM `KeyGen_internal` and `Encaps_internal` | FIPS 203 section 3.3 |
| ML-DSA internal functions; signing randomness chosen by the caller, other than 32 zero octets | FIPS 204 sections 3.6.1 and 6 |
| HashML-DSA with a hash weaker than the parameter set (`compute_mu_prehash`, which is not told the set, refuses only a hash too weak for every set) | FIPS 204 section 5.4 |
| LMS and XMSS key generation and signing | IG C.N, IG 10.3.A Note8: SP 800-208 allows them only in hardware modules (below) |
| XMSS parameter sets outside SP 800-208; `lms::verify_lmots` and `lmots_public_key_candidate` | SP 800-208; a component is not a signature scheme |
| DSA signing (`dsa::sign_with_nonce`, `sign_integer_with_nonce`, `sign_deterministic`) and DSA key generation (`dsa::SecretKey::from_random_octets`) | FIPS 186-5 section 4: DSA "may only be used to verify". `dsa::verify` stays, after the error-state check only: **no known-answer test gates DSA verification** (none was added to the table; the RFC 6979 A.2.1 vector in `tests/data` would serve) |
| generic finite-field DH (`dh::SecretKey::from_random_octets`) in a group other than the five RFC 7919 groups and MODP 2048 to 8192 with `g = 2` | SP 800-56A r3 appendix D lists those safe-prime groups only. The generic code runs the `Ffdh` known-answer test (ffdhe2048), which is a test of the ffdhe path, not of `dh`'s own entry: **the `dh` module has no test of its own in the table** |

### Pair-wise consistency tests (IG 10.3.A Additional Comment 1)

| Generation | Test |
|---|---|
| `mlkem::generate` | encapsulate to the new `ek`, decapsulate with the new `dk`, same secret (one more draw from the random source) |
| `mldsa::MlDsaKey::generate` | sign and verify |
| `p256`, `p384`, `p521`, `p224` `SecretKey::from_random_octets` | ECDH both ways with a fixed key pair (the scalar 2), same secret (footnote 2 there) |
| `ffdhe::SecretKey::from_random_octets` | the same with a fixed exponent |
| `ed25519::SecretKey::from_seed` | sign and verify; a failure panics, the function has no error to return |
| `ed448::SecretKey::from_seed` | the same, under the empty context |
| LMS, XMSS | key generation is refused |
| RSA | the crate generates no RSA key |

The IG asks for none on an imported key (`from_bytes`, `from_private_key_bytes`), and none is run. Ed25519 has one
constructor, `from_seed`, for a new key and a stored one alike, so it runs the test on both: once more than asked for a
stored key, at the price of a signature and a verification per load.

### Ed25519

FIPS 186-5 section 7 approves EdDSA as RFC 8032 specifies it, on edwards25519 with SHA-512 (section 7.1; IG C.K). The
crate builds that: signing as in section 7.6, and verification as in section 7.7 with the cofactored equation, refusing
in addition a public key of small order. HashEdDSA (section 7.8), Ed25519ctx and Ed448 are not built, so there is
nothing of theirs to test or refuse.

### Ed448

FIPS 186-5 section 7 approves EdDSA on edwards448 with SHAKE256 (section 7.1: "SHAKE256 (as specified in FIPS 202)
shall be used"), a context of at most 255 octets, empty by default (sections 7.6 and 7.7). The crate builds that, and
`ed448::verify` has the policy of Ed25519 (module documentation). It carries the same two self-tests and the same
pair-wise test in `from_seed` as Ed25519, with the SHAKE256 test beneath both; this is not refused in the mode. The
Ed448 tests were written by analogy with the Ed25519 ones: the text of IG 10.3.A Resolution 10 was read for Ed25519
only (`docs/sources.md`), so that Ed448 falls under it is **unverified**. HashEdDSA (Ed448ph) is not built. No Ed448
key is made by this crate from its own randomness, so FIPS 186-5 appendix A.2.3 applies to the caller's source, as for
Ed25519.

### What the mode cannot see

* **Randomness.** The crate draws none. FIPS 186-5 appendix A.2.3 wants an Ed25519 private key from an approved DRBG of
  at least 128 bits of security strength, and FIPS 203 and 204 want an approved random bit generator; the mode cannot
  tell what the caller's source is. There is no DRBG and no entropy source here, so IG 10.3.A items 6 and 7 have nothing to
  apply to, and a validated module would need both.
* **Digests.** ECDSA and RSA take a digest. The mode cannot tell which hash made it.
* **RSA public exponents** on verification are not restricted.

### Not gated

Parsing and encoding, key import and accessors, `ct`, and **`bignum`**: `Uint` modular exponentiation is public
arithmetic that gives output in any state, and from which a caller can build raw RSA. A validated module would have to
keep it out of its interface.

## Not covered

* **Software or firmware integrity test** (IG 10.2.A): none. It needs a defined module boundary and a built
  artifact to authenticate, neither of which a source library has. It would take a build step that computes a signature
  or MAC over the module's code, a way to find that code in the loaded image on each platform (which `no_std` without
  `unsafe` does not offer), and the algorithm's own self-test before it.
* **Module definition**: no boundary, operational environment, roles, services, show-version service or security
  policy.
* **Zeroisation** of all secrets: separate work.
* **Error log** (IG 10.3.D) and **periodic self-tests** (IG 10.3.E): both are requirements of levels 3 and 4. The failed
  test is reported by `status`; `run_all` is an on-demand test, not a periodic one.
* **CAVP testing** of the implementations.
* **KDFs of protocols**: TLS 1.2 PRF and IKEv2 `prf+` have CASTs here (2026-12-19). The TLS 1.3 key schedule is HKDF
  (covered by the HKDF CAST) and is in `tlskit`; IG 10.3.A Note20 wants a TLS 1.3 KDF test of its own and none exists
  here. TLS 1.0 and 1.1 PRFs are refused.

## SP 800-208 and software

IG 10.3.A Note8 quotes SP 800-208 section 8: implementations of its key generation and signature generation are
validated only for hardware modules with level 3 or higher physical security that do not export private keys (see also
IG C.N). A software library cannot claim them. The LMS and XMSS generation and signing self-tests exist for use outside
the mode; in the mode only verification is offered.

## Open questions

1. **AES-GCM encryption in the mode.** As built there is no approved way to encrypt with GCM, so a TLS or SSH stack
   cannot send in the mode (ChaCha20-Poly1305 is not approved either). IG C.H gives ways: a protocol-specific IV rule
   (TLS 1.2, IPsec, SSH) or a module-kept deterministic counter (scenario 3). Either is a new sealing type that owns the
   nonce; it has to be designed with `tlskit`.
2. **Seeds.** FIPS 203 section 3.3 and FIPS 204 section 3.6.3 allow keeping a key generation seed and expanding it
   later. The functions that expand one (`generate_from_seed`, `MlDsaKey::from_seed`) are also how a caller would choose
   the randomness, so the mode refuses them, and a key stored as a seed cannot be loaded in it. An import function that
   is explicitly that would settle it.
3. **Randomness**: whether this crate should own a DRBG (SP 800-90A) and take only entropy from the caller.
4. **The `Error` and `MlKemError` types.** `Error` is `non_exhaustive`, so its new variant breaks no match.
   `MlKemError` is not: with `fips-mode` on anywhere in a build (features are additive) an exhaustive match on it no
   longer compiles. `tlskit` converts it and does not match on it. Marking it `non_exhaustive` would be its own break.

## Added 2026-12-18: hashes and derivations that the mode refuses (rewritten 2026-12-19)

The first version of this section refused every function below because the mode had no known-answer test (CAST) for it.
Round 10 (2026-12-19) built the tests for the approved ones; the table is what the mode does now. The moves from
"refused" to "works after its CAST" are listed in "Round 10" below.

| Function | In the mode | Why |
|---|---|---|
| `md4`, `md2`, `blake2` (`finalize`, `finalize_reset`, `Hmac` over them) | panic, always | not approved hashes, like MD5 |
| `pbkdf2::pbkdf2` | works over the module's SHA-1/SHA-2 hashes; salt 16 octets or more, key 14 octets or more | SP 800-132; CAST `Pbkdf2` |
| `pbkdf2::pbkdf1` | `Error::Fips` | not approved |
| `kbkdf::counter_mode`, `feedback_mode`, `double_pipeline_mode` | work over `HmacPrf` and AES-CMAC; any other `Prf` is refused | SP 800-108; CAST `Kbkdf` |
| `ikeprf::prf_plus` | the same PRFs | SP 800-135 Rev. 1 4.1.2; CAST `IkePrfPlus` |
| `tlsprf::prf_tls12`, `p_hash` | SHA-256, SHA-384, SHA-512; secret 14 octets or more | SP 800-135 Rev. 1 4.2.2; CAST `TlsPrf12` |
| `tlsprf::prf_tls10` | `Error::Fips` | TLS 1.0 and 1.1 PRF (MD5 and SHA-1 combined) are not approved |
| `sshkdf::derive` | SHA-1 and SHA-2 of the module | SP 800-135 Rev. 1 5.2; no CAST of its own (IG 10.3.A Note18: the hash tests are its tests) |
| `sp80056c` one-step (hash, HMAC, KMAC), `concat_kdf`, two-step (`extract_hmac`, `two_step_hmac`, `two_step_aes_cmac`) | work over the module's hashes, HMAC, KMAC and AES-CMAC; shared secret 14 octets or more | SP 800-56C Rev. 2; CASTs `KdfOneStep`, `KdfTwoStep` |
| `cshake::CShake*`, `Kmac*`, `TupleHash*` | work after the SHAKE256 CAST; a KMAC key under 14 octets panics | IG 10.3.A item 3: one CAST on a FIPS 202 or SP 800-185 function covers the rest that share the permutation |
| `dsa::verify`, `verify_integer` | work for the four `(L, N)` pairs of FIPS 186-4 after CAST `DsaVerify`; `sign*`, key generation stay refused | IG 10.3.A item 10 |
| `rsa` `encrypt_oaep`, `decrypt_oaep` | work with `ModuleHasher`, hashes SHA-1/224/256/384/512 for H and for MGF1, modulus even and 2048 bits or more | SP 800-56B Rev. 2; IG D.G: the signature CASTs cover it (encrypt rides on `RsaVerify`, decrypt on `RsaSign`) |
| `sha2::Sha512T::new` for `t` other than 224 and 256 | `Error::Fips` | FIPS 180-4 approves only those two |
| `Hmac` over `Sha3_*`, `sha2::sha512_t(224 or 256)` | works | the SHA-3 types are gated by the SHAKE256 CAST like `sha3_256`; SHA-512/t uses the SHA-512 one |

`tests/fips_mode.rs::the_derivations_and_extra_hashes_in_the_mode`,
`rsa_oaep_works_with_the_module_hasher_and_a_2048_bit_key` and `dsa_only_verifies` pin each row; the CAST gating is pinned
by `selftest::fips_tests` (each service runs its test before first use; a failed test blocks every service listed).

## Block cipher modes in the mode (2026-12-18)

Approved and gated: AES-CMAC (SP 800-38B), AES-CCM (SP 800-38C), AES key wrap and key wrap with padding (SP 800-38F). Each
runs its self-test, and the AES test under it, before first use (`fips::needs::CMAC`, `CCM_ENCRYPT`, `CCM_DECRYPT`,
`KW_WRAP`, `KW_UNWRAP`), and refuses in the error state: `Cmac::new`, `Ccm::seal_detached` and `open_detached`, `wrap*`
and `unwrap*` return `Error::Fips`. CTR (SP 800-38A) and ciphertext stealing (its addendum) are not new algorithms to
test: they are the AES forward and inverse cipher under XOR, gated by those tests, and in the error state `Ctr::apply` and
`cts::*` return the refusal. Ciphertext stealing with Triple DES is refused with the cipher.

* **CCM with a caller's nonce is allowed in the mode.** IG C.H, which makes AES-GCM encryption with a caller's IV
  unavailable, was read for GCM only (`docs/sources.md`); whether it or another IG item says the same of CCM was **not
  read**, so this is an unverified choice, taken because the specification (SP 800-38C section 5.3) only requires the
  nonce to be unique. A deployment that wants it refused uses `Policy` or does not enable the mode.
* **Short tags.** SP 800-38C does not allow under 32 bits and CCM here does not; CMAC's `verify` takes 1 to a block octets
  (SP 800-38B appendix A leaves the length to the caller). The mode does not floor either.
* **Key wrap output sizes and the KWP maximum** are the specification's (`2^32 - 1` octets).
* The new tests are in the corrupted-vector sweep (`a_corrupted_symmetric_vector_is_detected_and_latched`): a bit flipped in
  every input and expected value of each of the five fails and latches.

## Round 10 (2026-12-19): which functions needed a CAST, and what covers what

Read from IG 10.3.A (12/03/2026) and IG D.G; `docs/sources.md` lists the sections. "Own CAST" means a test of its own in
`selftest.rs`, run before first use; "rides" means the function is gated on tests that exist for another reason.

| Function | Decision | IG reading |
|---|---|---|
| PBKDF2 | own CAST `Pbkdf2`, plus HMAC and SHA-256 | item 8: the CAST is of the master-key derivation, and the password, salt and key lengths the module accepts in the mode must be among those it supports (here: salt 16 octets or more, key 14 or more; no floor on the iteration count, SP 800-132 5.2 says "recommended"; the IG asks for 2 or more in the CAST, the vector has 4096) |
| KBKDF (three modes) | own CAST `Kbkdf` for counter mode with HMAC-SHA-256 | item 8: one mode and one PRF; the other modes and PRFs ride on it. A `Prf` implemented outside the crate is refused (the mode cannot tell what it is) |
| SP 800-56C one-step | own CAST `KdfOneStep` (hash); HMAC and KMAC as auxiliary functions ride on it | item 8: auxiliary function implementations need no separate CAST; KMAC additionally requires SHAKE256 |
| SP 800-56C two-step | own CAST `KdfTwoStep` (HMAC extraction, counter expansion); AES-CMAC as the PRF requires the CMAC CAST | item 8 |
| TLS 1.2 PRF | own CAST `TlsPrf12` | item 11 Note19; SP 800-135 Rev. 1 4.2.2 approves it with SHA-256, 384 and 512 only (SHA-1, SHA-224, SHA-3 and MD5 are refused) |
| TLS 1.0 and 1.1 PRF | refused | MD5 inside; SP 800-135 Rev. 1 (this crate's reading: not approved) |
| TLS 1.3 key schedule | not in this crate (HKDF is, with its CAST) | item 11 Note20 wants its own test; absent |
| IKEv2 `prf+` | own CAST `IkePrfPlus` | SP 800-135 Rev. 1 4.1.2; the IG names IKEv1 only (Note19 in this crate's reading is by analogy, **the IKEv2 reading is unverified** against the IG) |
| SSH KDF | no CAST of its own | item 11 Note18: the self-tests of the underlying hash suffice. SHA-1 and SHA-2 of the module only |
| cSHAKE, KMAC, TupleHash | no CAST of their own; gated on the SHAKE256 CAST (`needs::SHA3`) | item 3 and Note3: one CAST on one FIPS 202 or SP 800-185 function covers the others when the Keccak-p permutation is shared (it is: `sha3::Sponge`). A KMAC key under 14 octets panics (SP 800-185 does not set a floor; this crate's 112-bit floor is the same as for HMAC) |
| DSA verification | own CAST `DsaVerify` | item 10: a module that only verifies needs the verification CAST. Signing and key generation stay refused (FIPS 186-5 withdrew them) |
| RSA OAEP | no CAST of its own: encryption needs `RsaVerify`, decryption `RsaSign` | IG D.G: the same implementation does the RSA primitive for signatures, so the signature CAST suffices provided it ran before first use of either. The modulus must be even and 2048 bits or more (SP 800-56B Rev. 2 6.3); H and the MGF1 hash each one of SHA-1, 224, 256, 384, 512 (5.1, 7.2.2.1), which are the hashes `ModuleHasher` makes. The seed is the caller's (the crate draws no randomness; the same category as `from_random_octets`) |
| GMAC | unchanged: verification works after the GCM decrypt CAST; generation refused with a caller's IV | IG C.H |
| GCM encrypt with a caller's nonce | unchanged, refused | IG C.H |
| XTS | not built | |
| P-224, AES-KW, CMAC, CCM | already had CASTs (`ec_small`, `kw_*`, `cmac_aes`, `ccm_*`) | |
| SHA-3 derived functions, SHA-512/224 and /256 | already work (SHAKE256 and SHA-512 CASTs) | |
| MD4, MD2, BLAKE2, Streebog, GOST, Kerberos DES/NTLM/RDP, DES, Brainpool, X448, scrypt, Argon2, PKCS#12 KDF, XCBC, OCB, SIV, GCM-SIV | still refused | not approved |

### A CAST that panics latches the error state

The owner's question. AS10.07 as quoted in the IG: a module in the error state offers no cryptographic service after a
failed self-test. The IG does not say what a self-test that crashes is; a test that unwinds did not pass, and leaving the
module serving other callers would be the one behaviour that cannot be defended. `ErrorState::run` therefore holds a drop
guard (works in `no_std`: the guard runs on unwinding) that latches the test if the comparison function does not return.
In a build with `panic = "abort"` the process ends, which is also not a service. Fault injection: `selftest::fault::arm`
(test builds only) makes the next run of a named test panic. `selftest::fips_tests::a_self_test_that_panics_latches_the_error_state`
arms SHA-256, catches the panic, and checks that `status()` reports `Sha256`, that SHA-256, SHA-1 and HKDF are refused and
that `run(Sha1)` returns the error.

### Mutation table

Each row was made by hand in the source, the named test run, and the source restored (`git diff` read afterwards).
All 15 were caught.

| Mutation | Caught by |
|---|---|
| KBKDF counter starts at 0 | `selftest::tests` (the `Kbkdf` CAST) |
| PBKDF2 one iteration too many | `selftest::tests` (the `Pbkdf2` CAST) |
| TLS PRF `A(i)` hashes an extra octet | `selftest::tests` (`TlsPrf12`) |
| `prf+` counter starts at 0 | `selftest::tests` (`IkePrfPlus`) |
| one-step counter little-endian | `selftest::tests` (`KdfOneStep`) |
| two-step expansion passes the label as the context | `selftest::tests` (`KdfTwoStep`) |
| DSA gate accepts any size | `fips_mode::dsa_only_verifies` |
| PBKDF2 salt floor 15 | `fips_mode::the_derivations_and_extra_hashes_in_the_mode` |
| TLS PRF accepts SHA-1 | the same |
| KBKDF accepts a `Prf` from outside | the same |
| OAEP does not require the RSA tests | `fips_tests::each_service_runs_its_self_test_before_first_use` |
| OAEP accepts 1024-bit moduli | `fips_mode::rsa_oaep_works_with_the_module_hasher_and_a_2048_bit_key` |
| the panic guard does not latch | `selftest::tests::a_panicking_test_latches_the_error_state` and the child-process fault test |
| cSHAKE does not require the SHAKE256 CAST | `fips_tests::a_failed_pair_wise_test_blocks_every_operation` |
| SSH KDF does not require the hash tests | the same |

The CAST vectors themselves: `selftest::tests::a_corrupted_public_key_vector_is_detected_and_latched` and its symmetric
sibling flip a bit in every field of every vector (the new ones included) and require the failure and the latch; that is
the "corrupting its vector blocks it" test, since the vectors are private. `fips_tests` then shows that a latched test
blocks every service listed there, the new ones included.

### Not verified

* Whether a CMVP laboratory accepts a TLS 1.2 PRF, IKEv2 `prf+` or two-step vector computed independently where none is
  published; the values were checked only against a second implementation written for the purpose.
* The IKEv2 reading of Note19; the IG text names IKEv1.
* No CAVP test of any of it.

## Round 12 (2026-12-19): X9.63 and X9.42 KDFs, RC4, HKDF

| Function | Decision | Reading |
|---|---|---|
| ANSI X9.63 KDF (`x963kdf`) | allowed; own CAST `KdfX963` (SHA-256, 42 octets); needs an approved module hash, a secret of 14 octets or more, and `needs::KDF_X963` | SP 800-135 Rev. 1 section 5.1 approves the X9.63 hash-based KDF with a FIPS 180 hash in the scheme of ANSI X9.63. The CAST vector is not published: it was computed with `hashlib` and agreed by OpenSSL, and a validation lab may want another |
| ANSI X9.42 ASN.1 KDF (`x942kdf`) | allowed; own CAST `KdfX942`; same gates with `needs::KDF_X942` | the same section names RFC 2631 2.1.2. The `[1]` and `[3]` `OtherInfo` fields are not in RFC 2631 and are not served; they are available in the mode, which is not an assertion that a scheme uses them |
| RC4 (`rc4`) | refused (constructors return `Error::Fips`, keystream functions panic) | not an approved algorithm: the same reading as the other unlisted ciphers above (SP 800-131A Rev. 2 lists the approved ones; RC4 is not among them; its text was not re-read for this row); no CAST |
| HKDF-Expand with a PRK under HashLen | refused in the mode (`fips::restrict`), as before the move of the primitive's check into the policy | RFC 5869 2.3; no SP 800-56C or SP 800-108 text that was read states a floor, so this is a conservative reading |

`selftest::TESTS` is 52 in a `full` build (was 50). Mutation checks of the two CASTs are in `docs/notes/round12-kdf-rc4.md`.

## Round 13 algorithms

None of the algorithms added in round 13 has a known-answer self-test, because none is approved. `Policy::FIPS` and `fips-mode` refuse XChaCha20-Poly1305, SM2, SM3, SM4, RIPEMD (all widths) and
Whirlpool (constructors return `Error::Fips`, the infallible functions panic through `fips::forbid`). AES-XTS is approved (SP 800-38E) and inherits the AES self-test; in the mode
`Xts::aes` also refuses equal key halves, as FIPS 140-3 IG C.I requires. `selftest::TESTS` is unchanged.
## SSH ciphers (2026-12-19)

| Function | Decision | Reading |
|---|---|---|
| Blowfish, Twofish, Serpent, IDEA (`blowfish`, `twofish`, `serpent`, `idea`) | refused (constructors return `Error::Fips`; `encrypt_blocks` and `decrypt_blocks` panic; modes refuse through `mode_gate`) | not approved algorithms (SP 800-131A Rev. 2 lists the approved block ciphers; the same reading as Camellia, ARIA, SEED, CAST-128 above). No self-test: a refused algorithm needs none. |
| `bcrypt_pbkdf` (`bcrypt-pbkdf`) | refused (`Error::Fips`) | not an SP 800-132 construction (PBKDF2 is); it also runs on Blowfish. |
| `chacha20-poly1305@openssh.com` (`ssh-chacha`) | refused (`Error::Fips` from every method) | ChaCha20 and Poly1305 are refused already (`chacha`); this type adds a gate before the first call so `open` does not reach the primitive's panicking `forbid`. |

`selftest::TESTS` is unchanged. `tests/fips_mode.rs::ssh_legacy_ciphers_are_refused` checks every row.
