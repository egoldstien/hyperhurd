# Changelog

## Unreleased

Draft of 0.2.0: grouped by area, nothing has been tagged or published and the version in `Cargo.toml` is still 0.1.0. Within an
area the newest entry is first.

### EC: cofactor ECDH and signing with a held public key (added after the draft was grouped)

- **Cofactor ECDH on the binary curves**: `ecdh_cofactor` and `ecdh_cofactor_under_policy` in `sectk233` to `sectb571`, and a `COFACTOR`
  constant (4 for the K curves, 2 for the B curves). The shared secret is the x coordinate of `h d Q` (SP 800-56A rev. 3 5.7.1.2;
  RFC 5656 4 asks for it for the SSH `ecdh-sha2-*` methods). `ecdh` is unchanged and still computes `d Q`, the SEC 1 3.3.1 primitive; the
  two secrets differ on these curves and the doc of `ecdh` says so. The prime curves have `h = 1`, so they have no second function.
  Evidence: OpenSSL 3.5.6 as a labelled oracle (`tests/data/ossl_ecdh_cofactor_oracle.py`, `ossl_ecdh_cofactor.tsv`), not a published
  vector; SEC 1 is not served.
- **ECDSA `_with_public` signers** (`sign_deterministic_with_public`, `sign_with_nonce_with_public`, `sign_deterministic_with_public_under_policy`
  on every ECDSA curve): the `sign-verify` check verifies under a public key the caller holds instead of deriving it from the secret.
  Same signature byte for byte; the check is not weakened (a wrong key fails it). Sign cost falls by about a quarter to a third
  (`docs/notes/performance.md`). The plain signers are unchanged.

### Round 13: XChaCha20-Poly1305, AES-XTS, SM3, SM4, RIPEMD and Whirlpool

- **XChaCha20-Poly1305** (`xchacha`, `default` and `full`): `hchacha20`, `xchacha20_xor`, `XChaCha20Poly1305` (24-octet nonce, 16-octet tag) over `chacha`.
  `Alg::XChaCha20Poly1305`; refused by `Policy::FIPS` and the FIPS mode. The draft is not served: evidence is an OpenSSL-derived oracle.
- **AES-XTS** (`xts`, `default` and `full`): `Xts<C>` over any 128-bit `BlockCipher` (AES-128, -192 and -256), ciphertext stealing for every partial
  length, `tweak_from_sector`, the SP 800-38E section 5 swapped order. The two-different-keys rule and the 2^20-block limit are `Policy` items
  (`xts_distinct_key_halves`, `xts_max_data_unit_blocks`, `Alg::AesXts`; two new public fields of the `non_exhaustive` `Policy`); the primitive accepts equal
  halves, the FIPS mode refuses them. Oracle: OpenSSL.
- **SM3** and **SM4** (`sm3`, `sm4`, `default` and `full`): the hash and the block cipher of the ShangMi suites; SM4 runs under `gcm`, `ccm`, `cbc`, `ctr`, `xts` and the
  other modes, and reproduces the RFC 8998 appendix A SM4-GCM and SM4-CCM vectors. `Alg::Sm4`, `HashId::Sm3`; refused by the FIPS profile and mode.
- **RIPEMD-160, -128, -256, -320** (`ripemd`) and **Whirlpool** (`whirlpool`), legacy, `full` only: `HashId::Ripemd*` and `HashId::Whirlpool`. RIPEMD-160 and -128 reproduce the
  RFC 2286 HMAC test cases; RIPEMD-256 and -320 have no source and no oracle (recalled digests only; the row is `[open]`).
- **SM2** (`sm2`, `default` and `full`): signature (`Z_A`, `e`, `r`, `s`), verification and public-key encryption in both `C1C3C2` and `C1C2C3` layouts over `curveSM2` on the `ecc` engine with SM3, `sign_with_nonce` /
  `encrypt_with_nonce` (the caller supplies the nonce); oracle: OpenSSL SM2 in both directions. The key exchange is not built.
- `Alg` gained `XChaCha20Poly1305`, `AesXts`, `Sm4` and `Sm2`; `HashId` gained `Sm3`, `Ripemd160`, `Ripemd128`, `Ripemd256`,
  `Ripemd320`, `Whirlpool`. Both are `non_exhaustive`; the bit sets are `u128` and have 77 and 27 members.
- Tooling: `tests/data/new_algos_oracle.py`. Every primitive was mutation-checked (`docs/notes/round13-algorithms.md`).
### Round 13: the SSH ciphers

- **Blowfish** (`blowfish`), **IDEA** (`idea`) and **`bcrypt_pbkdf`** (`bcrypt-pbkdf`, over Blowfish and SHA-512): legacy, `full` only.
  **Twofish** (`twofish`), **Serpent** (`serpent`) and the OpenSSH **`chacha20-poly1305@openssh.com`** construction
  (`ssh-chacha`, `sshchacha::SshChaCha20Poly1305`): `default` and `full`. All six are refused by `fips-mode` and `Policy::FIPS` and
  absent from `Policy::CNSA2` (new `Alg` variants `Blowfish`, `Twofish`, `Serpent`, `Idea`, `BcryptPbkdf`, `SshChaCha20Poly1305`);
  each has a `new_under_policy` form, a redacted `Debug` and a key schedule wiped on drop. The four ciphers are `BlockCipher`s, so
  `cbc`, `ecb`, `ctr`, `cfb` and `ofb` work over them. Blowfish takes keys of 4 to 56 octets, Twofish 16, 24 and 32, Serpent 16 to
  32 (short keys padded), IDEA 16; `bcrypt_pbkdf` has OpenBSD's domain. **Blowfish and `bcrypt_pbkdf` are not constant time**
  (`docs/notes/constant-time.md`); Twofish, Serpent and IDEA are.
  Evidence: **no served source defines any of it**; 543 oracle rows (`docs/vectors.md`), four real `ssh-keygen` private-key
  files decrypted end to end, the Blowfish constants computed from pi. The packet form of the OpenSSH ChaCha20-Poly1305 (the
  header key, the encrypted length) is checked only against a composition of RFC 8439 primitives and is **unverified against
  OpenSSH**. `docs/notes/ssh-ciphers.md`. Not built: 3IDEA, Twofish keys other than 16, 24 and 32 octets.
### Round 12: RDP, PKINIT and CredSSP support (added after the draft was grouped)

- **RDP licensing, RDP RSA, PKINIT `octetstring2key` and CredSSP binding hashes** (new features `rdplic` (legacy, `full` only) and `credssp`
  (`default` and `full`); additions to `rdpsec`, `kerberos` and `kerberos-camellia`; `Alg::RdpLicensing`). `rdplic`: the MS-RDPELE 5.1.2
  key schedule (labels A, BB, CCC, randoms swapped), the 5.1.5 MAC and a caller-RC4 wrapper. `rdpsec`: `reverse_octets`, the MD5
  certificate hash, the 63-octet signature block, `sign_`/`verify_proprietary_certificate`, `encrypt_`/`decrypt_client_random`
  (little-endian integers, `bits/8 + 8` octet buffer), each with an `_under_policy` form. `kerberos`: `octetstring2key`,
  `octetstring2key_seed`, `pkinit_dh_reply_key`. `credssp`: the two SHA-256 binding hashes, their verification and the version 2 to 4
  echo. Refused in the FIPS mode: everything except `credssp`. Evidence: the RFC 4556 appendix B vectors, the MS-RDPBCGR 4.1.4
  certificate (verified and re-signed byte for byte); the rest is labelled oracle data (the MS-RDPELE 4.4 and 4.5 dumps do not reproduce
  and MS-CSSP prints no hash example). The mutation table is in `docs/notes/rdp-support.md`. RFC 8636 was read and not built.
### Round 12: RC4, the X9.63 and X9.42 KDFs, and the HKDF key floor in the policy

- **RC4** (`rc4`, legacy, in `full`, not in `default`, refused by `fips-mode` and by `Policy::FIPS`): keys of 1 to 256 octets, the
  keystream, `StreamCipher`, optional discard of RC4-drop[n] (`SSH_DISCARD` = 1536, RFC 4345 section 4). Moved from `rdpkit`'s
  copy; the algorithm is in no served source, so the evidence is all 252 RFC 6229 vectors, 312 OpenSSL rows (every key length 1 to
  256, discards to 4096) and the MS-NLMP sealing example. Not constant time (documented). `Alg::Rc4`, `Rc4::new_under_policy`.
- **ANSI X9.63 KDF** (`x963kdf`) with the RFC 5753 `ECC-CMS-SharedInfo` DER, and the **ANSI X9.42 ASN.1 KDF** (`x942kdf`, RFC 2631
  2.1.2) with an `OtherInfo` DER builder. Allowed in `fips-mode` (SP 800-135 Rev. 1 5.1) with two new CASTs (`KdfX963`,
  `KdfX942`; 50 to 52 tests in a `full` build). No published vector: 262 OpenSSL rows (hashlib-checked) and hand-written DER.
- **HKDF**: `hkdf::expand` accepts any PRK length; the RFC 5869 section 2.3 floor is `Policy::hkdf_prk_at_least_hash_len` and
  `Policy::hkdf_min_prk_len` in `expand_under_policy`, on in `Policy::FIPS`; `fips-mode` still refuses a short PRK. The 37
  OpenSSL rows that disagreed now agree. Behaviour change for a caller of `expand` that relied on the refusal.

### Rounds 9 to 11 (added after this draft was grouped)

- **DSA signing: the reduction `(g^k mod p) mod q` is constant time in the value** (round 12). `Uint::mod_exp_secret_octets_rem` keeps `g^k mod p` as a fixed-width limb guard and reduces it by the Montgomery Horner pass already used by the RSA CRT, instead of the long division `Uint::rem` (found by the extended timing harness: fixed against random nonce, |t| 17 to 45; now |t| 0.3 to 2.6 with `sign-verify` off). New public `Uint::rem_odd_fixed_width`. Outputs are bit-identical (all vectors pass). `docs/notes/constant-time.md` gains a table of every secret-dependent modular operation and the analysis of the RFC 6979 step h round count (not changed: it carries no information about `k` or `x` under the RFC's own assumption).

- **Cross-implementation tables against OpenSSL for the symmetric, hash, MAC and KDF code** (round 11, tests and data only). `tests/crosscheck_sym.rs` reads six tables under `tests/data/ossl_sym_*.tsv` (9 851 rows, 1.9 MB) made by `tests/data/ossl_sym_oracle.py` from OpenSSL 3.5.6 and, where the standard library has the algorithm, asserted equal to `hashlib`, `hmac`, `zlib`: Camellia, ARIA, SEED, DES, 3DES, RC2, RC5, CAST5, AES, ChaCha20 in ECB, CBC, CFB, CFB8, CFB1, OFB, CTR, CMAC, CBC-CS1/2/3, GCM, CCM, OCB3, SIV, key wrap; the hashes, SHAKE, BLAKE2, HMAC, KMAC, Poly1305, GMAC; PBKDF2, HKDF, the TLS PRFs, SP 800-56C, SP 800-108, SSH, Kerberos DR, scrypt, Argon2, PKCS #12; the NTLM pieces; CRC-32. No output disagreed; the one difference of behaviour is `hkdf::expand` refusing a PRK shorter than the hash (kept, RFC 5869 2.3). `docs/notes/crosscheck-sym.md` has the table, the commands and what OpenSSL cannot check (MD2, SEED/Camellia AEADs; cryptokit lacks the X9.63 KDF).

- **FIPS mode: CASTs for the approved derivations, DSA verification and RSA-OAEP, and a panicking CAST latches** (round 10,
  `fips-mode`, no new feature). Seven new self-tests (`Pbkdf2`, `Kbkdf`, `KdfOneStep`, `KdfTwoStep`, `TlsPrf12`,
  `IkePrfPlus`, `DsaVerify`; 43 to 50 in a `full` build) and the gates that used to refuse now require them: `pbkdf2`
  (salt 16 octets, key 14), `kbkdf` (module PRFs only), `ikeprf::prf_plus`, `tlsprf` (TLS 1.2 PRF over SHA-256/384/512; TLS
  1.0/1.1 still refused), `sshkdf` (hash tests only, IG 10.3.A Note18), `sp80056c` (one-step, two-step), `cshake`, KMAC and
  TupleHash (on the SHAKE256 CAST, IG item 3; a KMAC key under 14 octets panics), `dsa::verify` (the four FIPS 186-4 sizes),
  RSA-OAEP (`ModuleHasher`, 2048 bits or more; on the RSA sign and verify CASTs, IG D.G). Still refused: PBKDF1, MD4, MD2,
  BLAKE2, scrypt, Argon2, GCM/GMAC generation with a caller's IV, DSA signing. `selftest::run` now latches the error state if a
  test panics (a drop guard; the IG is silent, AS10.07 is the reading). Evidence: `docs/notes/fips-selftests.md` "Round 10"
  (vectors, IG readings, mutation table). Not FIPS validated.

- **Round 10: the open review items** (`docs/notes/review-round10.md`). `policy`: `Policy::kdf_max_iterations` and
  `kdf_max_output_len`, checked by `check_kdf` before any allocation (`FIPS` and `CNSA2` cap the derived key at 1024 octets, an
  operational bound; no profile caps iterations); new `pbes::pbmac1_pkcs12_under_policy`, `pbmac1_pkcs12_verify_under_policy` and
  `pkcs12::mac_under_policy`, for an untrusted PKCS #12 file. `bignum`: `Uint::is_probable_prime` takes the prime bases
  2 to 37 in order (then the number-seeded stream) and says in its documentation what that does not prove against an
  adversary; new `Uint::is_probable_prime_random` (bases from the caller's `Random`, FIPS 186-5 B.3.1), `dh::Group::validate_strong_random`
  and `dsa::Parameters::validate_strong_random`. New feature `sign-verify` (in `default` and `full`): ECDSA (prime and binary
  curves), DSA, Ed25519 and Ed448 verify the signature they just made before returning it (an error, or a panic for the EdDSA
  functions that return an array); about 3.5 times the signing time for ECDSA and EdDSA (measured). FIPS mode: ECDSA verification
  refuses a digest whose length is no approved hash output (20, 28, 32, 48 or 64 octets are accepted; it was "20 or more").
  `ntlm`: `uppercase_user_unicode` (the named default of `ntowf_v2`) and `ntowf_v2_with_uppercased_user`. `gcm::GcmWith::open_detached`
  gates the forward cipher (GCM never decrypts a block). `streebog`: the copies of `N`, `Sigma` and `h` made in `finish` are wiped.
  New `Policy` fields are a source-breaking change for code that builds a `Policy` with a struct literal.

- **Round 10: robustness and property tests** (`tests/fuzz_{aead,rsa,ec,pq,kdf,props,misc}.rs`, harness
  `tests/common/fuzz.rs`; `CRYPTOKIT_FUZZ_ITERS` and `CRYPTOKIT_FUZZ_SEED` scale and reseed them; `docs/notes/fuzz-round10.md`).
  Three findings, each with a test: `pbes::pbmac1_pkcs12` allocated an attacker-chosen `keyLength` (now
  `pbes::MAX_MAC_KEY_LEN`, `Error::TooLong`); `gostsym::KtreeSa::open` accepted an ICV of 4 octets up to a block where RFC 9227
  section 4.5 fixes it (now exactly `KtreeCipher::icv_len()`); and a `Policy` could not bound KDF work in time. New:
  `Policy::kdf_max_iterations` (default `u64::MAX`, no change of behaviour; checked by `check_kdf`), and
  `kerberos::{aes_sha1_string_to_key_under_policy, aes_sha2_string_to_key_under_policy}` and
  `kerberos_camellia::string_to_key_under_policy`, which refuse a hostile four-octet iteration parameter before the PBKDF2.

- **UMAC, Ascon, BLAKE3 and XAES-256-GCM** (round 10; features `umac` (needs `aes`), `ascon`, `blake3` and `xaes` (needs `aes`
  and `gcm`), all in `default` and `full`; none in `fips-mode`). `umac`: UMAC-32, -64, -96 and -128 of RFC 4418 (NH, the two
  POLY layers with the 128-bit prime past 2^17 octets of L1 output, the inner-product L3, the KDF and the pad derivation), with
  the whole appendix and errata 3507's corrected `'a' x 2^25` row. `ascon`: Ascon-Hash256, XOF128, CXOF128 and AEAD128 of
  SP 800-232, with the nonce-masking option and tags of 1 to 16 octets; the text is readable (earlier rounds called it
  unreadable) but has no example input and output, so the permutation is checked against Tables 6 and 12, and the algorithms
  against a bit-string transcription of the pseudocode; **the AEAD has no published vector here** and the Wycheproof file is not
  vendored (an `#[ignore]` stub keeps the row open). `blake3`: hash, keyed hash, derive-key and the seekable XOF (C2SP
  specification traces and an 84-row oracle table from the python `blake3` package, labelled as an oracle). `xaes`:
  XAES-256-GCM (C2SP: the two vectors and both accumulated hashes). `policy`: `Alg::Umac`, `Alg::Ascon`, `Alg::Blake3`;
  `Policy::FIPS` leaves out UMAC and BLAKE3, `Policy::CNSA2` omits all three; the FIPS mode refuses all four (Ascon because it
  has no known-answer self-test). Hand-made mutations are in `docs/notes/round10-umac-ascon-blake3-xaes.md`. Not built, with the
  queries tried: RC4, SM2/SM3/SM4, XChaCha20, AES-XTS, Blowfish, Twofish, Serpent, IDEA, RIPEMD-160, Whirlpool, Tiger,
  Kalyna, the OpenSSH ChaCha20 layout and sntrup761 (`docs/notes/protocol-coverage.md`). Side-channel limit of UMAC: the NH
  products are `u64` multiplications of key words, constant time on x86-64 and AArch64 and not on every small core.

- **GOST, the older generation, and the GOST symmetric protocols** (round 9; features `gost28147`, `gost341194` and `gostsym`,
  in `default` and `full`; `kerberos-camellia` in `full` only, as `kerberos`). `gost28147`: GOST 28147-89 (RFC 5830) as a
  `BlockCipher` with the eight S-box sets of RFC 4357 section 11 (constant time: `sbox::lookup_small` over the 4-bit boxes),
  CFB, CNT with the CryptoPro key meshing (the counter registers are re-encrypted at the mesh point), `CNT-IMIT`, the
  CryptoPro KEK diversification (`CPDivers`), `KExp28147`/`KImp28147` and the CryptoPro key wrap. `gost341194`: GOST R
  34.11-94 (RFC 5831) with the test and CryptoPro sets, as a `Hash`. `gostsym`: `ACPKM`, `CTR-ACPKM`, `ACPKM-Master` and
  `OMAC-ACPKM-Master` (RFC 8645), `TLSTREE` and `KExp15`/`KImp15` (RFC 9189), the TLS 1.3 record protection (RFC 9367) and the
  `KTREE` security association of the `*_MGM_KTREE` transforms (RFC 9227, RFC 9385), generic over Kuznyechik, Magma and, for
  the RFC 8645 vectors, AES. `kerberos_camellia` (feature `kerberos-camellia`): `camellia128/256-cts-cmac` and
  `cmac-camellia128/256` of RFC 6803 (string-to-key, `KDF-FEEDBACK-CMAC`, encryption, checksum, PRF).
  Evidence: RFC 5831 sections 7.3.1 and 7.3.2 (and the K[1] erratum 2863); RFC 5933 (the DNSKEY and its key tag, the RRSIG
  verified, the DS digest of type 3); RFC 9189 appendix A.1.1 (all 14 `TLSTREE` keys), A.1.2 (the Magma and Kuznyechik
  `CTR_OMAC` records, across the section boundaries), A.1.3 (`KExp15`) and A.2.1 and A.2.2 (the CNT/IMIT records with meshing,
  `KEG_28147`, `CPDivers`, `KExp28147`); RFC 8645 appendix A (AES-256 `CTR-ACPKM` and `OMAC-ACPKM-Master`, which RFC 8645
  prints only for AES); RFC 9227 appendix A (all eight examples); RFC 9367 appendix A (both record examples, with the
  `TLSTREE` keys at the section boundaries, and the little-endian `CertificateVerify` signature verified); RFC 9385
  appendix A.1.1 (the 512-bit key exchange, the shared key, `SKEYSEED`, `prf+`, the `KTREE` keys and the protected
  `IKE_AUTH` message); RFC 6803 section 10 (every string-to-key, key derivation, encryption and checksum sample).
  Hand-made mutations of the new code are in `docs/notes/gost-symmetric.md`. Not verified: the RFC 4357 section 7
  `CPDiversify` (no vector), the RFC 9189 and RFC 9367 records that the RFC prints only in part, and the rest of RFC 9385
  appendix A (rekeying, scenario 2). `policy`: `Alg::Gost28147` and `HashId::Gost341194`; `Policy::FIPS` leaves both out
  and the FIPS mode refuses all of it.

### Breaking changes

**Breaking changes since 0.1.0** (collected; each is described in its area below, and `RELEASE.md` has the migration notes):
- `rsa::HashAlg`, `policy::Alg`, `policy::Curve`, `policy::HashId`, `policy::Policy` and `Error` are `#[non_exhaustive]` and gained
  variants or fields: an exhaustive `match` outside the crate stops compiling, and a caller's own `RsaHasher` must answer the new
  hash names (`RsaHasher::xof` is new, default `None`).
- The policy bit sets (`AlgSet`, `HashSet`, `CurveSet`) grew from 32 to 64 to 128 bits (`u128`); the field is private.
- `RsaPublicKey::new` no longer refuses moduli under 1024 bits or exponents over 256 bits; `MIN_MODULUS_BITS` and
  `MAX_EXPONENT_BITS` are values for building a policy only. A plain function no longer refuses a weak key or hash.
- `Policy::FIPS.curves` is P-224, P-256, P-384 and P-521 (it was every curve), and `Policy::FIPS` refuses the new legacy and
  non-approved algorithms.
- With `fips-mode`, `MlKemError` has a `Fips` variant and is not `non_exhaustive`: an exhaustive match must cover it.
- `Error::Policy` and `Error::Fips` are new variants.
- `cbc` is compiled for `aes` or `des` (and the other ciphers); `hash::MAX_BLOCK_LEN` is 144; `selftest::TESTS` has more entries.
- `gcm` accepts any IV of one octet or more and tags of 4, 8 and 12 to 16 octets (the `Aead` trait still reports 12 and 16).

### Policy and the FIPS mode

- **Policy, not preference** (owner rule of 2026-12-16): a primitive accepts what a published protocol uses, and what a
  deployment refuses is a `cryptokit::policy::Policy`, a `Copy`, `no_std`, allocation-free value with the profiles
  `PERMISSIVE` (the default of every function without a policy argument), `FIPS` (the input limits of `fips-mode`, which
  is unchanged) and `CNSA2` (the algorithm set of the IETF CNSA 2.0 TLS profile draft; partial, see its documentation).
  Each module has `*_under_policy` variants; `docs/notes/policy.md` lists what is widened, kept and unclear.

- `rsa`: **behaviour widened.** `RsaPublicKey::new` no longer refuses a modulus under 1024 bits (`Error::Unsupported`) or
  an exponent over 256 bits (`Error::TooLong`): RFC 5702 section 2.1 allows 512-bit keys and RFC 3110 section 2 allows
  4096-bit exponents. The structural rules stay (odd modulus of at most 16384 bits, odd `e >= 3`, `e < n`).
  `MIN_MODULUS_BITS` and `MAX_EXPONENT_BITS` are kept as values for building a policy and are no longer enforced.
  **Signing with a weak key or hash through a plain function now works**; use the `*_under_policy` variants or
  `fips-mode` to be refused. New: `RsaPublicKey::exponent_bits`, `check_under_policy`, `new_under_policy`.

- `rsa::HashAlg` is now `#[non_exhaustive]` and gains `Md5`, `Sha224`, `Sha512_224` and `Sha512_256` (the `DigestInfo`
  of RFC 8017 section 9.2 note 1). **Breaking for an exhaustive `match` outside the crate** (the crate is unpublished
  beyond 0.1.0). The PSS functions still need a hasher the caller supplies, and this crate has no SHA-512/t.

- `Error::Policy` is new (`Error` is `non_exhaustive`).

- `Hmac`, `hkdf`, `ecdsa`, `p256`/`p384`/`p521` (`ecdh_under_policy`, `CURVE_ID`), `ffdhe`, `x25519`, `ed25519`,
  `mlkem::ParameterSet` and `mldsa::{ParameterSet, PreHash}` have policy variants or checks.

- `selftest` feature (in `full`): known-answer tests of the approved algorithms, run on demand, with a latched error
  state.

- `fips-mode` feature (in neither `default` nor `full`): an opt-in mode that runs the tests before first use, refuses
  what is not approved and runs pair-wise consistency tests on new keys. **Not a FIPS 140-3 validation.**

- `Error::Fips` is new (`Error` is `non_exhaustive`). With `fips-mode`, `MlKemError` has a `Fips` variant, which an
  exhaustive match must cover.

- Temporaries holding secrets are wiped (`docs/notes/secret-flow.md`, "Wiping of temporaries"). `Aes` keeps its key
  schedule on the heap.

### Hashes, MACs and key derivation

- **Hashes and derivations protocols use** (owner rule of 2026-12-16, each its own feature, on by default except the legacy
  two): `md4` and `md2` (legacy, in `full` only; RFC 1320 and RFC 1319 with its erratum 555); `blake2` (RFC 7693,
  `Blake2b<NN>` and `Blake2s<NN>` for any output length, keyed, implementing `Hash`); `pbkdf2` (PBKDF2 over any `Hash`
  and PBKDF1, RFC 8018); `prf` (`Prf`, `HmacPrf`), `kbkdf` (SP 800-108 counter, feedback and double-pipeline modes) and
  `ikeprf` (IKEv2 `prf+`); `tlsprf` (the TLS 1.0 to 1.2 PRFs, generic over the hash) and `sshkdf` (RFC 4253 7.2);
  `cshake` (cSHAKE, KMAC, KMACXOF, TupleHash, TupleHashXOF at 128 and 256 bits and the KMAC KDF, SP 800-185);
  `sha2::Sha512T` (SHA-512/t for any t, FIPS 180-4 5.3.6). ParallelHash, scrypt, Argon2 and the TLS 1.3 labels are not built.
- `sha3::Sha3_*` implement `Hash`, so `Hmac<Sha3_256>` and PBKDF2 over them work; `hash::MAX_BLOCK_LEN` is now 144.
- `policy`: `Alg::{Pbkdf2, Kbkdf, Kmac}`, `HashId` names for MD4, MD2 and the BLAKE2 sizes, `Policy::kdf_min_*` and
  `check_kdf`; a hash with another's lengths names itself so a policy cannot confuse them. **`Policy` and `HashId` gain
  fields and variants** (both are `non_exhaustive`).
- `fips-mode`: the new hashes that are not approved are refused as MD5 is; the approved derivations and the SHA-3 derived
  functions are refused until they have a self-test (`docs/notes/fips-selftests.md`).
- Wycheproof: `pbkdf2_*`, `hmac_sha3_*` and `kmac*` (11 files) are vendored and run.

- **Key derivation and legacy protocol functions** (round 8, `docs/notes/kdf-round8.md`): `scrypt` (RFC 7914), `argon2`
  (RFC 9106), `sp80056c` (one-step, two-step, Concat KDF), `pkcs12` (RFC 7292 appendix B), `pbes` (PBES1, PBES2 and PBMAC1
  helpers without ASN.1, RFC 8018 and RFC 9879), `crc32`; the legacy `kerberos` (RFC 3961, 3962, 8009, 4757), `ntlm`
  (MS-NLMP) and `rdpsec` (MS-RDPBCGR 5.3), which are in `full` only. RC4 is not in the crate: `streamcipher::StreamCipher` is
  the trait the caller implements. Each module has its feature, its `tests/<name>.rs` and ROADMAP rows; Ascon, Camellia
  for Kerberos and the des3 and AES-SHA1 PRF are open rows.
- `policy`: the bit sets are `u64`; `Alg::{Scrypt, Argon2, Sp80056c, Kerberos, Ntlm, RdpStandardSecurity, Pkcs12Kdf}`,
  `Policy::{kdf_min_memory_bytes, kdf_max_memory_bytes}` and `check_memory_kdf`. The `FIPS` profile refuses all of them but
  `Sp80056c`. `fips-mode` refuses every new function (none has a self-test).
- `ct`: `Wipe for Vec<u32>` moved from `scrypt` to `ct`; `blake2::Blake2b<64>::new_with_runtime_output_len` (crate-private)
  for the Argon2 hash H'.

### Block ciphers, modes and AEADs

- **Block ciphers and their modes** (owner rule of 2026-12-16: a protocol's algorithm is supported, policy refuses):
  `blockcipher::BlockCipher` (8 and 16 octet blocks, batch entry points, schedule wiped on drop), implemented by `Aes`.
  `cbc::{encrypt_in_place, decrypt_in_place}` are generic over it with no change in behaviour; the `cbc` module is now
  compiled for `aes` or `des`. New features (all in `default` and `full`, each taking `aes`): `ctr` (any counter width,
  RFC 3686 counter block, a wrapping counter refused), `cmac` (AES and Triple DES, RFC 4493, RFC 4615), `ccm` (RFC 3610,
  every nonce and tag length, `AesCcm`, `AesCcm8`), `kw` (`keywrap`: RFC 3394, RFC 5649), `cts` (CBC-CS1, CS2, CS3,
  RFC 3962). New feature `des` (legacy: in `full`, never in `default`): `des::{Des, TripleDes}`, bitsliced and constant
  time. `policy::Alg` gains `AesCtr`, `AesCmac`, `AesCcm`, `AesKeyWrap`, `AesCts`, `Des` and `TripleDes` (`Policy::FIPS`
  refuses the last two). **`selftest::TESTS` has five more entries** (`cmac_aes`, `ccm_encrypt`, `ccm_decrypt`,
  `kw_wrap`, `kw_unwrap`); the FIPS mode refuses DES and Triple DES (SP 800-131A Rev. 2). Wycheproof `aes_ccm`,
  `aes_cmac`, `aes_kwp` and `aes_wrap` are run (1,282 cases). RC4 is **not built**: no served source gives the algorithm.

- `gcm`: **behaviour widened.** Any IV of one octet or more (SP 800-38D section 7.1; the Wycheproof files with 8-, 16-
  and other IV sizes now compute) and a tag of 4, 8 or 12 to 16 octets (`gcm::TAG_LENS`). The `Aead` trait still
  reports 12 and 16. `fips-mode` still wants a 16-octet tag.

- `gcm::Aes192Gcm` is new (the key size of RFC 4106 for ESP). All 730 cases of the Wycheproof GCM and GMAC files now
  compute; before, 459 were refused for the IV size or the key size.

- `hmac`: `Hmac::verify_truncated` (a leftmost-octets check, as IPsec and SRTP use) and `new_under_policy`.

- **Block ciphers of RFC and GOST origin on the `BlockCipher` trait** (owner rule: every algorithm a protocol uses is
  implemented, refusals live in `policy` and `fips-mode`). Each is its own feature: `camellia` (RFC 3713, 128, 192 and
  256-bit keys), `aria` (RFC 5794), `seed` (RFC 4269), `kuznyechik` (RFC 7801 with errata 6928 and 9234 applied), `magma`
  (RFC 8891), `mgm` (the AEAD of RFC 9058 over any 64- or 128-bit `BlockCipher`), all in `default` and `full`; and the legacy
  `rc2` (RFC 2268, keys of 1 to 128 octets, effective lengths of 1 to 1024 bits), `cast128` (RFC 2144, 5 to 16-octet keys)
  and `rc5` (RFC 2040, RC5-32 with 0 to 255 rounds), in `full` only. `cbc`, `ctr`, `cmac`, `ccm` run over all of them;
  `gcm::GcmWith<C>` is GCM over any 128-bit `BlockCipher` (the typed AES-GCM types are unchanged). Every table lookup that a
  secret reaches scans the whole table (`src/sbox.rs`), and Kuznyechik's linear layer is a bit matrix: no secret-indexed
  memory, justified per cipher in `docs/notes/constant-time.md`. Vectors: the RFC appendices (`docs/vectors.md`), the
  RFC 2144 maintenance test of a million iterations (run once), and oracle data for the modes. Not built: RC4 (no served
  text of the algorithm), KTREE and the re-keying of RFC 9189 and RFC 9367 (not read), RC5-64 and RC5-16 (no vectors), and
  Twofish, Serpent, IDEA, Blowfish and SM4 (no served text); `docs/notes/protocol-coverage.md`.
- `policy`: `Alg::{Camellia, Aria, Seed, Rc2, Cast128, Rc5, Kuznyechik, Magma, Mgm}` (refused by `Policy::FIPS`), and the
  `AlgSet` bitset is now 64 bits wide (it was full at 32). Each new cipher has `new_under_policy`. `fips-mode` refuses all nine.

- **Symmetric modes and AEADs added** (features `ecb`, `cfb`, `ofb`, `xcbc`, `ocb`, `siv`, `gcm-siv`, all in `default` and
  `full`; GMAC is in `gcm`): `ecb`, `cfb` (segments of 1, 8 and 128 bits, bit-granular entry points) and `ofb` over any
  `BlockCipher` (SP 800-38A); `gcm::Gmac` and `gmac_nonce` (SP 800-38D 5.2, RFC 4543); `xcbc` (AES-XCBC-MAC-96 and
  AES-XCBC-PRF-128, RFC 3566 and RFC 4434); `ocb::{Ocb, AesOcb}` (RFC 7253, tags of 1 to 16 octets, nonces of 1 to 15);
  `siv::{S2v, Siv, AesSivAead}` (RFC 5297, 256, 384 and 512-bit keys); `gcmsiv::{Polyval, AesGcmSiv}` (RFC 8452, POLYVAL on
  the constant-time GHASH multiplier). `policy::Alg` gains ten variants and its set is now 64 bits wide; `Policy::FIPS`
  refuses XCBC, OCB, SIV and GCM-SIV. `fips-mode` refuses those four, refuses GMAC generation under a caller's IV (as for
  GCM) and runs ECB, CFB and OFB over AES on the AES self-tests. GCM already took tags of 4, 8 and 12 to 16 octets and any
  IV length; the inventory row was stale. Wycheproof: `aes_siv_cmac`, `aead_aes_siv_cmac` and `aes_gcm_siv` are vendored
  and run. **Not built:** AES-XTS (SP 800-38E does not state the algorithm and IEEE 1619 is not served),
  XChaCha20-Poly1305 and `chacha20-poly1305@openssh.com` (no readable specification), UMAC. Mutation table and what was not
  verified: `docs/notes/modes-aead.md`.

### Public-key: RSA, finite-field DH, DSA, curves and EdDSA

- **RSA breadth** (2026-12-19; `docs/notes/rsa-ext.md` has the decisions, the evidence and what was not verified).
  - RSAES-OAEP (`RsaPublicKey::encrypt_oaep`, `RsaPrivateKey::decrypt_oaep`, `_under_policy` forms) for any hash and any MGF1
    hash, labels, with one error for every failure and no early exit (Manger), and raw RSA (`encrypt_raw`, `decrypt_raw`).
  - Chinese-remainder private keys: `from_crt_be_bytes`, `from_components_be_bytes`, `from_be_bytes_with_factors` (SP 800-56B
    Rev. 2 C.1). Private operations on such a key use the CRT path in constant-time Montgomery code and check the result with
    the public exponent before releasing it. `Mont::new` no longer branches on its modulus (a secret prime).
  - `RsaPrivateKey::generate` and `generate_under_policy`: FIPS 186-5 A.1.3 probable primes with Miller-Rabin from the
    caller's `Random`, any size from 16 bits, any odd exponent; a pair-wise test runs in the FIPS mode, which also needs 2048
    bits and `2^16 < e < 2^256`. `RsaKeyGenError`.
  - `rsa::HashAlg` gains `Md2`, `Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512`, `Shake128`, `Shake256`: PKCS #1 v1.5 and PSS with
    them (SHAKE for PSS only, RFC 8692; `RsaHasher::xof`, default `None`). `HashAlg` is `non_exhaustive`, so a caller's
    own `RsaHasher` must answer the new names.
  - Ed25519ctx, Ed25519ph (`ed25519::{SecretKey::sign_ctx, sign_ph, verify_ctx, verify_ph}`) and Ed448ph (`ed448::{SecretKey::sign_ph,
    verify_ph}`), with the digest forms and `_under_policy` functions.
  - `policy`: `Alg::{RsaOaep, RsaNoPadding, Ed25519Ctx, Ed25519Ph, Ed448, Ed448Ph}`; `Policy::FIPS` leaves out `RsaNoPadding`
    and `Ed25519Ctx`. The set behind `AlgSet` is a `u64` now (it was a `u32`; the field is private).
  - `fips-mode`: OAEP, raw RSA and the ph forms are refused (no self-test of their own); key generation is allowed from 2048
    bits with a pair-wise test.
  - Wycheproof: 44 more `rsa_*` files vendored and run (`rsa_oaep_*`, `rsa_three_primes_oaep_*`, PSS with SHA-512/t and SHAKE,
    signatures with SHA-224, SHA-512/t and SHA-3). RIPEMD-160 is not built (no served text).

- **Finite-field Diffie-Hellman over any group, the Oakley, MODP and RFC 5114 groups, and DSA** (owner rule of 2026-12-16: a
  primitive implements what a protocol supports; refusals are policy). `dh` (feature `ffdh`): `Group` from any `(p, g, q)`
  with `validate` and `validate_strong` (Miller-Rabin, RFC 6955 5.3), `SecretKey` by candidate testing (SP 800-56A
  5.6.1.1.4), `PublicKey` with `PeerCheck` (exact or any length, the open interval of RFC 8268 4 or RFC 4419's closed one,
  the subgroup test of RFC 6989 2.2), `agree` and `agree_confined` (RFC 4419's `1 < K < p - 1`), and `dh::gex` for the SSH group
  exchange size rules. `modp::NamedGroup`: the Oakley groups 1 and 2 (RFC 2409), MODP 1536 to 8192 (RFC 3526) and the three
  RFC 5114 groups, with their IKE numbers. `ffdhe::Group` is unchanged and converts with `From`. The constants are checked
  by their defining formula (`pi` computed in the test), primality and the RFC 5114 appendix A test data.
- `dsa` (new feature, **legacy: in `full`, not in `default`**): DSA over any `(p, q, g)` (512/160 to 3072/256 and the 1024/256
  of RFC 6955), signing with a caller's nonce or deterministically (RFC 6979 with the erratum 3812 retry on `s = 0`), strict
  verification, raw and DER signatures, key pair consistency, and the RFC 2536 KEY and SIG layouts as `dsa::dns`.
  Parameter generation is **not built** (FIPS 186-4 is not served). `Policy` gains `Alg::Dsa`, `dsa_min_{sign,verify}_{l,n}`,
  `check_dsa_sign` and `check_dsa_verify`; `Policy::FIPS` refuses every DSA signature and `fips-mode` makes DSA verify-only
  and limits generic DH to the approved safe-prime groups. The eight Wycheproof DSA files now run (1956 cases).
- `bignum`: `Uint::is_probable_prime`, and crate-private fixed-width helpers so that a private exponent or a DSA nonce never
  becomes a trimmed integer.

- **More curves** (owner rule of 2026-12-16: a curve a protocol uses is supported; refusals live in `policy` and
  `fips-mode`). `docs/notes/ec-curves.md` has the decisions, evidence and what was not verified.
  - `weier` takes any coefficient `a` (complete formulas of Renes, Costello and Batina, algorithms 1 and 3, beside 4 and
    6 for `a = -3`, which the NIST curves keep). **Those two algorithms were not checked against the paper** (not
    served); tests hold them (`docs/sources.md`).
  - New curves: `p224` (feature `ecc`), `p192` (feature `ecc-p192`, legacy, not in `default`) and the Brainpool curves
    `bp224r1`, `bp256r1`, `bp320r1`, `bp384r1`, `bp512r1` (feature `brainpool`, in `default`), each with ECDH and
    `ecdsa::<curve>`. New feature `x448` (in `default`): X448, RFC 7748.
  - Every prime curve, the old ones too, gains SEC1 compressed points (`PublicKey::from_sec1_compressed`, `from_sec1`,
    `to_sec1_compressed`) and the bare `X || Y` of DNSSEC (`from_xy`, `to_xy`); `from_sec1_uncompressed` still refuses a
    compressed point.
  - `policy`: `Curve` gains `P224`, `P192` and the five Brainpool curves; `Alg` gains `X448`; `Policy` gains
    `legacy_verify_curves` and `check_verify_curve` (P-192 verifies under `Policy::FIPS`, nothing else does).
    `Policy::FIPS.curves` is now P-224, P-256, P-384 and P-521 (it was every curve).
  - `fips-mode`: P-224 is approved with its own self-test (`selftest::Test::EcSmall`, so `TESTS` has one more entry);
    P-192 may only verify (SP 800-131A rev. 2 table 2); the Brainpool curves and X448 are refused (the brief: SP 800-186
    appendix H.1 allows Brainpool). `fips::HmacSha224` is new.
  - Tested against RFC 6979 A.2.3 to A.2.7 (50 vectors), RFC 6605 (two DNSSEC examples), RFC 7748 (X448 including the
    1,000,000-iteration vector), an independent Python model (349 rows) and 35 Wycheproof files (16,867 cases) plus
    `x448_test` (510). secp256k1 and the other SEC 2 curves are not built: their base points are in no served source.

- **secp256k1 and the binary-field curves** (features `secp256k1` and `ecc-binary`, both in `default` and `full`; round 9).
  `secp256k1` (`a = 0`) on `weier`: `p` from RFC 9380 section 8.7, `n` from RFC 9591 section 6.5, and the base point **derived**
  from the five key pairs of RFC 9591 appendix E.5 because SEC 2 is not served (`tests/data/secp256k1_derive_g.py`). `sectk233`,
  `sectk283`, `sectk409`, `sectk571`, `sectb233`, `sectb283`, `sectb409`, `sectb571` over GF(2^m) (SP 800-186 section 3.3,
  polynomial basis): ECDH, ECDSA (nonce, RFC 6979, raw and DER), SEC1 uncompressed, compressed and bare `X || Y`, full
  public-key validation (`n Q` is the identity, so the cofactor-2 and cofactor-4 low-order points are refused). The field
  (`gf2m`) is constant time (bit-serial carry-less multiply, the reduction folded into the shift); the Lopez-Dahab
  projective formulas were derived here from the affine law of SP 800-186 A.2.1 and are proved against that law in the unit
  tests. New policy names `Curve::Secp256k1`, `SectK233` ... `SectB571`. The FIPS mode and `Policy::FIPS` refuse all nine curves
  (secp256k1: SP 800-186 H.2; the binary curves: deprecated, and no known-answer self-test). Evidence: the 80 binary ECDSA
  vectors of RFC 6979 appendix A.2, own big-integer oracles, five RFC 9591 points through the crate, a hand-mutation table
  (`docs/notes/ec-binary.md`). Not built: sect163, sect193, sect239, secp160r1, secp160r2, secp160k1, secp192k1, secp224k1 (no
  served parameters). **Project Wycheproof's secp256k1 and sect files are not vendored and were not run.**

- Ed25519 (RFC 8032 PureEdDSA), feature `ed25519`, on by default: signing from a seed and verification.

- Ed448 (RFC 8032 section 5.2 PureEdDSA, SHAKE256 with `dom4`), feature `ed448` (needs `sha3`), on by default and in
  `full`: signing from a 57-octet seed, with an optional context of up to 255 octets, and verification with the same
  policy as Ed25519 (canonical encodings, `S < L`, cofactored equation, a key of small order refused). Ed448ph is not
  built. It has signing and verification self-tests (RFC 8032 section 7.4), so the FIPS mode allows it (FIPS 186-5
  section 7); `selftest::TESTS` has two more entries. Tested against the RFC vectors, Wycheproof `ed448_test`, and an
  independent Python model (`tests/data/ed448_differential.tsv`).

- Ed25519 has signing and verification self-tests (RFC 8032 section 7.1), so the FIPS mode allows it (FIPS 186-5
  section 7). `SecretKey::from_seed` runs a pair-wise consistency test in the mode.

### GOST

- **GOST** (feature `streebog`, feature `gost3410`, both in `default` and `full`; owner rule of 2026-12-16). `streebog`: GOST
  R 34.11-2012, 256 and 512 bits, `Hash` (so `Hmac<Streebog256>` is `HMAC_GOSTR3411_2012_256`, and PBKDF2, the TLS PRF and IKEv2
  `prf+` work over it); every vector of RFC 6986 section 10 and the HMAC, TLS PRF and `prf+` vectors of RFC 7836 appendix B.
  The S-box and the linear map are applied without a secret-indexed table, so the hash is slow (about 1.5 MB/s). `gost3410`:
  GOST R 34.10-2012 and -2001 over `weier` (unchanged) with eight parameter sets extracted from the served RFC text by
  `tools/gen_gost_constants.py`; signing with a caller's nonce, verification, the little-endian public key and three
  signature byte orders (`s` then `r` big-endian: RFC 4490, RFC 5933 and the RFC 9558 example, reproduced; `r` then `s`
  big-endian: RFC 7091; `r` then `s` little-endian: RFC 9367, **no published vector used**); VKO 256 and 512, `KDF_GOSTR3411_2012_256`, `KDF_TREE`, `KEG`
  and the IKEv2 shared `x`. Evidence: RFC 7091 section 7, the RFC 9558 DNSSEC example (key tag, DNSKEY, RRSIG, DS), RFC 7836
  appendix B (VKO 256 and 512, KDF, KDF_TREE), RFC 9189 appendix A (two KEG examples, one on a cofactor-4 set), 48 signatures,
  15 agreements and 5 zero-`s` cases from a Python implementation, and a mutation table (`docs/notes/gost.md`).
  Not built: GOST R 34.11-94 and GOST 28147-89 (texts served, no time), Kuznyechik, Magma, MGM and the key exports that need
  them, the ASN.1 forms, SM2, SM3, SM4 (no source served; checked again 2026-12-19).
  - `policy`: `Alg::Gost3410`, `HashId::{Streebog256, Streebog512}`, `Curve::{GostTest, Gost256A..D, Gost512A..C}`; the
    `bit_set!` sets are now 64 bits wide (`u64`). `Policy::FIPS` leaves GOST out; `fips-mode` refuses all of it.
  - Found by the tests: the complete formulas of `weier` are not complete on a group with a point of order 2, so the
    subgroup check of a public key through them accepted an order-2 point on the two cofactor-4 sets; those sets now check
    `q Q = O` with affine arithmetic that handles the exceptional cases (`weier.rs` is unchanged).

- **GOST, the older generation, and the GOST symmetric protocols** (round 9; features `gost28147`, `gost341194` and `gostsym`,
  in `default` and `full`; `kerberos-camellia` in `full` only, as `kerberos`). `gost28147`: GOST 28147-89 (RFC 5830) as a
  `BlockCipher` with the eight S-box sets of RFC 4357 section 11 (constant time: `sbox::lookup_small` over the 4-bit boxes),
  CFB, CNT with the CryptoPro key meshing (the counter registers are re-encrypted at the mesh point), `CNT-IMIT`, the
  CryptoPro KEK diversification (`CPDivers`), `KExp28147`/`KImp28147` and the CryptoPro key wrap. `gost341194`: GOST R
  34.11-94 (RFC 5831) with the test and CryptoPro sets, as a `Hash`. `gostsym`: `ACPKM`, `CTR-ACPKM`, `ACPKM-Master` and
  `OMAC-ACPKM-Master` (RFC 8645), `TLSTREE` and `KExp15`/`KImp15` (RFC 9189), the TLS 1.3 record protection (RFC 9367) and the
  `KTREE` security association of the `*_MGM_KTREE` transforms (RFC 9227, RFC 9385), generic over Kuznyechik, Magma and, for
  the RFC 8645 vectors, AES. `kerberos_camellia` (feature `kerberos-camellia`): `camellia128/256-cts-cmac` and
  `cmac-camellia128/256` of RFC 6803 (string-to-key, `KDF-FEEDBACK-CMAC`, encryption, checksum, PRF).
  Evidence: RFC 5831 sections 7.3.1 and 7.3.2 (and the K[1] erratum 2863); RFC 5933 (the DNSKEY and its key tag, the RRSIG
  verified, the DS digest of type 3); RFC 9189 appendix A.1.1 (all 14 `TLSTREE` keys), A.1.2 (the Magma and Kuznyechik
  `CTR_OMAC` records, across the section boundaries), A.1.3 (`KExp15`) and A.2.1 and A.2.2 (the CNT/IMIT records with meshing,
  `KEG_28147`, `CPDivers`, `KExp28147`); RFC 8645 appendix A (AES-256 `CTR-ACPKM` and `OMAC-ACPKM-Master`, which RFC 8645
  prints only for AES); RFC 9227 appendix A (all eight examples); RFC 9367 appendix A (both record examples, with the
  `TLSTREE` keys at the section boundaries, and the little-endian `CertificateVerify` signature verified); RFC 9385
  appendix A.1.1 (the 512-bit key exchange, the shared key, `SKEYSEED`, `prf+`, the `KTREE` keys and the protected
  `IKE_AUTH` message); RFC 6803 section 10 (every string-to-key, key derivation, encryption and checksum sample).
  Hand-made mutations of the new code are in `docs/notes/gost-symmetric.md`. Not verified: the RFC 4357 section 7
  `CPDiversify` (no vector), the RFC 9189 and RFC 9367 records that the RFC prints only in part, and the rest of RFC 9385
  appendix A (rekeying, scenario 2). `policy`: `Alg::Gost28147` and `HashId::Gost341194`; `Policy::FIPS` leaves both out
  and the FIPS mode refuses all of it.

### Post-quantum, hybrid and composite

- **SLH-DSA (FIPS 205)**, feature `slhdsa` (in `default` and `full`): all twelve parameter sets, WOTS+, XMSS, hypertree, FORS,
  pure and pre-hash signing (hedged and deterministic), strict verification, context strings, byte-exact encodings.
  Evidence: the RFC 9909 SHA2-128s key and certificate signature, and an independent Python oracle
  (`tests/data/slhdsa_oracle.py`) for every set; **no NIST or Wycheproof vector exists at the pins**
  (`docs/notes/slhdsa.md`). `Alg::SlhDsa` and `Alg::HashSlhDsa` in `policy` (allowed by `Policy::FIPS`, not listed by
  `Policy::CNSA2`); **the policy bit sets are now 64 bits wide** (`Alg` has more than 32 variants). `fips-mode`: four
  self-tests (SHA-2 and SHAKE, sign and verify) and a pair-wise test; `selftest::Test` gains four variants.

- **Hybrid and composite key establishment and signatures** (features `hybrid` and `composite`, both in `default` and `full`).
  `hybrid`: the three TLS 1.3 groups of RFC 10024 (`X25519MLKEM768` 4588, `SecP256r1MLKEM768` 4587, `SecP384r1MLKEM1024` 4589:
  client and server shares, the order of the halves, the shared secret), the three SSH methods of RFC 10042
  (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`: `C_INIT`, `S_REPLY`, `K = HASH(K_PQ || K_CL)`,
  the exchange hash, compressed NIST points accepted) and the OpenPGP composite KEMs of RFC 9980 section 4 (ML-KEM-768+X25519 and
  ML-KEM-1024+X448: key formats from a 64-octet seed, `multiKeyCombine`, encapsulation, decapsulation). `composite`: the OpenPGP
  composite signatures of RFC 9980 section 5 (ML-DSA-65+Ed25519 and ML-DSA-87+Ed448; both halves must verify). Evidence: the sample
  keys, messages, signatures and intermediate values of RFC 9980 appendices A.3 and A.4 (independent); **the TLS and SSH hybrids
  have no published vector and are checked by recomputation from this crate's own components, which is self-consistency only**
  (`docs/notes/hybrid.md`, with a mutation table). Not built because nothing is served: X-Wing, `sntrup761x25519-sha512`,
  `MLKEM512X25519`, `SecP256r1MLKEM512`, `MLKEM1024X448`, `curveSM2MLKEM768`, IKEv2 ML-KEM and the X.509 composite signatures.
  - `policy`: `Alg::HybridKem` and `Alg::CompositeSig`; the bit sets behind `AlgSet`, `HashSet` and `CurveSet` are 128 bits wide
    (`u128`). A hybrid needs `HybridKem`, ML-KEM with its floor and the classical half's own member, so `Policy::FIPS` refuses the
    X25519 and X448 hybrids and `Policy::FIPS` leaves `CompositeSig` out; `Policy::CNSA2` lists neither.
  - `fips-mode`: the X25519 and X448 hybrids, the SSH combiner, the OpenPGP seed-expanded keys and the composite signatures are
    refused with an error (no self-test was added); the NIST-curve TLS groups work on the components' own self-tests.

### Assurance

- Weekly mutation testing and Miri runs, and tests for the gaps the first mutation run found.

## 0.1.0 - 2026-12-12

- Scaffold: plan, obligation matrix, inventory and sources.
- The primitives of `tlskit` `3e0632a`, one feature each, with their unit tests, integration tests and vectors.
  `Error` carries no TLS alert; the TLS 1.2 CBC padding and the TLS HKDF labels stayed in `tlskit`.
- Every Wycheproof file at `c0cfeee` run or listed with its reason, and a weekly drift check.

