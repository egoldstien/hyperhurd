# Policy: what is a primitive's business and what is a deployment's

Owner rule, 2026-12-16: **cryptokit is an implementation, not a preference.** If DNSSEC, TLS, SSH or any protocol
supports an algorithm, a key size or a parameter, cryptokit supports it. Refusals belong in policy layers: the
`fips-mode` feature, the `Policy` value of `src/policy.rs`, and a profile for CNSA 2.0.

## The mechanism

`cryptokit::policy::Policy` is a `Copy`, `no_std`, allocation-free struct of public fields (`#[non_exhaustive]`, so a
field can be added; build a custom one from a profile: `let mut p = Policy::PERMISSIVE; p.rsa_min_sign_bits = 3072;`).
Its fields are: the allowed algorithm families (`AlgSet`), the hashes allowed to sign, to verify and to key an HMAC or
HKDF (`HashSet`), the RSA floors and ceilings (verify and sign separately), the finite-field prime floor, the curves
(`CurveSet`), the AES key floor, the AEAD and truncated-MAC tag floors, the HMAC key floor and the ML-KEM and ML-DSA
parameter-set floors. `0` and `usize::MAX` mean "no limit from the policy".

* Pure `check_*` methods take plain numbers and names and return `Error::Policy(&'static str)`; they read public values
  only, so a policy check adds no secret-dependent branch (`docs/notes/secret-flow.md`).
* A module's `*_under_policy` function is the plain function after those checks. There is no global policy, so two
  callers in one program can hold different ones, and the plain function is exactly `Policy::PERMISSIVE`.
* Profiles: `Policy::PERMISSIVE` (the default), `Policy::FIPS` and `Policy::CNSA2`.
* Curves (2026-12-18): `Curve` has P-256, P-384, P-521, P-224, P-192 and the five Brainpool curves; `Alg::X448` is new.
* Curves (2026-12-19): `Curve` also has `Secp256k1` and the eight binary curves `SectK233` ... `SectB571`. `Policy::FIPS` allows none of them and `legacy_verify_curves` does not list them (SP 800-186 H.2 for secp256k1; the binary curves are deprecated and have no self-test: `docs/notes/ec-binary.md`).
  `Policy::FIPS` allows P-224, P-256, P-384 and P-521 to sign and agree, P-192 only to verify (`legacy_verify_curves`) and no
  Brainpool curve or X448. `check_verify_curve` is `curves` plus `legacy_verify_curves`, so narrowing `curves` alone
  narrows verification too.
* `fips-mode` is unchanged: its self-tests, error state and refusals still run inside the plain functions after
  `fips::enable()`. `Policy::FIPS` renders only its **input limits**; `tests/fips_mode.rs` runs the same inputs through
  both and asserts they agree on the RSA limits.

## 1. Kept: malformed input and properties every protocol needs

| Where | What stays refused | Why |
|---|---|---|
| `rsa` | even modulus; modulus over 16384 bits; even `e` or `e < 3`; `e >= n`; `d` even or `>= n`; a signature that is not exactly `k` octets, is zero or is `>= n`; a `DigestInfo` that is not the whole canonical block; block type 0; a PSS salt that does not fit; a digest of the wrong length | malformed, or the Bleichenbacher defence (whole-block compare, nothing parsed) |
| `ecdsa`, `p256`/`p384`/`p521` | `r` or `s` outside `[1, n-1]`; a point off the curve, with a coordinate `>= p`, or not a 65/97/133-octet uncompressed point; a private scalar outside `[1, n-1]`; non-strict DER | invalid points are never valid; FIPS 186-5 |
| `ed25519` | non-canonical `S` (`S >= L`), an `R` or `A` that does not decode | RFC 8032 section 5.1.7 and its errata |
| `x25519` | `diffie_hellman` refuses an all-zero result (small-order peer) | RFC 9846 7.4.2 MUST, RFC 7748 6.1 MAY; the raw `x25519()` function does not |
| `ffdhe` | a peer value that is not `prime_len` octets or not in `(1, p-1)` | RFC 9846 4.3.8.1 |
| `dh` (any group) | a peer value outside `(1, p-1)` (the closed interval of RFC 4419 is available as `PeerRange::Closed`), of the wrong length when the check says exact, or, in a group whose `q` is known and not `(p - 1) / 2`, outside the subgroup; a `p` that is even or below 5; a `g` outside `[2, p - 2]`; a `q` that does not divide `p - 1`; a private candidate outside `[1, min(2^N, q) - 1]` | RFC 8268 4, RFC 6989 2, SP 800-56A 5.6.1.1.4, 5.6.2.3 |
| `dsa` | `r` or `s` outside `[1, q - 1]`; non-strict DER; a public key outside `(1, p - 1)` or outside the subgroup; parameters with even `p` or `q`, `q` not dividing `p - 1`, or `g` not of order `q`; a private key or nonce outside `[1, q - 1]` | RFC 6979 2.2, RFC 6955 5.3 |
| `gcm` | an empty IV; a tag that is not 4, 8 or 12 to 16 octets; a plaintext over `2^36-32` octets | SP 800-38D 5.2.1.1, 5.2.1.2 |
| `chacha` | key and nonce lengths, the 32-bit counter wrap, the 16-octet tag | RFC 8439 defines them |
| `hkdf` | `okm` over 255 blocks | RFC 5869 2.3 (the PRK floor moved into the policy in round 12: see section 2) |
| `hmac` | an empty or over-long truncated tag in `verify_truncated` | an empty tag matches everything |
| `aes`, `cbc` | key lengths other than 16, 24, 32; input not a multiple of the block length | not AES |
| `ctr` | a counter width of 0 or over the block size; a call that needs more than `2^m` counter blocks | SP 800-38A section 6.5, appendix B.1: a repeated counter block is a repeated keystream |
| `cmac` | a tag of 0 or over a block length octets to verify | an empty tag matches everything |
| `ccm` | a nonce not of 7 to 13 octets, a tag not of 4, 6, ..., 16, a message that does not fit the `15 - n` length octets | SP 800-38C appendix A.1; RFC 3610 section 2.1 |
| `keywrap` | KW under 16 or not a multiple of 8 octets; KWP empty or over `2^32 - 1` | SP 800-38F section 5.3.1; RFC 5649 erratum 6943 |
| `cts` | an input under one block | the addendum to SP 800-38A: the algorithms need `len >= b` |
| `des` | a key not of 8 (DES) or 16, 24 (TDEA) octets | not DES |

## 2. Moved into a policy (a preference or a strength floor)

| Was | Is now | Source of the wider rule |
|---|---|---|
| `RsaPublicKey::new` refused a modulus under 1024 bits (`Error::Unsupported`) | accepted down to the structural minimum; `Policy::rsa_min_verify_bits` / `rsa_min_sign_bits`; `MIN_MODULUS_BITS` kept as a value | RFC 5702 section 2.1: 512 to 4096 bits. `tests/policy.rs` verifies and reproduces the RRSIG of section 6.1 with the 512-bit key |
| `RsaPublicKey::new` refused an exponent over 256 bits (`Error::TooLong`) | accepted below `n`; `Policy::rsa_max_exponent_bits`; `MAX_EXPONENT_BITS` kept as a value | RFC 3110 section 2: up to 4096 bits. A real 401-bit pair is signed and verified; a 4095-bit exponent in a 4096-bit modulus is a key |
| `HashAlg` had SHA-1, SHA-256, SHA-384, SHA-512 | adds MD5, SHA-224, SHA-512/224, SHA-512/256 (`DigestInfo` only for the last two in PSS: no SHA-512/t hasher) | RFC 8017 9.2 note 1. `Policy::sign_hashes` and `verify_hashes` refuse by name |
| `hkdf::expand` refused a PRK shorter than the hash output (`Error::Invalid`) | accepted at any length, empty included; `Policy::hkdf_prk_at_least_hash_len` (`PERMISSIVE` off, `FIPS` on) and `Policy::hkdf_min_prk_len` (an absolute floor in octets, 0 in every profile) are checked by `hkdf::expand_under_policy`; under `fips-mode` the plain `expand` still refuses it | RFC 5869 2.3 "at least HashLen octets". The `FIPS` profile mirrors the `fips-mode` refusal; no SP 800-56C or SP 800-108 text that was read states a floor for HKDF-Expand (round 12, `docs/notes/round12-kdf-rc4.md`) |
| GCM IV exactly 12 octets | any IV of one octet or more | SP 800-38D 7.1; all 730 Wycheproof GCM and GMAC cases compute |
| GCM tag exactly 16 octets | 4, 8, 12, 13, 14, 15, 16; `Policy::aead_min_tag_len` | SP 800-38D 5.2.1.2, RFC 4106 section 12 |
| no `Aes192Gcm` | added | RFC 4106 allows 128, 192 and 256-bit keys; `Policy::aes_min_key_len` |
| `Hmac::verify` only took the whole MAC | `verify_truncated` (leftmost octets); `Policy::mac_min_tag_len` | RFC 2104 section 5; IPsec HMAC-SHA-256-128; RFC 4231 test case 5 reproduced |
| any algorithm could be called | `Policy::algs`; `Policy::curves`; `Policy::ffdh_min_prime_bits`; ML-KEM and ML-DSA parameter floors | a deployment's choice |
| (new) DSA of any `(L, N)` | `Alg::Dsa`; `Policy::dsa_min_{sign,verify}_{l,n}`; `Policy::FIPS` refuses every DSA signature (FIPS 186-5 4) and verifies from `(512, 160)`; `Policy::CNSA2` has no DSA | SP 800-131A Rev. 2 table 2: sign `(2048, 224)`, `(2048, 256)`, `(3072, 256)` under FIPS 186-4, verify legacy from 512 and 160 |
| (new) any finite-field group, the Oakley, MODP and RFC 5114 groups | `dh` and `modp`; `Policy::ffdh_min_prime_bits` is the only floor, and the `fips-mode` allows only the safe-prime groups of SP 800-56A appendix D | RFC 2409, RFC 3526, RFC 5114, RFC 4419 |

| any algorithm could be called | `Policy::algs` (new `Alg::AesCtr`, `AesCmac`, `AesCcm`, `AesKeyWrap`, `AesCts`, `Des`, `TripleDes`; `Policy::FIPS` refuses the last two and `Policy::CNSA2` lists none of them); `Policy::curves`; `Policy::ffdh_min_prime_bits`; ML-KEM and ML-DSA parameter floors | a deployment's choice |

Weak signing: a plain `sign_*` function signs with a 512-bit key or with SHA-1 or MD5. That is the owner's rule, and the
risk is the caller's. The `*_under_policy` variants and `fips-mode` refuse it.

The checks of `fips-mode` were not touched. In particular the mode still demands a 16-octet GCM tag, a 2048-bit even
modulus to sign, an exponent of at least 2^16 and at most 2^256 to sign, and an HMAC key of at least 14 octets.

## 3. Unclear: the owner decides

1. **Ed25519 small-order public keys.** `verify` refuses an `A` of small order. RFC 8032 does not require it, and
   consensus protocols (ZIP-215) accept such keys and non-canonical encodings. Today: refused. If a protocol needs the
   other behaviour, it is a verification mode, not a floor.
2. **`x25519::diffie_hellman` and the all-zero check.** Required by TLS 1.3 and SSH; optional in RFC 7748. Kept, with
   the raw `x25519()` as the way out. A policy field would make the caller's choice explicit.
3. **`RsaVerifyPolicy::Strict` as the default** (D23): RFC 5246 section 4.7 says a TLS 1.2 verifier MUST accept a
   `DigestInfo` with absent parameters. The crate's default deviates on purpose, and the type already is a policy.
4. **Resolved in round 12:** `hkdf::expand` no longer refuses a short PRK; `hkdf::expand_under_policy` does, by
   `Policy::hkdf_prk_at_least_hash_len` and `Policy::hkdf_min_prk_len` (section 2).
5. **`bignum::MAX_BITS` (16384) bounds every RSA modulus** and DH value. A resource limit, not a protocol one; no
   protocol read here needs more, but SSH allows large RSA keys and none was checked.
6. **ECDSA and ECDH parse the uncompressed SEC1 point; compressed points and DNSSEC's bare `X || Y` are separate
   functions** (2026-12-18: `from_sec1_compressed`, `from_sec1`, `from_xy` on every prime curve, `docs/notes/ec-curves.md`).
   `from_sec1_uncompressed` still refuses a compressed point, which TLS 1.3 wants.
7. **`ffdhe` has only the five RFC 7919 groups.** SSH's MODP groups (RFC 3526, RFC 8268), group exchange (RFC 4419) and
   IKE groups need a group with a caller's `p` and `g`: missing, not refused.

6. **ECDSA and ECDH only parse the uncompressed SEC1 point.** Compressed points (SEC1, X.509, RFC 5656 as an option) and
   DNSSEC's bare `X || Y` are not accepted: a missing feature, not a refusal of a property. Needs a decision on
   compression (it needs a modular square root).
7. **`ffdhe` has only the five RFC 7919 groups.** Resolved 2026-12-18: `dh::Group` takes a caller's `(p, g, q)`, `modp` names
   the groups of RFC 2409, RFC 3526 and RFC 5114, and `dh::gex` holds the group exchange size rules (the wire format is
   `sshkit`'s). Open: whether the policy needs a floor for the subgroup order `q` (RFC 5114 4 gives strengths; none is enforced).
8. **ChaCha20-Poly1305 has a 96-bit nonce and the RFC 8439 tag only.** OpenSSH's `chacha20-poly1305@openssh.com` and
   `XChaCha20` are different constructions: missing.
9. **Whether `Policy::FIPS` should carry the 16-octet tag.** The mode offers only that, but nothing read sets a floor, so
   the profile has the permissive 4. Likewise a floor for `mac_min_tag_len` (SP 800-107 was not read).
10. **`Alg::Lms`, `Alg::Xmss`, `Alg::AesCbc`, `Alg::ChaCha20Poly1305`, `Alg::AesCtr`, `Alg::AesCts`, `Alg::Des`, `Alg::TripleDes`** are in the sets but those modules have no
    `*_under_policy` function yet (the new `ccm`, `cmac` and `keywrap` have one: `Ccm::seal_detached_under_policy`, `Cmac::verify_under_policy`, `cmac::new_aes_under_policy`, `keywrap::wrap_under_policy` and its three siblings) (HSS and XMSS parameter sets, `Alg::RsaPkcs1Raw` aside, were not audited for hard-coded
    preferences). A caller applies `policy.check_alg(...)` itself until they do.
11. **`PreHash` strength** (`is_strong_enough_for`) is not part of the policy: only `fips-mode` enforces it.

## CNSA 2.0

`Policy::CNSA2` is built from `draft-becker-cnsa2-tls-profile-07` sections 3 and 4, an Internet-Draft, **not from the
NSA advisory**, which is in no corpus of the `primarysource` server (`nist`, `rfc`, `draft`, `info` were searched, the
`rfc` hits being only the CNSA 1.0 profiles RFC 8603, 9206 and 9212 and a reference in RFC 9958). It refuses what that
text does not list: RSA, ECDSA, ECDH, finite-field DH, X25519, Ed25519, ChaCha20-Poly1305, AES under 256 bits,
ML-KEM-512 and -768, ML-DSA-44 and -65, HashML-DSA, and SHA-256 and the other hashes as signature or MAC hashes. It
leaves SLH-DSA (`Alg::SlhDsa`, `Alg::HashSlhDsa`) off, because the draft does not list it; `Policy::FIPS` allows it. (Adding them
took `Alg` past 32 variants, so the bit sets behind `AlgSet`, `HashSet` and `CurveSet` are `u64`.) It
leaves open what the draft does not say: LMS and XMSS parameters, tag lengths, dates, and whether SHA-256 is accepted
anywhere. **Treat it as a documented stub to be completed from the advisory.**

## Not verified

* RFC 4034's byte layout of the signed data was not re-read; the published RFC 5702 signature verifying is the evidence.
* CNSA 2.0 as the NSA states it (above). `docs/sources.md` lists what was read.
* The new `*_under_policy` functions are covered for the refusals and for the permissive pass-through, not on every
  parameter combination (for example PSS salt rules are checked by `Policy::FIPS` agreement in `tests/fips_mode.rs` for
  one salt length).
* GCM with an IV that is not 96 bits is not timing-measured; the new branches are on public lengths
  (`docs/notes/secret-flow.md`).

## Added 2026-12-18: derivations and hash names

* `Alg::Pbkdf2`, `Alg::Kbkdf` (SP 800-108, `prf+`, the TLS PRF, the SSH KDF) and `Alg::Kmac`; `*_under_policy` for each.
* `Policy::kdf_min_salt_len`, `kdf_min_iterations`, `kdf_min_output_len`, checked by `Policy::check_kdf`. `PERMISSIVE` and
  `CNSA2` set 0. `FIPS` sets 16 octets (SP 800-132 5.1, "shall"), 1000 iterations (5.2, "recommended", not "shall") and 14
  octets (§5, kLen "shall be at least 112 bits"). **The 1000 is a recommendation that this profile turns into a floor**; say so
  where the profile is shown. `CNSA2` allows none of the three algorithms: the draft read does not list them.
* The primitives set no floor: `pbkdf2` takes one iteration, an empty salt and a one-octet key.
* `HashId` gains `Md4`, `Md2`, `Blake2b160/256/384/512` and `Blake2s128/160/224/256`. A hash of this crate whose lengths
  equal another's (BLAKE2s-256 is SHA-256's 32 and 64, BLAKE2b-512 is SHA-512's, MD4 is MD5's) names itself through
  `Hash::IDENTITY` (hidden), so `Policy::mac_hashes` that allows SHA-256 does not allow BLAKE2s-256. A BLAKE2 size with no
  `HashId` (BLAKE2b-224 shares SHA-512/224's lengths) is "unlisted": allowed only by a policy that allows every hash.
  `tests/policy.rs::a_hash_with_the_lengths_of_another_is_not_taken_for_it` was broken twice by hand; the second mutation (`Unlisted` read as by lengths) survived until the BLAKE2b-224 case was added, and is caught now.

## Added 2026-12-19: memory-hard and legacy-protocol derivations

* The `Alg` and `HashId` sets are `u64` now (the 32-bit set was full). `Alg` gains `Scrypt`, `Argon2`, `Sp80056c`, `Kerberos`,
  `Ntlm`, `RdpStandardSecurity` and `Pkcs12Kdf`.
* `Policy::kdf_min_memory_bytes` and `kdf_max_memory_bytes` bound the working memory of scrypt and Argon2; `PERMISSIVE`,
  `FIPS` and `CNSA2` set 0 and `usize::MAX` (no floor, no ceiling: a deployment sets them). `check_memory_kdf` checks them after
  `check_kdf`. The primitives set no floor, and `scrypt_bounded` and `argon2_bounded` take a ceiling of their own so that a
  hostile parameter set is refused before the allocation.
* `Policy::kdf_max_iterations` (round 10) is the time counterpart: a ceiling on the iteration count (PBKDF2, PKCS#12, the
  Kerberos string-to-key; for scrypt `N*p`, for Argon2 `t`), `u64::MAX` in all three profiles, checked by `check_kdf`. A count
  read from a file (PBES2, PKCS#12, a Kerberos pre-authentication reply) is otherwise hours of work.
* The `FIPS` profile removes `Scrypt`, `Argon2`, `Kerberos`, `Ntlm`, `RdpStandardSecurity` and `Pkcs12Kdf` and keeps
  `Sp80056c`; `fips-mode` refuses all of them anyway because none has a self-test here.
* No credential appears in a `Debug` or an error (`tests/noleak.rs`, `kdf_keys`).

## Added 2026-12-19: hybrids and composites

* The `Alg`, `HashSet` and `CurveSet` sets are `u128` now (`Alg` passed 64 variants). `Alg` gains `HybridKem` and `CompositeSig`.
* A hybrid operation needs `Alg::HybridKem`, `Alg::MlKem` at its parameter floor and the classical half's own member (`X25519`, `X448`,
  or `Ecdh` with the curve). `Policy::FIPS` therefore refuses the X25519 and X448 hybrids and allows the NIST-curve ones; SP 800-227
  section 4.6.2 would allow more (one approved component), which is deliberately not taken. A composite signature needs
  `Alg::CompositeSig`, `Alg::MlDsa` at its floor and `Ed25519` or `Ed448`; `Policy::FIPS` removes `CompositeSig`. `Policy::CNSA2` lists
  neither new member (no CNSA 2.0 text read allows a hybrid or a composite).

## Round 10: ceilings on hostile KDF parameters

* `Policy::kdf_max_iterations` (default `u64::MAX`; for scrypt it is compared with `N * p`, for Argon2 with `t`) and
  `Policy::kdf_max_output_len` (`usize::MAX` in `PERMISSIVE`, 1024 in `FIPS` and `CNSA2`: an operational bound, not a value
  from SP 800-132, which sets no ceiling for the count and none that was read for the key) are checked in `check_kdf`, so
  `pbkdf2_under_policy`, `pbes2_key_under_policy`, `pkcs12::derive_under_policy`, `scrypt_under_policy` and
  `argon2_under_policy` all enforce them. `pbmac1_pkcs12_under_policy`, `pbmac1_pkcs12_verify_under_policy` and
  `pkcs12::mac_under_policy` are the forms for an untrusted PKCS #12 file: the check precedes the allocation of the
  attacker-named `keyLength`. The old `pbmac1_pkcs12` and `pkcs12::mac` stay (no policy, as every function without a policy
  argument). `pbes1_key_iv` has no policy form: `Alg` has no PBKDF1 member and PBES1 is legacy.

## Round 12: RC4, the X9 KDFs and the HKDF key floor

* `Alg::Rc4` (legacy, feature `rc4`): `PERMISSIVE` allows it; `Policy::FIPS` removes it and `Policy::CNSA2` does not list it.
  `rc4::Rc4::new_under_policy` checks it before it looks at the key. Under `fips-mode` every `Rc4` constructor returns
  `Error::Fips` and the keystream functions panic (`fips::forbid`), as for the other unapproved primitives.
* `Alg::X963Kdf`, `Alg::X942Kdf` (features `x963kdf`, `x942kdf`): allowed by `PERMISSIVE` and `FIPS` (SP 800-135 Rev. 1
  section 5.1 approves both with a FIPS 180 hash); `Policy::CNSA2` does not list them (no text read names them).
  `check_mac_hash_type` and `check_kdf` apply as for the other one-step KDFs, so the derived key is bounded by
  `kdf_max_output_len` and the hash by the HMAC-hash set.
* `Policy::hkdf_prk_at_least_hash_len` and `Policy::hkdf_min_prk_len` (section 2); `Policy::check_hkdf_prk(prk_len, hash_len)`
  is the pure check.

## Round 13: XChaCha20-Poly1305, AES-XTS, SM2, SM3, SM4, RIPEMD, Whirlpool

* The primitives accept what protocols use; every refusal below is a `Policy` item. `Alg` gained `XChaCha20Poly1305`, `AesXts`, `Sm4` and `Sm2`;
  `HashId` gained `Sm3`, `Ripemd160`, `Ripemd128`, `Ripemd256`, `Ripemd320` and `Whirlpool`. The bit sets are `u128` and stay below 128 members (`Alg` 77, `HashId` 27),
  so nothing was widened. `PERMISSIVE` allows all of them; `Policy::FIPS` removes `XChaCha20Poly1305`, `Sm4` and `Sm2` (the new hashes are not in its explicit hash lists) and keeps
  `AesXts`; `Policy::CNSA2` lists none of the new ones.
* **XTS key halves and data-unit length** (`Policy::xts_distinct_key_halves`, `Policy::xts_max_data_unit_blocks`; checked by `check_xts_keys` and
  `check_xts_data_unit`): `PERMISSIVE` accepts equal halves and any length (`false`, `u64::MAX`); `FIPS` and `CNSA2` refuse equal halves and a data unit over 2^20 blocks (`true`,
  `1 << 20`: SP 800-38E section 4 for the length; the key rule is IEEE 1619-2018 as FIPS 140-3 IG C.I applies it, **not read**, so the field is a decision of the
  owner, not a quotation). `Xts::from_ciphers` records whether the halves are equal and `encrypt_data_unit_under_policy` takes both checks; under `fips-mode`
  `Xts::aes` refuses equal halves by itself.
* `new_under_policy` exists for SM4 and XChaCha20-Poly1305, `sign_with_nonce_under_policy`, `verify_under_policy` and the encryption pair for SM2 (all `Alg::Sm2`); the hashes
  are checked where a hash is chosen (`check_hash`), as for the existing ones.
* SM2 has no `Curve` member: `curveSM2` is the only curve of the module, so `Alg::Sm2` is the whole switch.
## SSH ciphers (2026-12-19)

* `Alg::Blowfish`, `Alg::Twofish`, `Alg::Serpent`, `Alg::Idea` (features `blowfish`, `twofish`, `serpent`, `idea`): any mode.
  `PERMISSIVE` allows them; `Policy::FIPS` removes them (none is approved) and `Policy::CNSA2` does not list them.
  `Blowfish::new_under_policy` and the three others check `Alg` before the key. Under `fips-mode` every constructor returns
  `Error::Fips`, a cipher keyed before the mode panics in `encrypt_blocks` and `decrypt_blocks`, and the modes refuse it through
  `mode_gate`.
* `Alg::BcryptPbkdf` (feature `bcrypt-pbkdf`): the `Policy::check_kdf` bounds apply (salt, iteration count = `rounds`, output
  length); `bcrypt_pbkdf_under_policy` is the checked form. The plain `bcrypt_pbkdf` has only the domain of the OpenBSD function
  (non-empty password and salt, `rounds >= 1`, 1 to 1024 output octets).
* `Alg::SshChaCha20Poly1305` (feature `ssh-chacha`): separate from `Alg::ChaCha20Poly1305` (the RFC 8439 AEAD) because it is a
  different construction with a different caller; both are removed by `FIPS` and absent from `CNSA2`.
  `SshChaCha20Poly1305::new_under_policy` is the checked constructor.
* The primitives still accept every size a protocol uses and refuse nothing a deployment might want; a deployment that wants the
  RFC 4253 advice "128 bits or more" (`aes_min_key_len` is for AES only) says so in its own check.
