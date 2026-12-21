# RSA and the big-integer module (`src/bignum.rs`, `src/rsa.rs`)

Status: implemented on branch `rsa`; not yet wired to the hash modules (the coordinator implements
`rsa::RsaHasher` over them at merge). No specification text is held here; everything is cited.

## Sources read through primarysource

Every `cite:` line below is what the tool returned (document, section, edition, status).

| Use | Tool cite line |
| --- | --- |
| RSASSA-PKCS1-v1_5 verify (read in full) | RFC 8017 §8.2.2 "Signature Verification Operation" - PKCS #1: RSA Cryptography Specifications Version 2.2 (2016-11, INFORMATIONAL, current); span sha256:32ecd044a97242de |
| EMSA-PKCS1-v1_5, DigestInfo prefixes (read in full) | RFC 8017 §9.2 "EMSA-PKCS1-v1_5" (2016-11, INFORMATIONAL, current); span sha256:f213490fddb0f35d |
| EMSA-PSS-VERIFY (read in full) | RFC 8017 §9.1.2 "Verification Operation" (2016-11, INFORMATIONAL, current); span sha256:afa307f269f3fe1c |
| RSASSA-PSS verify | RFC 8017 §8.1.2 "Signature Verification Operation" (2016-11); span sha256:c469495014568a73. Cite line fetched, section text **not read in this change**: the 8.1.2 steps (EM from `I2OSP(m, emLen)`, `emBits = modBits - 1`) are applied from 9.1.2 and are marked unverified until read. |
| RSAES-PKCS1-v1_5 encrypt (read in full) | RFC 8017 §7.2.1 "Encryption Operation" (2016-11); span sha256:328642aab63f7d70 |
| MGF1 | RFC 8017 §B.2.1 "MGF1" (2016-11); span sha256:fb294071ff404b8f. Cite line fetched, text **not read**; MGF1 is implemented from knowledge of the construction (hash of seed || 4-octet counter, concatenated, truncated). The RFC 8448 PSS vectors verify through it, which is evidence but not a reading. |
| TLS 1.3 RSASSA-PSS parameters (read) | RFC 9846 §4.3.3 "Signature Algorithms" - The Transport Layer Security (TLS) Protocol Version 1.3 (2026-07, PROPOSED STANDARD, current). Says: both digests are the scheme's hash, and "The length of the Salt MUST be equal to the length of the output of the digest algorithm". |
| Obsolescence | RFC 8446 §4.2.3 cite line: "(2018-08, PROPOSED STANDARD, OBSOLETE by RFC9846)"; the tool warns to cite RFC 9846. RFC 9846 numbers the section 4.3.3, not 4.2.3. RFC 5246 is likewise OBSOLETE by RFC 8446 and RFC 9846. |
| Vector source 1 | RFC 8448 §3 "Simple 1-RTT Handshake" - Example Handshake Traces for TLS 1.3 (2019-01, INFORMATIONAL, current); errata: 0 verified (2 on file) |
| Vector source 2 | RFC 8448 §6 "Client Authentication" (2019-01, INFORMATIONAL, current) |
| Vector source 3 | RFC 8448 §7 "Compatibility Mode" (read through the same extraction; cite line not fetched) |
| RSA key exchange deprecated | RFC 10015 §4 ("Deprecating Obsolete Key Exchange Methods in TLS 1.2 and DTLS 1.2"). Read through `rfc_grep`: RFC10015§4¶1 "Clients MUST NOT offer and servers MUST NOT select RSA cipher suites ..." and that it updates RFC 5246. **`rfc_info`, `rfc_cite` and `rfc_read` errored for RFC 10015, so its status and cite line are unconfirmed.** |
| Premaster handling (not read in detail) | RFC 5246 §7.4.7.1 "RSA-Encrypted Premaster Secret Message" (2008-08, PROPOSED STANDARD, OBSOLETE by RFC8446, RFC9846); the fixed-length decrypt follows the Bleichenbacher countermeasure the section describes, but only a grep of the section was done: unverified. |
| Status of RFC 8017 | `rfc_info`: INFORMATIONAL, state current, obsoletes RFC 3447, 5 verified errata (none on the sections above). |

NIST FIPS 186 SigVer vectors: **not used**. `nist_search` errored when tried and the nist corpus is
documented as holding the SP 800-73 family. Unverified: no NIST RSA known-answer vector is in the tests.

## Test vectors

* **RFC 8448 RSASSA-PSS (rsa_pss_rsae_sha256, salt 32)**: the three RSA CertificateVerify messages in
  §3, §6 (client) and §7. The modulus is read from the Certificate message, the transcript hash is
  SHA-256 over the handshake messages up to the CertificateVerify, and the signed content is 64
  spaces, `"TLS 1.3, server|client CertificateVerify"`, a zero octet and the transcript hash. The RFC
  text was parsed by script (scratch, not committed) and every vector was re-verified with an
  independent implementation before use. Test: `rfc8448_rsa_pss_rsae_sha256_certificate_verify`.
* **RFC 8448 PKCS#1 v1.5 SHA-256**: the self-signed certificate in the same traces carries a
  sha256WithRSAEncryption signature over its TBS; the SHA-256 of the TBS (computed from the RFC's
  bytes) and the signature are in `tests/common/rfc8448.rs`. Test:
  `rfc8448_certificate_signature_pkcs1_v15_sha256`.
* **Big-integer known answers**: generated from a fixed seed with Python's arbitrary-precision
  integers (an independent implementation, not a published vector): 1024-bit and 2048-bit modexp,
  1500/700-bit division, 521-bit-prime inverse, multiplication. Fermat checks on the Mersenne prime
  2^521 - 1.
* **SHA-1/256/384/512 for the tests only** (hand-written in `tests/common`), constants derived from
  their definition, checked against digests of "abc" and 200 x "a" from an independent
  implementation. The "abc" values are FIPS 180 examples but were not read through a tool.
* **Generated keys**: `tests/common` generates 1024-bit keys from two 512-bit primes
  (Miller-Rabin with the fixed bases 2..37), with e = 65537 and e = 3. Deterministic seeds; none
  resembles real key material.

## What is and is not constant time

Constant-time-oriented, never measured or audited: `Uint::mod_exp_secret` (fixed 4-bit windows, trip count = modulus
width, every window four Montgomery squarings, one table select and one multiplication; the select reads and masks
all 16 table entries so no address depends on a secret digit, and a zero digit multiplies by one so every window does
the same work; mask-based final subtraction in every product). It replaced a Montgomery ladder: same claim (no secret
branch, no secret-indexed address), but the whole table is touched per window and the table, accumulator and exponent
copy are overwritten at the end on a best-effort basis; the table of powers of the (secret) base lives on the heap.
`RsaPrivateKey::decrypt_pkcs1_v15_fixed` padding check (masks, no branch on decrypted bytes); `ct_eq`.
Everything else, including `divrem`, `mod_inverse`, `mod_exp`, comparison and all verification, is variable time and
takes public inputs; in particular `mod_exp` skips zero exponent bits and digits and is for public exponents only.
No base blinding (no RNG here), no CRT. A private operation is re-checked with the public exponent before release.
Operand lengths are public. `Uint` zeroes on drop best effort (`Vec` moves may leave copies); `Debug` never prints
values. The compiler may reintroduce branches; the `u128` limb product is not guaranteed constant time on every target.

## Speed work (`pk-speed`)

Montgomery products no longer allocate (one scratch buffer per exponentiation), there is a dedicated squaring
(off-diagonal products doubled), and setting up a context no longer costs `2 * 64 k` modulus-sized doublings: `R mod n`
is reached from `2^(bits - 1)` and `R^2 mod n` by `O(log k)` Montgomery products. An `e = 65537` verification is now
about 17 squarings and multiplications plus the setup. Release benchmark, RSA-2048, best of six batches, same
machine (noisy), before is `main` at 6c5e5c5:

| Operation | before ops/s | after ops/s |
|---|---|---|
| verify PKCS#1 v1.5, e = 65537 | 14 800 | 33 900 |
| verify PSS, e = 65537 | 14 500 | 32 000 |
| sign (secret exponent, includes the public re-check) | 188 | 350 |

Differential tests: `tests/pk_speed.rs` against schoolbook square-and-multiply built on `Uint::mul`/`rem`.

## Decisions

* Verify functions take the digest plus `HashAlg`; PSS (which must hash) takes an `RsaHasher`.
* Exponent policy at the key type: odd, 3 <= e < 2^256 and below n; 65537 is *not* required, so e = 3
  certificates verify; `has_conventional_exponent()` lets policy refuse. Minimum modulus 1024 bits,
  maximum 16384.
* RSA key exchange in TLS 1.2 is deprecated (RFC 10015 §4). `encrypt_pkcs1_v15` and
  `decrypt_pkcs1_v15[_fixed]` are primitives only; the engine must refuse that key exchange unless
  the caller passes an explicit flag.
* `RsaPrivateKey` is (n, e, d); no CRT and no PEM/DER parsing.

## Items

Paste-ready for `ROADMAP.md` (`Status | Obligation | Anchor | Test`). All are `[ok]` on this branch;
the dependency column is on other items. None has been filed as an issue.

1. **Big-integer size bounds** - inputs over 16384 bits are `TooLong`, results over 32768 bits are
   refused. Anchor: crate-internal (allocation limit). Test: `tests/bignum.rs::size_bound_is_enforced`.
   Depends: none.
2. **Big-integer arithmetic** - add, sub, mul, shifts, division/remainder match independent results.
   Anchor: crate-internal. Tests: `add_sub_mul_match_u128`, `multiplication_known_answer`, `shifts`,
   `division_known_answer_and_identity`. Depends: 1.
3. **Montgomery modular exponentiation, public and secret paths** - agree with independent known
   answers and with each other; refuse even modulus, unreduced base, over-long exponent. Anchor:
   crate-internal. Tests: `modexp_known_answers_both_paths`,
   `modexp_paths_agree_on_random_inputs_and_edge_cases`, `fermat_on_a_mersenne_prime`,
   `modexp_refusals`. Depends: 2.
4. **Modular inverse** - extended Euclid, refuses non-invertible. Anchor: crate-internal. Test:
   `inverse_known_answer_and_properties`. Depends: 2.
5. **Secret-bearing types are redacted** - `Uint` Debug shows size only; `RsaPrivateKey` Debug is
   redacted. Anchor: AGENTS.md secret rule. Tests: `debug_shows_only_the_size`,
   `private_key_validation_and_redaction`. Depends: none.
6. **RSA public key validation** - odd modulus 1024..16384 bits, odd exponent 3..2^256 below n;
   DER leading zero ignored. Anchor: RFC 8017 §3.1 (key requirements; read in the audit, see audit-rsa.md). Test:
   `key_validation`. Depends: 1.
7. **RSASSA-PKCS1-v1_5 verify by re-encode and compare** - RFC 8017 §8.2.2 and §9.2; DigestInfo
   prefixes for SHA-1/256/384/512. Tests: `rfc8448_certificate_signature_pkcs1_v15_sha256`,
   `pkcs1_v15_sign_verify_all_hashes_and_both_exponents`. Depends: 3, 6.
8. **PKCS#1 v1.5 forgery resistance** - trailing garbage, short or zero-containing padding, wrong
   block type, wrong DigestInfo (SHA-1 for SHA-256, missing NULL), every single-byte change of the
   block. Anchor: RFC 8017 §8.2.2 step 4 and §9.2 note 2. Tests:
   `crafted_pkcs1_blocks_with_valid_rsa_but_wrong_encoding_are_refused`,
   `every_single_byte_change_of_the_encoded_message_is_refused`. Depends: 7.
9. **Bleichenbacher e = 3 signature forgery refused** - a forged block that fools a parsing
   verifier. Anchor: RFC 8017 §8.2.2 (compare whole encoded message). Test:
   `bleichenbacher_exponent_three_forgery_is_refused`. Depends: 7.
10. **Signature representative range and length** - s = 0, s >= n (including the s + n twin), wrong
    lengths refused. Anchor: RFC 8017 §8.2.2 steps 1 and 2. Test:
    `signature_representative_out_of_range_is_refused`. Depends: 7, 12.
11. **RSASSA-PSS verify with MGF1** - RFC 8017 §8.1.2 (text unread; §8.1.1 read in the audit) and §9.1.2, salt length as a
    parameter; TLS 1.3 uses salt = digest length (RFC 9846 §4.3.3). Tests:
    `rfc8448_rsa_pss_rsae_sha256_certificate_verify`, `rfc8448_pss_is_refused_when_anything_changes`,
    `pss_sign_verify_all_hashes_and_salt_lengths`,
    `pss_modulus_with_bit_length_multiple_of_eight_plus_one`. Depends: 3, 6.
12. **Hasher contract** - a hasher returning the wrong length is an error, not a panic. Test:
    `a_hasher_returning_the_wrong_length_is_refused`. Depends: 11.
13. **RSAES-PKCS1-v1_5 encrypt primitive** - RFC 8017 §7.2.1, padding supplied by the caller. Kept
    as a primitive; TLS 1.2 RSA key exchange refused by default by the engine (RFC 10015 §4).
    Test: `encrypt_decrypt_round_trip_and_refusals`. Depends: 3, 6.
14. **RSA private operations** - sign (PKCS#1 v1.5, PSS), decrypt, self-check against the public
    exponent, `check_pair`. Anchor: RFC 8017 §5.1.2, §5.2.1, §8.1.1, §8.2.1 (read in the audit, see audit-rsa.md). Tests:
    `generated_key_is_consistent`, `pkcs1_v15_sign_verify_all_hashes_and_both_exponents`,
    `pss_sign_verify_all_hashes_and_salt_lengths`. Depends: 3, 6.
15. **TLS 1.2 premaster fallback** - fixed-length decrypt returns the caller's random fallback on any
    defect, with no error value. Anchor: RFC 5246 §7.4.7.1 (obsolete, unverified in detail). Tests:
    `fixed_length_decrypt_substitutes_the_fallback_on_every_defect`,
    `generic_decrypt_refuses_bad_padding_with_one_error`. Depends: 14.
16. **Unbuilt**: NIST SigVer known answers (no readable vector corpus), CRT, blinding, measured
    constant-time evidence, wiring `RsaHasher` to the hash modules (merge task).

## Mutation checks run

Each change was made once, the named test failed, and the change was reverted: mask of the Montgomery
final subtraction (`modexp_known_answers_both_paths`); final ladder swap removed (four modexp tests);
range check removed in `public_op` (`signature_representative_out_of_range_is_refused`, after the
`s + n` twin case was added because the first version of the test did not catch it); PSS trailer
octet check removed (`every_single_byte_change...`); `decrypt_fixed` block-type term removed
(`fixed_length_decrypt_substitutes...`); minimum modulus lowered (`key_validation`); DigestInfo
length octet altered (RFC 8448 PKCS#1 test); a parsing verifier substituted for the compare
(four tests).
