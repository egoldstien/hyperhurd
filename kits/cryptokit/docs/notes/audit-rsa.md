# Audit of `src/rsa.rs` and `src/bignum.rs` (branch `audit-rsa`)

> Carried from `tlskit` `3e0632a` `docs/notes/audit-rsa.md`. Carried whole (`src/rsa.rs`, `src/bignum.rs`). Branch names, commit ids, dates and file names are the original's and name `tlskit` history. A test named here runs in this crate only when a file under `tests/` or `src/` holds it.

Scope: read the RFC 8017 sections the code relies on but earlier notes marked unread; compare
`src/rsa.rs` step by step; mutation-audit `src/{bignum,rsa}.rs`; add killers and negative tests in
`tests/audit_rsa.rs`. Status of RFC 8017: INFORMATIONAL, current (`rfc_read` header on every section).

## Sources read through `rfc_read` (cite lines as the tool returned them)

All: RFC 8017 "PKCS #1: RSA Cryptography Specifications Version 2.2", 2016-11, INFORMATIONAL, current.

| Section | Line range returned | Compared with |
| --- | --- | --- |
| §3.1 "RSA Public Key" (lines 446-473) | e between 3 and n - 1, gcd(e, lambda(n)) = 1; n a product of u >= 2 distinct odd primes | `RsaPublicKey::new` |
| §4.1 "I2OSP" (593-638) | "integer too large" if x >= 256^xLen | `to_be_bytes_padded` |
| §4.2 "OS2IP" (639-659) | big-endian integer | `Uint::from_be_bytes` |
| §5.1.1 "RSAEP" (703-727) | m in 0..n-1 else "message representative out of range" | `public_op` |
| §5.1.2 "RSADP" (728-804) | c in 0..n-1; m = c^d mod n (CRT form not used) | `private_op`, `mod_exp_secret` |
| §5.2.1 "RSASP1" (828-896) | m in 0..n-1; s = m^d mod n | `private_op` |
| §5.2.2 "RSAVP1" (897-935) | s in 0..n-1 else "signature representative out of range" | `recover`, `public_op` |
| §7.2.2 "Decryption Operation" (1639-1723) | length k and k >= 11; c >= n is "decryption error"; EM = 00 02 PS 00 M, PS >= 8 nonzero; single error | `decrypt_pkcs1_v15[_fixed]` |
| §8.1.1 "Signature Generation Operation" (1855-1915) | EM = EMSA-PSS-ENCODE(M, modBits - 1), length ceil((modBits-1)/8), one less than k when modBits-1 divisible by 8 | `sign_pss` |
| §8.2.1 "Signature Generation Operation" (2039-2098) | EM of k octets from §9.2, s = RSASP1, S = I2OSP(s, k) | `sign_pkcs1_v15` |
| §8.2.2 "Signature Verification Operation" (2099-2184) | steps 1 (length), 2 (OS2IP, RSAVP1, I2OSP), 3 (EMSA re-encode), 4 (compare EM and EM') | `verify_pkcs1_v15` |
| §9.2 "EMSA-PKCS1-v1_5" (2534-2668) | EM = 00 01 FF..FF 00 T, PS = emLen - tLen - 3 octets (at least 8), emLen >= tLen + 11; note 1 DigestInfo octets; note 2 (BER vs DER) | `emsa_pkcs1_v15`, `digest_info_prefix` |

`rfc_errata ref=RFC8017 status=all`: 1 held, 5 verified: eids 5111 (A.2.3 wording), 5154 (A.2.4
sha224WithRSAEncryption label), 5235 (8.1.1 punctuation), 5576 (B.1 id-sha512/224 spelling, held),
5577 (B.1 exponent typesetting), 7405 (11.2/7.2 author name). None changes an algorithm or an octet
in a section the code uses. (The tool's header says 1 held and 5 verified; the listing shows those six entries.)

Not read in this audit: §6, §7.2.1 (read earlier), §8.1.2 and §9.1 (partly read earlier, see
`rsa.md`), Appendix A/B text beyond the rows in `rsa.md`, §10 security considerations, and the SHA-224
and SHA-512/t DigestInfo rows are only noted (the code has no SHA-224).

### DigestInfo octets

The four prefixes in `HashAlg::digest_info_prefix` were compared octet by octet with the §9.2 note 1
text returned by the tool (SHA-1 `30 21 30 09 06 05 2b 0e 03 02 1a 05 00 04 14`; SHA-256
`30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20`; SHA-384 `... 02 02 ... 04 30` with
`30 41`; SHA-512 `... 02 03 ... 04 40` with `30 51`): all four equal the RFC. The RFC text is enough;
no external vector needed. Finding: before this audit nothing but the SHA-256 prefix (through the
RFC 8448 certificate signature) pinned these octets; the other tests built expected blocks from
`digest_info_prefix()` itself and were circular. `digest_info_prefixes_are_the_rfc_octets` now holds
literals copied from the RFC (mutations r36a, r36c, r36d survived before it).

## Step-by-step comparison with the code

> **Update 2026-12-16.** The size bounds below are no longer enforced by key construction: the modulus floor (1024 bits)
> and the exponent ceiling (256 bits) moved into `cryptokit::policy` (`docs/notes/policy.md`). A key is accepted for
> its structure (odd modulus of at most 16384 bits, odd `e` of at least 3 below `n`); `emLen < tLen + 11` is now
> reachable for a small modulus and returns `Error::Unsupported`. The text of the review is left as it was.

* **§3.1**: the code requires odd n of 1024..16384 bits, odd e with 3 <= e < 2^256 and e < n. Stricter
  than the RFC on purpose (odd e is implied by gcd(e, lambda(n)) = 1 since lambda(n) is even; the
  size bounds are policy). Not checkable: that n is a product of distinct odd primes. No deviation
  that accepts something the RFC rejects, except that primality/distinctness of the factors is not
  verified (impossible from n alone); a verifier is not harmed.
* **§4.1/§4.2**: `Uint::from_be_bytes` ignores leading zeros (OS2IP), `to_be_bytes_padded` refuses when
  the value does not fit ("integer too large"). Matches.
* **§5.2.2 / §8.2.2 steps 1-2**: length must be k (`recover`), s >= n refused (`public_op`). The code
  additionally refuses s = 0 early; the RFC would continue with m = 0 and fail the compare, so the result
  is the same (mutation r13/r57 are equivalent). Steps 2c "integer too large" cannot happen because
  m < n <= 256^k.
* **§8.2.2 step 3 order**: the code builds EM' *before* the length check, so "RSA modulus too short"
  (`Error::Unsupported`) and a wrong digest length (`Error::Invalid(..)`) can precede "invalid signature". The RFC
  orders the length check first. Unreachable for the modulus case (k >= 128, tLen + 11 <= 94), reachable for a
  wrong digest length, where a different error value is returned: harmless, tested exactly.
* **§8.2.2 step 4**: compare of whole EM, constant-time `ct::eq`. Matches; no parsing.
* **§9.2**: PS = emLen - tLen - 3 octets of 0xff via `resize(em_len - t_len - 1, 0xff)` after the
  two leading octets (2 + PS = emLen - tLen - 1), then 00 || T. Correct. `emLen < tLen + 11` is
  unreachable through the key type's 1024-bit minimum (see equivalents).
* **§8.1.1 / 9.1.1 (sign_pss)**: emBits = modBits - 1, emLen = ceil(emBits/8), top bits cleared by
  `0xff >> (8 emLen - emBits)`; output I2OSP(s, k) with k the modulus length (so a one-octet-shorter EM
  for modBits = 1 mod 8 is left padded). Matches. 1025-bit modulus is now exercised (the earlier test of
  that name actually used a 1026-bit modulus: its comment said "1025-bit ... zero unused bits" but
  `modulus_bits` was asserted 1026, i.e. emBits = 1025; `pss_modulus_of_1025_bits_uses_one_octet_less`
  uses a true 1025-bit modulus built from a 512- and a 513-bit prime).
* **§8.1.2 / 9.1.2 (verify_pss)**: read earlier; negative tests added per step.
* **§7.2.2**: length k and k >= 11 (the second is unreachable, k >= 128); c >= n and any RSADP failure
  map to the one error; EM = 00 02 PS 00 M with PS >= 8 (`sep < 10`); fixed variant checks the same with
  masks and returns the fallback. Matches; every term mutation-tested.
* **§5.1.2/5.2.1**: the "private_op" re-check with the public exponent is extra safety (not in the RFC).

No bug found in `src/rsa.rs` or `src/bignum.rs`. No source file was changed.

## Mutation results

One mutation at a time, relevant tests `cargo test --test rsa --test bignum --test audit_rsa`,
reverted after each. "Killed by" names the first test(s). `TIMEOUT-HANG` = the test run spun or hung
(the mutated library broke key generation in the tests) and was killed after 420 s: counted as killed
(an infinite loop is not a pass), but it names no test.

Killed by the existing or first-draft audit tests (identifiers are the harness ids):

* Key validation: `bits > MAX_BITS` to `>=` (r01), `bits < MIN` to `<=` (r02), n odd check dropped (r03),
  `e.bits() > 256` to `>=` (r04), `e.bits() < 2` dropped (r05), oddness dropped (r06), `k = bits / 8`
  (r08), conventional exponent `>=` to `>` (r09): `key_validation_boundaries`,
  `pss_modulus_of_1025_bits_uses_one_octet_less`.
* Signature length: `!=` to `>` (r11), to `<` (r12): `v15_step1_signature_length_must_be_k`.
* Compare: first octet dropped from the compare (r14), last octet dropped (r14b).
* PSS: emBits (r16), `emLen <` boundary (r17), length term dropped (r18), trailer value (r19), trailer
  check dropped (r19b), top mask off by one (r20), top-bit check dropped (r21), `db[0] &= mask` dropped
  (r22), zero-padding check dropped (r23), separator check dropped (r24), M' with 7 zero octets (r25),
  hasher length check (r26), MGF1 counter start (r27), MGF1 truncate dropped (r28), sign_pss
  boundary (r48), sign mask dropped (r49), trailer (r50).
* PKCS#1 encrypt/decrypt and fixed decrypt: r29-r32, r39a-r47, r55, r56.
* EMSA: PS length (r34), SHA-256 prefix octet (r36b), SHA-384 digest length (r37).
* Private key: self-check dropped (r51), `check_pair` inverted (r52), probe constant (r58), `d` odd (r53),
  `d < n` (r54).
* Bignum: `from_be_bytes` bound (b01), padded length (b02), `is_odd` (b03), add carry (b04), sub
  strictness (b05, hang), `ge_wide` tail and top limb (b10, b11, hang), inverse modulus check (b12),
  secret-exp base/length/modulus refusals (b14-b16), Newton iterations (b17), `R mod n` capture (b18,
  hang), ladder width (b20), first swap (b21), `trim` (b24, hang), shift fast path (b26).

Survived the first-pass tests, killed by new tests in `tests/audit_rsa.rs`:

| Id | Mutation | Killer |
| --- | --- | --- |
| r15, r35 | digest length check `!=` to `<` (verify_pss, emsa) | `over_long_digest_is_an_error_not_a_mismatch` (exact error: before, an over-long digest merely failed the compare, so a wrong-length digest was never an error on that side) |
| r36a, r36c, r36d | DigestInfo octet changed for SHA-1 (OID), SHA-384, SHA-512 | `digest_info_prefixes_are_the_rfc_octets` |
| b06 | `mul` size bound `>` to `>=` | `bignum_work_size_boundaries_are_exact` |
| b07 | `shl` size bound `>` to `>=` | same |
| b19 | Montgomery final subtraction without the `t >= n` term | `zero_result_is_reduced_to_zero_not_the_modulus` (see result below) |

Survivors argued equivalent (no test can distinguish them through the public API):

* r07 `e >= n` to `e > n`: e is at most 256 bits and n at least 1024, so e < n always.
* r10 `x >= n` to `x > n` in `public_op`: x = n gives m = 0, which fails the EM compare exactly like the
  refusal; the other callers pass x < n (EM begins with 00).
* r13, r57 `s = 0` early refusal weakened: s = 0 or 1 gives m = 0 or 1, never a valid EM; the refusal only
  saves a modexp.
* r27b `while out.len() < len` to `<=`: one more hash block, then `truncate(len)`; same bytes.
* r33 `emLen < tLen + 11` to `<=` and r38 `k < 11`: unreachable, k >= 128 and tLen + 11 <= 94.
* b08 `shr` `limb_shift >= len` to `>`: with equality the slice is empty and the loop yields zero.
* b09 `divrem` `self < d` to `<=`: self = d gives q = 1, r = 0 either way.
  (Wrong, found 2026-12-13: with `<=` the early return gives q = 0, r = d, so it is not equivalent.)
* b13 `mod_inverse` `t0 >= qt` to `>`: for equality it yields m instead of 0 for a coefficient, which is
  congruent mod m and is only ever used through `mod_mul`/`sub` against values below m.
* b27 `mul` zero shortcut on one operand: the schoolbook loop returns zero.

## Added tests (`tests/audit_rsa.rs`, 19 tests)

One negative test per verify step, each over a signature that is a valid RSA operation on a crafted block
(so only the encoding check can refuse it): wrong signature length (k - 1, k + 1, half, empty, leading zero
stripped), s = 0, 1, n - 1, n, n + 1, 2^1024 - 1; EM leading octets (00, block type 00/02/ff, first PS
octet); DigestInfo with wrong OID (every prefix octet flipped in turn), another hash's whole DigestInfo,
missing NULL; trailing garbage (1, 2, 8, 20 octets); PS of 0, 1 and 7 octets; digest of wrong length; PSS:
salt length +-1, 0, 64; hash/MGF mismatch in both directions; wrong digest; trailer octet; top bit above emBits;
nonzero DB padding (first, middle, last); separator 0x00/0x03, early and late; tampered H'; the eight zero
octets of M'; modulus of 1025 bits; salt too long for the modulus; RSAES decrypt boundaries.

## Reverts and observations

All mutations reverted (`git diff src/` is empty). Two incidents, for the record: (1) another agent's
mutation script wrote into the shared scratchpad path and its working-directory-relative `src/resume.rs` (a scratch file of the `tlskit` run, not in this crate)
into this worktree while mine was running, so I moved my harness to a private directory and deleted the
stray file; (2) the mutation harness died twice on a path-based process kill, so results r17-r58 were
rerun; the table above is from complete runs.
