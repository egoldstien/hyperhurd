# NIST reading record B (SP 800-38A, SP 800-38D, FIPS 186-5, SP 800-186, FIPS 197 sections, RFC 7748 §5, RFC 6979 §2.3, §3.2)

Date: 2026-12-04. Branch `nist-b`. Only comments and docs were changed; no code.

## Files read

`nist_search` still fails (index schema version 1, tool wants 2). `nist_read`, `nist_cite` and `nist_info` answered, for
SP 800-38A, SP 800-38D and FIPS 186-5. SP 800-186 and FIPS 197 were read with the file reader at the line ranges below
(the `nist_outline` of SP 800-186 collapses section 3, and `nist_cite` refuses `3.2.1.3`). All under
`D:\reference\nist\corpus\`; SHA-256 by `sha256sum` of the `.txt`, and the `.pdf` hashes equal the `sha256:` that
`nist_info` prints for the three it knows.

| File | Bytes | SHA-256 (.txt) | Read |
|---|---|---|---|
| `sp800-38a.txt` (SP 800-38A, 2001) | 141084 | `68419cff6ce46668402d5ac0787d1ade6502cd13ede4e5ea22b6a6d5d84e1210` | §6.1, §6.2 (lines 559-672); F.1.1, F.1.3, F.1.5, F.2.1, F.2.3, F.2.5 (all key, plaintext, IV and ciphertext blocks, machine-compared with the tests) |
| `sp800-38d.txt` (SP 800-38D, 2007-11) | 86057 | `fed7cff26c2a133b77341d6c6cd70b956a72119926259483fabc41a8f8e3902d` | §5.2.1.1, §5.2.1.2, §5.2.2, §6.2, §6.3, §6.4, §6.5, §7.1, §7.2, §8, §8.3 |
| `fips186-5.txt` (FIPS 186-5, 2023-02) | 211500 | `b08146ab28ff34a6082991b93296fd3f8893ea438396c7cfa2dd2b3522151baf` | §6.3, §6.3.1, §6.3.2, §6.4, §6.4.1, §6.4.2 (lines 1231-1411); §A.2.2 (2435-2484); §A.4.2 (2754-2782) |
| `sp800-186.txt` (SP 800-186, 2023-02) | 170737 | `214b0049f346a373dcb681c40710885ebbcaaf4f520a0bfb9eefcb374295da52` | §3.2.1 (674-713), §3.2.1.3 P-256 (756-816), §3.2.1.4 P-384 (817-878) |
| `fips197.txt` (FIPS 197, 2001, updated 2023-05) | 87058 | `2e94fd7b8805c45b353ff45841c6f9cd931e6cf7a76be20e787e6463ba999b75` | §3.4 (554-590), §4.2 (647-697), §5.1.1 with Table 4 (856-928), §5.2 opening (1003-1030) |

Cite lines returned: `NIST SP 800-38D §5.2.1.1`, `NIST SP 800-38D §5.2.1.2`, `NIST SP 800-38D §5.2.2`, `NIST SP 800-38D §6.3`,
`NIST SP 800-38D §6.4`, `NIST SP 800-38D §7.1`, `NIST SP 800-38D §7.2` (the 6.2, 6.5, 8 and 8.3 reads carry
`NIST SP 800-38D, lines 636-645` style lines), `NIST FIPS 186-5 §6.4.1`, `NIST FIPS 186-5 §6.4.2`, `NIST FIPS 186-5 §A.2.2`,
`NIST SP 800-38A §6.2`, `NIST SP 800-38A §F.2.1`.

RFCs through `rfc_read`: RFC 7748 §5 (status INFORMATIONAL, current; `rfc_errata` on §5: eid 5028 editorial on §5.2
and eid 7625 technical on §5, which only renames `swap ^= k_t` to an XOR, no change to behaviour), §6.1; RFC 6979 §2.3
(2.3.1-2.3.5), §3.2, §3.4 (INFORMATIONAL, current); RFC 9846 §7.4.2 (PROPOSED STANDARD, current).

## Verified against the text

* **SP 800-38D limits (gcm.rs, GC-02).** §5.2.1.1: len(P) <= 2^39-256 bits (= 2^36-32 bytes), len(A) <= 2^64-1 bits,
  1 <= len(IV) <= 2^64-1 bits, all multiples of 8, IV restriction to 96 bits recommended. `MAX_PLAINTEXT_LEN`,
  `MAX_AAD_LEN` (2^61-1 bytes < 2^64-1 bits), 12-byte nonce: consistent. Tag 128 bits is an allowed t (§5.2.1.2).
* **J0 (gcm.rs line 128).** §7.1 step 2 and §7.2 step 3: len(IV) = 96 gives J0 = IV || 0^31 || 1. The code builds exactly that;
  the tag is `GCTR(J0, S)` (step 6) and the body starts at `inc32(J0)` (step 3). The len(IV) != 96 branch (GHASH of the IV)
  is not implemented, correct for a 12-byte-only profile.
* **GHASH and the product (gcm.rs).** §6.3 Algorithm 1 (R = 11100001 || 0^120, x_i taken from bit 0 = most significant,
  right shift of V, XOR R when LSB1(V) = 1) matches `gf_mul` including `R = 0xe1 << 120`. §6.4 Y_i = (Y_{i-1} xor X_i) . H
  matches `Ghash::update_padded`; the input S = A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64 (§7.1 step 5) was not
  re-derived against the length-block code line by line (the GC-01 vectors cover it, but those are the unverified ones).
* **Section numbers.** The decryption steps are in **§7.2**, not §5.2.2 (which has no steps). `docs/notes/aead.md` GC-03 and its
  reading paragraph were wrong and are fixed. All other SP 800-38D numbers in `src/gcm.rs` (5.2.1.1, 6.3, 8) are right.
  §8.3 (2^32 invocation bound) does not apply to a 96-bit deterministic IV; the crate does not count invocations.
* **SP 800-38A (cbc.rs, aes tests).** §6.2 is CBC, §6.1 ECB, F.1.x ECB and F.2.x CBC. `tests/aes.rs` `K128`, `K192`, `K256`, the IV,
  the four plaintext blocks and every ciphertext block of `aes_sp800_38a_f1_ecb` and `cbc_sp800_38a_f2` occur in the
  corresponding section, in order (script compared them mechanically; no mismatch). The vectors are therefore
  **verified**, not merely typed. (The decrypt directions F.1.2/F.1.4/F.1.6/F.2.2/F.2.4/F.2.6 only swap the roles.)
* **Curve parameters.** The five hex strings of `src/p256.rs` (p, n, b, Gx, Gy) and `src/p384.rs` equal the hex of §3.2.1.3 and
  §3.2.1.4 digit for digit (machine compared after joining the 8-digit groups; also decimal == hex for n, b, Gx, Gy,
  and `a = p - 3`, `h = 1` as printed). Additionally checked arithmetically: p equals 2^256-2^224+2^192+2^96-1 and
  2^384-2^128-2^96+2^32-1, and G satisfies y^2 = x^3 - 3x + b mod p. Table below.
* **ECDSA verify (ecdsa.rs `verify`).** FIPS 186-5 §6.4.2: step 1 range check [1, n-1] (done on the raw integers, no
  reduction), steps 2-3 digest to integer (leftmost bits if the digest is longer, a shorter digest is the same integer),
  step 4 s^-1, step 5 u = e s^-1, v = r s^-1, step 6 R1 = [u]G + [v]Q with reject on the point at infinity (`to_affine`
  returns `None`), steps 7-9 x_R mod n compared to r. Matches. The note that Q should be validated (SP 800-186 D.1) is
  met by `PublicKey::from_sec1_uncompressed`, not by `verify`.
* **ECDSA sign (ecdsa.rs `sign_scalar`).** §6.4.1 steps 4-9 as commented. Step 11 differs for the deterministic case, see below.
* **Key generation (weier.rs).** §A.2.2 says "or its equivalent": it takes N = len(n) bits and converts with the discard
  method of §A.4.2, which accepts x in [0, n-2] and returns d = x + 1. The crate uses the octets as d and accepts [1, n-1]. Both
  give a uniform d, but the mapping differs, so a FIPS known-answer test fed the same bits would give a different key.
  Comment now says so. The old comment said the rejection probability was "about 2^-32": true for P-256 (2^256 - n is about
  2^224), but for P-384 2^384 - n is about 2^190 (from n = 0xffff...c7634d81...), i.e. about 2^-194. Fixed.
* **RFC 7748 §5 (x25519.rs).** `decodeScalar25519`: k[0] &= 248, k[31] &= 127, k[31] |= 64 = the three clamp lines in
  `x25519`. u: "MUST mask the most significant bit in the final byte" = `ub[31] &= 0x7f`; non-canonical values MUST be accepted
  and reduced (2^255-19..2^255-1): `to_mont` reduction, tested by `non_canonical_u_is_accepted`. Ladder loop runs t = 254 down to 0
  (bits = 255), the formulas, `a24 = 121665` (0x1db41) and the final cswap and `x_2 * z_2^(p-2)` match §5¶11-15; the
  encoded result has the top bit zero. RFC 7748 §6.1 says the all-zero check is a MAY; RFC 9846 §7.4.2¶4 makes it a MUST for TLS
  1.3. The code comment cited RFC 8446 7.4.2 (obsolete, same number); now cites RFC 9846 7.4.2 and says MAY/MUST.
* **RFC 6979 §3.2 (ecdsa.rs `sign_deterministic`).** Steps b-g (V = 0x01.., K = 0x00.., K = HMAC(V || 0x00 || int2octets(x) ||
  bits2octets(h1)), V, K with 0x01, V) and step h (T until tlen >= qlen, k = bits2int(T), range [1, q-1] else
  K = HMAC(V || 0x00), V = HMAC(V), loop) match. `bits2octets` = bits2int, one conditional subtraction, int2octets (§2.3.2, §2.3.4,
  §2.3.3): `digest_to_scalar` plus the big-endian write. The loop retries on r = 0 (§3.4) **and on s = 0**; §3.4 only covers
  r = 0, and FIPS 186-5 §6.4.1 step 11 says that for deterministic k an r = 0 or s = 0 is a failure, not a retry. Probability
  about 2^-256; comment added, behaviour unchanged. Owner decision: keep the retry (RFC 6979) or return the failure (FIPS).
* **FIPS 197 (aes.rs).** §3.4 (s[r,c] = in[r+4c]), §5.1.1 (inverse then affine, c = {63}, worked example S({53}) = {ed},
  Table 4) and §5.2 (KeyExpansion) are the right numbers. The test comment "§4.2: {57} . {83} = {c1}" was **wrong**: §4.2 of this
  edition shows {57} . {13} = {fe} (Eq. 4.7) and no {83} product; the only {57},{83} line is "{57} xor {83} = {d4}" (line 639).
  The assertion `gmul(0x57, 0x83) == 0xc1` is true arithmetic (and from the 2001 edition, unread) but is not backed by the
  pinned text; the comment says so. `docs/notes/aead.md` claimed it had read both examples; corrected.

### P-256 and P-384 domain parameters against the constants

| | SP 800-186 | constant | equal |
|---|---|---|---|
| P-256 p | `ffffffff 00000001 00000000 00000000 00000000 ffffffff ffffffff ffffffff` | `p256.rs` arg 1 | yes |
| P-256 n | `ffffffff 00000000 ffffffff ffffffff bce6faad a7179e84 f3b9cac2 fc632551` | arg 2 | yes |
| P-256 b | `5ac635d8 aa3a93e7 b3ebbd55 769886bc 651d06b0 cc53b0f6 3bce3c3e 27d2604b` | arg 3 | yes |
| P-256 Gx | `6b17d1f2 e12c4247 f8bce6e5 63a440f2 77037d81 2deb33a0 f4a13945 d898c296` | arg 4 | yes |
| P-256 Gy | `4fe342e2 fe1a7f9b 8ee7eb4a 7c0f9e16 2bce3357 6b315ece cbb64068 37bf51f5` | arg 5 | yes |
| P-256 a, h | `a = p - 3` (`...fffffffc`), `h = 1` | implied by the `a = -3` formulas, cofactor 1 | yes |
| P-384 p | `ffffffff x6 ... ffffffff fffffffe ffffffff 00000000 00000000 ffffffff` | `p384.rs` arg 1 | yes |
| P-384 n | `ffffffff x6 c7634d81 f4372ddf 581a0db2 48b0a77a ecec196a ccc52973` | arg 2 | yes |
| P-384 b | `b3312fa7 e23ee7e4 988e056b e3f82d19 181d9c6e fe814112 0314088f 5013875a c656398d 8a2ed19d 2a85c8ed d3ec2aef` | arg 3 | yes |
| P-384 Gx | `aa87ca22 be8b0537 8eb1c71e f320ad74 6e1d3b62 8ba79b98 59f741e0 82542a38 5502f25d bf55296c 3a545e38 72760ab7` | arg 4 | yes |
| P-384 Gy | `3617de4a 96262c6f 5d9e98bf 9292dc29 f8f41dbd 289a147c e9da3113 b5f0b8c0 0a60b1ce 1d7e819d 7a431d7c 90ea0e5f` | arg 5 | yes |
| P-384 a, h | `a = p - 3` (`...fffffffc`), `h = 1` | implied | yes |

(P-384 p is the 96 hex digits `ff` x 56, then `fffffffe ffffffff 00000000 00000000 ffffffff`; the source string is the same.)

## Mutations

None: no code changed, no test added.

## Still unverified

* GCM test cases (McGrew-Viega) and the FIPS 197 Appendix C (2001) vectors: still not in any pinned text (`gcm_spec_cases_seal_and_open`,
  `aes_fips197_appendix_c_2001_edition_unverified_source` stay `[unverified-source]`).
* SP 800-38D S-block layout (length block) and `inc32` wrap (§6.2, read) were not compared line by line with `gcm.rs`.
* SP 800-186 §D.1 (public key validation), FIPS 186-5 §A.3.3 and §B.1, SP 800-56A (the cofactor ECDH primitive cited by RFC 9846 §7.4.2): not read.
* FIPS 197 §5.1.2-5.1.4, §5.3 and Appendix A/B were not re-read here; RFC 7748 §7 (small-order points) not read.
* The Rcon constants and key expansion body in `aes.rs` were not compared to Table 5.
