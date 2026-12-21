# Elliptic curves: X25519, P-256, P-384, ECDSA

Branch `ec`. Modules: `src/x25519.rs`, `src/p256.rs`, `src/p384.rs`, `src/ecdsa.rs`, with private `src/mont.rs`
(Montgomery field) and `src/weier.rs` (Weierstrass group law, key and ECDH API macro). Tests: `tests/ec_x25519.rs`,
`tests/ec_nist.rs`, `tests/ec_ecdsa.rs`, `tests/ec_support/mod.rs` (test-only SHA-2, HMAC and a slow reference).

No third-party code, no dependency on other tlskit modules, no I/O, no `unsafe`. The crate has no RNG: key generation
takes caller-supplied octets. ECDSA takes a caller-computed digest, and RFC 6979 takes a caller-supplied HMAC through the
`ecdsa::Hmac` trait (the crate has no hash here; the tests carry a test-only SHA-256/384 and HMAC).

## Sources and how they were read

Everything below was read through the `primarysource` tools unless marked otherwise. `cite:` lines are the strings
`rfc_cite(style="short")` returned; `rfc_info` confirmed status on 2026-12-04.

| Document | Status (rfc_info) | cite: line | Used for |
|---|---|---|---|
| RFC 7748 | INFORMATIONAL, current | `RFC 7748 §5 "The X25519 and X448 Functions"`; `RFC 7748 §5.2 "Test Vectors"`; `RFC 7748 §6.1 "Curve25519"` | ladder, clamping, u masking, non-canonical u, vectors, iterations, DH example, all-zero check |
| RFC 9846 | PROPOSED STANDARD, current (2026-07; obsoletes RFC 8446) | `RFC 9846 §4.3.8.2 "ECDHE Parameters"`; `RFC 9846 §7.4.2 "Elliptic Curve Diffie-Hellman"` | uncompressed point form, public-key validation, fixed-length Z, all-zero X25519 abort |
| RFC 8446 | PROPOSED STANDARD, **OBSOLETE, superseded by RFC 9846** | `RFC 8446 §4.2.8.2 "ECDHE Parameters"`; `RFC 8446 §7.4.2 "Elliptic Curve Diffie-Hellman"` | read first (before the successor was found); wording matches except 9846 uses the cofactor ECDH primitive of SP 800-56A and cites SP 800-186 D.1 for validation. Code comments cite RFC 8446 section numbers: the 9846 equivalents are 4.3.8.2 and 7.4.2 |
| RFC 6979 | INFORMATIONAL, current | `RFC 6979 §2.3 "Integer Conversions"`; `RFC 6979 §3.2 "Generation of k"`; `RFC 6979 §A.2.5 "ECDSA, 256 Bits (Prime Field)"`; `RFC 6979 §A.2.6 "ECDSA, 384 Bits (Prime Field)"` | bits2int, bits2octets, deterministic k, P-256 and P-384 signature vectors |
| RFC 5903 | INFORMATIONAL, current; errata 0 verified, 3 on file (not read) | `RFC 5903 §8 "Test Vectors"` | P-256 and P-384 ECDH vectors (private, public, shared) |
| RFC 8448 | INFORMATIONAL, current; errata 0 verified, 2 on file (not read) | `RFC 8448 §3 "Simple 1-RTT Handshake"`; `RFC 8448 §5 "HelloRetryRequest"` | X25519 and P-256 key shares and shared secrets byte for byte |
| NIST SP 800-186 (Feb 2023) | pinned local text `D:\reference\nist\corpus\sp800-186.txt` | **no `cite:` line: `nist_search`, `nist_read`, `nist_info` and `nist_cite` returned "Error executing tool" with no message on 2026-12-04**, so section 3.2.1.3 (P-256, lines 756-815) and 3.2.1.4 (P-384, lines 817-880) were read from the pinned text with `sed` | p, n, a = -3, b, Gx, Gy, h = 1 |
| NIST FIPS 186-5 (published 2023-02-03) | pinned local text `D:\reference\nist\corpus\fips186-5.txt`, same tool failure | none, as above; sections 6.4.1 (lines 1311-1367), 6.4.2 (1369-1411), A.2.2 (2435-2484) read from the file | ECDSA sign and verify steps, key generation by rejection sampling |

The `nist_read` and `nist_cite` tools answered on 2026-12-04 (later in the day); `nist_search` still fails (index schema).
The cite lines and the digit-by-digit comparison are in `docs/notes/nist-b.md`. The curve constants are also exercised by every vector (a wrong digit
makes all public keys differ), so a transcription error would be caught by tests, not only by reading.

Not read, so **unverified**:

* SEC 1 (the uncompressed point encoding, `04 || X || Y`): taken from RFC 9846 §4.3.8.2, which states the form.
* SEC 1 aside, the ECDSA-Sig-Value DER rules are now read, see "DER audit" below (replaces the earlier unverified note).
* The low-order X25519 points in `small_order_points_are_refused` are typed from memory; the test itself proves them
  (each must yield an all-zero output, which it does), but no spec text lists them.
* Test-only SHA-256 and SHA-384 constants are from memory of FIPS 180-4; the RFC 6979 vectors passing proves them
  (a wrong constant changes every digest and breaks the published `r`, `s`).
* The RCB complete-formula sequences in `weier.rs` are from memory of Renes, Costello, Batina (2016), which no tool
  serves. They are proven by the vectors and the reference tests, not by reading.
* RFC 7748 has 4 verified errata, 2 on section 5 (one on §5.2). The errata tool failed ("cannot import name
  'errata'"). The 64-hex-digit vectors used here passed the ladder, which makes a typo in them impossible; the base-10
  renderings were not used.

## Side-channel stance, per primitive

Rust gives no constant-time guarantee: the optimiser may turn a mask into a branch, and `u64` multiplication is
variable-time on some embedded cores. What is done, and what is not:

* **Field (`mont.rs`).** Montgomery CIOS multiplication (squaring is the same routine), add, sub: fixed loop counts, no secret-dependent index or
  branch, final subtraction by mask. Masks pass through `core::hint::black_box` (best-effort barrier, not a proof).
  `pow` and `inv` branch and index a table on 4-bit digits of the public exponent `m - 2` only.
* **X25519.** The RFC 7748 ladder, 255 iterations of the same operations for every scalar, swaps by mask. Result and
  low-order check use OR-folding of all octets, no early exit. Inversion by Fermat (public exponent, fixed 4-bit
  windows: the table index and the skipped multiplications depend on the bits of `p - 2` only). Slower than a
  dedicated 51-bit-limb field (one generic multiplier is used).
* **P-256 and P-384, secret scalars (`Curve::mul`: ECDH, `d*G`, the ECDSA nonce multiplication).** Complete projective
  formulas (no exceptional cases, so no input steers control flow); fixed 4-bit windows over all `64 N` bits, most
  significant first. Every window is four doublings, one table select and one complete addition, so the sequence of
  field operations and branches depends only on `N`. The table (`0..15 * P`) is built with the same operations for
  any point; the select **reads every one of the 16 entries and combines them with masks**, so no memory address is a
  function of a secret digit (digit zero selects the identity, which the complete formula absorbs). This replaces the
  earlier bitwise double-and-add-always; the claim is the same (no secret-dependent branch or address) but the whole
  16-entry table is now touched on every window, which is the usual full-scan select and not scatter-gather. Not
  measured for timing (no dudect-style run), and the compiler may still reintroduce a branch; masks go through
  `black_box` as before. Coordinate conversion branches on `Z == 0` (public by then). Public-key validation is
  variable-time on public data.
* **P-256 and P-384, public scalars (`Curve::mul_add_vartime`: ECDSA verification only).** Shamir's trick with
  interleaved 4-bit windows: one shared chain of doublings for `u*G + v*Q`, two 16-entry tables built per call.
  **Variable time on purpose**: it skips zero windows, starts at the first non-zero one and indexes the tables by
  the digits. `u`, `v`, `Q` and the digest are all public in verification, so nothing secret reaches it; never call it
  with a secret scalar. The final `x(R) mod n == r` test is also done without inverting `Z`
  (`X == r*Z` or `X == (r+n)*Z` when `r + n < p`), again public data only.
* **ECDSA.** Signing: `k * G` by the constant-time windowed path above, `k^-1` by Fermat over the order field (public
  exponent, fixed sequence), scalar arithmetic in the Montgomery field. The `r == 0` / `s == 0` retry decisions are on public-ish outcomes (probability 2^-256). RFC 6979's
  loop is data-dependent by definition (rejection) but leaks only the (negligible) rejection event. Verification handles
  public data only and uses the variable-time double-scalar path above.
* **Secrets in memory.** `SecretKey` and `SharedSecret` print as `(..)` in `Debug`, errors carry fixed text only, and
  buffers are overwritten on drop with `black_box` as the elision barrier. Safe Rust has no volatile write, so this is
  best effort; copies the compiler makes on the stack, and `SecretKey::expose_bytes`, are outside its reach.
* **Not done:** blinding, point randomisation, fault countermeasures, cache-attack hardening beyond the above. Not
  independently audited; no dudect-style timing measurement was run.

## Verification record

Gates in the worktree: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` (stable and 1.85),
`cargo test`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, `cargo build`, `cargo +1.85 build`. The 1,000,000
iteration X25519 vector (`rfc7748_5_2_iterated_1000000`) is `#[ignore]` in debug and passed in release:
`cargo test --release --test ec_x25519 -- --ignored`.

Mutations tried (code broken, test watched fail, code restored): X25519 `a24`, all-zero check inverted, top-bit mask
removed; `on_curve` forced true, `x, y < p` check removed (caught only by the `x + p` test added for it), private-scalar
range check removed, `z3 = ... + t1` sign flipped in `add`, same in `double`; ECDSA range check removed (caught by the
`s = n + 1` test added for it), `r` replaced by `s` in the final comparison, DER negative / non-minimal / trailing /
long-form checks removed (the long-form one is also refused through the length check, an equivalent mutant), RFC 6979
tag octet changed, digest truncation removed.

Known gap: the `y >= p` check in `PublicKey::from_sec1_uncompressed` has no accepting-case test (it needs a point with
`y + p < 2^k`, which needs a cubic solved). The `x >= p` check is tested with a constructed point; the all-ones `y` is
refused by the equation as well. Reviewed, not mutation-proven.

P-521 was added later (`docs/notes/groups.md`).

Not implemented: key generation with extra random bits (FIPS 186-5 A.2.1); compressed points; X448;
SEC 1 / PKCS#8 private key encodings; SPKI parsing (belongs with the certificate code); low-s normalisation (not
needed by TLS; RFC 6979 vectors are not normalised).

## Items

One entry per obligation, written for pasting as ROADMAP rows (`Status | Obligation | Anchor | Test`). All are `[ok]`
unless marked. "Depends on" names other items here, never another agent's modules.

1. **Montgomery field arithmetic, fixed width.** Anchor: none external (internal; proven through items 2-12). Test:
   `ec_nist::matches_affine_reference_on_random_scalars`, `ec_x25519::matches_slow_reference_on_random_inputs`.
2. **X25519 ladder and clamping.** Anchor: RFC 7748 §5, §5.2. Tests: `ec_x25519::rfc7748_5_2_single_vectors`,
   `rfc7748_5_2_iterated_1_and_1000`; `rfc7748_5_2_iterated_1000000` (ignored in debug). Depends on 1.
3. **X25519 non-canonical u and bit 255.** Anchor: RFC 7748 §5. Test: `ec_x25519::non_canonical_u_is_accepted`. Depends on 2.
4. **X25519 key agreement and all-zero rejection.** Anchor: RFC 7748 §6.1; RFC 9846 §7.4.2. Tests:
   `ec_x25519::rfc7748_6_1_diffie_hellman`, `small_order_points_are_refused`. Depends on 2.
5. **X25519 TLS 1.3 key shares.** Anchor: RFC 8448 §3, §5. Tests: `ec_x25519::rfc8448_3_x25519_key_shares`,
   `rfc8448_5_x25519_client_share`. Depends on 4.
6. **P-256 and P-384 domain parameters.** Anchor: NIST SP 800-186 §3.2.1.3, §3.2.1.4 (cite line pending, see above).
   Tests: `ec_nist::rfc6979_a2_key_pairs`, `rfc5903_8_ecdh_vectors`, `scalar_edge_cases_give_g_and_minus_g`. Depends on 1.
7. **P-256/P-384 group law, complete formulas.** Anchor: Renes-Costello-Batina 2016 (not served by a tool: unverified
   source; proven by tests). Test: `ec_nist::matches_affine_reference_on_random_scalars`. Depends on 1.
8. **Private key generation from caller octets, range [1, n-1].** Anchor: FIPS 186-5 §A.2.2. Test:
   `ec_nist::private_scalar_range_is_enforced`. Depends on 6.
9. **Public-key validation, uncompressed SEC1 only.** Anchor: RFC 9846 §4.3.8.2. Tests:
   `ec_nist::invalid_public_points_are_refused`, `coordinate_plus_p_is_refused_even_though_the_residue_is_valid`.
   Depends on 6, 7. Gap: `y >= p` accepting case (see above).
10. **ECDH, fixed-length Z with leading zeros.** Anchor: RFC 9846 §7.4.2. Tests: `ec_nist::rfc5903_8_ecdh_vectors`,
    `shared_secret_is_fixed_length_with_leading_zeros`. Depends on 7, 9.
11. **P-256 TLS 1.3 key shares.** Anchor: RFC 8448 §5. Test: `ec_nist::rfc8448_5_p256_key_shares`. Depends on 10.
12. **Secrets never in Debug or errors.** Anchor: AGENTS.md rule (no secret in logs). Tests:
    `ec_nist::secrets_are_redacted_from_debug`, `ec_x25519::secrets_are_redacted_from_debug`. Wipe on drop is best effort
    and has no test.
13. **ECDSA verify, FIPS 186-5.** Anchor: FIPS 186-5 §6.4.2 (cite line pending). Tests:
    `ec_ecdsa::rfc6979_signatures_with_given_nonce_and_verify`, `verification_rejects_invalid_signatures`,
    `s_not_reduced_modulo_n_is_refused`, `library_signatures_verify_under_the_slow_reference`. Depends on 6, 7.
14. **ECDSA DER ECDSA-Sig-Value, strict.** Anchor: RFC 3279 (section not located), RFC 5480, X.690 §8.3 and §10.1
    (read 2026-12-04, see "DER audit"). Tests: `ec_ecdsa::der_round_trip_and_verify_der`, `malleable_der_is_refused`, `audit_der::*`.
    Depends on 13.
15. **ECDSA sign with caller nonce.** Anchor: FIPS 186-5 §6.4.1. Tests: `ec_ecdsa::rfc6979_signatures_with_given_nonce_and_verify`,
    `sign_with_nonce_rejects_bad_nonces`. Depends on 6, 7.
16. **ECDSA RFC 6979 deterministic signing.** Anchor: RFC 6979 §2.3, §3.2, §A.2.5, §A.2.6. Test:
    `ec_ecdsa::rfc6979_deterministic_signing` (P-256 and P-384, SHA-256 and SHA-384, "sample" and "test"). SHA-512 and
    SHA-224 vectors not exercised. Depends on 15 and a caller-supplied HMAC.
17. **Digest truncation and extension (bits2int).** Anchor: RFC 6979 §2.3.2; FIPS 186-5 §6.4.1 step 2. Test:
    `ec_ecdsa::rfc6979_signatures_with_given_nonce_and_verify` (P-256 with SHA-384 digest) and
    `library_signatures_verify_under_the_slow_reference` (20-, 32- and 64-octet digests). Depends on 15.

## DER audit (branch `der-verify`, 2026-12-04)

Sources read. The `itu` tools were not used (index schema mismatch); the PDFs under `D:\reference\itu\corpus\` were
converted with `pdftotext -layout` (output outside the repository) and read:

| Source | Clauses (PDF page) | Used for |
|---|---|---|
| `X.690-2021-02.pdf` (Rec. ITU-T X.690 (02/2021)) | 8.1.2.4, 8.1.2.5 (13); 8.1.3.2 to 8.1.3.6, 8.1.5 (13-14); 8.3.1 to 8.3.3 (15); 8.9.1, 8.9.2 (18); 9.1, 10.1 (27); 11 (28) | definite length forms, indefinite form, INTEGER minimal two's complement, SEQUENCE constructed, DER fewest length octets |
| `X.680-2021-02.pdf` | Table 1 (26): UNIVERSAL 2 INTEGER, UNIVERSAL 16 SEQUENCE | tags `02`, `30` |
| RFC 3279 (PROPOSED STANDARD, current) | §2.2.2¶15-16 (line 381) | "they MUST be ASN.1 encoded", `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`. The section is 2.2.2, not 2.2.3 |
| RFC 5480 (current) | Appendix A¶75 (line 996) | `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` |
| RFC 9846 (current) | §4.3.3¶7 (line 1891) | "The signature is represented as a DER-encoded [X690] ECDSA-Sig-Value structure as defined in [RFC4492]" (RFC 4492 is itself obsolete); §4.3.3¶10: TLS 1.2 peers may use any advertised curve |

`rfc_cite(style="short")` returned only the ref string for these paragraphs, so the cite lines are the refs above.

Findings:

* 8.3.2: for more than one content octet, the first octet plus bit 8 of the second are neither all ones nor all zero.
  Implemented as: pad `00` only when the next high bit is set; every high bit set without pad is refused as negative
  (8.3.3). This is stricter than DER only in that a genuine negative INTEGER such as `ff 80` is also refused, which is
  correct because r and s are positive.
* 10.1 plus 8.1.3.5 Note 2: DER uses the definite form in the fewest octets, so `81 xx` for xx below 128, `80`
  (indefinite) and `ff` are refused. The parser's `& 0x80` test refuses all long forms; the longest valid body is 102
  octets (P-384), so no long form can ever be minimal.
* 8.9.1/8.9.2: SEQUENCE tag `30` (constructed), exactly two INTEGERs in order. A primitive `10` tag, SET `31`, a
  constructed INTEGER `22` and wrong component types are refused.
* Trailing octets after the SEQUENCE are not an X.690 clause (clause 11 has no INTEGER or SEQUENCE rule; 9.1 and 10.1
  concern lengths). They are refused as a framing rule: the signature opaque is exactly one encoding.
* Defect search: `parse_der`, `take_integer` and `encode_der` match the clauses line by line; no defect found, no
  `src` change. INTEGER 0 (`02 01 00`) parses (valid DER); `verify` refuses it by the 1..n-1 range check.

Policy on non-DER peers: RFC 9846 §4.3.3¶7 says the signature is DER-encoded and the section read has no text allowing
BER. tlskit therefore verifies strictly and does not repair BER or non-minimal integers (a lenient parser makes the
signature malleable, and a lenient verifier is a decision the caller can make by re-encoding). Whether deployed peers
ever send non-DER signatures was not established from any source read here: that is unverified, and a field issue to
revisit if it appears.

Mutation record (`tests/audit_der.rs`, each applied to `src/ecdsa.rs` once and reverted): trailing octets after the
SEQUENCE, trailing element inside, SEQUENCE tag, INTEGER tag, empty INTEGER, negative INTEGER, non-minimal `00`
padding, over-wide INTEGER, `encode_der` pad omitted, `encode_der` leading zeros kept, truncated SEQUENCE check: each made
at least one `audit_der` test fail. Two mutants survive: removing the `& 0x80` long-form refusal on the SEQUENCE length
or on the INTEGER length. They are equivalent mutants: the long-form first octet read as a short length (`0x81` = 129
and above) never equals the real body length (at most 102) so the length comparison still refuses. The explicit
refusal is a second guard, kept because it names the rule.
## Speed work (`pk-speed`)

Std-only micro benchmark kept outside the repository (release build, best of six 0.4 s batches, one machine, noisy;
`P-256 public_key` is `d*G`). Before is `main` at 6c5e5c5.

| Operation | before ops/s | after ops/s |
|---|---|---|
| X25519 DH | 19 000 | 21 000 |
| P-256 ECDH | 7 100 | 11 250 |
| P-256 `d*G` | 7 200 | 11 200 |
| P-256 ECDSA sign (given nonce) | 6 700 | 10 600 |
| P-256 ECDSA verify | 3 600 | 9 300 |
| P-384 ECDH | 2 100 | 3 400 |

Debug-build test time (`cargo test --test ...`): `ec_nist` 7.2 s and `ec_ecdsa` 13 s, unchanged; `rsa` 4.7 s to 2.7 s; `pk_speed` (new) 34 s, mostly the slow reference.

What was tried and did not pay: a dedicated Montgomery squaring over the fixed-size `[u64; N]` field (off-diagonal
products doubled, separate reduction) was written and measured about 20 to 25 percent slower than `mul(a, a)` on
x86-64 at four limbs, and was removed. The same idea over the 32-limb RSA modulus does win and is kept
(`bignum.rs`). Remaining cost is the complete addition and doubling formulas (about 12 and 8 field multiplications
plus many additions); mixed addition with an affine table, signed windows and a precomputed comb for `G` are not done.
Differential tests: `tests/pk_speed.rs` (curves against the slow affine reference, including all-zero windows,
`d = 1`, `d = n - 1`, `e = 0`, `Q = +-G`); the `r + n` branch of the verify check is driven by a unit test in
`src/ecdsa.rs` because a real signature reaches it with probability about 2^-128.

Mutation checks (each applied once, `tests/pk_speed.rs` plus the unit tests run, then reverted): `select_entry` off by
one; the verify chain using the `Q` table for `G`'s scalar slot; the verify chain dropping digit 1; the `r + n` branch
removed (unit test); `ct_select` missing entry 15; Montgomery squaring without its final subtraction, and without
carry propagation in its reduction; `R^2` exponent short by one step; `R mod n` one doubling short; public window digit
bit order reversed; secret window count one short; `Field::pow` digit masked to three bits. All twelve fail; the
first and the last of the integer mutations that break Montgomery arithmetic itself are caught by the test crate
hanging (the test-key prime search never terminates), not by an assertion.
