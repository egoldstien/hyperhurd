# Groups: secp521r1 and the RFC 7919 finite-field groups

Reading record for `p521`, `ecdsa::p521` and `ffdhe` (owner goal 2026-12-05, full standards compliance, first-party;
`ROADMAP.md` backlog row B7, M12). What was read, through which tool, and what was not.

## Sources read

| Source | How | Used for |
|---|---|---|
| NIST SP 800-186 section 3.2.1.5 (February 2023) | `nist_search` found only an appendix hit, so the section was read from the pinned text of the same corpus, `D:\reference\nist\corpus\sp800-186.txt` lines 879-955 (the file the `nist_*` tools index) | `p = 2^521 - 1`, `n`, `b`, `Gx`, `Gy`, `a = -3`, `h = 1` for `p521::CURVE` |
| RFC 6979 A.2.7 | `rfc_read RFC6979§A.2.7` | the P-521 key pair and the signatures with SHA-256, SHA-384 and SHA-512 (`tests/ec_p521.rs`) |
| RFC 9846 4.3.8.1, 4.3.8.2, 7.4.1 | `rfc_read` (status PROPOSED STANDARD, current, `rfc_info`) | FFDHE `key_exchange` encoding and the `1 < Y < p - 1` rule; P-521 uncompressed point with 66-octet coordinates and the three validation steps; `Z` left-padded to the size of the prime |
| RFC 7919 sections 2 and 5.2, Appendix A | `rfc_read` (status PROPOSED STANDARD, current); the primes of A.1 to A.5 were **extracted by a script** from the text of the same RFC in the primarysource mirror (`D:\reference\rfc\mirror\rfc\rfc7919.txt`), never typed | code points 256 to 260, the five safe primes, the short-exponent minima 225, 275, 325, 375 and 400 bits |
| RFC 7919 errata | `rfc_errata ref=RFC7919 status=all`: 4908 (held, about the alert in section 4, a server rule, not used here) and 7579 (verified, a missing `*` in the introduction to Appendix A, no effect on a constant) | checked before use |

Not read: RFC 7919 sections 3, 4, 5.1, 5.3 and 8 (client and server rules for TLS 1.2, which this crate never negotiates:
RFC 10015 forbids finite-field DH in (D)TLS 1.2 and decision D9 keeps it off), SEC 1 point-compression text (compressed
points are refused), FIPS 186-5 6.4 beyond what `ecdsa` already cites.

## secp521r1

* `p521.rs` is the macro `nist_curve_api!` (`weier.rs`) over `Field<9>`: nine limbs, `R = 2^576`. The constants are written
  as 144 hex digits (left zero padded) as `Curve::new` requires.
* **Octet width versus bit width.** A scalar and a coordinate are 66 octets (528 bits) but `n < 2^521`. Three places care:
  1. `SecretKey::from_random_octets` clears the seven high bits of the first octet (`$top_mask`, 0x01 for P-521, 0xff for the
     other curves) before the range check. Without it 99 draws in 100 would be refused. `from_bytes` does not mask: a
     caller who supplies a key supplies the value.
  2. `limbs_to_be` (`mont.rs`) now writes the low `out.len()` octets, so a 521-bit value fits 66 octets.
  3. ECDSA `bits2int` (RFC 6979 2.3.2) keeps the leftmost `qlen` bits: for an input of at least 66 octets the first 66 octets
     are shifted right by 7 (`EXCESS_BITS`), both for the digest and for the candidate nonce `T`. SHA-512 digests are 64
     octets and are not shifted; `tests/ec_p521.rs::digests_longer_than_the_order_keep_the_leftmost_521_bits` covers the
     66-octet case, which no hash in this crate produces.
* **DER.** A P-521 `ECDSA-Sig-Value` body reaches 138 octets, so the SEQUENCE length needs the one-octet long form
  (`30 81 LL`, `LL >= 128`). `parse_der` accepts exactly that form (and still refuses every non-minimal length);
  `encode_der` emits it; `MAX_DER_LEN` is 141 for P-521.
* Public-key validation is the macro's: length, form octet 4 (compressed, hybrid and identity encodings are refused),
  both coordinates below `p`, the curve equation. The cofactor is 1, so no subgroup check (RFC 9846 4.3.8.2).
* `sigverify` recognises 0x0603 with SHA-512 and a 133-octet key; `signer::EcdsaSigner::p521` signs with RFC 6979 over
  HMAC-SHA-512.
* TLS 1.3 (`tls13`, `tls13_server`) and TLS 1.2 (`tls12`, `tls12_server`) negotiate group 0x0019. Not a default of any
  configuration: a caller lists it (the defaults keep their wire bytes, which the RFC 8448 traces and the test vectors
  pin).

## FFDHE

* `ffdhe.rs`: `Group`, `SecretKey`, `PublicKey`, `SharedSecret`, `agree`. TLS 1.3 only. **Not a default** (D9): no
  ClientHello lists a finite-field group unless the caller puts it in `supported_groups`; the facade removes them from every
  TLS 1.2 list (RFC 10015) and refuses a TLS 1.2-ceiling configuration that has nothing else. The cost reason: one
  exponentiation modulo 2048 to 8192 bits per side, against a few hundred microseconds for X25519.
* Exponent: RFC 7919 5.2 allows a short exponent of the sizes in Appendix A. `Group::exponent_len` is that minimum in whole
  octets (29, 35, 41, 47, 50), the top bit is forced (so the exponent has exactly `8 * len` bits, at least the minimum, and
  lies in `[2, p - 2]` with no rejection step). The ladder is `Uint::mod_exp_secret_bits` /
  `mod_exp_secret_block` (`bignum.rs`): the fixed-window ladder of `secret_pow`, now with the number of exponent bits a
  public parameter, so a 232-bit exponent costs about 58 windows and not 512. The shared secret never becomes a trimmed
  `Uint` (`mod_exp_secret_block` returns fixed-width octets in a wiping guard), so nothing branches on the number of
  leading zero limbs of `Z`.
* Validation (RFC 9846 4.3.8.1): the value is exactly `prime_len` octets (padded) and `1 < Y < p - 1`. The subgroup check
  of RFC 7919 5.1 (`Y^q = 1`) is not done: RFC 9846 does not ask for it and it doubles the cost; documented in the module.
* Constants: structure test (high and low 64 bits set, the common `ADF85458A2BB4A9A` second word), `q = (p - 1) / 2` equal to
  the RFC's own `q` (kept as test data, `tests/data/rfc7919_q.txt`, extracted by the same script), and Fermat tests to
  bases 2 and 3 on `p` and `q` (all five groups; 6144 and 8192 in an `#[ignore]`d release test), with a corrupted-digit
  control that must fail.

## Not verified / limits

* No third-party peer exists in the dev set (AGENTS.md invariant 10): FFDHE and P-521 key exchange are checked against the
  crate's own client and server, the RFC 6979 vectors, Wycheproof (`tests/wycheproof_extra.rs`) and, for the arithmetic,
  the variable-time `Uint::mod_exp` as an independent path. No RFC 7919 test vector exists for a full exchange.
* Timing: `tests/constant_time.rs::measure_p521_and_ecdsa_nonce_inversion_classes` is added; the operation-trace tests are
  the evidence that runs on every `cargo test` (`ecdsa::p521::tests::secret_scalar_operations_...`,
  `ffdhe::tests::secret_exponentiation_...`).
