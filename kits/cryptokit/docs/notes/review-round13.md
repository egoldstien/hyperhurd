# Round 13 second-reader review (round 12 and related modules)

Reviewer: a second reader who did not write the code. Worktree at main 06e4300, nothing committed. Specification text was
read through the primarysource tools (`rfc_*`, `openspecs_*`); "read" below means compared line by line, "recomputed" means
an independent Python (`hashlib`) program written by the reviewer from the specification text, not from the Rust code.

## Defects fixed (failing test first)

1. **`x963kdf::ecc_cms_shared_info` panicked on a hostile `key_info` (src/x963kdf.rs `check_sequence`).** `der.len() == header
   + len` added a length read from the input (up to `usize::MAX`) to the header size: `attempt to add with overflow` in a
   build with overflow checks. In a release build the sum wraps and cannot equal `der.len()` (it would need `len < 0`), so the
   effect is a panic reachable from public input in debug and test builds only. Low. Test:
   `tests/x9kdf.rs::ecc_cms_shared_info_refuses_a_length_that_overflows_the_header_sum` (failed with the overflow panic
   before the fix, for 1 to `size_of::<usize>()` length octets). Fix: `header.checked_add(len) == Some(der.len())`.
2. **`x942kdf::OtherInfo::der` left a copy of `suppPrivInfo` unwiped (src/x942kdf.rs).** The module says `suppPrivInfo`
   "may be private" and wraps the returned encoding in a `Secret` in `derive_asn1_unchecked`, but `der()` built the
   `SEQUENCE` body (which holds `suppPrivInfo`) in a plain growing `Vec`, dropped unwiped. Low (an X9.42 field that
   RFC 2631 does not use). Test: `x942kdf::tests::the_der_body_that_holds_supp_priv_info_is_wiped` (a non-zero guard drop
   was 0 before, 1 after). Fix: the body is a `ct::Secret` allocated at its exact final size (a `debug_assert_eq!` checks
   the size arithmetic; `tests/x9kdf.rs` still matches OpenSSL on 262 rows).

## Unsure or left as is (severity, how to confirm)

* **`check_sequence` accepts non-minimal long-form lengths** (`30 81 05 ...`; the existing test asserts `30 81 01 05` is
  accepted) although its documentation says "DER". Low. The result is copied into `ECC-CMS-SharedInfo` as given, so a
  non-DER `keyInfo` makes a non-DER `SharedInfo`; both sides of a real exchange hash what they were given, so it
  interoperates. Confirm: decide whether `keyInfo` must be strictly DER; if so reject `0x81 n` with `n < 0x80` and a leading
  zero length octet.
* **`hkdf::extract_under_policy` can panic in the FIPS mode.** `Policy::FIPS` does not mirror the mode's 112-bit floor
  on `ikm`, so `extract_under_policy::<Sha256>(salt, &[0; 5], &Policy::FIPS)` passes the policy and then `extract`
  panics (`forbid_unless`) once `fips::enable()` was called. Documented behaviour of a function that cannot fail, but its
  `_under_policy` form returns a `Result`. Low. Confirm: `fips::enable(); extract_under_policy(b"", &[0; 5], &Policy::FIPS)`.
* **`kerberos::octetstring2key` and `pkinit_dh_reply_key` have no `_under_policy` form**; `Policy::FIPS` removes
  `Alg::Kerberos`, but only the mode (which refuses them) enforces it, a caller using policies alone cannot ask. Low.
  RFC 4556 is updated by RFC 8636 (PKINIT algorithm agility, a different KDF when the KDC names one); the module implements
  `octetstring2key` only, which is what its documentation says. Not checked: RFC 8636.
* **`rdplic::apply_rc4` takes `Fn(&[u8]) -> C` with `C: StreamCipher`, and `rc4::Rc4::new` returns `Result`**, so the crate's
  own RC4 needs a closure that unwraps. Ergonomics only; the key length is checked to be 16 first.
* **`x963kdf`/`x942kdf::*_under_policy` pass `kdf_min_iterations` as the iteration count to `check_kdf`**, which also tests it
  against `kdf_max_iterations`: a custom policy with min above max refuses every call. Policy nonsense, not reachable from the
  profiles.
* `rdplic::mac` and `verify_mac` panic for data of 4 GiB or more (documented; same as `rdpsec::mac_signature`).

## Claims verified

* **The two equivalent survivors of `docs/notes/round12-kdf-rc4.md`** (`x963.policy_alg_missing`, `x942.policy_alg_missing`)
  are equivalent: `Policy::check_kdf` begins with `if !self.algs.contains(alg)` and both `*_under_policy` functions call it with
  the same `Alg`, and the redundant `check_alg` lines are gone from the current source. The 41 killed rows were not re-run;
  the checked-sum fix above is a mutant they did not have (the sequence-length row `cms.seq_len_le` tests `==` against `<=`,
  not overflow).
* **Three oracle-sourced vectors, recomputed independently:** (a) `tests/rdplic.rs` `MAC_SALT_KEY`, `ENCRYPTION_KEY`, the two
  MACs and the RC4 of the platform challenge, from MS-RDPELE 5.1.2 and 5.1.5 (read) with the printed randoms and premaster
  secret: all five agree; (b) `tests/credssp.rs` both binding hashes over the 270-octet key and nonce `00..1f`, SHA-256 of
  magic (with the NUL), nonce, key (MS-CSSP 3.1.5, read): both agree; (c) the X9.63 and X9.42 CAST vectors in
  `src/selftest/vectors.rs`, with the DER of `OtherInfo` written from RFC 2631 2.1.2 (read: explicit tags, `[0]` partyAInfo,
  `[2]` suppPubInfo, counter `OCTET STRING SIZE (4..4)`): both agree. The RFC 4556 Appendix B octetstring2key vectors in
  `tests/pkinit.rs` were compared with the RFC text (all four sets).
* RFC 4345 section 4 (1536 octets discarded), RFC 4253 section 7.2 (SSH KDF, the running hasher is `K || H || K1 || ...`),
  MS-RDPBCGR 5.3.3.1.2 (63-octet block: hash, `00`, forty-five `FF`, `01`) and 5.3.4.1 (`bitlen / 8 + 8` buffer, little-endian
  integers), RFC 4556 3.2.3.1 (padding of `ZZ`, `octetstring2key`, `K-truncate`) read and agree with the code.
* `Alg` has 73 variants, `HashId` 27, `Curve` 27: no `u128` overflow. `Policy::FIPS` removes RC4, RDP standard security, RDP
  licensing, Kerberos, NTLM and the other legacy members; keeps X9.63 and X9.42 (approved in SP 800-135 context, gated in the
  mode by hash CAST, 112-bit input and their own CAST).
* DSA: every signing entry (`sign_with_nonce`, `sign_integer_with_nonce`, `sign_deterministic`) and `SecretKey::from_random_octets`
  refuses in the mode; `verify`, `verify_integer`, `verify_der` gate on the (L, N) pairs and the DSA verify CAST. The fixed-width
  reduction (`Mont::reduce_wide` Horner pass, `rem_fixed`) is correct by the Montgomery bounds (chunk below `R`, `rr` below `n`);
  `Parameters::new` guarantees odd `p` and `q`, so `Mont::new(q)` cannot fail where the old `rem` succeeded.
* RSA factor recovery early exit (`with_factors_recovered`): for a key with `d e = 1` modulo `lambda(n)`, every unit `g` has
  `g^m = 1`, so the squaring chain ends at 1 or -1 and the exit (`!found && !root_of_minus_one && gcd(g, n) = 1`) is never
  taken; it is taken only when `g^m` is not 1, which no valid key has. Sound.
* `sshkdf` running hasher, `keygen::rem_be` (same value as the octet loop, `r < sp < 2^32` so `(r << 32) | word` fits `u64`),
  `selftest::ErrorState::run` drop guard (latches on unwind; `finished` set only after `passes()` returns; a test not in `TESTS`
  cannot latch, none such exists).
* Gates: every public function of `pbkdf2`, `kbkdf`, `tlsprf`, `ikeprf`, `sp80056c`, `sshkdf`, `hkdf`, `x963kdf`, `x942kdf`,
  `rc4`, `rdplic`, the RSA helpers of `rdpsec` and `octetstring2key` refuses or self-tests first in the mode.

## Not verified

* The 41 killed mutants of round 12 were not re-run. No `cargo mutants` run on this worktree.
* The RFC 6229 vectors were not recomputed; the RC4 algorithm itself has no served source (as the module says).
* 32-bit targets were reasoned about (every cast in the new code is `try_from`, `u64::from` or a widening), not built.
* `cargo miri`, the timing harness and `tests/secret_flow.rs` timing rows were not run beyond what `cargo test --all-features` runs.
