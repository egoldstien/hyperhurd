# Where a secret reaches a branch, an index or a variable-time operation

> Carried from `tlskit` `3e0632a` `docs/notes/secret-flow.md`. The rows and sections about the engines, the record layers, `prf`, the HKDF labels and the CBC padding stayed there. The review is of the `tlskit` sources; the moved files are byte for byte the same except as "What changed in the move" says. The fingerprint test is `tests/secret_flow.rs`. Branch names, commit ids, dates and file names are the original's and name `tlskit` history. A test named here runs in this crate only when a file under `tests/` or `src/` holds it.

## What changed in the move

`src/` compared with `tlskit` `3e0632a` on 2026-12-12. Identical: `aead`, `aes`, `bignum`, `chacha`, `ct`, `ecdsa`,
`ffdhe`, `gcm`, `hash`, `hmac`, `md5`, `mont`, `p256`, `p384`, `p521`, `rsa`, `sha1`, `sha2`, `sha3`, `weier`, `x25519`,
`xmss`. `lms`, `mldsa` and `mlkem` differ only in the path of the `Random` trait and in doc comments. Changed, and re-read
against the questions below:

* `cbc.rs`: the padding functions, the padding scan, its probe and its tests are gone; `encrypt_in_place` and
  `decrypt_in_place` are unchanged (branches on the length and on the batch count only). Branch sites 16 to 5. The module
  documentation still describes the padding helpers and `Lucky13` and links to `check_tls12_padding`, which is not here.
* `hkdf.rs`: only `extract` and `expand` are left, unchanged. Branch sites 8 to 5.
* `error.rs`: the `Alert` variant is gone; payloads are `&'static str`. Public values only.
* `random.rs` (new): the `Random` trait and `RandomError`, a unit struct. No secret is read.
* `lib.rs`: module declarations only.

Original method. Read in full, line by line: `ct`, `aes`, `gcm`, `chacha`, `cbc`, `hash`, `hmac`, `hkdf`, `prf`, `sha1`,
`sha2` (both compress functions), `mont`, `weier` (the multiplier, the window table, the key and ECDH API), `x25519`,
`ecdsa`, `rsa` (private paths, decrypt, verify entry points), `bignum` (`secret_pow`, `rsa_private_block`, `ct_select`,
`Mont`), `record_tls12` (the CBC `open_cbc`, `seal_inner`, the padding scan), `tls12_cbc`, `dtls_cookie` (the MAC and
`verify`), `sigverify`'s entry points, `resume` (binder, `Secret`, ticket types and the session store). Read at the
sites where a secret is compared, derived, wiped or branched on, found by searching `src/` for `ct::eq`, `==`/`!=` on
named secrets, `position`, `any`, `all`, `contains`, `zeroize` and `Secret`, and then reading the surrounding code: the
Finished checks of `tls12`, `tls12_server`, `tls13`, `tls13_server` (and so of `dtls`, which drives the `tls12`
engine), the premaster handling of `tls12_server` (RSA key transport), `tls12_resume`, `tls13_resume`,
`record_tls13` (the inner-plaintext scan), `exporter`. Not read line by line: message codecs (`tls12_msg`,
`tls13_msg`, `wire`, `error`, `auth`, `dtls_frag`, `dtls_timer`, `record_dtls`, `tls`), which see public data, and the
bodies of the engines outside the sites above. There was no disassembly and no `cargo asm`. A "no" in a table means
"no such construct in the source"; it does not mean "the compiler emitted none". The only evidence about compiled
code is the timing measurement of `docs/notes/constant-time.md`, which is one machine, one compiler, a few input
classes, and cannot see cache-line effects of a table that fits in L1 (the harness was shown not to see one).

## Round 10: branch sites added by the fuzz findings

Read against the questions below (2026-12-19). Every new branch is on a public value, none on a key, a tag or a plaintext:
`gostsym.rs` (+2) the ICV length of `KtreeSa::open` against `KtreeCipher::icv_len` (a length on the wire; the failure is the
same error as a wrong ICV); `pbes.rs` (+2) the PBMAC1 `keyLength` against `MAX_MAC_KEY_LEN` (a field of the file);
`kerberos.rs` (+2) and `kerberos_camellia.rs` (+3) the string-to-key iteration parameter (four public octets of the KDC's
reply) read for the policy check and, in the camellia copy, the `00 00 00 00` case.

## Round 8: the modes and AEADs added after the move (`ecb`, `cfb`, `ofb`, `xcbc`, `ocb`, `siv`, `gcmsiv`, `Gmac` in `gcm`)

Read in full against the questions below (2026-12-19). What each branch site is:

* `ecb`, `ofb`: loops and `?` over public lengths; no data-dependent test.
* `cfb`: the segment `match` (public), the `decrypt` flag (public) and loops over the public bit count; the data bit is
  shifted and exclusive-ored (`result << shift`), never tested.
* `xcbc`: the whole-or-partial last block (a length), `Ordering` of the key length in `prf128` (a length); the masks
  `K2`/`K3` are selected by that public length. `ct::eq` on the tag.
* `ocb`: nonce length (public), `ntz(i)` of the public block counter, whole or partial last block (lengths), tag
  length. Offsets, checksum, pad and hash sum are exclusive-or and AES only. `ct::eq` on the tag; on a mismatch the
  buffer is re-encrypted (a branch on the verdict, which the caller learns anyway).
* `siv`: `len(Sn) >= 128` selects the S2V ending (a length), string counts. `ct::eq` on `V`; on a mismatch CTR is
  applied again.
* `gcmsiv`: lengths and the batch count only; POLYVAL is the constant-time GHASH multiplier with a doubling that uses a
  masked reduction (`0x87 & 0u128.wrapping_sub(msb)`). `ct::eq` on the tag; on a mismatch the keystream is applied again.
* `gcm` `Gmac`: the FIPS-mode `restrict` calls and the policy checks.

The new secret-holding types are in `tests/noleak.rs` (Debug and error cases, wipe verdicts) and each guard-count wipe is
asserted in the unit tests of `src/xcbc.rs`. Not checked: the compiled code (no disassembly), and the timing of any of the
new modes (they are not in `tests/timing.rs`).

## Round 10: `umac`, `ascon`, `blake3`, `xaes` (2026-12-19)

Read in full against the questions below. What each branch site is:

* `umac`: key and tag-length checks, the nonce length (1 to 16, public), the message length (the chunk count, whether the
  message is at most 1024 octets so that L2-HASH is skipped, whether L2-HASH switches to the 128-bit prime at `2^17`
  octets, the padding of the last chunk), loops over those lengths, and `?`. The POLY range test of RFC 4418 section 6.6
  (`m >= maxwordrange`) is not a branch: all three updates of the polynomial are computed and a mask built from the
  borrow of `m - maxwordrange` picks one. The reductions modulo `2^64 - 59`, `2^128 - 159` and `2^36 - 5` are folds of
  the high part into the low part and one subtraction chosen by a mask from the borrow (`ct::select_u64`, a masked
  `u128`). The NH products are `u64` multiplications of key words with message words (`wrapping_mul` of two values below
  `2^32`); their constant time is the multiplier's, as for GHASH, and the limit is not tested. The pad index of a 4- or
  8-octet tag comes from the last octet of the nonce, which is public. The one `ct::eq` is the tag. The derived keys and
  the intermediates (the L1 output, the L2 output, the pad, the padded last chunk) are in guards; a guard-count test
  in `src/umac.rs` asserts them.
* `ascon`: the `decrypt` flag (public), the lengths and the block counts, `?`. The permutation is XOR, AND, NOT and
  rotation on the five words, with the S-box as the formula of SP 800-232 equation 7 (no table); the padding bit is
  placed by a byte index that is the length of the last block (public). The one `ct::eq` is the tag. The failed-open
  path re-encrypts the buffer (a branch on the verdict, which the caller learns anyway). The state, the key words, the
  masked nonce, the rate bytes and the tag are in guards; the buffered input of a sponge is too.
* `blake3`: lengths and block and chunk counters (public), the tree shape (a function of the length), `?`. The compression
  function is add, rotate and XOR. The key, chaining values, the pending block, the stack and the root output are in
  guards. No `ct::eq`: the module computes a hash or a keyed hash, and a keyed hash is compared by the caller with
  `ct::eq`.
* `xaes`: the nonce length, the FIPS gate, and the doubling of `L` which is a shift with a masked XOR of `0x87`. The
  derived AES-256-GCM key is built, used and wiped inside each call.

Not checked: the compiled code, and the timing of any of them (not in `tests/timing.rs`).

## Findings

R1 (the TLS 1.3 receiver) and R4 (engine residue) are about code that did not move.

* **R2. `Uint::mod_exp_secret` is `pub` and returns a trimmed `Uint`** (`Self::from_limbs(limbs.to_vec())`), so its
  result leaks the number of leading zero limbs of a secret result in time. Nothing in `src/` calls it on a secret
  (the RSA path uses `rsa_private_block`, which keeps fixed width), but its documentation does not say that the
  result is variable-time. A doc sentence or `pub(crate)` closes it.
* **R3. `RsaPrivateKey::decrypt_pkcs1_v15` is still `pub`** (the old D5): a variable-time padding parse
  (`position`, early `return`), documented as oracle-shaped. `src/` does not call it (the TLS 1.2 server calls
  `decrypt_pkcs1_v15_fixed`); `tests/audit_rsa.rs`, `tests/rsa.rs`, `tests/wipe.rs`, `tlskit`'s `tests/wycheproof.rs` and `tests/robustness.rs` do. Still an owner decision.
* **R5. The old note was stale in four places**, now corrected: the EC multiplier is a 4-bit window with a masked scan of
  all 16 entries (`weier::Curve::mul`, `select_entry`), not double-and-add-always; verification uses the new variable-time
  `Curve::mul_add_vartime` on public values only (it skips zero windows and indexes its table by the digit, by
  design); AES is bitsliced, with no S-box computation per byte and no mask; GHASH is a carry-less product by integer
  multiplication, with no per-bit mask.

### Resolution of R2 and R3

* **R2, limit written down, not changed.** `Uint::mod_exp_secret` keeps its `Uint` result, and the result is trimmed
  by construction (`Uint` is a trimmed limb vector; its length is part of its value). The documentation of the function
  and of the module now say that the *exponent* may be secret and the *result must not be*, and name the fixed-width
  path (`rsa_private_block`, crate-private, never builds a `Uint`) that every secret result in `src/` goes through. No
  call in `src/` uses `mod_exp_secret` at all (tests and benchmarks do). A public fixed-width variant would have to
  return `ct::Secret`, which is `pub(crate)`, or an unwiped `Vec`; neither was judged better than the documented limit.
* **R3, parse fixed, interface unchanged.** `RsaPrivateKey::decrypt_pkcs1_v15` now scans the whole decrypted block with
  masks (first zero octet after the two header octets, `sep >= 10`, header octets) and has one exit on the combined verdict.
  There is no `position`, no early return and no check that short-circuits, so the time of the parse no longer
  depends on the separator position or on which check failed. What remains is the interface: a single success or failure
  bit and a message whose length is the length of the returned vector; both are the API, so the doc comment keeps the
  warning and points the TLS server at `decrypt_pkcs1_v15_fixed` (which `src/` already uses). It stays `pub` because
  `tests/` and the test server use it. Tests: `bignum::secret_operations_are_constant_time` compares the masked parse
  with a `position`-based reference over every separator position 2 to 127 and four header defects (separator at
  9 accepted: fails; "last zero instead of first": fails), `tests/rsa.rs` and `tests/audit_rsa.rs` (unchanged, still
  pass) and the timing run `measure_rsa_sign_and_generic_decrypt_classes`, which cannot resolve the parse itself (about
  100 ns against a resolution of 0.9 microsecond) and says so; the structural argument above is what carries it.
## Status after the `wipe` branch (read against `main` at `f42ce7d`, after aes-speed and pk-speed)

The defect list below is the original review. This section records what changed and what did not, re-verified at
`c6091dd`. The merged `aes`, `gcm`, `bignum`, `mont` and `weier` were re-read first: AES is bitsliced (no S-box table, no
run-time mask: `xtime`/`gmul` are `const fn`s for constants and the round constant), GHASH is a masked-operand
integer-multiply carry-less product (no per-bit mask at all), and `bignum` has no `ct_swap` any more (a
4-bit window with `ct_select`, whose mask is behind `black_box`). The `Curve::mul` window table is read
through a masked scan of all 16 entries, as question 1 at the end requires.

| Item | Status | What was done |
|---|---|---|
| D1 nonce, key copy, `Proj` | fixed, best effort | `ct::Secret<T>` (a `Deref` guard that `fill(0)`s and `black_box`es on drop, on every exit including `?`), `mont::SecretLimbs<N>` for limbs. `SecretKey::limbs()` returns a guard; `sign_scalar` guards `kl`/`k`, `km`, `kinv`, `dm`, `sm`, the point `k*G` and its y; `sign_deterministic` guards the `expose_bytes` copy and the nonce; `ecdh` guards the scalar limbs, the shared point, its affine x and y and the plain x, and clears its local `out` after copying it into the `SharedSecret` (`[u8; N]` is `Copy`). X25519 wipes ladder state and the unreduced result. The `Hmac` trait docs say the caller's MAC keeps what it keeps. |
| D2 `mod_exp_secret` | fixed | the exponent copy is allocated at width `k` (no freed shorter copy); `e`, table, base, `sel`, `acc`, `tmp`, `scratch` and the result are all guards, so the `r0`/`tmp` residue is covered on every path. |
| D3 masks behind `black_box` | done where a mask still existed | `cbc::lt_mask` (now not `const`), Poly1305 `keep_g`, the `rsa` fixed-decrypt mask. `ct_swap` and `Mont::mul` already were (pk-speed). `aes` and `gcm::gf_mul` have no run-time mask any more. Cost measured below. Generated code was still not inspected. |
| D4 `private_op` | restructured | `Uint::rsa_private_block`: the ladder, the public-exponent re-check (square-and-multiply over the public bits of `e`, on the limbs) and the encoding all stay fixed-width; the re-check compares two fixed-width encodings with `ct::eq`; no `>= n`, `rem`, `trim` or `bits()` touches the plaintext. The decrypted block is a guard. The one secret-dependent branch left is the re-check outcome (a fault). |
| D5 `decrypt_pkcs1_v15` | not removed (owner) | documented as oracle-shaped and local-use only; `decrypt_pkcs1_v15_fixed` is the documented safe form. `tlskit`'s `tests/tls12_support/mod.rs` (a test server) and `tests/rsa.rs` call the generic one, so making it `pub(crate)` would first need the test server moved to the fixed form. |
| D6 `expected` tags | fixed | GCM and ChaCha20-Poly1305 `open` hold the recomputed tag in a guard. `lt_vartime` is renamed `lt` with an honest doc. Hash working variables and CBC temporaries are untouched. |

**What wiping means here.** `unsafe` is forbidden, so there is no volatile store: a wipe is `fill(0)`, then
`black_box`, then a compiler fence, the same as `ct::zeroize`. It reaches the guarded value and nothing else:
not a register or stack slot the compiler copied it to, not the products inside `Field::mul`, not a `Vec`'s
earlier allocation after growth, not what a caller's `Hmac` keeps. A compiler that can prove the buffer dead
may still elide it; nothing here proves otherwise.

**Observability.** (The counts below are those of the `wipe` branch; the tests hold the current ones.) Wiping cannot be read back from safe Rust. Under `cfg(test)` every guard that drops records
whether it held a non-zero value and asserts that it is all zero after the wipe (`ct::observe`). Unit tests
assert exact counts: nine guards for `sign_deterministic`, eight for `sign_with_nonce`, five for `ecdh`, nine
for the ladder, sixteen for `rsa_private_block` plus its result block, one for the `expected` tag of each AEAD,
seventeen for a fixed RSA decrypt. Mutations done, each failing before it was reverted: the `kinv` guard removed
(8 instead of 9 in the ECDSA tests), the exponent guard `e` removed (8 instead of 9 in the ladder test), the
re-check disabled (the wrong-`e` test fails). Not mutation-checked, because nothing observes them: the
`black_box` on the masks. The post-condition assertion in `Drop` catches a wipe that does nothing.
`tests/wipe.rs` pins from outside that the fixed-width RSA path still answers correctly for blocks with leading
zero limbs and for signatures with a leading zero octet.

**Cost of the `black_box` masks** (std-only benchmark outside the repository, release, median of nine batches,
three alternating runs, baseline `main`): `cbc::check_tls12_padding` on a 512-octet record 0.110 to 0.132
microseconds (+20 percent of that helper, 22 ns, which is 0.09 percent of the 25.4 microsecond CBC decrypt of the
same record); ChaCha20-Poly1305 seal 64 B 0.238 to 0.240 and 1 KiB 1.39 to 1.39; AES-128-GCM seal 1 KiB 15.0 to
15.2 (noise); P-256 ECDH 90.5 to 87.7 and `sign_deterministic` 95.5 to 93.4 (noise, slightly faster); RSA-1128
`decrypt_pkcs1_v15_fixed` 526.8 to 523.3 (the fixed-width re-check replaces a `Uint` one and is no slower). The
one measurable slowdown is the padding helper, where `black_box` inside the 255-iteration loop stops the compiler
vectorising it.

## Wiping of temporaries (2026-12-13)

The requirement is that temporary sensitive security parameters are zeroised when no longer needed (ISO/IEC 19790
7.9.7 as quoted in FIPS 140-3 IG 9.7.B; FIPS 203 section 3.3; FIPS 204 section 3.6.3; FIPS 186-5 for the per-message
secret). This pass met it for the values the code can name; it does not meet it for copies the compiler makes.

Now wiped: the power table of `Field::pow`; the AES key schedule, which is expanded in place in a boxed array so that
moving an `Aes` moves a pointer; the ML-KEM re-encrypted ciphertext, with the polynomial operations writing into the
caller's buffers instead of returning arrays; the padded plaintext of RSA encryption and the public exponentiation's
base, accumulators, window table and scratch space; the `ChaCha20` states; `d` on import, the ECDH coordinates, and
the running point and selected entry of `Curve::mul`; the X25519 ladder temporaries, inverse and product; the GCM tag
mask, GHASH state and output; the KECCAK scratch lanes; the XMSS masked chain value; the ML-DSA formatted message,
commitment hash and challenge (`w1` was already in a wiped vector); RFC 6979 `K`, `V` and `T`. The HSS level seeds
are allocated once at their final size. Ed25519, reviewed after this pass, wipes the running point and selected entry
of its multiplier, the inverse of `Z`, the intermediates of the reduction modulo `L` and the product `k s`.

A second pass over the other public-key code (`ecdsa`, `weier`, `x25519`, `rsa`, `ffdhe`, `bignum`, `mont`, `ct`),
with the ed25519 findings as the list of things to look for, added these:

* ECDSA signing left `r d` and `e + r d` (Montgomery form) in unguarded temporaries. `r` and `e` are public, so
  either value gives the private key. Both are guards now, counted by the signing tests.
* `Field::pow` kept its running power in a plain local; its last value is the result, which in signing is the
  inverse of the nonce. It is a guard now, counted by the tests of every curve. The returned value is still a copy,
  which the callers that pass a secret hold in a guard.
* The nonce candidate is shifted in place (`drop_excess_bits`) rather than passed and returned by value; a NIST
  `SecretKey::from_bytes` copies into the key without a second array of `d`; `x25519::SecretKey::from_random_octets`
  clears its parameter. No test can see these three.

A second look at the post-quantum, hash-based and symmetric files, for the classes the Ed25519 review found, then
wiped: the buffer in which ML-KEM compresses `u` and `v` (for a rejected ciphertext it kept part of `c'`, which is
itself wiped for that reason); the buffer in which ML-DSA packs `w1` (it kept the last polynomial of `w1`, of rejected
attempts too); and Poly1305's final accumulator, its reduction and its words (with the published tag they give `s`).
Put behind a pointer, so that a move copies the pointer and not the secret: the GHASH key, the `ChaCha20Poly1305` key,
the ML-DSA seed `xi`, the LMS tree seeds, and `SK_PRF` and `S_XMSS` of XMSS. AES now transposes straight between the
block buffer and the bit planes; it used to make an unwiped copy of the planes on the way, which held the plaintext
after decryption and the keystream in counter mode. That last change has no test: safe Rust cannot see it.

Left as they are in those files:

* the working variables of SHA-1 and SHA-2, the temporaries of the AES S-box and `MixColumns`, and Poly1305's per-block
  limbs: wiping them means forcing registers to memory inside the inner loop;
* the four-octet words of the AES key expansion and the eight-octet lane of KECCAK's absorb;
* (closed 2026-12-16, see "In-place finalizers" below) a hasher or keyed `Hmac` moved into `finalize(self)`: the place it
  was moved from may keep its block buffer (in LMS and XMSS key derivation one that held a seed) or its keyed state;
* LMS and XMSS chain values and ML-KEM's and ML-DSA's guarded arrays returned by value, and a `Poly1305` moved by value.

**What safe Rust cannot guarantee**, and what therefore may remain:

* registers, and stack slots the optimiser spills them to;
* copies made by a move or a by-value return, for instance a `Secret` returned from `prf` or `hash_g`, a digest
  returned by `finalize`, or a key type moved by its owner;
* unnamed temporaries inside the arithmetic: the accumulator of `Field::mul`, the locals of `Curve::add` and `double`,
  the difference `lt` computes and drops (`k - n` for a nonce's range check), the nested calls in the X25519 ladder
  step;
* the store itself: without a volatile write, `fill(0)` followed by `black_box` and a fence can still be elided;
* what a caller's `Hmac` or buffers keep.

Guards are counted by unit tests under `cfg(test)`, which shows that a guard dropped, not that no other copy exists.
The plain `zeroize` calls (the X25519 ladder, KECCAK, GHASH) have no test. A dead-stack and freed-heap scan outside
the repository, which needs `unsafe`, found the targeted copies before the change and none after, on one x86-64
release build; it covers the values it searched for and no others.

## Findings that are real defects, ranked

The original review, kept for the history. D1, D2, D3, D4 and D6 are fixed or accepted as the status table above says; D5 is R3 above. The source references are to the code as it was at `6c5e5c5`, and several functions named below no longer exist in that form.


None of these is a demonstrated timing leak. The code as written has no secret-indexed table, no per-bit branch on a
key, and no early-exit comparison of a secret. What the review found is residue (secrets left in memory), an
inconsistent use of the one barrier the crate relies on, a small variable-time spot on the RSA decrypt path, and one
oracle-shaped public function.

### D1. `ecdsa::sign_deterministic` copies the private key and the nonce and never wipes them (residue)

`let x = key.expose_bytes();` is a full copy of the private scalar and is not wiped on any path. In `sign_scalar` the
nonce limbs `k`, `km`, `kinv` and the key limbs `d.limbs()`, `dm` are plain `[u64; N]` locals; `sign_with_nonce` holds
`kl`. A leaked nonce gives the private key. `SecretKey::limbs()` is also called by `public_key` and `ecdh`, and `ecdh`
leaves the shared point (`Proj`: X, Y, Z) on the stack. Rust gives no guarantee about stack copies (see `ct.rs`), but the
explicit copies the code makes should be wiped, as `kk`, `v` and `t` already are.

Proposed code (a limb wiper and a guard type beside `mont::wipe`):

```rust
// mont.rs
pub(crate) fn wipe_limbs(buf: &mut [u64]) { crate::ct::zeroize_u64(buf); }

/// Secret limbs, wiped on drop.
pub(crate) struct SecretLimbs<const N: usize>(pub(crate) [u64; N]);
impl<const N: usize> Drop for SecretLimbs<N> { fn drop(&mut self) { wipe_limbs(&mut self.0); } }
```

Return `SecretLimbs<$n>` from `SecretKey::limbs()`, wrap `kl`/`k`, `km`, `kinv`, `dm` the same way, wipe `x` after the
`loop`'s single `break` (as `kk` and `v` are), and wipe the `Proj` coordinates after `ecdh`. Rank 1 because the nonce is
the most damaging single value in the crate to leave behind.

### D2. `bignum::mod_exp_secret` leaves secret intermediates and may copy the exponent (residue)

* `let mut e = exp.limbs.clone(); e.resize(mont.k, 0);` reallocates when `d` has fewer limbs than the modulus; the first
  allocation (a copy of `d`) is freed unwiped. Fix: `let mut e = vec![0u64; mont.k]; e[..exp.limbs.len()].copy_from_slice(&exp.limbs);`.
* At return `r0` (the result in Montgomery form; for RSA decryption that is the plaintext) and `tmp` (holds a previous
  `r0` or `r1`) are not wiped; only `r1` and `e` are. Fix: `let out = mont.finish(&r0); r0.fill(0); tmp.fill(0); black_box((&r0, &tmp)); out`.
* `RsaPrivateKey` derives `Clone`; each clone of `d` is a `Uint`, wiped on its own drop. Fine.

### D3. `bignum`'s masks are not behind `black_box`; `mont.rs`'s are (inconsistent barrier)

`mont::mask` and `ct::mask_u64` pass the mask through `core::hint::black_box`. `bignum::ct_swap` builds
`bit.wrapping_neg()` directly and `Mont::mul` builds `keep_diff.wrapping_neg()` directly, so the optimiser sees through
both and may turn the final subtraction or the ladder swap into a branch on secret data. The same is true of `aes` (the
`0u8.wrapping_sub(b & 1)` masks in `gmul`, which run at run time on key and state bytes through `sub_byte`),
`gcm::gf_mul` (`0u128.wrapping_sub(bit)`), `cbc::lt_mask`, and Poly1305's `keep_g`. `black_box` is documented as best
effort: a mitigation, not a proof. But the crate already relies on it in `ct` and `mont`, and these sites are the same
class of construct. Fix for bignum (two lines):

```rust
fn ct_swap(a: &mut [u64], b: &mut [u64], bit: u64) {
    let mask = core::hint::black_box(bit.wrapping_neg());
    /* unchanged */
}
// in Mont::mul
let mask = core::hint::black_box(keep_diff.wrapping_neg());
```

For `aes` and `gcm`, route the masks through `ct` helpers (`ct::mask_u8`, `ct::mask_u128`, to be added). The `const fn`
S-box helpers cannot call `black_box` in a `const` context on MSRV 1.85, so run-time use would need a non-const twin.
The real remedy for all of D3 is to inspect the generated code of one release build per target and record the result;
that cannot be done from a source review.

### D4. `RsaPrivateKey::private_op` runs variable-time `Uint` operations on a secret value (small leak, oracle-shaped)

`private_op` calls `public_op(&m)` with `m` the result of the private exponentiation. For `sign_*` `m` is the signature
(public). For the decrypt functions `m` is the padded plaintext, which is secret. `public_op` does `*x >= self.n`
(`cmp_limbs`: limb count, then a lexicographic compare that stops at the first differing limb), `mod_exp` does
`self.rem(m)` (early return on `self < d`), `Mont::finish` goes through `Uint::from_limbs`/`trim`, which pops zero limbs in
a data-dependent loop, and `to_be_bytes_padded` calls `bits()`. All of that depends on the number of leading zero limbs
of `m` and on where `m` first differs from `n`. For a conforming `00 02 ...` block the top limb is nonzero and below
`n`'s, so the difference is confined to rare cases (equal top limbs, short limb count), which is why this is ranked low;
but it is the place a Bleichenbacher timing oracle would sit. Fix: do the self-check on fixed-width limb slices (a
`pub(crate)` fixed-width `finish` that does not trim, and a compare of the re-encrypted block with `c` through `ct::eq` of
both `to_be_bytes_padded(k)` encodings). Also wipe the decrypted block: `decrypt_pkcs1_v15_fixed` returns a copy of the
tail of `em` and drops `em` (which holds the whole padded plaintext, including the premaster secret) unwiped; add
`ct::zeroize(&mut em)` before returning.

### D5. `RsaPrivateKey::decrypt_pkcs1_v15` is a public oracle (owner decision)

Variable-time padding parse (`position`, early `return Err`), documented as "an oracle if misused". Decision D9 in
ROADMAP says "No RSA decryption" while the code ships `decrypt_pkcs1_v15` and `decrypt_pkcs1_v15_fixed`. Options:
delete `decrypt_pkcs1_v15` (nothing in `src/` calls it; tests do), or make it `pub(crate)`. A decision, not a code fix.

### D6. Smaller points

* `gcm::Gcm::open` and `chacha::ChaCha20Poly1305::open_detached` leave `expected` (a valid tag for the supplied message,
  nonce and AAD) on the stack unwiped; `ct::zeroize` it after the compare.
* `mont::lt_vartime` is documented "variable-time: public inputs only" but its body is a fixed-length subtraction with no
  data-dependent branch, and it is called on the secret `d` in `SecretKey::from_bytes` and on the nonce in `in_range`.
  Not a leak (only its result is branched on, to reject), but the name misdescribes it; rename to `lt` and say so.
* `bignum::mod_inverse` (Euclid on `Uint`, branches on every operand) has no caller on a secret in `src/`; keep the
  "public values only" rule. `ecdsa` uses `Field::inv`, a fixed Fermat exponentiation.
* `ecdsa::sign_deterministic` passes the private key to the caller's `Hmac::mac`; what the caller's implementation keeps is
  out of this crate's hands. Say so in the trait docs.
* `Hmac`'s doc says its state is "overwritten on drop". It has no `Drop` of its own, but its `inner` and `outer` hash states
  have one (`Core256`, `Block`), so the claim holds transitively for SHA-2. True; recorded so nobody "fixes" it.
* Hash working variables `a..h` in `compress256` and CBC's `block`/`cipher`/`prev` are stack copies, not wiped (hygiene).

## Marks

CT = no secret-dependent branch, index or variable-latency instruction in the source (compiler output not inspected, D3;
the timing run of `constant-time.md` is the only evidence about it). VT = variable time: public inputs only. Platform:
`u64`/`u128` multiplication assumed constant latency (false on some embedded cores, as `mont.rs` says; true on x86-64 and
AArch64 application cores).

| Primitive | Mark | Caveat |
|---|---|---|
| `ct::eq`, `is_zero_u8`, `mask_u64`, `select_*`, `zeroize*` | CT | length compare returns early (public); barrier is `black_box` |
| `aes` (bitsliced, no table, no mask) | CT | `Aes::new` branches on key length (public); a bitsliced multiply-and-reduce on `u64` planes |
| `cbc` encrypt, decrypt | CT | chaining is xor only; decrypt batches 32 blocks through the batch entry point of the cipher |
| `des` (`Des`, `TripleDes`) | CT, slow for one block | bitsliced over 64 lanes: the permutations are public re-indexing, the S-boxes are multiplexer trees over constant truth tables (no table indexed by data), the key mixing is an xor with a mask built from a key bit; the key schedule moves key bits by public tables; one block costs as much as 64 |
| `ctr` | CT | a public counter incremented without a branch on its value; xor with the keystream; refuses a counter that would wrap, by public counts |
| `cmac` | CT | subkeys by a shift and a masked xor of `R_b`; the message only xored and enciphered; `verify` is `ct::eq`; branches on the length of the message in the last block (public) |
| `ccm` | CT | CBC-MAC and counter mode over the cipher; formatting by public lengths; `open` decrypts, compares the tag with `ct::eq` and re-applies the keystream on a mismatch (the outcome is public) |
| `keywrap` (KW, KWP) | CT | 6n cipher calls in a fixed loop; the integrity checks of KW (`ct::eq`) and of KWP (initial value, length field range by `lt`, padding octets under a mask) are combined without a branch before the one refusal |
| `cts` | CT | `cbc` on all but the last two blocks and one cipher call each for the last two; the branches are on the public length and the public variant |
| `gcm` | CT | carry-less product by `u64` multiplies over bit-masked operands (no table, no per-bit mask); tag compare is `ct::eq`; plaintext released only after the tag check |
| `chacha`, `poly1305` | CT | add, rotate, xor, 32x32 to 64 multiplies (platform); final reduction by a mask behind `black_box` |
| `sha1`, `sha2`, `Block` | CT | indices are round numbers and lengths; the only tables are `K256`/`K512`, indexed by round number |
| `sha3` (Keccak-f, the sponge) | CT | the 17 branch sites are loops and `min` over the rate position and the input and output lengths, which are public; the permutation indexes fixed lane positions and the constant tables by round and lane number; read 2026-12-06 with the module, not re-read against disassembly |
| `lms` verification (`verify`, `verify_lms`, `Verifier`, `verify_lmots`) | VT, public only | handles the public key, the message and the signature only; the branch sites of the verification half are length checks, loops over the parameter set and the tree path, and the early exits of a refusal; the final root comparison is `ct::eq`; read 2026-12-06 with the module |
| `lms` signing (`HssPrivateKey`, `Tree`, `LevelSeed`) | CT in the seeds, public elsewhere | the seeds (`SEED`, the derivation roots) are used only as hash input (`x_q[i] = H(I \|\| q \|\| i \|\| 0xff \|\| SEED)`, the child-tree derivations): no branch, index or loop count depends on a seed octet, and the hash functions are the constant-time ones above; the data-dependent work (the number of chain steps `a`, the leaf `q`, the authentication path) is a function of the message hash and the index, which are in the signature and so public; the WOTS chain values start secret and are wiped (`ct::zeroize`) after use, the temporaries holding a derived seed are wiped, `Secret` wipes on drop; read 2026-12-06 with the module, no disassembly, the timing harness was not run on it |
| `xmss` signing (`PrivateKey`) | CT in the secrets, public elsewhere | `SK_PRF`, `S_XMSS` and the derived WOTS+ elements are only hash input (`PRF`, `PRFkeygen`, `F`); no branch, index or loop count depends on one; the chain length, leaf and path are functions of `M'` and the index, which are in the signature; the elements and derived chain values are wiped after use, `Secret` wipes on drop; read 2026-12-06 with the module, not measured |
| `xmss` verification (`verify`, `verify_mt`, `Verifier`, `keyed_hash`) | VT, public only | handles the public key, the message and the signature only; the branch sites of the verification half are length checks, loops over the parameter set and the tree, the parity of the leaf index at each level of the path and the early exits of a refusal; the final comparison is `ct::eq`; read 2026-12-06 with the module |
| `hmac`, `hkdf` | CT | key and output lengths public; `Hmac::verify` uses `ct::eq` |
| `mont::Field` | CT | fixed loops, masks behind `black_box`; `pow` branches and indexes on its exponent, always a public modulus-derived constant |
| `x25519` | CT | fixed 255-step ladder, `cswap` by mask |
| `weier::Curve::{mul, add, double, window_table, select_entry}` | CT | fixed 4-bit windows over all `64 N` bits, complete formulas, a masked scan of all 16 table entries |
| `weier::Curve::mul_add_vartime` | VT, public only | skips zero windows, indexes its tables by the digit; called only from `ecdsa::verify` |
| `p256`, `p384` `ecdh`, `public_key` | CT | the range check in `from_bytes` branches on its outcome only to reject |
| `ecdsa` sign | CT | `r == 0`, `s == 0` and the retry on an out-of-range candidate are reject-only branches |
| `ecdsa` verify, `verify_der`, `parse_der`, `encode_der` | VT allowed | public inputs |
| `bignum::secret_pow`, `rsa_private_block` | CT | fixed 4-bit windows, trip count by the modulus width, `ct_select` over all 16 entries; no blinding, no CRT; result kept at fixed width |
| `bignum::mod_exp_secret` (the `Uint` wrapper) | CT core, VT result | R2: the result is trimmed |
| `bignum` all other operations | VT | public values only |
| `rsa` verify, encrypt | VT allowed | public key, signature, ciphertext; compares go through `ct::eq` anyway |
| `rsa` sign, `decrypt_pkcs1_v15_fixed` | CT | the self-check outcome is the one branch left (a fault) |
| `rsa::decrypt_pkcs1_v15` | CT parse, oracle by interface | R3 |

## Function by function

Columns: secret input, operation, branch / index / variable-time, why acceptable or the fix. Every table was redone at
`c6091dd`.

### `ct`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `eq` | both strings | `a.len() != b.len()` early return; xor accumulate; `is_zero_u8(black_box(acc))` | yes, on length only | Lengths are public: AEAD tags are checked for `tag_len` first, `Hmac::verify` and `Digest::eq` compare digests of the hash's fixed length, Finished values have fixed length. |
| `is_zero_u8` | byte | `(x as u16 - 1) >> 8 & 1` | no | arithmetic |
| `mask_u64`, `select_u64`, `select_u32`, `select_bytes` | `cond` | `0 - cond`, and/or | no | mask behind `black_box`. `u32::try_from(mask & MAX).unwrap_or(0)`: the `Err` arm is unreachable, so no branch is expected (not checked). `select_bytes` asserts equal lengths (public). |
| `zeroize*`, `Secret<T>` | the buffer | `fill(0)`, `black_box`, `compiler_fence`; the guard does it on drop | no | best effort, documented |

### `aes`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `pack`, `unpack`, `transpose8` | state, key bytes | shifts by constant amounts, masks, or | no | indices are loop counters |
| `linear` | planes | `if (m[b] >> j) & 1` on a compile-time matrix | yes, on a constant | `m` is `SQ1`/`SQ2`/`SQ4`, unrolled at compile time |
| `mul`, `invert`, `sub_bytes`, `inv_sub_bytes` | state | bitsliced GF(2^8) multiply (and, xor), `x^254` by a fixed chain, affine map; `if (0x63 >> j) & 1` flips a plane | yes, on a constant | the branch is on the constant `0x63` or `0x05`, not on data; no table; all 64 bytes advance at once |
| `shift_rows`, `inv_shift_rows`, `rows_up`, `mix_columns`, `inv_mix_columns`, `xtime_planes` | state | masks (`pos_mask`, `REP`), shifts, xor | no | compile-time masks |
| `add_round_key` | state, round key | xor | no | |
| `Aes::new` | key | length `match` (16, 24, 32); schedule loop with `i % nk == 0` and `nk > 6 && i % nk == 4`; `rcon = xtime(rcon)`; `sub_word` through the same planes | yes, on key length and loop index | both public; words and round keys wiped (the round keys are on the heap) |
| `run`, `encrypt_blocks`, `decrypt_blocks`, `encrypt_block`, `decrypt_block` | blocks | `chunks_mut(4)`, pack, rounds, unpack | the group size depends on the block count (public) | a fixed `rounds` loop; buffers wiped per group |
| `Drop` | round keys | `zeroize_u64` | no | |

Table lookups: none. `Backend::BitslicedConstantTime` matches the code. Early return on length: `Aes::new`.

### `cbc`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `encrypt_in_place`, `decrypt_in_place` | plaintext, key | xor, `BlockCipher` calls, 32-block batches; `len % BLOCK_LEN` check; generic over the cipher since the `ctr` work, with the same behaviour | branch on length only | public; the stack batch holding plaintext is wiped, the `prev`/`block` temporaries are not (hygiene) |

### `blockcipher`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `BlockCipher` (trait), the `&T` impl | block, key | forwards | no | |
| `Buf`, `Batch` (`Wipe`) | a block, a batch of blocks | `ct::zeroize` | no | the guards of the modes |
| `xor_into` | two buffers | xor over the common length | length only (public) | |

### `des` (`Des`, `TripleDes`)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `sbox` | six input planes | for each of 4 output bits, fold the 64-entry constant truth table by the six planes: `mux(sel, hi, lo) = lo ^ (sel & (lo ^ hi))` | no; the arrays are indexed by loop counters | no table is indexed by data: the constants are all-ones or all-zero masks folded by `and` and `xor` |
| `key_mask` | a round key bit | `0 - ((k >> (47 - i)) & 1)` | no | arithmetic, no branch |
| `des_planes` | planes, round keys | IP, E, P and IP-1 as re-indexing by the public tables, the 16 rounds, `keys[round]` | `decrypt` and `round` are public | |
| `pack`, `unpack` | blocks | shifts and ors by loop counters | no | |
| `schedule` | the key | one bit per octet in a `[u8; 64]`, moved by `PC1` and `PC2` (public tables), `rotate_left` by the public shift | no | the arrays are wiped |
| `Des::new`, `TripleDes::new` | key | length `match`, `schedule` | on the key length (public) | the round keys are in a `Secret<Box<..>>` |
| `run` | blocks | `chunks_mut(64)`, pack, rounds, unpack | the group count is public | the planes are wiped after the call, and the round state arrays after each round |

### `ctr`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `increment` | the counter block (public) | add with carry over the low `bits` bits, masks and shifts | `remaining == 0` ends the loop (public width); none on the value | the counter is public anyway; it is built without a branch on it |
| `Ctr::apply` | the keystream, the data | batches of up to 32 counter blocks through `encrypt_blocks`, xor | on lengths and the stream position (public); `blocks > blocks_left` refuses before any octet is touched | the keystream batch and the partial block kept between calls are `Secret` guards |

### `cmac`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `double` | `L`, `K1` | shift by one over the octets, `R_b & 0u8.wrapping_sub(msb)` | no | |
| `Cmac::new_unchecked` | the cipher | `E(0^b)`, `double`, `double` | no | `K1` and `K2` are `Secret` guards, the cipher wipes its own schedule |
| `CmacStream::update`, `finalize` | the message (may be secret), the chaining value | xor, `encrypt_block`; `len == BLOCK_LEN` selects `K1` or `K2` | on the length of the last block (public) | the state is in `Secret` guards |
| `Cmac::verify_parts` | the expected tag | `ct::eq` over the first `tag.len()` octets | on the compare's outcome and on the tag length (public) | the full tag is in a guard |
| `Cmac::verify_under_policy`, `new_aes_under_policy` | none | `policy.check_*`, then the plain function | on public lengths and names | reads no secret |
| `aes_cmac_prf_128` | the variable-length key | `AES-CMAC(0^128, VK)` for a key that is not 16 octets, else the key | on the key length (public) | the derived key is a `Secret` |

### `ccm`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `format_block` | none (nonce, lengths) | copies | no | |
| `CbcMac` | the plaintext, the chaining value | xor, `encrypt_block` | on lengths (public) | `Secret` guards |
| `Ccm::check` | none | nonce, tag and length bounds | yes, public | |
| `Ccm::seal_unchecked` | plaintext, key | MAC, `Ctr`, `S_0`, xor | no | `S_0` and `T` are guards |
| `Ccm::open_unchecked` | key, the unauthenticated plaintext | `Ctr`, MAC, `ct::eq`, and the keystream once more on a mismatch | on the compare's outcome | a failed tag is public (the peer sees the alert); the plaintext of a forgery stays in the caller's buffer only for the length of the call and is then ciphertext again |

### `keywrap`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `wrap_registers`, `unwrap_registers` | the key being wrapped, the KEK | `6n` rounds of `encrypt_block` or `decrypt_block` over the `A`, `R[i]` registers, `t` XORed in | loop counts are public | the block is wiped |
| `unwrap_unchecked` | the unwrapped key | `ct::eq` of `A` and the initial value | on the outcome | nothing of a rejected key is returned: the working copy is a `Secret` |
| `unwrap_with_padding_unchecked` | `A`, the padded key | the three checks of RFC 5649 section 3 as masks (`ct::eq`, `lt`, the padding octets under `lt(i, pad)`) and one `if ok != 1` | on the combined outcome | the length of a successful result is the MLI, which the caller learns anyway |

### `cts`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `encrypt_in_place`, `decrypt_in_place` | plaintext, key | `cbc` on the first `n - 1` blocks, one more block, a copy into the order of the variant | on the length and the variant (public) | `C_n`, `D(C_n)` and the stolen part are `Secret` guards |
| `cs3_next_iv` | none | copies a ciphertext block | no | |

### `gcm`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `clmul_low`, `clmul` | `H`, the running value | `x & M[k]`, `u64` `wrapping_mul` of masked operands, `reverse_bits` | no; index `(k + 4 - i) % 4` is a public loop counter | integer multiply latency (platform). No table indexed by `H`, no per-bit mask. |
| `halves`, `gf_mul`, `to_field` | field elements | Karatsuba over halves, shifts by constants, xor | no | `try_into().unwrap_or` on a fixed-size array: the `Err` arm is unreachable |
| `Ghash::update_padded`, `finish` | ciphertext, AAD (public), `H` | `chunks(16)`, zero-padded copy, `gf_mul` | loop count and the copy depend on data length (public) | |
| `Gcm::new` | key | `Aes::new`, encrypt the zero block; `zero` wiped | no | |
| `Gcm::check` | none | length checks | yes, public | |
| `ctr_xor` | key, plaintext | counter blocks (the counter is public), `encrypt_blocks` four at a time, xor | the group size depends on the data length | blocks wiped per group |
| `tag` | key, `H` | `Ghash`, `encrypt_block(J0)` | no | |
| `open` | expected tag | `ct::Secret::new(tag)`, `ct::eq`; error returned before any decrypt | yes, on the compare's outcome | The outcome is the public accept or reject. A bad record costs less than a good one (no `ctr_xor`), which the peer learns from the alert anyway. `expected` is a guard (D6, fixed). |
| `Drop` | `h` | `h = 0`, `black_box` | no | `aes` wipes itself |

### `chacha` (`ChaCha20Poly1305`, `chacha20_block`, `Poly1305`)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `quarter_round`, `chacha20_block`, `initial_state` | key, counter, nonce | add, xor, rotate; indices are constants and `i` | no | |
| `chacha20_xor` | key, data | counter overflow check; block loop; keystream wiped | branch on length | public |
| `Poly1305::new` | key halves `r`, `s` | masks and shifts of key words | no | clamping by constant masks |
| `Poly1305::block` | `r`, `h`, message | 26-bit limbs, 25 `u64` multiplies, carry chain; `u32::try_from(v).unwrap_or(0)` | no | the `Err` arm is unreachable (each limb is below 2^27) and should lower to no branch (not checked). Multiplies are 32x32 to 64 (platform). |
| `update`, `update_padded`, `finalize` | message (ciphertext, public), `h` | buffering by `fill` (public length); final reduction with `keep_g = black_box((g4 >> 31) - 1)` | no branch on `h` | mask behind `black_box` (D3, done) |
| `tag` | key | one-time key from block 0, wiped | no | |
| `open_detached` | expected tag | `ct::Secret`, `ct::eq`; error before decrypt | yes, outcome only | as GCM; `expected` is a guard |
| `Drop` | `r`, `h`, `pad`, `buf` | zero | no | |

### `hash` (`Digest`, `Block`), `sha1`, `sha2`, `hmac`, `hkdf`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Digest::eq` | digest | `ct::eq` | no | |
| `Block::update`, `finish` | data (a key block, a PRF seed) | buffer by `used` and `total` | branches and indices on data length | public; `buf` wiped in `finish` and on drop; `finish` also resets `total`, so a finished block is a fresh one |
| `sha1::compress`, `compress256`, `compress512` | message words, state | rotates, xor, add, `Ch` and `Maj` as boolean expressions; `if $t >= 16` is a macro-expanded constant; `K256`/`K512` indexed by round number | no secret index | `w` wiped; `a..h` not (hygiene). `sha1` and the 512-bit function were read this time (the old note could only assume them alike). |
| `Hmac::new` | key | `key.len() > block_len` chooses hash-then-pad; xor pads; pad buffer wiped | branch on key length | public length |
| `Hmac::finalize`, `finalize_wiping`, `verify`, `mac` | key | `ct::eq` for `verify` | no | `finalize_wiping` finishes both hash states where they are and leaves them fresh; `finalize`, `verify` and `mac` go through it; the states also wipe on drop |
| `hkdf::extract`, `expand` | PRK, IKM | `prk.len() < OUTPUT_LEN` check; counter loop `1..=255` zipped with `okm.chunks_mut`; `prev: Option<Digest>` | branches on lengths and the (public) loop count | `Digest` wipes on drop. |

### `mont` (`Field<N>`)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `adc`, `sbb`, `mac` | limbs | `u128` arithmetic | no | `u128` multiply latency (platform) |
| `Field::mul`, `sqr` | both operands | CIOS loops over `N` limbs; final conditional subtraction `select(mask(hi \| (borrow ^ 1)), d, t)`; `sqr` is `mul(a, a)` | no | the conditional subtraction is masked, mask behind `black_box` |
| `Field::add`, `sub`, `reduce_once` | operands | trial subtract or add, `select` | no | same |
| `select`, `cswap`, `mask`, `is_zero_bit` | mask, limbs | and, or, xor; `is_zero_bit` is `((acc \| -acc) >> 63) ^ 1` | no | |
| `Field::pow` | base (secret); exponent (public) | 4-bit windows: `table[digit]` with `digit` from the exponent, `if digit != 0 { mul }` | yes, on exponent digits | the only caller is `inv`, with the exponent `m - 2`, a compile-time constant of the prime; the base is never branched or indexed on. The table and the running power are guards. A future caller with a secret exponent would be a bug. |
| `Field::inv` | `a` | Fermat, `pow(a, m - 2)` | no on `a` | `inv(0) = 0`, no special case |
| `to_mont`, `from_mont` | value | `mul` by `r2` or by 1 | no | |
| `lt` (formerly `lt_vartime`) | either | `sub_n(a, b).1 == 1` | no | callers branch on the result only to reject |
| `limbs_from_be/le`, `limbs_to_be/le` | scalar, key | byte loops with `i / 8`, `i % 8` | indices are loop counters | `assert!` on length (public) |
| `hex_limbs`, `to_mont_const`, `dbl_mod`, `Field::new` | none (compile-time curve constants) | `if` in `dbl_mod`, `panic!` in `hex_digit` | yes | evaluated at compile time for public constants only |
| `wipe` | buffer | `ct::zeroize` | no | |

### `x25519`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `x25519` | scalar | clamp; 255-step loop `t = 254..0`; `kt = (kc[t / 8] >> (t % 8)) & 1`; `swap ^= kt`; `cswap(mask(swap))`; identical field-operation sequence per step; final `inv(z2)` | no | index `t / 8` is the public loop counter; the same 5 `mul`, 4 `sqr`, `add` and `sub` run for every scalar. `kc`, ladder state and the unreduced result are wiped. A mutation of `cswap` to a branch was **not** seen by the Hamming-weight classes and was seen by random-against-constant scalars: the classes matter (`constant-time.md`). |
| `diffie_hellman` | result | `fold(0, or)` then `if acc == 0` | yes, on "is zero" | zero occurs exactly for a small-order peer (public); a valid exchange never takes it |
| `SecretKey`, `SharedSecret` | key | wipe on drop; redacted `Debug` | no | |

### `ed25519`

Added 2026-12-13, read against its own source; written here, not carried from `tlskit`. Of the 18 branch sites, 17 are in
`Point::decode`, `Point::has_small_order`, `verify` and `verify_unchecked`, which see public values only (one of them is
the `?` of the FIPS-mode gate). The other is in `from_seed` and reads the FIPS-mode switch; the pair-wise consistency
test behind it verifies a signature of a fixed message under the new public key, so its verdict is public.

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `SecretKey::from_seed` | seed | SHA-512, clamp, `[s]B`, encode | no | the digest and `[s]B` are guards, the scalar and prefix are held in guards; the parameter copy of the seed is cleared, the caller's is theirs |
| `SecretKey::sign` | prefix, `s`, `r` | hash to `r`, `[r]B`, `(r + k s) mod L` | no | `message` length is public; the nonce digest, `r` as limbs and octets, `s`, `k s` and the point are guards |
| `Point::mul`, `lookup` | scalar | 64 windows of four doublings and one complete addition; all 16 entries read, chosen by `mask` | no | the same operations for every scalar (`signing_performs_the_same_operations_for_every_secret`). The running point and the selected entry are guards; the table holds multiples of `B` or of a public key; the temporaries of `add` and `double` are not reached |
| `reduce_wide`, `mul_add` | nonce, `s` | `Field` multiply and add modulo `L` | no | masked final subtraction in `mont.rs`; the halves, their intermediate forms, the result of the reduction and `k s` are guards |
| `Point::encode` | projective coordinates of `[s]B`, `[r]B` | `inv(z)` by a public exponent, then octets | no | the result is published; the inverse of `Z`, which is not, is a guard |
| `Point::decode`, `has_small_order`, `verify` | none | square root, range checks, equation | yes, VT | public key, signature and message |

### `ed448`

Added 2026-12-16, written against `ed25519` as the model, not carried from anywhere. Of the 24 branch sites, 22 are in
`Point::decode`, `Point::has_small_order`, `dom4_prefix`, `verify_with_context` and `verify_unchecked`, which see public
values only (the `?` of the FIPS-mode gate and of the context check included). One is in `from_seed` and reads the
FIPS-mode switch; the pair-wise consistency test behind it verifies a signature of a fixed message under the new public
key, so its verdict is public. One is the `?` of `sign_with_context` on the length of the context, which is public.

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `SecretKey::from_seed` | seed | SHAKE256 to 114 octets, prune, `[s]B`, encode | no | the digest and `[s]B` are guards, the scalar and prefix are held in guards; the parameter copy of the seed is cleared, the caller's is theirs |
| `SecretKey::sign`, `sign_with_context` | prefix, `s`, `r` | hash to `r`, `[r]B`, `(r + k s) mod L` | no | `message` and `context` lengths are public; the nonce digest, `r` as limbs and octets, `s`, `k s` and the point are guards |
| `Point::mul`, `lookup` | scalar | 112 windows of four doublings and one complete addition; all 16 entries read, chosen by `mask` | no | the same operations for every scalar (`signing_performs_the_same_operations_for_every_secret`). The running point and the selected entry are guards; the table holds multiples of `B` or of a public key; the temporaries of `add` and `double` are not reached |
| `reduce_wide`, `mul_add` | nonce, `s` | `Field<7>` multiply and add modulo `L`; a 912-bit input is three 448-bit parts weighted by `to_mont` once and twice | no | masked final subtraction in `mont.rs`; the parts, their intermediate forms, the sums and `k s` are guards |
| `Point::encode` | projective coordinates of `[s]B`, `[r]B` | `inv(z)` by a public exponent, then octets | no | the result is published; the inverse of `Z`, which is not, is a guard |
| `Point::decode`, `has_small_order`, `verify_unchecked` | none | square root, range checks, equation | yes, VT | public key, signature, context and message |

### `weier`, `p256`, `p384`, `p521`, `p224`, `p192`, `bp224r1` to `bp512r1` (macro `nist_curve_api`)

`p521` (branch `groups`) is the same macro over `Field<9>`; the only additions are `$top_mask` (the seven high bits of the first
octet are cleared in `from_random_octets`, a public constant per curve) and `limbs_to_be` writing the low `out.len()` octets.

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Curve::add`, `double` | coordinates | complete RCB formulas over `Field`: algorithms 4 and 6 when `a = -3`, algorithms 1 and 3 otherwise | the one `if self.a_is_minus_3`, on a constant fixed at compile time from the public curve parameters | no special case for identity or equal points; both programs are straight-line over the same field operations for every input. Added 2026-12-18 with the Brainpool curves: the trace tests (`secret_scalar_operations_perform_the_same_operations_for_every_secret`) run on every new curve through the macro |
| `Curve::window_table` | the point (public in ECDH, the generator in signing) | `[0..15] * p` by double and add | no | the sequence does not depend on `p` |
| `Curve::select_entry` | the window digit | reads all 16 entries, `mask((digit ^ i) - 1 >> 63)`, or-accumulate | no | no secret-indexed address; mask behind `black_box` (via `mont::mask`) |
| `Curve::mul` | scalar | `digit(w) = (k[w / 16] >> (4 * (w % 16))) & 15`; four `double`, one `add(select_entry)` per window, over all `16 N` windows | no | the sequence of field operations, the branches and the addresses depend only on `N`. Leading zero windows cost the same. The index `w / 16` is the public loop counter. |
| `Curve::mul_add_vartime` | none (public scalars and points) | Shamir's trick, skips zero windows, `t[d]` indexed by digit | yes | verification only; the doc forbids a secret scalar, and `ecdsa::verify` is the only caller |
| `Curve::to_affine` | `p.z` | `is_zero_bit(z) == 1` returns `None`, else Fermat `inv` | yes, only when the result is the identity | unreachable for a validated peer and `d` in `[1, n-1]` (n prime, cofactor 1); `ecdh` and `sign_scalar` turn it into an error |
| `on_curve` | public key | `is_zero_bit(diff) == 1` | yes | public point |
| `SecretKey::from_bytes`, `from_random_octets` | key bytes | length checks; `is_zero_bit(d) == 1 \|\| !lt(d, n)` | yes, on the outcome | reject-only; a valid key takes the same path |
| `SecretKey::limbs`, `expose_bytes` | key | copies, `limbs` in a wiping guard | no | residue: D1 (fixed) |
| `SecretKey::public_key` | key | `Curve::mul`, `to_affine(..).expect(..)` | panic only on the identity (unreachable) | |
| `PublicKey::from_sec1_uncompressed`, `PartialEq` | peer data | checks, derived `==` on arrays | yes | public |
| `PublicKey::from_sec1_compressed`, `from_sec1`, `from_xy`, `to_sec1_compressed`, `to_xy`; `Curve::decompress_vartime`, `sqrt_vartime`, `shr_small` | none: a public key, or a compressed encoding of one | length and form checks, `x < p`, `x^3 + a x + b`, a square root by `w^((p+1)/4)` or Tonelli-Shanks (SP 800-186 E.3), parity | yes, VT: the root search branches on `w` and the exponents come from the public prime | public points only; a private scalar never reaches them (`from_bytes` and `public_key` do not call them). Added 2026-12-18 |
| `fips_ecdh_gate`, `fips_ecdh_assert` | none | `restrict`, `require` on a constant per curve | yes | the curve is public. Added 2026-12-18 |
| `ecdh` | key | `Curve::mul`, `to_affine`, `from_mont`; shared point, coordinates and plain `x` in guards | no | |

### `x448`

`x448` is `x25519` with `Field<7>`, 448 steps, `a24 = 39081` and the clamping of `decodeScalar448`; the ladder, its `cswap` and
its wiping of the intermediates are the same code shape, and `the_inversion_and_the_product_are_wiped` counts the same four
guards. The branch sites are the same four as `x25519` (the `fips-mode` gate, the all-zero test and the policy check).
Reviewed 2026-12-18.

### `gf2m`, `ecdsa_binary` (binary-field curves, 2026-12-19)

| Operation | Secret | Path | Branches on a secret | Evidence |
|---|---|---|---|---|
| `BinCurve::fmul`, `fsqr`, `finv` | any field element | bit-serial: `m` iterations, each XORs `t & mask(bit of y)` and shifts with a masked XOR of the reduction polynomial; `finv` is a fixed chain on the public exponent `m - 1` | no | `tests/secret_flow.rs` fingerprint; the trace events 1 to 3 of `secret_scalar_operations_perform_the_same_operations_for_every_secret` |
| `BinCurve::double`, `add` (complete) | a point of a secret multiple | raw addition and doubling every time, selection by masks for `P = Q`, `P = -Q`, either operand the identity | no | the same trace test (scalars 0, 1, 2, `n - 1`, scatter) |
| `BinCurve::mul` | the scalar | fixed 4-bit windows over all `64 N` bits, `select_entry` reads all 16 entries | no | the trace test; the access pattern is **not** covered by a test (a direct table index keeps the trace: mutation M42, `docs/notes/ec-binary.md`) |
| `BinCurve::mul_add_vartime`, `decompress_vartime`, `solve_quadratic_vartime`, `PublicKey::validated`, `verify*` | none (public) | skip zero windows, branch on trace and on `t` | yes, public data only | the doc comments; `ecdsa_binary::verify` is the only caller of the double-scalar path |
| `ecdsa_binary::sign_*` | key, nonce, nonce inverse, `r d` | `x mod n` and `s = k^-1 (e + r d)` in `Field<N>` Montgomery form; `r == 0`, `s == 0`, the range check and the RFC 6979 retry are reject-only branches | reject-only | trace test, wipe-count test |

The file inventory rows were counted by `CRYPTOKIT_PRINT_SECRET_FLOW=1 cargo test --test secret_flow -- --nocapture`. The branch
sites of `gf2m.rs` that touch secrets are `if` on public loop counters and `m`; the `?`, `unwrap_or` and `.any(` sites are in
the public-only paths named above. `secp256k1.rs` and the `sect*.rs` files are parameters and one macro call each.

### `ecdsa`

The four sites the new FIPS parameters added to the macro (`restrict($fips_sign, ..)?`, `require($fips_needs)?` in signing and
the same two in verification) read a constant per curve. The macro gained `EXCESS_BITS` and `drop_excess_bits` (a shift of the nonce candidate `T` by a **public** constant, 7 for P-521 and
0 for the others; the `if EXCESS_BITS == 0` branch is on a constant) and a long-form DER length (public data only). The nonce
candidate shift is straight-line code over all limbs, done in place so that no by-value copy of the candidate is made.

### `ffdhe` (RFC 7919 groups)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `SecretKey::from_random_octets` | the exponent octets | length checks on public lengths; `x[0] \|= 0x80`; copy into a `Secret<Vec<u8>>` | no (the length checks are on the public length) | no rejection step: every `8 * len`-bit value with the top bit set is in `[2, p - 2]` |
| `SecretKey::public_key` | the exponent | `Uint::mod_exp_secret_bits(2, x, 8 * len, p)`: `secret_pow_bits`, ladder length fixed by the public exponent width, 16-entry masked table select | no | trace test `ffdhe::tests::secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer`; the result is public, so `from_limbs` trimming is harmless |
| `agree` | the exponent; the result | `Uint::mod_exp_secret_block`: the same ladder, then `encode_limbs_be` at the width of `p` | no | the shared secret never becomes a trimmed `Uint`: no branch on its leading zero limbs; guard wipes it; the trace test covers peers `2`, `p - 2` and a scatter |
| `PublicKey::from_bytes` | none (peer data) | `Uint` comparisons | VT | public values |
| `SecretKey::exponent` | the exponent | `Uint::from_be_bytes` (trims leading zero limbs: the exponent has its top bit forced, so the limb count is fixed by the public length) | no | the one place a `Uint` holds the exponent; wiped on drop |

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `digest_to_scalar` | digest (public) | `digest.len() > $len`, `reduce_once` | branch on length | public |
| `sign_scalar` | `d`, `k` | `Curve::mul(k, G)`; `to_affine(..)?`; `is_zero_bit(r) == 1`; `inv(k)` by Fermat; `s = k^-1 (e + r d)`; `is_zero_bit(s) == 1` | yes, on `r == 0`, `s == 0`, identity | each has probability about 2^-256 and only rejects the nonce; no variable-time inversion of the nonce; `k`, `km`, `kinv`, `dm`, `r d`, `e + r d`, `sm`, `rp`, `x`, `y` in guards |
| `sign_with_nonce` | nonce | length checks; `in_range(&kl)` | yes, reject-only | |
| `sign_deterministic` | `d`, RFC 6979 state `K`, `V` | HMAC calls through the caller's `Hmac`; `while t.len() < $len`; `if in_range(&k)` else regenerate | yes: the generation loop and the retry | trip counts are fixed by lengths; the retry reveals that a rejected candidate (never used) was out of range (about 2^-32 on P-256), which RFC 6979 accepts; `kk`, `v`, `t` wiped, the key copy `x` and `k` in guards |
| `verify`, `verify_der`, `parse_der`, `take_integer`, `encode_der`, `x_matches_r` | none (public) | all VT, `mul_add_vartime` | yes | public; `x_matches_r` compares public field elements with `==` |

### `dh`, `modp` (any finite-field group, 2026-12-18)

`src/dh.rs` is the generic group, keys and agreement; `src/modp.rs` holds the named constants and no secret. The group is
public data (`p`, `g`, `q`); the secrets are the exponent octets, the candidate they come from and the shared secret.
No `Uint` ever holds the exponent or the shared secret: the exponent goes from its octets into the fixed-width limb guard
of `secret_pow_octets`, and the shared secret leaves as the fixed-width block of `mod_exp_secret_block_octets`. (`ffdhe`
above still builds a `Uint` of its exponent, safe there because its top bit is forced.)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Group::new`, `safe_prime`, `from_uints`, `with_exponent_bits`, `bound`, `is_safe_prime_shape`, `has_small_subgroup`, `default_peer_check`, `p_be`, `g_be`, `q_be`, `From<ffdhe::Group>` | none | VT `Uint` arithmetic on `p`, `g`, `q` | yes | public numbers |
| `Group::validate`, `validate_strong`, `Uint::is_probable_prime` | none | `mod_exp` and Miller-Rabin on `p` and `q` | yes, VT | a group is public; the stream of bases is derived from the tested number (documented) |
| `SecretKey::from_random_octets_unchecked` | the random octets | length checks on the public length; copy into a `Secret<Vec<u8>>`; `private_candidate`: mask by a public shift, `ct_lt_be` against the public `M - 2`, increment with a carry over every octet | one `?` on the refusal | only that a candidate was refused is visible; that candidate is never used and the caller draws fresh octets. The refused copy is wiped on the early return (`dh::tests::the_exponent_and_every_intermediate_are_wiped`) |
| `SecretKey::public_key_unchecked` | the exponent | `Uint::mod_exp_secret_octets(g, x, N, p)`: octets into a limb guard, ladder length fixed by the public `N`, 16-entry masked select | no | trace test `dh::tests::secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer` (six exponent shapes, three peers; control is `mod_exp`); the result is public, so the trim of `from_limbs` is harmless |
| `agree_unchecked` | the exponent; the result | `Uint::mod_exp_secret_block_octets`: the same ladder, then `encode_limbs_be` at the width of `p` | no | the shared secret never becomes a `Uint`; guard wipes it; the same trace test |
| `agree_confined` | the shared secret | `ct::eq` against `1` and `p - 1` combined with `\|` (both always evaluated), one `if` on the combined verdict | the refusal only | a peer that forces `K = 1` or `p - 1` is refused; an honest exchange does not branch |
| `SharedSecret::trimmed` | the shared secret | `.position(\|b\| *b != 0)` | yes: how many leading zero octets there are | SSH (`mpint`, RFC 4251 5) and TLS 1.2 put exactly that length on the wire, so it is not secret from the peer; documented, and `as_bytes` is the fixed-width form (finding: the "Raccoon" length leak is the protocol's, not this function's) |
| `PublicKey::from_bytes_with`, `trimmed`, `as_bytes` | none (peer data) | length checks, `Uint` comparison, `mod_exp` for the subgroup test | VT | public values |
| `dh::gex::*` | none | integer comparisons on public sizes | yes | public |
| `NamedGroup::*` (`modp.rs`) | none | table lookups, hex decoding, shifts of a public prime | yes | public constants |
| `from_random_octets` (FIPS gate), `pairwise_consistent` | a fixed test exponent `0x5a..` | as above, then `ct::eq` of the two secrets | no | the fixed key is public |

### `dsa` (legacy; verification is what FIPS 186-5 allows, 2026-12-18)

The secrets are the private key `x`, the nonce `k` (also RFC 6979's `K`, `V` and `T`) and everything derived from them
before `r` and `s` are published. `x` and `k` never become a `Uint`: they travel as `Secret<Vec<u8>>` of `scalar_len`
octets into limb guards. `g^k mod p` is not published (its reduction `r` is), and since 2026-12-19 it never becomes a
trimmed `Uint` and is not reduced by the long division of `Uint::rem`: `Uint::mod_exp_secret_octets_rem` keeps it as a
fixed-width limb guard and reduces it modulo `q` by the Montgomery Horner pass of `Mont::reduce_wide`
(`docs/notes/constant-time.md`, "Secret-dependent modular operations").

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Parameters::new`, `validate_strong`, `digest_to_scalar`, accessors | none (public) | VT `Uint` arithmetic | yes | public parameters and a public digest |
| `SecretKey::from_bytes` | `x` | padded copy in a guard, `ct_is_zero_be \| !ct_lt_be` against `q` | one `if` on the verdict | reject only; a valid key takes the same path |
| `SecretKey::from_random_octets` | the random octets | `private_candidate` (as `dh`) | one `?` | as `dh` |
| `SecretKey::public_key` | `x` | `mod_exp_secret_octets(g, x, N, p)` | no | trace test `dsa::tests::signing_performs_the_same_operations_for_every_secret` covers `x` of five shapes |
| `check_pair` | none (compares two public keys) | derived `==` | yes | `public_key()` returns a public value |
| `check_nonce` | `k` | `ct_is_zero_be \| !ct_lt_be` | one `if` on the verdict | reject only |
| `sign_scalar` | `k`, `x` | `Uint::mod_exp_secret_octets_rem(g, k, N, p, q)` (the ladder, then the fixed-width Montgomery reduction mod `q`, no division); `Uint::dsa_sign_s(k, x, r, h, q)`; `r.is_zero()`, `ct_is_zero_be(&s)` | the two zero tests return `None` | each has probability about `2^-N` and only rejects the nonce; `k` is a guard, no `Uint` is built from it |
| `sign_with_nonce`, `sign_integer_with_nonce` | `k` | copy into a guard, `sign_scalar` | `?` | the guard is wiped on every exit (`dsa::tests::signing_wipes_the_nonce_the_key_and_every_intermediate`: 51 guards) |
| `sign_deterministic` | `x` (copy), `K`, `V`, `T`, `k` | HMAC calls of the caller's `Hmac`; `while 8 * t.len() < qlen`; a shift by the public `8 * q_len - qlen`; `if !ct_is_zero_be(&k) && ct_lt_be(&k, q)`; the retry | the loop trip count (public), the candidate test and the retry | RFC 6979 3.2 h.3: a candidate outside `[1, q - 1]` or giving `r = 0` or `s = 0` (erratum 3812) is discarded; the discard is visible and the candidate is never used. `K`, `V`, `T`, `k` and the key copy are guards, `K` and `V` wiped each time they are replaced |
| `verify`, `verify_integer`, `verify_der`, `parse_der`, `take_length`, `take_integer`, `encode_der`, `Signature::*`, `dns::*` | none | VT `mod_inverse`, `mod_exp`, DER parsing | yes | public key, signature, digest |
| `Uint::dsa_sign_s` | `k`, `x` | Montgomery on fixed-width limbs: `to_mont` of each octet string through a limb guard, `x r`, `Mont::add`, `k^(q-2)` with the public exponent `q - 2` (the branch is on the bits of `q - 2`), the product, `ct::eq` of `s k` against `h + x r` | one `if` on the self-check; the loop's `e.bit(i)` is on public `q` | trace test `bignum::tests::the_dsa_scalar_performs_the_same_operations_for_every_secret` (six shapes of `k`, `x`, three `(r, h)`); guard count `the_dsa_scalar_wipes_every_intermediate` (19); the control is the public `mod_exp` |
| `Uint::private_candidate`, `ct_lt_be`, `ct_is_zero_be` | the candidate | fixed-width compare by the borrow of `a - b` from the low octet up; an OR of all octets | no (the `if` after is on the verdict) | `bignum::tests::the_fixed_width_compare_agrees_with_the_order` against the order on every pair of 1 and 2 octets |

Residuals, read and accepted: (1) none left of the earlier "`g^k mod p` is a trimmed `Uint` reduced by the variable-time
`rem`": that was found by the timing harness (|t| 17 to 45, fixed against random nonces) and replaced on 2026-12-19. The
result `r` is a trimmed `Uint` (it is published). (2) The DSA nonce check uses `&&`, which skips `ct_lt_be` when the candidate
is zero: a zero candidate is discarded anyway and has probability `2^-N`. (3) The Miller-Rabin bases of
`is_probable_prime` come from the tested number, so a number built against that stream passes: the function is for public
parameters a caller received, and says so. No disassembly was read; the compiler can undo any of the above, as for the
rest of the crate.

### `mlkem` (FIPS 203, 2026-12-06, `docs/notes/pq.md`)

Read in full with the module. The secrets are the decapsulation key (`s`, the hash and `z`), the seeds `d` and `z`, the message `m`, the noise
polynomials `y`, `e`, `e1`, `e2`, `r`, the decrypted message `m'`, `K'` and `K-bar`, and the shared secret. The 42 branch sites of `src/mlkem.rs` are:

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `ParameterSet` accessors (the `match self` sites), `by_params!` | none | choose `K` and the sizes | branch on the public parameter set | the set is part of the key's type |
| `pow_mod`, `bitrev7`, `ZETAS`, `GAMMAS` | none | the tables, evaluated at compile time from the definition | `while`, `if` | compile-time constants; compared with Appendix A by `computed_tables_equal_appendix_a` |
| `div_q`, `reduce`, `compress`, `decompress` | coefficients (secret) | multiply by `ceil(2^40 / q)` and shift; no `%`, no `/` by a runtime value | no | range proof in the doc comment of `div_q`; boundary cases in `division_by_q_is_exact_at_every_boundary` and `compress_and_decompress_match_the_rational_definition` |
| `csubq`, `add`, `sub`, `mul` | coefficients | mask from the borrow of a wrapping subtraction, behind `black_box` | no | no `if` on a value |
| `ntt`, `inverse_ntt`, `multiply_accumulate` | polynomials | the butterflies | `while len`, `while start` on public loop variables; indices `j`, `j + len`, `zeta` index `k` are loop counters | no index depends on a coefficient |
| `byte_encode`, `byte_decode` | coefficients, key octets | bit packing with an accumulator | `while bits >= 8`, `while bits >= d`, `if idx < N`, `if d == 12` on the position and the public width | the values never reach a condition |
| `sample_ntt` (`while count < N`, `d1 < Q && count < N`, `d2 < Q && count < N`) | none at the point of use: the stream is `SHAKE128(rho \|\| j \|\| i)` | rejection sampling | VT in the output of SHAKE128 over public input | `rho` is the public seed of `ek` (FIPS 203 Appendix B); in key generation `rho` is derived from the secret `d` but is published in `ek` at once, so the number of squeezes reveals nothing `ek` does not |
| `sample_poly_cbd` | the PRF output | popcount of bit pairs by public positions, `x + q - y` through `csubq` | no | the bit index is a function of the coefficient number only |
| `k_pke_keygen`, `k_pke_encrypt`, `k_pke_decrypt` | `s`, `y`, `e`, `m` | straight-line over `0..K` | loops on `K` | `Secret` wipes the named intermediates on every exit; see "Wiping of temporaries" for what it does not reach |
| `decaps_internal` | `dk`, `c` | re-encrypt, `ct::eq` of `c` and `c'`, `ct::select_bytes` of `K'` and `J(z \|\| c)` | no branch on the comparison | the flag is never returned or branched on; operation trace test `mlkem::tests::decapsulation_performs_the_same_operations_for_valid_and_corrupted_ciphertexts`; timing `constant_time::measure_mlkem_decapsulation_and_encapsulation_classes` |
| `EncapsulationKey::from_bytes`, `DecapsulationKey::from_bytes`, `decapsulate` (length checks, `return Err`) | none (lengths, public `ek` and `H(ek)`) | the input checks of sections 7.2 and 7.3 | branch on public lengths and on the hash check of public values | an invalid key or ciphertext length is refused before any secret is touched; the hash check uses `ct::eq` |
| `draw32`, `generate`, `encapsulate` (`?`) | the random octets | propagate a failed source | branch on the source's failure only | the failure does not depend on the value drawn |
| `Wipe::is_zero` (`.all(`) | none | compiled in test builds only | n/a | used by the wipe-observing tests |

### `bignum` and `rsa`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Uint::from_be_bytes`, `bits`, `bit`, `is_odd`, `Ord`, `Eq`, `add`, `sub`, `mul`, `shl`, `shr`, `divrem`, `rem`, `mod_mul`, `mod_inverse`, `mod_exp` | any | data-dependent loops, `Vec` growth, carries, `trim` | yes | VT by contract (module docs). None is called on a secret in `src/`; `mod_exp` is called by `public_op` on public values |
| `Mont::new` | modulus | doubling loop with an `ge_wide` branch | yes, on the modulus | the modulus is public in every use here (`n` of a public key). If CRT is ever added, `p` and `q` are secret and this leaks them. |
| `Mont::mul`, `sqr` | operands | CIOS or squaring over `k` limbs in a caller-supplied scratch (no allocation); `keep_diff` mask behind `black_box` | no | `k` is public |
| `Mont::window_table`, `to_mont_limbs`, `finish_fixed` | base, result | fixed-width limb vectors | no | no trim |
| `ct_select` | the window digit | all 16 entries, mask `((digit ^ i) - 1 >> 63)` behind `black_box` | no | |
| `Uint::secret_pow` | exponent `d` | `self >= m`, `exp.bits() > nbits` (reject only); `e[..exp.limbs.len()].copy_from_slice`; windows `top = nbits.div_ceil(4) - 1` down to 0: four `sqr`, `ct_select`, one `mul`, `digit(w) = (e[w * 4 / 64] >> (w * 4 % 64)) & 0xf` | branch on the bit length of `exp` only to reject; indices are loop counters | the trip count is `m.bits()`, not `exp.bits()`; the copy length is the limb count of `d` (a leading-zero-limb leak of `d`, probability 2^-64 per limb, and `d` is a key loaded once). Every intermediate is a guard. |
| `Uint::rsa_private_block` | `d`; the plaintext | `secret_pow`, then the public re-check by square-and-multiply over the bits of `e` on the limbs, `finish_fixed`, `ct::eq` of two fixed-width encodings | yes, on `e` bits (public) and on the re-check outcome | no `>= n`, `rem`, `trim`, `bits()` touches the plaintext. The one branch that depends on the secret is the fault report. |
| `Uint::mod_exp_secret` | exponent | `secret_pow`, then `from_limbs` (trims) | the trim is a branch on the result's leading zero limbs | R2: the exponent may be secret, the result must be public (documented); the ladder does the same operations for every exponent (`bignum::tests::secret_exponentiation_performs_the_same_operations_for_every_secret`) |
| `RsaPublicKey::verify_pkcs1_v15`, `verify_pss`, `recover`, `public_op`, `encrypt_pkcs1_v15` | none | all VT | yes | public key, signature, ciphertext; re-encode and `ct::eq` |
| `RsaPrivateKey::from_be_bytes` | `d` | `is_odd`, `d >= n` | yes, load time, reject | |
| `private_block`, `private_op` | `d`; the plaintext for decrypt | `rsa_private_block`; `private_op` re-wraps it in a `Uint` | `private_op` trims | `private_op` is used only where the result is public (signature, key probe) |
| `sign_pkcs1_v15`, `sign_pss` | `d` (salt is not secret: it is in the signature) | `emsa_*` (public), `private_block` | no on `d` | output is public |
| `decrypt_pkcs1_v15_fixed` | plaintext | `Uint::from_be_bytes(ct)` (public), `private_block`, `bad \|= ...` over `em[2..sep]` with `(b - 1) >> 8 & 1` per octet, `black_box` mask, masked select of `fallback` | no branch on `em`; `sep = k - l - 1` is public; a failure of the range, length or self-check returns `fallback` early | a ciphertext that is not below `n` is refused early (public: the peer chose it); the version octets are overwritten by the caller unconditionally |
| `decrypt_pkcs1_v15` | plaintext | masked scan of the whole block, one exit on the combined verdict | the verdict only (the interface) | R3: parse fixed; Ok/Err and the message length are the API |

### The specific items asked for

* **Public-input-only variable-time paths:** `ecdsa::{verify, verify_der, parse_der, encode_der, x_matches_r}`,
  `Curve::mul_add_vartime`, `PublicKey::from_sec1_uncompressed`, `RsaPublicKey::*` including `Uint::mod_exp` with
  `e = 65537`, all `bignum` arithmetic except the `secret_pow` family, `Mont::new`, `hex_limbs`, `dbl_mod`,
  `sigverify`.
* **`lt`** (was `lt_vartime`): the body is branch-free; callers branch on it only to reject.
* **Montgomery conditional subtractions:** `mont::Field::{mul, add, sub, reduce_once}` and `bignum::Mont::{mul, sqr}`,
  all masked, all behind `black_box`.
* **`black_box` reliance:** `ct::{eq, is_zero_u8, mask_u64, zeroize*}`, `mont::mask`, `bignum::ct_select` and the
  `Mont` masks, Poly1305's `keep_g`, the RSA fixed-decrypt mask. `aes` and `gcm` have no run-time mask.
* **Table lookups:** none indexed by a secret anywhere in `src/`: the S-box is computed on bit planes, GHASH has no
  table, the EC multiplier and the RSA ladder scan every table entry with masks, SHA-2 and ChaCha index by round number.
  The tables that exist are `K256`/`K512` (round constants, public index) and the 16-entry window tables (scanned, not
  indexed). The exceptions are the public-input ones: `mul_add_vartime`, and `Field::pow`, whose index comes from a
  public constant exponent.
* **Early returns on length:** `ct::eq`, `Aes::new`, `hkdf::expand`, `Aead::check`, `cbc::*`, `ecdsa` signature width,
  `rsa::decrypt_*` (`ct.len() != k`). Each is a length visible on the wire.
* **Loop bounds that depend on a secret:** none. Closest: the retry `loop` in `ecdsa::sign_deterministic`
  (reject-only), `secret_pow` (the public modulus width), `Field::pow` (public exponent).
* **`Vec` growth that depends on a secret:** none. `Uint` trims and grows only in the VT operations (R2 and `private_op`
  name the places a result meets `trim`); `secret_pow` allocates every guarded vector at its final width.
* **Comparison functions:** `ct::eq`, `Digest::eq`, `Hmac::verify`, the GCM and ChaCha tag checks (CT); `rsa` verify (CT compare of public values); `Uint` `Ord`/`Eq` (VT);
  `PublicKey`'s derived `PartialEq` (VT, public); `ecdsa::verify`'s `x_matches_r` (array `==`, public).

## GOST: `streebog` and `gost3410` (2026-12-19)

Read against the questions below; the fingerprint rows are in the inventory.

* **`streebog.rs`.** The S-box is applied by a masked scan over all 256 entries per byte (no secret-indexed table, so no
  cache-line dependence), and the linear map `L` by 64 masked XORs of the matrix rows; the branches left are on the public
  message length (buffering, padding) and on the output size. Streebog hashes secrets (HMAC key blocks, the KDF inputs),
  so this matters; it costs speed (`docs/notes/gost.md` has the figure). The state, the block copy and the keyed pads are
  wiped on drop and on `reset`.
* **`gost3410.rs`, secret paths.** The private scalar, the nonce `k` and the VKO scalar `(m/q) UKM d mod q` meet only
  `weier::Curve::mul` (fixed windows, CT) and `Field` Montgomery arithmetic (CT); `s = (r d + k e) mod q` is Montgomery
  multiply and add. The branches on a secret are the range checks (`d` and `k` in `[1, q-1]`: a rejected draw reveals only
  that it was rejected), the `r = 0` or `s = 0` refusal the standard orders (probability about `2^-250`), and the
  zero-point result of the agreement (an attacker-chosen public key, the refusal is the specified outcome).
* **`gost3410.rs`, public paths.** Verification uses the variable-time `mul_add_vartime` on public values. For the two
  sets of cofactor 4 the public-key subgroup check is `in_subgroup_affine`, an affine double-and-add that **branches on the
  point and the order, both public**: the complete projective formulas of `weier` are not complete on a group with a
  point of order 2, and the check through them wrongly accepted such a point (found by
  `tests/gost3410.rs::small_subgroup_public_keys_are_refused`, fixed in the same change). The engine is not changed.
* **Secrets that leave the module** (`SecretKey`, `SharedSecret`) have a redacting `Debug` and a wiping `Drop`
  (`tests/noleak.rs`); the intermediate limbs are in `Secret` or `SecretLimbs` guards.


## GOST 28147-89 and GOST R 34.11-94: `gost28147`, `gost341194` (2026-12-19)

* **`gost28147.rs`, the S-boxes.** Eight 4-bit substitutions per round on a secret-dependent word. Each is read with
  `sbox::lookup_small` (a scan of the sixteen entries), never an indexed load. The key index of a round is a function of
  the round number only. The sets are public tables.
* **`gost28147.rs`, branches.** The 38 sites are loop bounds, the round-number key schedule, the length checks of the
  caller's buffers and the `used == 8` / `count == 1024` counters of the streams; all are functions of public lengths
  and positions. The one comparison of secret data, the CEK_MAC check in `kimp28147` and `cryptopro_unwrap`, goes
  through `ct::eq`; the other `ct::eq` site is the `DerivedKey` equality. The addition modulo `2^32 - 1` of the CNT
  counter is branch-free (end-around carry as a masked add).
* **`gost28147.rs`, wiping.** The key words sit in `ct::Secret`; the CNT registers, the gamma block, the IMIT state, the
  diversification sums and every temporary key are zeroised before the function returns (the guard-count unit test
  `keys_and_stream_state_are_wiped_on_drop` in `src/gost28147.rs`).
* **`gost341194.rs`.** The hash keys the cipher with message-derived values, which are public inputs of an unkeyed hash; the
  state is still wiped on drop because HMAC_GOSTR3411 and the PRF absorb secrets through it. The four branch sites are
  the byte-counting of `update` and the `i == 2` constant of the key generation.

## File inventory

The fingerprint that ties this review to the source. `tests/secret_flow.rs::secret_dependent_branches_reviewed` recomputes
the last two columns from `src/` and fails on a difference, on a source file missing from the table and on a table row
with no file. Class: `secret` (reads or computes on secret values; a branch-site count is pinned), `engine` (handles
secrets through the primitives above; only the `ct::eq` count is pinned), `public` (public values only), `plan` (no
secret handling). Branch sites: occurrences of the words `if`, `match`, `while`, `loop`, `return`, `break`, `continue`
and of `&&`, `||`, `?`, `.position(`, `.rposition(`, `.any(`, `.all(`, `.find(`, `.contains(`, `.min(`, `.max(`,
`unwrap_or` outside `#[cfg(test)]`, comment lines skipped. `ct::eq` sites: calls of `ct::eq(` outside `#[cfg(test)]`.
A failure means the file changed since this review: re-read the change against "Questions to ask of any rewrite"
and then update the number. The fingerprint notices that code changed, not that the change leaks, and it does not
see a new `==` on a secret in an `engine` file.

A new file needs a row; `CRYPTOKIT_PRINT_SECRET_FLOW=1 cargo test --test secret_flow -- --nocapture` prints the counts.

| File | Class | Branch sites | `ct::eq` sites |
|---|---|---|---|
| `src/aead.rs` | public | - | 0 |
| `src/aes.rs` | secret | 13 | 0 |
| `src/argon2.rs` | secret | 43 | 0 |
| `src/aria.rs` | secret | 7 | 0 |
| `src/bcrypt_pbkdf.rs` | secret | 16 | 0 |
| `src/bignum.rs` | secret | 167 | 2 |
| `src/blake2.rs` | secret | 12 | 0 |
| `src/blockcipher.rs` | secret | 3 | 0 |
| `src/blowfish.rs` | secret | 8 | 0 |
| `src/blowfish_tables.rs` | public | - | 0 |
| `src/bp224r1.rs` | secret | 0 | 0 |
| `src/bp256r1.rs` | secret | 0 | 0 |
| `src/bp320r1.rs` | secret | 0 | 0 |
| `src/bp384r1.rs` | secret | 0 | 0 |
| `src/bp512r1.rs` | secret | 0 | 0 |
| `src/cbc.rs` | secret | 6 | 0 |
| `src/camellia.rs` | secret | 10 | 0 |
| `src/cast128.rs` | secret | 11 | 0 |
| `src/ccm.rs` | secret | 46 | 1 |
| `src/chacha.rs` | secret | 28 | 1 |
| `src/cmac.rs` | secret | 21 | 1 |
| `src/cfb.rs` | secret | 17 | 0 |
| `src/credssp.rs` | public | - | 3 |
| `src/crc32.rs` | public | 3 | 0 |
| `src/ecb.rs` | secret | 7 | 0 |
| `src/gcmsiv.rs` | secret | 29 | 1 |
| `src/idea.rs` | secret | 11 | 0 |
| `src/ocb.rs` | secret | 35 | 1 |
| `src/ofb.rs` | secret | 3 | 0 |
| `src/serpent.rs` | secret | 13 | 0 |
| `src/siv.rs` | secret | 40 | 1 |
| `src/sshchacha.rs` | secret | 18 | 1 |
| `src/twofish.rs` | secret | 8 | 0 |
| `src/xcbc.rs` | secret | 20 | 1 |
| `src/composite.rs` | secret | 36 | 0 |
| `src/cshake.rs` | secret | 17 | 1 |
| `src/ct.rs` | secret | 14 | 0 |
| `src/ctr.rs` | secret | 19 | 0 |
| `src/cts.rs` | secret | 15 | 0 |
| `src/des.rs` | secret | 14 | 0 |
| `src/dh.rs` | secret | 106 | 3 |
| `src/dsa.rs` | secret | 208 | 0 |
| `src/ecdsa.rs` | secret | 65 | 0 |
| `src/ecdsa_binary.rs` | secret | 102 | 0 |
| `src/gf2m.rs` | secret | 70 | 0 |
| `src/secp256k1.rs` | public | - | 0 |
| `src/sectk233.rs` | public | - | 0 |
| `src/sectb233.rs` | public | - | 0 |
| `src/sectk283.rs` | public | - | 0 |
| `src/sectb283.rs` | public | - | 0 |
| `src/sectk409.rs` | public | - | 0 |
| `src/sectb409.rs` | public | - | 0 |
| `src/sectk571.rs` | public | - | 0 |
| `src/sectb571.rs` | public | - | 0 |
| `src/ed25519.rs` | secret | 36 | 0 |
| `src/ed448.rs` | secret | 34 | 0 |
| `src/error.rs` | public | - | 0 |
| `src/ffdhe.rs` | secret | 34 | 1 |
| `src/fault.rs` | public | - | 0 |
| `src/fips.rs` | public | - | 0 |
| `src/gcm.rs` | secret | 46 | 1 |
| `src/gost3410.rs` | secret | 112 | 1 |
| `src/gost3410_params.rs` | public | - | 0 |
| `src/gost28147.rs` | secret | 40 | 2 |
| `src/gost341194.rs` | secret | 4 | 0 |
| `src/gostsym.rs` | secret | 103 | 2 |
| `src/kerberos_camellia.rs` | secret | 54 | 1 |
| `src/selftest.rs` | public | - | 49 |
| `src/hash.rs` | secret | 6 | 1 |
| `src/hkdf.rs` | secret | 13 | 0 |
| `src/hybrid.rs` | secret | 122 | 1 |
| `src/hmac.rs` | secret | 10 | 2 |
| `src/ikeprf.rs` | secret | 9 | 0 |
| `src/kbkdf.rs` | secret | 38 | 0 |
| `src/kerberos.rs` | secret | 122 | 4 |
| `src/keywrap.rs` | secret | 33 | 2 |
| `src/lib.rs` | plan | - | 0 |
| `src/kuznyechik.rs` | secret | 18 | 0 |
| `src/lms.rs` | secret | 139 | 2 |
| `src/md2.rs` | secret | 4 | 0 |
| `src/magma.rs` | secret | 7 | 0 |
| `src/mgm.rs` | secret | 27 | 1 |
| `src/md4.rs` | secret | 6 | 0 |
| `src/md5.rs` | secret | 7 | 0 |
| `src/mldsa.rs` | secret | 132 | 5 |
| `src/mlkem.rs` | secret | 54 | 4 |
| `src/modp.rs` | public | - | 0 |
| `src/mont.rs` | secret | 21 | 0 |
| `src/ntlm.rs` | secret | 28 | 0 |
| `src/p192.rs` | secret | 0 | 0 |
| `src/p224.rs` | secret | 0 | 0 |
| `src/p256.rs` | secret | 0 | 0 |
| `src/p384.rs` | secret | 0 | 0 |
| `src/p521.rs` | secret | 0 | 0 |
| `src/pbes.rs` | secret | 28 | 2 |
| `src/pbkdf2.rs` | secret | 18 | 0 |
| `src/pkcs12.rs` | secret | 16 | 0 |
| `src/policy.rs` | public | - | 0 |
| `src/prf.rs` | secret | 0 | 0 |
| `src/random.rs` | public | - | 0 |
| `src/rc2.rs` | secret | 13 | 0 |
| `src/rc4.rs` | secret | 6 | 0 |
| `src/rc5.rs` | secret | 9 | 0 |
| `src/rdplic.rs` | secret | 6 | 1 |
| `src/rdpsec.rs` | secret | 47 | 1 |
| `src/rsa.rs` | secret | 167 | 4 |
| `src/sbox.rs` | secret | 0 | 0 |
| `src/scrypt.rs` | secret | 32 | 0 |
| `src/seed.rs` | secret | 6 | 0 |
| `src/sha1.rs` | secret | 1 | 0 |
| `src/sha2.rs` | secret | 10 | 0 |
| `src/sha3.rs` | secret | 17 | 0 |
| `src/slhdsa.rs` | secret | 78 | 2 |
| `src/sp80056c.rs` | secret | 46 | 0 |
| `src/sshkdf.rs` | secret | 6 | 0 |
| `src/x942kdf.rs` | secret | 13 | 0 |
| `src/x963kdf.rs` | secret | 20 | 0 |
| `src/x9der.rs` | public | - | 0 |
| `src/streamcipher.rs` | public | - | 0 |
| `src/streebog.rs` | secret | 10 | 0 |
| `src/streebog_tables.rs` | public | - | 0 |
| `src/tlsprf.rs` | secret | 12 | 0 |
| `src/weier.rs` | secret | 75 | 1 |
| `src/x25519.rs` | secret | 4 | 0 |
| `src/x448.rs` | secret | 4 | 0 |
| `src/xmss.rs` | secret | 62 | 1 |
| `src/umac.rs` | secret | 30 | 1 |
| `src/ascon.rs` | secret | 32 | 1 |
| `src/blake3.rs` | secret | 13 | 0 |
| `src/xchacha.rs` | secret | 12 | 0 |
| `src/xts.rs` | secret | 29 | 1 |
| `src/sm3.rs` | secret | 2 | 0 |
| `src/sm4.rs` | secret | 5 | 0 |
| `src/sm2.rs` | secret | 68 | 1 |
| `src/ripemd.rs` | secret | 14 | 0 |
| `src/whirlpool.rs` | secret | 10 | 0 |
| `src/xaes.rs` | secret | 13 | 0 |

### Review of the policy change (2026-12-16)

The branch-site counts above moved for the `*_under_policy` wrappers and for the widening of GCM, and each new site was
read. The wrappers (`rsa`, `ecdsa` through `weier`, `ffdhe`, `x25519`, `ed25519`, `hmac`, `hkdf`, `mlkem`, `mldsa`) branch
on the caller's [`Policy`](../../src/policy.rs) and on key sizes, hash names and tag lengths, which are public, and then
call the unchanged plain function; none reads a secret. In `gcm`, the new branches are on the IV length (public: it
selects between `IV || 0^31 || 1` and the GHASH of the IV), on the tag length (public) and the `?` of the new checks;
the tag comparison is still one `ct::eq`, now over the first `tag.len()` octets of the recomputed tag, whose length is
public. `J0` for a non-96-bit IV is a function of the public IV and the secret hash subkey: it is overwritten with
`ct::zeroize` before each return, and the mask `E(K, J0)` stays in a `Secret`. `Hmac::verify_truncated` branches on the
length of the expected tag (public) and compares with `ct::eq`. `src/policy.rs` holds no secret.

### Review of the key-derivation and legacy-protocol modules (round 8)

`scrypt`, `argon2`, `sp80056c`, `pkcs12`, `pbes`, `kerberos`, `ntlm`, `rdpsec`, `crc32` and `streamcipher` are new; every
branch site was read. What each does with a secret:

- `scrypt`: the password and salt go only into PBKDF2-HMAC-SHA-256 (already reviewed). `Integerify` reads a word of the
  working block to pick the next `V[j]`: that index is secret-dependent by design in scrypt (the RFC 7914 construction is
  a memory-hard function, not a constant-time one); the code does not hide it, and the Salsa20/8 core has no branch or
  table. The branches are on `N`, `r`, `p` and the output length (public).
- `argon2`: the same holds for the reference-block index of Argon2d, and for the second half of Argon2id (section 3.4
  of the RFC chooses data-independent addressing only for the first half of the first two slices, which the code
  follows); Argon2i has data-independent addressing. The G permutation is add, rotate, xor with no branch or table.
  The branches are on public parameters, the lane and slice position, and lengths. `Inputs` borrows the caller's
  password, salt, secret and associated data and has a Debug that prints lengths only.
- `sp80056c`: the shared secret goes into a hash, HMAC, KMAC or CMAC and into the counter-mode expansion; branches are on
  the option, the lengths and the counter overflow, all public.
- `pkcs12`: the password is a `BmpPassword` (wiped, Debug redacted); the diversifier, salt and `I` are repeated into a
  buffer by length only; the carry in the `+1` addition over `v`-octet blocks is arithmetic, not a branch on a secret
  octet (`(x + y + c) >> 8`).
- `pbes`: `pbmac1_pkcs12_verify` compares with one `ct::eq`; the other branches select the PRF by name and check lengths.
- `kerberos`: n-fold and DR branch on lengths only; the key correction of DES3 `random-to-key` and the weak-key check
  compare a derived DES key against the 16 weak and semi-weak keys with `ct::eq` over all 16 and OR the results (no early
  exit), so the other sites counted above are `?` and length checks; the MAC of `decrypt` and `rc4_hmac_decrypt` and the
  checksum verify are `ct::eq` (the 4 sites counted). The DES and AES primitives are the reviewed ones.
- `gostsym`, `kerberos_camellia` (2026-12-19): reviewed by listing every `if`, `match` and `while`. Every condition is a length, a
  counter, a section index, a cipher choice or a constant table index (the TLSTREE masks and the KTREE indexes are public
  protocol values). The one octet test on state, `if *b != 0` in the CTR-ACPKM counter increment, is on the public counter
  (ICN and block count), not on key bytes. The doubling of the final-block subkey in OMAC-ACPKM-Master reads the top bit
  of a derived block as a shift (`>> 7`), without a branch, and the position test beside it is on the octet index. The MAC
  and tag checks are `ct::eq` (`kimp15` and the Kerberos CMAC; the MGM tag is checked inside `mgm.rs`). Camellia and the
  Kuznyechik and Magma ciphers are the reviewed primitives. Every derived key is a `KeyBytes` or `Key`.
- `ntlm`, `rdpsec`: key schedules and MACs by composition of reviewed primitives; branches are on mode flags and lengths.
  The CRC-32 of NTLM signing runs over the plaintext of a sealed message. Round 9 replaced the byte table indexed by the
  message octet (a cache-timing channel on the plaintext) with the bit-by-bit form with a mask, so `crc32` has no table
  and no branch on the data; it stays classed public only because the file has no key (`docs/notes/review-round9.md`).
- `streamcipher` is a trait and holds no state.

### Review of the RDP licensing, RDP RSA, PKINIT and CredSSP additions (round 12)

New: `rdplic` (MS-RDPELE 5.1), the little-endian RSA helpers of `rdpsec` (MS-RDPBCGR 5.3.3.1.2, 5.3.3.1.3, 5.3.4.1), `kerberos::octetstring2key_seed`, `octetstring2key` and `pkinit_dh_reply_key` (RFC 4556 3.2.3.1), `kerberos_camellia::octetstring2key`, and `credssp` (MS-CSSP 3.1.5). Every
new branch site was read.

- `rdplic`: the premaster secret, the master secret and the session key blob are in `Secret` buffers (the premaster is the
  caller's array); the branches are the FIPS gate, the `?` of the gate and the key-length check of `apply_rc4`, all on
  public values. The MAC check is one `ct::eq`. The two keys are `rdpsec::Key`s (wiped, `Debug` prints nothing).
- `rdpsec` RSA helpers: the private exponent is reversed into a `Secret`, the decrypted block and its reversal are
  `Secret`s. The branches are the policy and gate checks, the length check of the modulus, and the layout checks. The
  check that the decrypted client random has nothing above 32 octets ORs the octets and tests the result once with
  `ct::is_zero_u8`; the one branch on it returns an error, so it reveals only whether the ciphertext was a valid client
  random (the same as the success of the call). The signature layout check compares with `ct::eq` and ORs the octets
  above the 63rd; the data is public. The modular exponentiation is `RsaPrivateKey::decrypt_raw`, the reviewed
  fault-checked path.
- `kerberos`: the input of `octetstring2key_seed` (the Diffie-Hellman shared secret) goes only into SHA-1; the loop is on
  the public seed length and the counter; the buffer of blocks and the concatenation of `pkinit_dh_reply_key` are
  `Secret`s. The branch on the enctype selects the seed length (public).
- `credssp`: public values only (a hash of a nonce and a public key); the three comparisons are `ct::eq`.

## What `tests/timing.rs` and `tests/constant_time.rs` do and do not show

`tests/timing.rs` keeps its three `#[ignore]`d smoke tests (ratio of medians of interleaved batches: `ct::eq`, X25519
with an all-zero against an all-one scalar, AES-128-GCM with the tag wrong in the first or the last octet) and gains
three more (ChaCha20-Poly1305, HMAC verify, P-256 ECDH). They are a quick look, with no confidence interval.
`tests/constant_time.rs` is the real harness: a dudect-style two-class test with Welch's t-statistic, percentile
cropping, a null-run noise baseline, and a positive control, over `ct::eq` (and so every Finished and tag compare),
the AEAD tag checks, HMAC, X25519, ECDH and ECDSA, the RSA private paths, the big-integer ladder, ML-KEM and ML-DSA. Its results, the machine, the thresholds, the mutation checks and what it cannot see are in
`docs/notes/constant-time.md`. The measurements are `#[ignore]`d with the `timing smoke test` prefix that
`tests/roadmap_rows.rs` exempts from its orphan-stub rule; the positive control, the statistic's own tests and one
deterministic operation count (`Hmac::verify` hashes the same amount whatever the mismatch) are ordinary tests.

## Questions to ask of any rewrite (aes-speed, pk-speed)

1. Does any array or table index depend on a key, state or scalar byte? Window tables in `Curve::mul` need a masked scan
   of the whole table; T-tables are not acceptable; a bitsliced S-box is, if it is branch- and index-free.
2. Does any `if`, `match`, `?`, `min`, `max`, `unwrap_or`, short-circuit `&&`/`||`, `position`, `any` or `all` touch a
   secret-derived value?
3. Is each mask built through `ct::mask_*` or `mont::mask`? Is the final Montgomery subtraction still a mask?
4. Is every loop trip count a function of public sizes only (modulus width, `64 N`, record length)?
5. Does any `Vec` grow, `resize`, `clone` or `to_vec` hold a secret (leaves an unwiped copy)?
6. Is every new copy of a key, scalar or nonce wiped on every exit, including `?` returns?
7. If CRT is added to RSA, `p` and `q` are secret: `Mont::new` and `Uint::rem` need constant-time versions.
8. Run the timing harness (`cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1`),
   with input classes that differ in *predictability* as well as in value (see the X25519 finding in
   `constant-time.md`), and read the release disassembly of the hot loop for conditional jumps on secret-dependent flags.
9. Update the File inventory table: a changed branch-site count is the prompt to do items 1 to 8.

## Added with the legacy TLS family (`md5`, `rsa` block type 1)

* `md5.rs` (class `secret`, 7 branch sites): the compression has no branch and no table index on the input (round selectors are loop counters, the
  schedule is indexed by `i`-derived constants); the branches are the buffering of the public length. It hashes HMAC key pads and the pre-master
  and master secrets inside HMAC only. The constant-time claim is the structural one of `sha1`; nothing was measured.
* `rsa.rs` (+3 sites, +1 `ct::eq`, branch `facadeopts`): `verify_pkcs1_v15_with_policy` compares the recovered block, a public value, against one or two
  canonical blocks built from the public digest; both comparisons always run (`|`, not `||`) and neither input is secret. `digest_info_prefix_without_null` is a table of constants.
* `rsa.rs` (+9 sites, +1 `ct::eq`): `verify_pkcs1_v15_raw` and `emsa_pkcs1_v15_raw` work on public values (a signature and what it must say); `sign_pkcs1_v15_raw` goes through the
  same `private_block` as the existing signers.
* `ed25519.rs` (+13 sites), `ed448.rs` (+7 sites), 2026-12-19, Ed25519ctx, Ed25519ph and Ed448ph: the new sites are the `?` of `dom2_prefix`/`dom4_prefix_flag` (the length of the context, public), the
  `?` of the FIPS-mode refusal (`fips::restrict`, a constant) and of `check_alg` in the `_under_policy` forms (public policy), and the `?` of the `Result` of the new public functions. The secret
  path is unchanged in shape: `sign_dom` and `sign_flagged` are the old `sign_unchecked` with `dom` and `context` as two more public hash inputs; `prehash` hashes the message, which is public.
* `rsa.rs` (+8 sites), 2026-12-19: `check_pair` takes half of `n` as the probe when `n` is below the fixed probe (public: it reads the modulus); the new hash variants add arms to `hash_id`, `digest_len` and the DigestInfo tables (constants, public), `is_shake`, `has_digest_info`, the `Unsupported` return of `emsa_pkcs1_v15`
  for SHAKE, and the XOF dispatch of `mgf1` (on the public hash algorithm). `mgf1` now wipes each digest block it copies from; the seed it hashes is the OAEP seed (secret) but no branch reads it.
  The CRT key, OAEP, keygen and `Uint::rsa_crt_block` are in `src/rsa/*.rs` and `src/bignum/crt.rs`, which this inventory (top-level `src/*.rs` only) does not fingerprint; they are reviewed in
  `docs/notes/rsa-ext.md`.

## RSA with Chinese-remainder keys, OAEP and key generation (2026-12-19)

Written against `src/bignum/crt.rs`, `src/rsa/{crt_key,encrypt,keygen}.rs` and the edits to `bignum::Mont::new` and `secret_pow_core`.
The top-level `src/*.rs` inventory above does not fingerprint files in subdirectories, so these four are reviewed here and
nowhere else; a change to them needs this section re-read.

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Uint::rsa_crt_block` | `p`, `q`, `dP`, `dQ`, `qInv`, the plaintext | reduce `c` modulo each secret prime by a Montgomery Horner pass over limb chunks (no division), two fixed-window ladders (`Mont::ladder`, the one `secret_pow` uses), Garner `h = qInv (m1 - m2) mod p` with a masked `Mont::sub`, `m = m2 + h q` on `kp + kq` limbs, the re-check `m^e` over the public bits of `e`, `ct::eq` of two fixed-width encodings | `if` on the widths of the primes (public) and on the final verdict (a fault) | the same operations for every input (`bignum::crt::tests::the_crt_block_performs_the_same_operations_for_every_input`, including the failing check); guard count `the_crt_block_wipes_every_intermediate` (50); `p`, `q`, `dP`, `dQ`, `qInv` live in `Uint`s, which wipe on drop. The width of a prime is visible (not secret by the RSA formats). A faulty half is an error and releases nothing (`a_fault_in_either_half_is_an_error_and_releases_nothing`) |
| `Mont::new` (edit) | the modulus when it is a secret prime | the doubling loop that makes `R^2 mod n` now subtracts under a mask instead of `ge_wide` and `sub_in_place` | no | before the edit it branched on the value of the modulus; the vector `diff` is wiped with `ct::zeroize_u64` and is not a `Secret`, which keeps the guard counts of the existing tests (ladder 10, private block 10 + 7) |
| `RsaPrivateKey::decrypt_oaep` | the private key, the block, the seed, the plaintext | `private_block`, `mgf1` twice, `ct::eq` of `lHash`, one pass over the data block with `ct::is_zero_u8` and `ct::select_u64`, the three verdicts joined with `&` | one `if` on the joined verdict (the one error), before it only on public lengths | `tests/rsa_ext.rs::every_malformed_oaep_block_gives_the_same_error` builds every kind of wrong block; Wycheproof `rsa_oaep_*` all give the same error. The length of the message is released with the message. Each MGF1 digest block is wiped after it is copied |
| `RsaPublicKey::encrypt_oaep` | seed, message | `DB`, masks and `EM` in guards | on public lengths | the seed is the caller's (it must be fresh random octets) |
| `RsaPrivateKey::generate` | the primes, `d`, `dP`, `dQ`, `qInv` | candidates in guards, trial division, `gcd(p - 1, e)`, Miller-Rabin with `mod_exp_secret`, then `d = e^-1 mod lcm`, `dP`, `dQ` by `mod_inverse` and `rem` | **variable time** on `p`, `q` and `d` (trial division, `gcd`, `mod_inverse`, `rem`, the retry loops) | a limit named in the module documentation: key generation is a one-time act on a machine the caller controls, as the existing `dsa` and `dh` private-exponent searches are. `qInv` is computed with the fixed-width ladder. The guards that hold the candidate wipe |
| `RsaPrivateKey::from_be_bytes_with_factors`, `with_factors_recovered`, `from_parts` | `d`, the primes | SP 800-56B C.1 on `Uint`s, then the structural checks | **variable time** | a one-time import step, as every constructor here is |

## Added with the self-tests (`selftest`)

* `selftest.rs` (class `public`): every key, seed and nonce in it is a published or fixed test value
  (`docs/notes/fips-selftests.md`), so nothing it compares or branches on is secret. It uses `ct::eq` all the same. The
  constants are in `src/selftest/vectors.rs`, which the inventory does not scan (it lists the files directly under
  `src/`) and which holds no code.

## The `tlskit` ROADMAP rows this note closed

This crate's `ROADMAP.md` has no row for them.

* `robustness::secret_dependent_branches_reviewed` (M8, "A reviewed list of every place a secret value reaches a branch,
  an index or a comparison"): **`[ok]`** for the files named in "Method". This note is the list; the File inventory is
  the fingerprint, and the test fails when a file in `src/` is missing from it or a `secret` file's branch-site count or
  any file's `ct::eq` count differs from the table. What the test does not do: read the change. What the review does not
  cover: generated code (item D3), cache and microarchitectural channels, the message codecs and engine bodies outside the
  sites listed in "Method".
* `bignum::secret_operations_are_constant_time` (M2): **`[ok]`** as the structural row since `ctsend`. The claim it
  carries is the one in the obligation: no secret-dependent branch or index in the bignum, field, curve and RSA
  private paths, evidenced by this review, by the operation-trace unit tests below (deterministic, run by `cargo test`)
  and by the timing harness. The generated code is **not** inspected, a cache-line effect of a table that fits in L1
  cannot be seen by the timing harness (shown by mutation), and a secret-dependent branch that leaves the sequence of
  field operations unchanged is invisible to the trace: those limits moved to the new `[open]` row
  `constant_time::generated_code_has_no_secret_dependent_branch`, which also holds the `#[ignore]`d timing runs.

### Public paths from a secret into bignum, field, curve and RSA code (inventory at `ctsend`)

| Public entry | Secret | Reaches | Verdict | Evidence |
|---|---|---|---|---|
| `p256::ecdh`, `p384::ecdh` | the private scalar | `Curve::mul` (4-bit windows over all `64 N` bits, `select_entry` scans 16 entries, complete formulas), `to_affine` (inversion of `Z` by `Field::pow` with the public exponent `p - 2`, branch only on the identity) | CT by construction | trace test `ecdsa::{p256,p384}::tests::secret_scalar_operations_perform_the_same_operations_for_every_secret` (scalars 1, 2, `n - 1`, top bit, all ones, alternating, scatter); timing: P-256 and P-384 scalar size classes |
| `SecretKey::public_key` | the scalar | `Curve::mul` with the generator | CT by construction | same trace test; `expect` is on an unreachable identity |
| `ecdsa::{p256,p384}::sign_with_nonce`, `sign_deterministic` | the key `d`, the nonce `k`, RFC 6979 state | `Curve::mul(k, G)`, `Field::inv(k)` (Fermat, public exponent `n - 2`), `s = k^-1 (e + r d)` in Montgomery form; `r == 0`, `s == 0`, the range check and the RFC 6979 retry branch on values that only reject a nonce | CT by construction; the retry reveals that a discarded candidate was out of range (RFC 6979 accepts that) | trace test (keys x nonces x digests, nonce 1 included); timing: P-256 and P-384 nonce 1 against uniform, key size; a shortcut `inv(one) = one` was seen at `|t|` 403 |
| `x25519::x25519` | the scalar | the 255-step ladder with `cswap` by mask | CT by construction | timing (weight, swap predictability, fixed against random) |
| `RsaPrivateKey::{sign_pkcs1_v15, sign_pss, decrypt_pkcs1_v15_fixed, decrypt_pkcs1_v15}` | `d`; for decryption the plaintext | `Uint::rsa_private_block`: `secret_pow` (windows over the modulus width, `ct_select` over 16 entries), the public-exponent re-check, fixed-width encoding | CT by construction; the outcome of the re-check (a fault) is the one branch; the padding checks are masked (R3) | trace test `rsa::tests::the_private_operation_performs_the_same_operations_for_every_block` (eight block shapes through both decrypts, and two digests through the signer); timing: sign, fixed and generic decrypt classes |
| `ffdhe::SecretKey::public_key`, `ffdhe::agree` | the exponent (and, for `agree`, the secret result) | `Uint::mod_exp_secret_bits`, `Uint::mod_exp_secret_block` over `secret_pow_bits` | CT in the exponent; the block form never trims the result | trace test `ffdhe::tests::secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer` |
| `Uint::mod_exp_secret` | the exponent (the result must be public) | `secret_pow` then `from_limbs` | CT in the exponent; VT in the result's leading zero limbs (R2) | trace test (eight exponent shapes against five bases); timing: exponent size, weight and base on a 1024-bit modulus; a skipped multiplication on a zero digit was seen at `|t|` 688 |
| `RsaPrivateKey::from_be_bytes`, `SecretKey::from_bytes` | the key, once at load | `is_odd`, `d >= n`, `lt` | VT by design, reject only | not measured |
| `Mont::new` (bignum) | the modulus | a doubling loop with a comparison | VT; the modulus is public for every key in this crate (CRT, which would make `p` and `q` secret, is not implemented) | review |
| `Uint::{divrem, mod_inverse, mod_mul, ...}` | none by contract | variable time | not reachable from a secret in `src/` | review, module docs |
| `dh::SecretKey::public_key`, `dh::agree` | the exponent (and, for `agree`, the secret result) | `Uint::mod_exp_secret_octets`, `Uint::mod_exp_secret_block_octets` over `secret_pow_octets` and `secret_pow_core`: the exponent goes from octets into the fixed-width limb guard, no `Uint` | CT in the exponent; the block form never trims the result | trace test `dh::tests::secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer`; guard counts `the_exponent_and_every_intermediate_are_wiped` |
| `dsa::{sign_with_nonce, sign_integer_with_nonce, sign_deterministic}`, `dsa::SecretKey::public_key` | the key `x`, the nonce `k`, RFC 6979 state | `mod_exp_secret_octets(g, k)`, then `Uint::dsa_sign_s`: Montgomery on fixed-width limbs, Fermat inverse with the public exponent `q - 2`, a final `s k` check | CT by construction; the `r == 0`, `s == 0`, candidate-range and RFC 6979 retry branches only reject a nonce | trace tests `dsa::tests::signing_performs_the_same_operations_for_every_secret` and `bignum::tests::the_dsa_scalar_performs_the_same_operations_for_every_secret`; guard counts (31 and 19) |

The trace instrument is `mont::trace` (a `cfg(test)` thread-local count and FNV hash of the kind of every field
operation, table select, constant-time swap and Montgomery product, in order). It sees an operation that is skipped, added
or reordered; it does not see which operands an operation reads, nor a branch that leaves the sequence unchanged.
Mutations (each run, each failed the named test, each reverted): `Curve::mul` skips the addition on a zero digit (both
curves, `ecdh` shape); `secret_pow` skips the select and multiplication on a zero digit; `Field::inv` returns early
when the input is one (both curves); `rsa_private_block` returns before the re-check when the result's low bit is
clear (the block that ends in a zero octet).

## ML-DSA (2026-12-06, `docs/notes/pq.md`)

Read in full for `src/mldsa.rs` at the commit of branch `mldsa` that adds it. Decision D6 for a lattice signature: no `%` or `/` by a non-power-of-two on a secret, no branch or index on a secret
coefficient except the accept decisions below. Not disassembled; one compiler. The evidence for each row is the operation trace test (`mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret`),
the exhaustive arithmetic tests and the timing runs (`docs/notes/constant-time.md`).

| Public entry | Secret | Reaches | Verdict | Evidence |
|---|---|---|---|---|
| `MlDsaKey::from_seed`, `generate`, `try_from_seed` | the seed `xi`, `rho'`, `K`, then `s1`, `s2`, `t0` | `H = SHAKE256` (fixed-index permutation); `RejBoundedPoly` (rejects half-octets of the output on `rho'`: a branch on whether each half-octet is accepted, with a value computed without a branch: `z - 5 ((13 z) >> 6)` or `4 - z`); `compute_t` (Montgomery products, `reduce32`, `freeze`); `Power2Round` (shift and subtract) | CT except the rejection pattern of the sampler: the pattern depends on discarded half-octets only, the accepted ones are uniform whatever was rejected | trace test with a control (`the_recorder_sees_data_dependent_work_when_there_is_some`: the half-octet count differs by seed, everything else is equal); exhaustive `Power2Round` test |
| `MlDsaKey::from_private_key_bytes` | the private key | `skDecode` (shifts and subtraction), a range check of `s1` and `s2` accumulated by mask and branched on once, the recomputed `t`, `t0` compared by XOR-accumulation, `tr` by `ct::eq` | CT up to the one accept decision (the key is refused or not) | `private_key_import_checks_everything_it_can` |
| `MlDsaKey::sign*`, `sign_internal*`, `sign_mu` | `K`, `s1`, `s2`, `t0`, `rho''`, `y`, the attempt's `z`, `w`, `cs1`, `cs2`, `ct0`, `r0` | `ExpandMask` (fixed amount of output, `BitUnpack`), `NTT`, `NTT^-1`, pointwise Montgomery products, `Decompose` (shifts, multiplications by constants, masks), `MakeHint`, `center`, `freeze`, and the infinity norms of `z`, `r0` and `ct0` as running maxima (`norm_max`, arithmetic) compared in `attempt_rejected` (four arithmetic comparisons giving 0 or 1, OR-ed together, one of them the hint count); **one branch on the result**, after all four are computed. `HintBitPack` branches on `h` after acceptance (it is in the signature); `bit_pack` of `z` after acceptance. The loop count is visible in the time | CT per attempt; the accept or reject outcome and the number of attempts are public by FIPS 204 section 6.2 | trace test (six shapes of `s1`, `s2`, `t0` extremes, three messages, three parameter sets, attempts that rejected and attempts that accepted all have one trace); timing (fixed against random key, message class, `rnd` class) |
| `Signer::new` | `s1`, `s2`, `t0` | `ntt_all` (the NTT of each polynomial), `ExpandA` from the public `rho`, `rho'' = H(K \|\| rnd \|\| mu)` | CT | trace test (the prologue is the same for every shape) |
| `PublicKey::verify*`, `verify_core`, `mldsa::verify` | none (public key, message, signature) | `ExpandA`, `SampleInBall` on the public `c~`, the hint decode (branches on the signature), the norm check, the final `c~` comparison by `ct::eq` | VT by design (public data, section 3.6.3) | Wycheproof and ACVP vectors |
| `MlDsaKey` `Drop`, `Vector` `Drop`, `Secret` guards | every secret above | `fill(0)` and `black_box` (`ct::zeroize` or `wipe_i32`) | best effort, as the rest of the crate | `noleak::every_type_that_owns_key_material_is_wiped_on_drop`, `mldsa::tests::wipe_zeroes_a_vector_and_a_vector_is_wiped_by_drop` |

Residue, not timing (hygiene, as R4 above): the compiler's own copies of the `[i32; 256]` temporaries on the stack (`Signer::attempt` builds each `cs1`, `cs2`, `ct0` in a local array that it wipes by hand before the function returns, but a spill is not reached), the
hash outputs `ctilde` and `w1e` (the first is public once the signature is released; `w1e` is held in a `Secret`), and the signature buffer, which is public.
## SLH-DSA (2026-12-19, `docs/notes/slhdsa.md`)

Read in full for `src/slhdsa.rs`. The secrets are `SK.seed` and `SK.prf` (and the signing randomness `opt_rand`, which is public once the signature is released). They enter only as an operand of a hash (`PRF`, `PRF_msg`); there is no arithmetic on them, no index by them and no table. Questions 1 to 9 above:

1. Index on a secret: none. **The FORS leaf indices, the WOTS+ digits, the tree address and the leaf (key pair) index all derive from `H_msg(R, PK.seed, PK.root, M)`, whose inputs are the randomizer `R` (released in the signature), the public key and the message: public.** The verifier recomputes the same digits from the signature. Indexing, branching and trip counts on them are therefore not a leak (the same argument as `lms`, above). `PRF_msg` is keyed by `SK.prf`, but its output `R` is released and `H_msg` is a one-way function of it.
2. Branch on a secret: none. The only branches are on parameter-set sizes, the public digits, the public tree index and the fips-mode gate. The `?` sites are on `Result`s of lengths and the policy.
3. Masks: not used. The verification compares `PK.root` by `ct::eq` (public, kept constant-time as house style), and the key import compares the recomputed root to the supplied one by `ct::eq` (the supplied key is secret).
4. Loop trip counts: `len`, `k`, `a`, `d`, `h'`, all parameter-set values, and the digits above (public).
5. Copies of a secret in a `Vec`: `SlhDsaKey` holds `Secret<Vec<u8>>` (the 4n-octet encoding, wiped on drop). The `PRF` output is a `Secret<Node>`; the WOTS+ chain start is wiped after each chain (`chain` zeroizes its temporaries); the HMAC states of `PRF_msg` are finalized with `finalize_wiping`.
6. Wipes: every secret temporary above; `?` returns between a derivation and a wipe do not occur.
7. Not applicable.
8. The timing harness was not run: the claim is structural (hash-only use of the secret).
9. Inventory: `src/slhdsa.rs` is class `secret`, 78 branch sites, 2 `ct::eq` sites.

Residue, as for the other hash-based signers: the compression-function stack temporaries inside `sha2`/`sha3` that hold `SK.seed || ADRS` blocks are those modules' own.

## Stateful hash-based signatures (2026-12-06, `docs/notes/pq.md`)

Read against the questions above when the signing half of `lms` (and, with it, of `xmss`) was added.

1. Index on a secret byte: none. The seeds enter only as the last operand of a hash; `coef` indexes the digits of the message hash `Q || Cksm(Q)` (public: `C` and the signature carry everything that determines it), the node numbers are the leaf number `q` (public) and its ancestors.
2. Branch on a secret: none. The loops run `a` times (a digit of `Q`), `2^w - 1` times (the parameter set) or `p` times; `take_index` and `enter` branch on the store's reply and the global index, which is public.
3. Masks: not used; there is no secret-dependent select.
4. Loop trip counts: parameter-set sizes, the digits of the public message hash, the tree height.
5. Copies of a secret in a `Vec`: the signature `Vec` holds the released chain values only; `Secret` (a fixed array) holds each seed; `LevelSeed::new` and `Tree::build` copy a seed into a new `Secret`, each wiped on drop.
6. Wipes: the chain temporaries (`ct::zeroize` after each chain), the derived-seed temporaries in `generate` and `enter`, `Secret::drop`. The `master` slice the caller passes is the caller's to wipe. A `?` return between a derivation and its wipe cannot occur (no `?` there).
7. Not applicable (no RSA).
8. The timing harness was not run: the claim is structural. The randomized message hash and the chain are not secret-dependent in time; the measured claim would need the harness extended to a signer.
9. Inventory updated: `src/lms.rs` is class `secret` with 127 branch sites and 2 `ct::eq` sites (the verification half's comparisons); the signing half has none, it compares no secret.

## Added with the FIPS mode (`fips-mode`)

`src/fips.rs` holds gates and no secret: it reads the mode switch, the record of passed self-tests and the error state,
all public. The gates added to the other modules branch on the switch, on lengths, on public key sizes, on the hash
implementation in use and on the verdict of a self-test. Two compare a value that is secret or may be: ML-DSA refuses
signing randomness other than 32 zero octets with `ct::eq`, and the pair-wise consistency tests of ECDH, FFDH and
ML-KEM compare two shared secrets with `ct::eq`; the branch is on the verdict, which is public. Each gated function
that a self-test needs was split into a gate and an `_unchecked` body; the bodies are unchanged.

## In-place finalizers (2026-12-16)

The item left open in "Wiping of temporaries": a hasher or keyed `Hmac` that absorbed a seed or a key and was then moved
into `finalize(self)`. The callee's copy was wiped by `Drop`; the place the value was moved from was not, and
`Hmac::finalize` destructured `self` into two more locals. Whether the compiler passes a by-value argument by address or
copies it is its choice, differs between debug and release, and cannot be seen from safe Rust.

What changed (public additions only; every by-value function keeps its signature and result):

* `Hash::finalize_reset(&mut self) -> Digest`, a provided method with overrides in `Sha1`, `Sha224` to `Sha512_256`: it
  finishes where the hasher lies, wipes the state and puts the initial value back (`Block::finish` now also resets its
  length counter, so the block is fresh). The provided body (`mem::replace` then `finalize`) is what an outside
  implementation and `Md5` get; it wipes the copy it finishes and not the place it was moved from. `Hash::digest`
  uses it.
* `Hmac::finalize_wiping(&mut self)`: both hash states are finished in place and left fresh and unkeyed. The value must
  not be used for another tag (it would compute a plain hash); key a new one or clone a keyed one first. `finalize`,
  `verify` and `mac` use it, so the destructuring moves are gone. The FIPS gate is in `finalize_wiping`; the
  `short_key` flag is left as it was.
* `Sha3_*::finalize_reset(&mut self)`; `Shake128/256::finalize_into(&mut self, out)` and
  `finalize_xof_with(&mut self, f)`, which hands the closure the output side in place and wipes the state afterwards
  (on the closure's return; a panic unwinds through `Drop`, which wipes too). `Shake*` now holds its `Xof`, so no copy
  of the sponge is made to start squeezing; `finalize_xof(self)` moves that field instead of cloning the sponge, which
  also removes a second live copy. The one-shots (`sha3_256`, `shake256`, `Hash::digest`) use the in-place forms.

Call sites moved to them: LMS `LmHash::finish` and XMSS `KeyedHash::finish` (now `&mut self`; every key-derivation, PRF
and chain hash of both, verification included, because the type is shared); `hkdf::extract` and `expand` (the PRK and each
block's keyed clone); `Hmac::new` for a key longer than the block; the HMAC of `fips::HmacSha*` that RFC 6979 uses; the
SHA-512 of Ed25519 (`finalize_reset_unchecked`); ML-DSA `h_into` and `rej_bounded_poly` (the secret seed `rho'` stays in
the sponge until the closure returns, and it is wiped on the error return as well); ML-KEM `prf`, `hash_g` and the
implicit-rejection `J`. Left by value on purpose: ML-DSA `rej_ntt_poly`, `sample_in_ball`, ML-KEM `sample_ntt` (public
seeds), the message pre-hash of HashML-DSA (public message), and the self-tests (public vectors).

What a by-value move still copies, and what no safe-Rust test can see:

* A caller that moves a hasher into `finalize(self)`, `Hmac::finalize` or `finalize_xof(self)` still gets whatever copy
  the compiler makes; only the callee's copy is wiped. The in-place forms are the way to avoid it, and outside callers
  (`tlskit`, `sshkit`) have to switch to them.
* `Hmac::clone()` for HKDF-Expand and the TLS PRF is a copy of the keyed state by design; each clone is wiped by the
  in-place finish, the original by `Drop`.
* The returned `Digest` or `[u8; N]` is a by-value return of a secret-derived value (a `Digest` wipes on drop; a bare
  array is the caller's). `Hmac::mac` and `Hash::digest` return one.
* Wiping is still `fill(0)` plus `black_box` and a fence, not a volatile store; registers and spilled stack slots (the
  compression working variables, the lanes `xor_in` builds) are not reached. A wipe cannot be read back from safe Rust:
  the tests below check what the caller can observe, that the object the caller holds is fresh afterwards, not that a
  stale copy elsewhere is gone.
* The scan for dead stack and freed heap that the note describes needs `unsafe` and was not repeated.

Tests (all inside `src/`, because they read private state): `hash::tests::the_provided_finalize_reset_...`,
`sha1::tests::finalize_reset_wipes_the_hasher_in_place`, `sha2::tests::finalize_reset_wipes_the_hasher_in_place` (every
type, lengths around both padding boundaries, initial value back, block fresh, reuse gives the hash of nothing),
`sha3::tests::the_in_place_finishers_wipe_the_state` and `finalize_xof_with_wipes_after_the_closure` (state and position
zero), `hmac::tests::finalize_wiping_leaves_no_keyed_state` (both states finish to the empty hash, short, exact-block and
over-block keys) and `lms::tests::finish_leaves_the_hasher_wiped`, `xmss::tests::finish_leaves_the_hasher_wiped` (every
engine). Removing the initial-value reset in `sha2` and the wipe in `sha3` once each made the `sha2`, `sha3`, `hmac`, `lms` and
`xmss` tests fail (the last three through the finishers they call); the `hash` and `sha1` tests were not mutated. The branch-site and `ct::eq` counts of
`tests/secret_flow.rs` did not change.

## Hashes and derivations added 2026-12-18

Read line by line against the questions above: `md4`, `md2`, `blake2`, `cshake`, `prf`, `pbkdf2`, `kbkdf`, `ikeprf`,
`tlsprf`, `sshkdf`, and the `Sha512T` addition and the `Hash` implementation of the SHA-3 types in `sha2` and `sha3`.
The branch sites are all on public quantities: the length of the input, the position in a block, the iteration count,
the requested output length, a parameter such as `t` of SHA-512/t, the last-block flag of BLAKE2. None is on a byte of a
password, a key or a message. Two findings:

* **`md2` indexes a 256-byte table by a value derived from the message** (the checksum and every round: `S[c ^ L]`,
  `S[t]`). That is a secret-dependent memory index, which the algorithm is made of; the module says in its header that it
  makes no constant-time claim and is for interoperability with old data. It has no branch on the data.
* **`cshake` has one `ct::eq`**, the tag comparison of `Kmac*::verify`; the recomputed tag is held in a guard. The
  state of a `Kmac`, a `Blake2*` and a `Md4` is overwritten on drop and by the in-place finalizers.

The compression functions of `md4` and `blake2` are XOR, AND, NOT, addition and fixed rotations of whole words, with
the message words picked by public tables (`SIGMA`, the word order of MD4's rounds 2 and 3). `pbkdf2`, `tlsprf`,
`sshkdf`, `kbkdf` and `ikeprf` hold every intermediate value (`U_j`, `T_i`, `A(i)`, `K(i)`, the key so far of the SSH
KDF) in a `ct::Secret` that is wiped on every exit; they refuse to run in the FIPS mode, so the self-test question
does not arise. No disassembly was read.


## Block ciphers of round 8 (2026-12-19)

Read line by line against the questions above: `camellia`, `aria`, `seed`, `kuznyechik`, `magma`, `rc2`, `cast128`, `rc5`,
`mgm`, `sbox` and the generic `GcmWith` of `gcm`. Every branch site is on a public quantity: the key length (which picks
the round count and the schedule), the round or position index, the direction of the call (`decrypt`), the block size
`n` of MGM, and the length and emptiness checks of MGM. None is on a key, block, nonce or tag octet. The branches of
`kuznyechik::gmul`, `r_step` and `matrix` run in constant evaluation only (`static L_MATRIX`, `static C`); no call of them
is reachable at run time. `mgm` has one `ct::eq`, the tag comparison of `open_detached`, which runs before any plaintext
is produced. `gcm` gains three branch sites (`?` in `from_cipher` and `GcmWith`); `ct::eq` is unchanged.

**The table lookups are the finding.** Camellia, ARIA, SEED, CAST-128 and RC2 are defined by S-boxes or a permutation table
of 256 entries, and Kuznyechik's S-box and Magma's eight nibble boxes by tables as well; a table read at a secret index is
the cache-timing leak of table AES. Each one scans the whole table with masks through `src/sbox.rs`
(`lookup8`, `lookup32`, `lookup_small`), and the linear layer of Kuznyechik is a 128 by 128 bit matrix applied by masks, not
the log table of the RFC. The justification per cipher is in `docs/notes/constant-time.md` (Block ciphers of round 8). The
cost is speed, which is listed there. No disassembly was read, so what the optimiser did with the masks is unverified.

## Round 10 additions to the inventory

Re-read for this table, all on public values: `bignum.rs` (+13): the Miller-Rabin set-up, the fixed-base lookup and the random-base loop of
`is_probable_prime` and `is_probable_prime_random`, which test a number the caller published (a group's `p`, `q`; documented variable time).
`dh.rs` and `dsa.rs` (+4, +9): `validate_strong_random` (the primality verdict on public numbers) and, in `dsa.rs`, the `sign-verify`
check, which branches on whether the signature just made verifies (a public verdict about public bytes) and, in test builds, on the fault
flag. `ecdsa.rs`, `ecdsa_binary.rs`, `ed25519.rs`, `ed448.rs` (+5, +5, +3, +3): the same check, the test-only fault flag and the digest
length of the FIPS verification gate (`approved_digest_len`, a public length). `pbes.rs` (+7, one `ct::eq`) and `pkcs12.rs` (+2): the policy
forms: the comparison of the MAC is `ct::eq`; the branches are on policy fields and public parameter sizes. `fault.rs` is test-only
(thread-local flags) and holds no secret.

## Round 12 (2026-12-19): `rc4`, `x963kdf`, `x942kdf`, `x9der`, and `hkdf`

* `rc4.rs` (6 branch sites): the `fips::restrict`, the key-length test (public) and the `for` loops over `0..256`, over the discard
  count `n` and over the data; none branches on a key octet or a state octet. **What it does with secrets is not constant time:**
  `S[i]`, `S[j]` and `S[S[i] + S[j]]` index the 256-octet table by secret values, in the key schedule and per output octet
  (cache timing; `docs/notes/constant-time.md`, "RC4"). The state is a `ct::Secret`, wiped on drop, and the swap and the output octet
  are plain locals.
* `x963kdf.rs`, `x942kdf.rs` (20 and 13 branch sites): the secret `Z` or `ZZ` is only hashed (`update`); branches are on the
  lengths of the inputs and of the output, the counter loop, and the `fips-mode` gate. The DER of `OtherInfo` is built in a
  `ct::Secret<Vec<u8>>` because `suppPrivInfo` may be secret; the builders branch on field presence and length, which are public.
  `derive_unchecked` holds no intermediate besides each digest (`Digest` wipes on drop).
* `x9der.rs` (public): DER length and tag writers, and the object-identifier content check, over public values.
* `hkdf.rs`: the PRK length test was removed from `expand_unchecked`; under `fips-mode` it is one comparison on the PRK length
  (public) in `expand`, and the policy's check is in `Policy::check_hkdf_prk` on lengths only. Branch sites stay at 13.
## Round 12 additions to the inventory (2026-12-19)

`bignum.rs` (+6): `Uint::rem_odd_fixed_width` (a width check, and the `?` of the modulus set-up, the copy and the final `from_limbs`), `Uint::mod_exp_secret_octets_rem` (the `?` of two `Mont::new`, the ladder and the final `from_limbs`) and `Mont::rem_fixed`/`reduce_wide` (no branch): each is an error return on a public width or an even or tiny public modulus; no branch reads a value of the dividend. `dsa.rs` (-1): the `?` that followed `w.rem(&q)` is gone with the long division.

## Cofactor ECDH and the `_with_public` signers (2026-12-19)

`gf2m.rs` (+3, 70): `ecdh_cofactor` and `ecdh_cofactor_under_policy` add three `?`, on the FIPS gate and the two policy checks (public).
`ecdh_with_doublings` is the old `ecdh_unchecked` body with `for _ in 0..doublings` over `COFACTOR.trailing_zeros()`, a constant of the curve (1 or 2), applied
to the secret-dependent point `d * Q` by `BinCurve::double`, which has no branch; the identity test is the same let-else on `Z = 0`
as before and `d * Q` is never the identity for a validated peer. The point stays in a `ct::Secret` across the doublings.
`ecdsa.rs` (+8, 65) and `ecdsa_binary.rs` (+7, 102): `self_check_with` is the old `self_check` branch (the verification outcome, on
public data) with the public key as a parameter; `sign_deterministic_gate` is the FIPS gate of `sign_deterministic` moved, not
changed; `sign_deterministic_with_public`, `sign_with_nonce_with_public` and the `_under_policy` form add `?` on the same errors
as their plain twins (a nonce or `r`, `s` outside the range, which the plain signers already branch on) and on policy checks.
No branch reads the private scalar or the nonce. `public` is the caller's, public by definition; a wrong one only makes the check fail.
## Round 13: `xchacha`, `xts`, `sm3`, `sm4`, `ripemd`, `whirlpool` (2026-12-20)

Each new branch site was read; none is on a secret.

* `xchacha.rs` (12 sites, 0 `ct::eq`): `hchacha20` is add, rotate and XOR on a word array, with no branch (the 10 double
  rounds are a loop counter). The sites are the `?` of the key and nonce length checks (public), the `#[cfg(feature = "fips-mode")]`
  `restrict` (a constant) and the `?` on the inner `ChaCha20Poly1305`. The tag comparison is the inner AEAD's `ct::eq`. The
  subkey and the intermediate state are wiped `ct::Secret` guards; the raw `hchacha20` return value is an array the caller wipes.
* `xts.rs` (28 sites, 1 `ct::eq`): `double` (the multiplication by alpha) is a shift and a `0x87 & carry.wrapping_neg()` mask, not a
  branch on the top bit. The sites are the length checks (`buf.len() < 16`, `b == 0`, the ciphertext-stealing split: the data
  unit length is public by definition, it is the sector size), the `decrypt` flag (public), the `?` of `mode_gate` and of the
  checks. The one `ct::eq` compares the two key halves at construction to set `halves_equal`; its result is only
  the policy's input and is not secret-dependent control flow beyond that bit (an observer learning that the halves are equal
  learns nothing a caller who built `K1 || K2` does not know). The masks `T_j` are wiped after each batch.
* `sm3.rs` (2 sites): the rounds `j < 16` selector of `T`, FF and GG is a loop counter (public); the message
  words are never branched on. The 68-word expanded message and the state are wiped.
* `sm4.rs` (5 sites): the `decrypt` flag selects the round-key order (public); the `?` of the key length check; no branch on a
  round key or a block octet. The S-box is a 256-entry table indexed by a secret octet: **every lookup scans all 256 entries and
  selects by mask** (`crate::sbox::lookup8`), as `seed`, `camellia` and `aria` do, so no address depends on a secret.
* `ripemd.rs` (14 sites): `f(i, ..)` is a `match` on the round function index `i` (a loop counter, public); `right` selects the line
  (public); the buffering `if`s are on the public length. No table is indexed by data: the message-word order `R`/`RP` is a
  constant permutation indexed by the step number.
* `whirlpool.rs` (10 sites): the S-box is evaluated from three 16-entry mini-boxes by `lookup_small` (a masked scan of 16
  entries), not from a 256-entry table indexed by the data; the matrix product `theta` uses `xtime` with a `wrapping_neg` mask and
  indexes the product array `mul[...]` by `C[(j + 8 - k) % 8]`, the **public** matrix entry, never by a data octet. The remaining
  sites are the buffering `if`s on the public length.

What is not claimed: the compiler may turn a masked scan into an indexed load (the caveat of `sbox.rs`); nothing was measured.

### SM2 (`sm2.rs`, 68 branch sites, 1 `ct::eq`)

The sites are in four groups. (1) `?`, `ok_or` and length and range checks on **public** values: key, point, signature and ciphertext lengths, the identity length, coordinates below `p`, `r` and `s` in range (verification is
variable time on public values). (2) Checks that reject a **secret** only in an event of probability about `2^-256` and that the standard says to answer by drawing another value: the nonce outside `[1, n - 1]`, `r = 0`,
`r + k = n`, `s = 0`, a nonce whose `kG` is the point at infinity, and a key stream of all zeros in encryption and decryption (`2^-8 len`); an attacker who sees the refusal learns only that the draw was bad. (3) The private key range check
in `SecretKey::from_bytes` (`d` in `[1, n - 2]`): it runs once, on the caller's key, and reveals only that a key is invalid. (4) The ciphertext check value `C3` is compared with `ct::eq` and nothing is returned on a mismatch; the
layout switch is on public data. No branch is on a bit of `d`, of a nonce or of a shared point; the scalar multiplications are the engine's constant-time `mul`, the signing products are Montgomery operations on guarded limbs.
## SSH ciphers (2026-12-19): `blowfish`, `twofish`, `serpent`, `idea`, `bcrypt_pbkdf`, `sshchacha`

Read line by line against the questions above.

* `blowfish.rs` (8 branch sites): the branches are on the key length (`new`), the presence of the salt in `expand` (public: the
  bcrypt entry points pass it, the standard schedule does not), the cyclic position of `stream_word`, the round loop and the
  direction. **The table indexes are the exception, by decision**: `f` indexes four 256-word tables by octets of the data and
  the key schedule does so by octets derived from the key. That is a secret-dependent memory access, not a branch, and it is
  documented as such (`docs/notes/constant-time.md`, "Blowfish"); the module claims `vt`.
* `blowfish_tables.rs` (public): 1042 constant words, the hexadecimal digits of pi, generated by `tests/data/blowfish_pi.py`.
* `bcrypt_pbkdf.rs` (16 branch sites): branches on the lengths and the round count (public), the stride loop and the
  `dest >= total` bound of the interleave (public); the passwords and the digests only go into SHA-512 and Blowfish. The same
  `vt` as Blowfish. SHA-512 digests of the password and the chained blocks are `ct::Secret`s, wiped on drop.
* `idea.rs` (11 branch sites): the key-schedule loop bounds and the first-and-last-round case of the decryption keys are
  public. The multiplication modulo 65537 is branch-free (the 0 = 2^16 rule and the final correction are masks) and the
  inverse is a fixed-exponent power, so no key or data octet reaches a branch or an index. There is no table.
* `serpent.rs` (13 branch sites): `apply_box` branches on the **table** (`v` and its image are public constants of the
  specification), never on the data lanes, which meet only AND, OR and NOT; the rest are the key-length check and loop
  bounds. No table is indexed by a secret.
* `twofish.rs` (8 branch sites): `gf_mul` branches on a bit of the matrix element (a public constant) and doubles the secret
  operand by a mask; the 4-bit `q` tables are read through `sbox::lookup_small` (a full scan); the `h` layers branch on `k` and
  the layer index. The `g` function is computed per call, so there is no key-dependent S-box table at all.
* `sshchacha.rs` (18 branch sites, 1 `ct::eq`): the branches are on lengths (`aad_len` against the buffer, the key length) and
  the `fips-mode` gates; the one `ct::eq` is the tag comparison in `open`, which runs before any plaintext is produced. The
  Poly1305 one-time key is a `ct::Secret` wiped before the tag is finished.
