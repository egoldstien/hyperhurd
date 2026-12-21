# Where a secret reaches a branch, an index or a variable-time operation

Review of `src/` at `c6091dd` (main, after `aes-speed`, `pk-speed`, `wipe`, `hash-speed`, the record layer including its
CBC path, the three engines, `resume`/`exporter`, `sigverify` and the fixed-width RSA path), for the M8 row "A reviewed
list of every place a secret value reaches a branch, an index or a comparison" and, with `docs/notes/constant-time.md`,
the M2 row `bignum::secret_operations_are_constant_time`. The earlier version of this note was written at `6c5e5c5`,
before most of that code existed; every table below was redone against the current source.

Method. Read in full, line by line: `ct`, `aes`, `gcm`, `chacha`, `cbc`, `hash`, `hmac`, `hkdf`, `prf`, `sha1`,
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

Main moved while this was written (`046673b`, record-version policy, `docs/usage.md`). The diff of `src/` since `c6091dd` was
read for secret handling: it adds the record version policy and content-type and length checks on header fields and on
the (authenticated) inner-plaintext length, in `record.rs`, `record_dtls.rs`, `record_tls12.rs`, `record_tls13.rs`, `tls.rs`,
the engines and `dtls.rs`, and a `sigverify`/`resume` addition with no new comparison of a secret. `open_cbc`, the padding check
and every `ct::eq` site are unchanged. The inventory counts below are those of the merged tree.

## Findings at `c6091dd`

Real ones first. None is a demonstrated key-recovery timing leak; each is reported, none is changed (the brief was a
review and a measurement, and each of these is an owner decision).

* **R1. `Tls13Receiver` scans the inner plaintext from the end (`rposition(|&b| b != 0)`), so the time depends on the
  padding length** (`src/record_tls13.rs`, after the AEAD open). RFC 9846 section 5.4, paragraph 4 requires the scan
  from the end, and it runs on authenticated plaintext that the key holder wrote, so it is not an oracle for an
  attacker who does not hold the key. What it gives away is the padding length (and so the content length within the
  ciphertext length that is on the wire) to a local observer who can time the receiver, which defeats the purpose of
  record padding against that observer. A masked scan over the whole inner plaintext would cost up to 16 KiB of work per
  record. Decision for the owner; the note records the position rather than a fix.
* **R2. `Uint::mod_exp_secret` is `pub` and returns a trimmed `Uint`** (`Self::from_limbs(limbs.to_vec())`), so its
  result leaks the number of leading zero limbs of a secret result in time. Nothing in `src/` calls it on a secret
  (the RSA path uses `rsa_private_block`, which keeps fixed width), but its documentation does not say that the
  result is variable-time. A doc sentence or `pub(crate)` closes it.
* **R3. `RsaPrivateKey::decrypt_pkcs1_v15` is still `pub`** (the old D5): a variable-time padding parse
  (`position`, early `return`), documented as oracle-shaped. `src/` does not call it (the TLS 1.2 server calls
  `decrypt_pkcs1_v15_fixed`); `tests/audit_rsa.rs`, `tests/rsa.rs`, `tests/wipe.rs`, `tests/wycheproof.rs` and `tests/robustness.rs` do. Still an owner decision.
* **R4. Residue, not timing** (hygiene, each low): `Handshake::refresh_expected_finished` and the line that sets
  `expected_server_finished` replace a `Vec` holding a valid `verify_data` without wiping the old allocation;
  `CookieGenerator::verify` drops each recomputed cookie unwiped; the TLS 1.3 engines `clone()` traffic secrets out of
  `self.secrets` (every clone is a `Secret`/`Digest` that wipes on its own drop, so this is only a longer
  lifetime); `Ticket13` and `Session12` carry a `resume::Secret`, which is `Clone` (each copy wipes itself).
* **R5. The old note was stale in four places**, now corrected: the EC multiplier is a 4-bit window with a masked scan of
  all 16 entries (`weier::Curve::mul`, `select_entry`), not double-and-add-always; verification uses the new variable-time
  `Curve::mul_add_vartime` on public values only (it skips zero windows and indexes its table by the digit, by
  design); AES is bitsliced, with no S-box computation per byte and no mask; GHASH is a carry-less product by integer
  multiplication, with no per-bit mask.

### Resolution of R1 to R4 (branch `ctsend`, 2026-12-04)

Each finding was either fixed or its limit written down. Evidence for each is a unit test, a known-answer test or a
timing run; the mutation that shows the test can fail is named.

* **R1, fixed.** `Tls13Receiver::read` finds the content type with `last_nonzero` (`src/record_tls13.rs`): every
  octet of the inner plaintext contributes `(index + 1)` if it is non-zero and `0` otherwise, and the answer is the
  maximum, so the work is a function of the record length (public: it is on the wire) and not of the padding length. No
  mask behind `black_box` is needed and the loop vectorises; the cost on a 16 KiB ChaCha20-Poly1305 record is about
  5 microseconds on a 22 microsecond receive (the first, per-octet-mask version cost 12 and was replaced). The one
  branch is on "no non-zero octet at all", a protocol violation by the authenticated sender. Tests:
  `record_tls13::tests::last_nonzero_agrees_with_rposition` (the same answers as `rposition` on every shape and at six
  positions of a 16 641-octet buffer), and the timing run `constant_time::measure_tls13_record_padding_length` (content
  16384 and padding 0 against content 384 and padding 16000, same ciphertext length): `max |t|` 5.3 against a threshold
  of 10, resolution 15 ns; with the original `rposition` put back, the same run saw the leak, `|t|` 363.7, a
  2.9 microsecond (11.6 percent) difference. Mutation reverted.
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
* **R4, fixed where it was a one-line wipe.** `refresh_expected_finished` (`tls12_resume.rs`) and the line that sets
  `expected_server_finished` (`tls12.rs`) wipe the previous allocation before replacing it; `CookieGenerator::verify`
  wipes each recomputed cookie after the compare. Not changed: the `clone()` of traffic secrets and the `Clone` of
  `Ticket13`/`Session12` (each clone is a self-wiping guard; the cost is only lifetime).

Checked and found as claimed (not findings): the CBC record path does the same work for every padding length (a
counting hash proves the hash work in a unit test, and the harness found no timing difference over 512-octet records
with padding 0 against 255, or valid against invalid); `ct::eq` is the only comparison of a MAC, tag, Finished value,
binder or cookie, and every one of them calls it after a length check on public lengths; the RSA key-transport
decrypt (`decrypt_pkcs1_v15_fixed`) takes no branch on the decrypted block (masks only) and the version octets are
overwritten unconditionally; no `Vec` is grown, `resize`d or `clone`d from a secret length.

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
| D5 `decrypt_pkcs1_v15` | not removed (owner) | documented as oracle-shaped and local-use only; `decrypt_pkcs1_v15_fixed` is the documented safe form. `tests/tls12_support/mod.rs` (a test server) and `tests/rsa.rs` call the generic one, so making it `pub(crate)` would first need the test server moved to the fixed form. |
| D6 `expected` tags | fixed | GCM and ChaCha20-Poly1305 `open` hold the recomputed tag in a guard. `lt_vartime` is renamed `lt` with an honest doc. Hash working variables and CBC temporaries are untouched. |

**What wiping means here.** `unsafe` is forbidden, so there is no volatile store: a wipe is `fill(0)`, then
`black_box`, then a compiler fence, the same as `ct::zeroize`. It reaches the guarded value and nothing else:
not a register or stack slot the compiler copied it to, not the products inside `Field::mul`, not a `Vec`'s
earlier allocation after growth, not what a caller's `Hmac` keeps. A compiler that can prove the buffer dead
may still elide it; nothing here proves otherwise.

**Observability.** Wiping cannot be read back from safe Rust. Under `cfg(test)` every guard that drops records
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
| `cbc` encrypt, decrypt | CT | chaining is xor only; decrypt batches 32 blocks through the 4-lane bitsliced core |
| `cbc::check_tls12_padding` | CT | fixed 255-position scan, masks behind `black_box`; `valid` and `padding_len` are secret-derived and the caller must not branch before the MAC compare |
| `record_tls12` CBC `open_cbc` | CT in structure | MAC computed at every one of up to 256 candidate lengths, the real one selected by mask; the hash work is counted by a unit test; failure and success differ only in a wipe versus a `truncate` (measured: no difference seen) |
| `gcm` | CT | carry-less product by `u64` multiplies over bit-masked operands (no table, no per-bit mask); tag compare is `ct::eq`; plaintext released only after the tag check |
| `chacha`, `poly1305` | CT | add, rotate, xor, 32x32 to 64 multiplies (platform); final reduction by a mask behind `black_box` |
| `sha1`, `sha2`, `Block` | CT | indices are round numbers and lengths; the only tables are `K256`/`K512`, indexed by round number |
| `sha3` (Keccak-f, the sponge) | CT | the 17 branch sites are loops and `min` over the rate position and the input and output lengths, which are public; the permutation indexes fixed lane positions and the constant tables by round and lane number; read 2026-12-06 with the module, not re-read against disassembly |
| `lms` verification (`verify`, `verify_lms`, `Verifier`, `verify_lmots`) | VT, public only | handles the public key, the message and the signature only; the branch sites of the verification half are length checks, loops over the parameter set and the tree path, and the early exits of a refusal; the final root comparison is `ct::eq`; read 2026-12-06 with the module |
| `lms` signing (`HssPrivateKey`, `Tree`, `LevelSeed`) | CT in the seeds, public elsewhere | the seeds (`SEED`, the derivation roots) are used only as hash input (`x_q[i] = H(I \|\| q \|\| i \|\| 0xff \|\| SEED)`, the child-tree derivations): no branch, index or loop count depends on a seed octet, and the hash functions are the constant-time ones above; the data-dependent work (the number of chain steps `a`, the leaf `q`, the authentication path) is a function of the message hash and the index, which are in the signature and so public; the WOTS chain values start secret and are wiped (`ct::zeroize`) after use, the temporaries holding a derived seed are wiped, `Secret` wipes on drop; read 2026-12-06 with the module, no disassembly, the timing harness was not run on it |
| `xmss` signing (`PrivateKey`) | CT in the secrets, public elsewhere | `SK_PRF`, `S_XMSS` and the derived WOTS+ elements are only hash input (`PRF`, `PRFkeygen`, `F`); no branch, index or loop count depends on one; the chain length, leaf and path are functions of `M'` and the index, which are in the signature; the elements and derived chain values are wiped after use, `Secret` wipes on drop; read 2026-12-06 with the module, not measured |
| `xmss` verification (`verify`, `verify_mt`, `Verifier`, `keyed_hash`) | VT, public only | handles the public key, the message and the signature only; the branch sites of the verification half are length checks, loops over the parameter set and the tree, the parity of the leaf index at each level of the path and the early exits of a refusal; the final comparison is `ct::eq`; read 2026-12-06 with the module |
| `hmac`, `hkdf`, `prf` | CT | key and output lengths public; `Hmac::verify` uses `ct::eq` |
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
| `resume::verify_psk_binder`, `dtls_cookie::CookieGenerator::verify`, the Finished checks | CT compare | `ct::eq` after a length check on public lengths; no engine calls `verify_psk_binder` (neither server resumes) |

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
| `Aes::new` | key | length `match` (16, 24, 32); schedule loop with `i % nk == 0` and `nk > 6 && i % nk == 4`; `rcon = xtime(rcon)`; `sub_word` through the same planes | yes, on key length and loop index | both public; words and round keys wiped |
| `run`, `encrypt_blocks`, `decrypt_blocks`, `encrypt_block`, `decrypt_block` | blocks | `chunks_mut(4)`, pack, rounds, unpack | the group size depends on the block count (public) | a fixed `rounds` loop; buffers wiped per group |
| `Drop` | round keys | `zeroize_u64` | no | |

Table lookups: none. `Backend::BitslicedConstantTime` matches the code. Early return on length: `Aes::new`.

### `cbc`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `encrypt_in_place`, `decrypt_in_place` | plaintext, key | xor, `Aes` block calls, 32-block batches; `len % 16` check | branch on length only | public; the stack batch holding plaintext is wiped, the `prev`/`block` temporaries are not (hygiene) |
| `write_tls12_padding` | none (padding is determined by the length) | `fill` | branch on length range | |
| `tls12_min_padding_len` | none | `%` on lengths | division by a public block length | |
| `check_tls12_padding` | decrypted record, in particular its last byte | early return `n < mac_len + 1`; reads `plain[n - 1]` and `plain[n - 2 - i]` for `i` in `0..255` with `if i + 2 > n { break }`; `lt_mask`; masked accumulate | no branch on a byte value; loop bound and indices depend on `n` (public) | Returns `valid` and `padding_len` (secret-derived; zero when invalid). The mask is behind `black_box`. `Tls12Padding::content_len` returns `None` for a record too short (a branch on a secret-derived length) but `src/` does not call it: `open_cbc` does its own arithmetic. |
| `lt_mask` | values below 2^63 | subtract, shift, negate, `black_box` | no | |

### `record_tls12` CBC path (`open_cbc`, `seal_inner`, `hmac_dispatch`)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `open_cbc` length checks | none | `split_first_chunk`, `body.len() % 16`, `< mac_len + 1` | yes, on the record length | public, visible on the wire |
| `open_cbc` decrypt and scan | record plaintext | `cbc::decrypt_in_place`, `check_tls12_padding` | as `cbc` | |
| `open_cbc` candidate arithmetic | `pad.padding_len` | `cmax`, `pmax = min(cmax, 255)`, `want = pmax - padding_len`, `content_len = base + want`; `u16::try_from(content_len).map_err(..)?` | the `?` is on `content_len`, which is below 2^14 for every record that passes the length check | the header's length field is HMAC input, not control flow |
| `open_cbc` MAC loop | secret-derived `want` | one running `Hmac`, `running.clone().finalize()` for every `i` in `0..=pmax`, `hit = mask_u64(i == want)`, masked accumulate into `expected` and `got` | no branch on `want`; indices `base + i + k` are public | the Lucky13 remedy: the hash work, memory pattern and control flow depend on the record length only. Unit test `cbc_work_does_not_depend_on_the_padding` counts octets absorbed, finalisations and padding positions scanned (a `cfg(test)` probe in `cbc.rs`) for SHA-1, SHA-256 and SHA-384, the success path against bad MAC, every padding position, oversized claims and padding 255, at five record sizes each, and checks the closed forms. |
| `open_cbc` verdict | MAC and padding verdicts | `ct::eq(expected, got)`, `mac_ok & pad.valid` (non-short-circuit), then one `BAD_MAC` | yes, on the combined verdict | public accept or reject; the failure path wipes `plain`, the success path `truncate`s |
| `seal_inner` CBC | plaintext, MAC key | MAC, `write_tls12_padding`, `encrypt_in_place` | branch on lengths | the padding is the minimum, determined by the length |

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

### `hash` (`Digest`, `Block`), `sha1`, `sha2`, `hmac`, `hkdf`, `prf`

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Digest::eq` | digest | `ct::eq` | no | |
| `Block::update`, `finish` | data (a key block, a PRF seed) | buffer by `used` and `total` | branches and indices on data length | public; `buf` wiped in `finish` and on drop |
| `sha1::compress`, `compress256`, `compress512` | message words, state | rotates, xor, add, `Ch` and `Maj` as boolean expressions; `if $t >= 16` is a macro-expanded constant; `K256`/`K512` indexed by round number | no secret index | `w` wiped; `a..h` not (hygiene). `sha1` and the 512-bit function were read this time (the old note could only assume them alike). |
| `Hmac::new` | key | `key.len() > block_len` chooses hash-then-pad; xor pads; pad buffer wiped | branch on key length | public length |
| `Hmac::finalize`, `verify`, `mac` | key | `ct::eq` for `verify` | no | `inner` and `outer` hash states wipe on drop |
| `hkdf::extract`, `expand` | PRK, IKM | `prk.len() < OUTPUT_LEN` check; counter loop `1..=255` zipped with `okm.chunks_mut`; `prev: Option<Digest>` | branches on lengths and the (public) loop count | `Digest` wipes on drop. |
| `expand_label_with_prefix`, `derive_secret*` | secret | `info` built in a fixed array; `ct::zeroize(out)` after copying to a `Digest` | branch on label lengths (public) | |
| `prf_parts`, `prf` | secret | `out.is_empty()` early return; `A(i)` chain of `Digest` temporaries | branches on lengths | |

### `mont` (`Field<N>`)

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `adc`, `sbb`, `mac` | limbs | `u128` arithmetic | no | `u128` multiply latency (platform) |
| `Field::mul`, `sqr` | both operands | CIOS loops over `N` limbs; final conditional subtraction `select(mask(hi \| (borrow ^ 1)), d, t)`; `sqr` is `mul(a, a)` | no | the conditional subtraction is masked, mask behind `black_box` |
| `Field::add`, `sub`, `reduce_once` | operands | trial subtract or add, `select` | no | same |
| `select`, `cswap`, `mask`, `is_zero_bit` | mask, limbs | and, or, xor; `is_zero_bit` is `((acc \| -acc) >> 63) ^ 1` | no | |
| `Field::pow` | base (secret); exponent (public) | 4-bit windows: `table[digit]` with `digit` from the exponent, `if digit != 0 { mul }` | yes, on exponent digits | the only caller is `inv`, with the exponent `m - 2`, a compile-time constant of the prime; the base is never branched or indexed on. A future caller with a secret exponent would be a bug. |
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

### `weier`, `p256`, `p384`, `p521` (macro `nist_curve_api`)

`p521` (branch `groups`) is the same macro over `Field<9>`; the only additions are `$top_mask` (the seven high bits of the first
octet are cleared in `from_random_octets`, a public constant per curve) and `limbs_to_be` writing the low `out.len()` octets.

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `Curve::add`, `double` | coordinates | complete RCB formulas over `Field` | no | no special case for identity or equal points |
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
| `ecdh` | key | `Curve::mul`, `to_affine`, `from_mont`; shared point, coordinates and plain `x` in guards | no | |

### `ecdsa`

The macro gained `EXCESS_BITS` and `drop_excess_bits` (a shift of the nonce candidate `T` by a **public** constant, 7 for P-521 and
0 for the others; the `if EXCESS_BITS == 0` branch is on a constant) and a long-form DER length (public data only). The nonce
candidate shift is straight-line code over all limbs.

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
| `sign_scalar` | `d`, `k` | `Curve::mul(k, G)`; `to_affine(..)?`; `is_zero_bit(r) == 1`; `inv(k)` by Fermat; `s = k^-1 (e + r d)`; `is_zero_bit(s) == 1` | yes, on `r == 0`, `s == 0`, identity | each has probability about 2^-256 and only rejects the nonce; no variable-time inversion of the nonce; `k`, `km`, `kinv`, `dm`, `sm`, `rp`, `y` in guards |
| `sign_with_nonce` | nonce | length checks; `in_range(&kl)` | yes, reject-only | |
| `sign_deterministic` | `d`, RFC 6979 state `K`, `V` | HMAC calls through the caller's `Hmac`; `while t.len() < $len`; `if in_range(&k)` else regenerate | yes: the generation loop and the retry | trip counts are fixed by lengths; the retry reveals that a rejected candidate (never used) was out of range (about 2^-32 on P-256), which RFC 6979 accepts; `kk`, `v`, `t` wiped, the key copy `x` and `k` in guards |
| `verify`, `verify_der`, `parse_der`, `take_integer`, `encode_der`, `x_matches_r` | none (public) | all VT, `mul_add_vartime` | yes | public; `x_matches_r` compares public field elements with `==` |

### `mlkem` (FIPS 203, 2026-12-06, `docs/notes/mlkem.md`)

Read in full with the module. The secrets are the decapsulation key (`s`, the hash and `z`), the seeds `d` and `z`, the message `m`, the noise
polynomials `y`, `e`, `e1`, `e2`, `r`, the decrypted message `m'`, `K'` and `K-bar`, and the shared secret. The 43 branch sites of `src/mlkem.rs` are:

| Function | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `ParameterSet` accessors (the `match self` sites), `by_params!` | none | choose `K` and the sizes | branch on the public parameter set | the set is part of the key's type |
| `pow_mod`, `bitrev7`, `ZETAS`, `GAMMAS` | none | the tables, evaluated at compile time from the definition | `while`, `if` | compile-time constants; compared with Appendix A by `computed_tables_equal_appendix_a` |
| `div_q`, `reduce`, `compress`, `decompress` | coefficients (secret) | multiply by `ceil(2^40 / q)` and shift; no `%`, no `/` by a runtime value | no | range proof in the doc comment of `div_q`; boundary cases in `division_by_q_is_exact_at_every_boundary` and `compress_and_decompress_match_the_rational_definition` |
| `csubq`, `add`, `sub`, `mul` | coefficients | mask from the borrow of a wrapping subtraction, behind `black_box` | no | no `if` on a value |
| `ntt`, `inverse_ntt`, `multiply_ntts` | polynomials | the butterflies | `while len`, `while start` on public loop variables; indices `j`, `j + len`, `zeta` index `k` are loop counters | no index depends on a coefficient |
| `byte_encode`, `byte_decode` | coefficients, key octets | bit packing with an accumulator | `while bits >= 8`, `while bits >= d`, `if idx < N`, `if d == 12` on the position and the public width | the values never reach a condition |
| `sample_ntt` (`while count < N`, `d1 < Q && count < N`, `d2 < Q && count < N`) | none at the point of use: the stream is `SHAKE128(rho \|\| j \|\| i)` | rejection sampling | VT in the output of SHAKE128 over public input | `rho` is the public seed of `ek` (FIPS 203 Appendix B); in key generation `rho` is derived from the secret `d` but is published in `ek` at once, so the number of squeezes reveals nothing `ek` does not |
| `sample_poly_cbd` | the PRF output | popcount of bit pairs by public positions, `x + q - y` through `csubq` | no | the bit index is a function of the coefficient number only |
| `k_pke_keygen`, `k_pke_encrypt`, `k_pke_decrypt` | `s`, `y`, `e`, `m` | straight-line over `0..K` | loops on `K` | `Secret` wipes every intermediate on every exit |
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

### Engines and protocol-level secret handling

| Site | Secret input | Operation | Branch, index, VT? | Why acceptable |
|---|---|---|---|---|
| `tls12::Handshake` server Finished (`tls12.rs`, `WaitFinished`) and `tls12_server` client Finished; `dtls` reaches the first through `Handshake` | verify data (PRF over the master secret and the transcript) | `body.len() != VERIFY_DATA_LEN` then `ct::eq(body, &expected)`; failure is `DecryptError` | yes, on the verdict | public accept or reject; the peer controls `body`, the secret is `expected` |
| `tls13::Handshake`, `tls13_server` Finished | `finished_verify_data` (HMAC under the finished key) | `ct::eq(&expected, body)` | yes, on the verdict | as above; the `ct::eq` length check is on public lengths |
| `tls13_server` HelloRetryRequest cookie echo | the cookie the server sent | `ct::eq(sent, echo)` | yes, on the verdict | the cookie is not a long-term secret |
| `resume::verify_psk_binder` | binder key (from the PSK) | recomputes the binder, `ct::eq` | yes, on the verdict | no engine calls it (no server resumption); constant-time on its own |
| `resume::Secret`, `Ticket13`, `Session12`, `MemorySessionStore` | PSK, main secret, ticket | wiped on drop; the store matches on server name and session id with `eq_ignore_ascii_case` and `==` | yes | the keys of the store are public (server name, session id); the store is client side |
| `tls12_resume` | main secret | `master_array`, `derive_key_block`, `finished_verify_data`; every `master` copy zeroised | no | R4 for the replaced `expected_server_finished` |
| `dtls_cookie::CookieGenerator` | the cookie secret | `Hmac::mac(secret, ..)` over a canonical encoding; `verify` computes up to four candidates (two buckets, current and previous secret) and ORs the `ct::eq` results with `\|=` (no short circuit) | `if let Ok(..)` on an address length (public) | all candidates are always computed; the secrets are wiped on drop and on `rotate` |
| `dtls_server::Server` | the cookie secret (inside `CookieGenerator`), the master secret and keys (inside `ServerHandshake`) | no comparison of its own: the cookie goes through `CookieGenerator::verify` and the client Finished through the `tls12_server` `ct::eq`; every branch is on public header fields (record version, epoch, content type, message type, `message_seq`, phase), the client address and the clock; the epoch-0 sequence number is public | no | reviewed against the questions below with no finding; the cookie `respond` path is stateless and its answer (HelloVerifyRequest or proceed) is the verdict, as for `dtls_cookie` |
| `tls12_server_resume::SessionCache12` lookups | the session id (a public identifier sent in the clear) and the cached main secret | `iter().find(\|e\| e.id == id)`, `any`, `retain` on the id | early exit on the id, which is public; the main secret is only copied out | not a finding: the id alone resumes nothing, since the abbreviated handshake needs the main secret for both Finished values (`tls12_server` `ct::eq`); the cached `master` is zeroised on drop |
| `tls12_server_resume` ticket sealing and opening | the ticket key, the main secret in the ticket plaintext | `TicketKey::seal`/`open` (AEAD, `ct::zeroize` of the plaintext copies); `Found::decode` branches on the version and `ems` octets only after the AEAD authenticated them | `open` returns `Option`, a public verdict | reviewed, no finding |
| `tls13_server_resume` ticket and binder | the ticket key, the resumption PSK | `open` (AEAD) then `decode`; the binder is checked by `resume::verify_psk_binder` (`ct::eq`) for the one chosen identity; the PSK and plaintext copies are zeroised | the binder verdict | reviewed, no finding; the identity index and the age window are public values |
| `sigverify` | none (public key, content, signature) | scheme classification, hashing, `rsa`/`ecdsa` verify | yes | public values only |
| `signer` (`RsaPssSigner`, `RsaPkcs1Signer`, `EcdsaSigner`) | the RSA private key, the P-256 or P-384 secret scalar, the PSS salt | `RsaPrivateKey::sign_pss` and `sign_pkcs1_v15`, `ecdsa::{p256,p384}::sign_deterministic` (RFC 6979 through `hmac`); the salt is drawn from the caller's `Random` and zeroised after the call | branches only on the scheme code point (public) and on the random source's verdict | reviewed, no finding; the file adds no comparison of a secret and keeps no copy of the key beyond the one the caller handed over |
| `tls12_server::premaster` (RSA key transport) | the decrypted premaster | `fallback = version \|\| random`, `decrypt_pkcs1_v15_fixed`, then the two version octets overwritten | no branch on the plaintext | the 1.2 construction of RFC 5246 section 7.4.7.1 (first form); RSA key exchange is itself off by default (decision D9) |
| `tls12_server::premaster` (ECDHE) | the ephemeral secret | `x25519::diffie_hellman`, `p256::ecdh`, `p384::ecdh` | the all-zero and identity checks reject only | |
| `record_tls13` open | the inner plaintext | `last_nonzero`: a maximum of `index + 1` over every octet after the AEAD open | no (one branch on "no non-zero octet", an authenticated violation) | R1: fixed |
| `record_tls12` AEAD open | | `aead.open(..)`, any failure is `BAD_MAC` | on the verdict | |
| `exporter` | exporter secret | `check(label, context, len)` (public); `hkdf::expand_label` or `prf` | branches on public lengths and label bytes | the secret is never branched on |
| `tls13_keys`, `hkdf`-based schedule | secrets | fixed-size `Secret`s, `expand_label`, `ct::zeroize` | no | |

### The specific items asked for

* **Public-input-only variable-time paths:** `ecdsa::{verify, verify_der, parse_der, encode_der, x_matches_r}`,
  `Curve::mul_add_vartime`, `PublicKey::from_sec1_uncompressed`, `RsaPublicKey::*` including `Uint::mod_exp` with
  `e = 65537`, all `bignum` arithmetic except the `secret_pow` family, `Mont::new`, `hex_limbs`, `dbl_mod`,
  `sigverify`.
* **`lt`** (was `lt_vartime`): the body is branch-free; callers branch on it only to reject.
* **Montgomery conditional subtractions:** `mont::Field::{mul, add, sub, reduce_once}` and `bignum::Mont::{mul, sqr}`,
  all masked, all behind `black_box`.
* **`black_box` reliance:** `ct::{eq, is_zero_u8, mask_u64, zeroize*}`, `mont::mask`, `bignum::ct_select` and the
  `Mont` masks, `cbc::lt_mask`, Poly1305's `keep_g`, the RSA fixed-decrypt mask. `aes` and `gcm` have no run-time mask.
* **Table lookups:** none indexed by a secret anywhere in `src/`: the S-box is computed on bit planes, GHASH has no
  table, the EC multiplier and the RSA ladder scan every table entry with masks, SHA-2 and ChaCha index by round number.
  The tables that exist are `K256`/`K512` (round constants, public index) and the 16-entry window tables (scanned, not
  indexed). The exceptions are the public-input ones: `mul_add_vartime`, and `Field::pow`, whose index comes from a
  public constant exponent.
* **Early returns on length:** `ct::eq`, `Aes::new`, `hkdf::expand`, `Aead::check`, `cbc::*`, `check_tls12_padding`
  (`n < mac_len + 1`), `open_cbc` (record length), `ecdsa` signature width, `rsa::decrypt_*` (`ct.len() != k`),
  Finished (`body.len() != VERIFY_DATA_LEN`). Each is a length visible on the wire.
* **Loop bounds that depend on a secret:** none. Closest: the retry `loop` in `ecdsa::sign_deterministic`
  (reject-only), `check_tls12_padding` (fixed 255, shortened only by the public `n`), `open_cbc` (fixed
  `pmax + 1` candidates), `secret_pow` (the public modulus width), `Field::pow` (public exponent), R1's scan (post-AEAD).
* **`Vec` growth that depends on a secret:** none. `Uint` trims and grows only in the VT operations (R2 and `private_op`
  name the places a result meets `trim`); `secret_pow` allocates every guarded vector at its final width.
* **Comparison functions:** `ct::eq`, `Digest::eq`, `Hmac::verify`, the GCM and ChaCha tag checks, the Finished checks,
  the binder check, the cookie check (CT); `rsa` verify (CT compare of public values); `Uint` `Ord`/`Eq` (VT);
  `PublicKey`'s derived `PartialEq` (VT, public); `ecdsa::verify`'s `x_matches_r` (array `==`, public); the session
  store's `==` on public keys.

## File inventory

The primitives moved to `cryptokit` (2026-12-12): their files have no row here, and their fingerprint is kept by
`cryptokit`'s `tests/secret_flow.rs` against its own copy of this note. The findings and the function by function
review above name them as they were read, in this repository. What stays of `cbc` is the TLS 1.2 padding, and of
`hkdf` the TLS labels; `hkdf::derive_secret` now takes HKDF-Expand's one block from the HMAC itself, with the PRK
length (public) as its only new branch. The two branch sites `record_tls12.rs` gained are `?` on the sealing
result, which fails only on a length. Eight more came with `max_fragment_length` (2026-12-13): the range check of
`set_max_fragment`, the choices of `record_limit` (all on negotiated public values) and one check of the plaintext
length against the negotiated maximum, made only after the record has authenticated; `open_cbc` is unchanged.

`spki.rs`, `pin.rs` and `base64.rs` came from `tlskit-pki` behind the feature `pki` (2026-12-13, D27). They read
certificates, public keys and pin texts and verify a signature: every value is public, a pin being the hash of a public key,
so the digests are compared with `==` and the base64 is not constant-time. No private key or other secret reaches them.

The fingerprint that ties this review to the source. `tests/robustness.rs::secret_dependent_branches_reviewed` recomputes
the last two columns from `src/` and fails on a difference, on a source file missing from the table and on a table row
with no file. Class: `secret` (reads or computes on secret values; a branch-site count is pinned), `engine` (handles
secrets through the primitives above; only the `ct::eq` count is pinned), `public` (public values only), `plan` (no
secret handling). Branch sites: occurrences of the words `if`, `match`, `while`, `loop`, `return`, `break`, `continue`
and of `&&`, `||`, `?`, `.position(`, `.rposition(`, `.any(`, `.all(`, `.find(`, `.contains(`, `.min(`, `.max(`,
`unwrap_or` outside `#[cfg(test)]`, comment lines skipped. `ct::eq` sites: calls of `ct::eq(` outside `#[cfg(test)]`.
A failure means the file changed since this review: re-read the change against "Questions to ask of any rewrite"
and then update the number. The fingerprint notices that code changed, not that the change leaks, and it does not
see a new `==` on a secret in an `engine` file.

| File | Class | Branch sites | `ct::eq` sites |
|---|---|---|---|

| `src/auth.rs` | public | - | 0 |
| `src/base64.rs` | public | - | 0 |
| `src/cbc.rs` | secret | 11 | 0 |
| `src/cnsa2.rs` | public | - | 0 |
| `src/dtls.rs` | engine | - | 0 |
| `src/dtls13.rs` | engine | - | 0 |
| `src/dtls_assoc.rs` | engine | - | 0 |
| `src/dtls13_assoc.rs` | engine | - | 0 |
| `src/dtls13_auth.rs` | engine | - | 1 |
| `src/dtls13_client.rs` | engine | - | 1 |
| `src/dtls13_flight.rs` | engine | - | 0 |
| `src/dtls13_handshake.rs` | engine | - | 1 |
| `src/dtls13_keys.rs` | secret | 14 | 0 |
| `src/dtls13_psk.rs` | engine | - | 1 |
| `src/dtls13_server.rs` | engine | - | 2 |
| `src/dtls_cookie.rs` | engine | - | 1 |
| `src/dtls_dual.rs` | engine | - | 0 |
| `src/dtls_server.rs` | engine | - | 0 |
| `src/dtls_frag.rs` | public | - | 0 |
| `src/dtls_timer.rs` | public | - | 0 |
| `src/error.rs` | public | - | 0 |
| `src/exporter.rs` | engine | - | 0 |
| `src/hkdf.rs` | secret | 8 | 0 |
| `src/lib.rs` | plan | - | 0 |
| `src/pin.rs` | public | - | 0 |
| `src/prf.rs` | secret | 4 | 0 |
| `src/record.rs` | engine | - | 0 |
| `src/record_dtls.rs` | engine | - | 0 |
| `src/record_tls10.rs` | secret | 56 | 0 |
| `src/record_tls12.rs` | secret | 117 | 1 |
| `src/record_tls13.rs` | engine | - | 0 |
| `src/resume.rs` | engine | - | 1 |
| `src/sigverify.rs` | public | - | 0 |
| `src/spki.rs` | public | - | 0 |
| `src/signer.rs` | engine | - | 0 |
| `src/tls.rs` | engine | - | 0 |
| `src/tls10.rs` | engine | - | 1 |
| `src/tls10_msg.rs` | public | - | 0 |
| `src/tls10_server.rs` | engine | - | 1 |
| `src/tls12.rs` | engine | - | 1 |
| `src/tls12_cbc.rs` | public | - | 0 |
| `src/tls12_events.rs` | public | - | 0 |
| `src/tls12_msg.rs` | public | - | 0 |
| `src/tls12_resume.rs` | engine | - | 0 |
| `src/tls12_server.rs` | engine | - | 1 |
| `src/tls12_server_resume.rs` | engine | - | 0 |
| `src/tls13.rs` | engine | - | 1 |
| `src/tls13_client.rs` | engine | - | 0 |
| `src/tls13_kem.rs` | engine | - | 0 |
| `src/tls13_keys.rs` | engine | - | 0 |
| `src/tls13_msg.rs` | public | - | 0 |
| `src/tls13_resume.rs` | engine | - | 0 |
| `src/tls13_server.rs` | engine | - | 3 |
| `src/tls13_server_resume.rs` | engine | - | 0 |
| `src/wire.rs` | public | - | 0 |

## What `tests/timing.rs` and `tests/constant_time.rs` do and do not show

`tests/timing.rs` keeps its three `#[ignore]`d smoke tests (ratio of medians of interleaved batches: `ct::eq`, X25519
with an all-zero against an all-one scalar, AES-128-GCM with the tag wrong in the first or the last octet) and gains
three more (ChaCha20-Poly1305, HMAC verify, P-256 ECDH). They are a quick look, with no confidence interval.
`tests/constant_time.rs` is the real harness: a dudect-style two-class test with Welch's t-statistic, percentile
cropping, a null-run noise baseline, and a positive control, over `ct::eq` (and so every Finished and tag compare),
the AEAD tag checks, HMAC, X25519, P-256 ECDH and ECDSA, the RSA fixed-width decrypt and the CBC padding and record
path. Its results, the machine, the thresholds, the mutation checks and what it cannot see are in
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

## The legacy TLS 1.0 and 1.1 family (2026-12-05, `docs/notes/legacy-tls.md`)

Read against the questions of this note when `md5`, `tls10`, `tls10_msg`, `record_tls10`, `tls10_server` and the block-type-1 functions of `rsa` were added:

* `md5.rs` (class `secret`, 7 branch sites): the compression has no branch and no table index on the input (round selectors are loop counters, the
  schedule is indexed by `i`-derived constants); the branches are the buffering of the public length. It hashes HMAC key pads and the pre-master
  and master secrets inside HMAC only. The constant-time claim is the structural one of `sha1`; nothing was measured.
* `record_tls10.rs` (`secret`, 56 sites): the CBC receive path calls `record_tls12::open_cbc_body`, the function of the TLS 1.2 path (padding scan over 255 positions,
  MAC at every candidate length, selection by mask, one `BAD_MAC`); the legacy receiver adds only public decisions (version, length, content type, an
  empty record) and the IV residue taken from the ciphertext as received. The sender's branches are on public lengths. The unit test that counts the hash work
  (`record_tls12::tests::cbc_work_does_not_depend_on_the_padding`) covers `open_cbc_body` through `open_cbc`; no counting test covers the legacy receiver's call
  itself (a caller that stopped using the shared function would be caught by the loopback tests, not by a work count): **a gap, stated**.
* `tls10.rs` and `tls10_server.rs` (`engine`, one `ct::eq` each): Finished is compared with `ct::eq`; the PRF, the key block and the premaster secret go through
  `hmac`, `p256`/`p384`/`x25519` (reviewed above) and `Secret` wipes; the RSA premaster of the test peer is decrypted with `decrypt_pkcs1_v15_fixed` (the masked form)
  and the version check on it picks the random fallback instead of failing. The client builds `PreMasterSecret` and encrypts with the caller-supplied padding.
* `rsa.rs` (+3 sites, +1 `ct::eq`, branch `facadeopts`): `verify_pkcs1_v15_with_policy` compares the recovered block, a public value, against one or two
  canonical blocks built from the public digest; both comparisons always run (`|`, not `||`) and neither input is secret. `digest_info_prefix_without_null` is a table of constants.
* `rsa.rs` (+9 sites, +1 `ct::eq`): `verify_pkcs1_v15_raw` and `emsa_pkcs1_v15_raw` work on public values (a signature and what it must say); `sign_pkcs1_v15_raw` goes through the
  same `private_block` as the existing signers.

## The DTLS 1.3 record layer (2026-12-05, `docs/notes/dtls13-record.md`)

Read against the questions below when `dtls13` and `dtls13_keys` were added:

* `dtls13_keys.rs` (class `secret`, 14 sites): the traffic secret goes through `hkdf` and is not kept; the key, IV and `sn_key` are derived into stack arrays that are wiped
  (`ct::zeroize`) or owned by `Aes`, the GCM and ChaCha20-Poly1305 keys, which wipe themselves. The nonce is an XOR with no branch. The record number mask is AES (the
  bitsliced constant-time `aes`) on the first 16 ciphertext octets, or one `chacha20_block`: no branch or index on a key or a ciphertext octet. The branches are on the suite (public) and on the
  `?` of the derivation. `last_nonzero` is the masked scan of R1 (the same function as `record_tls13`, with the agreement test), so the padding length is not
  a time.
* `dtls13_client.rs`, `dtls13_server.rs`, `dtls13_flight.rs`, `dtls13_handshake.rs` (`engine`): the handshake machinery of the DTLS 1.3 engines. The secrets are `Secret` values
  (wiped on drop) fed to HKDF and HMAC; no branch is taken on one except the two `ct::eq` calls on public-by-construction comparisons of MACs (the client's check of the server
  Finished, the server's check of the client Finished and the cookie tag, all constant time). The cookie MAC is compared for every key and bucket and the results are ORed. The flight
  layer branches on public header fields, message sequence numbers and record numbers only.
* `dtls_dual.rs` (`engine`, no `ct::eq`; 2026-12-06): the dual-stack client and server hold the two engines and choose between them from public plaintext fields (the record type,
  handshake message types and the `supported_versions` of a hello); no secret is read, compared or branched on in this file.
* `dtls13_handshake.rs` (`engine`, now one `ct::eq`; 2026-12-06): the one added comparison is the 8-octet cookie of a return routability answer against the one the check sent (RFC 9853
  section 5.4: a public value, a wrong one is discarded silently, so the constant-time comparison is for uniformity and costs nothing).
* `dtls13_assoc.rs` (`engine`, no `ct::eq`; 2026-12-06): the caller-side association table. It holds engines and routes datagrams by the caller's address key and by the plaintext
  header of a ClientHello (public fields); no secret is read, compared or branched on here.
* `dtls13_auth.rs` (`engine`, one `ct::eq`; 2026-12-06): the client's signing goes through `ClientSigner::sign` (the caller's key, never read here); the one comparison of a secret-derived value is
  the Finished of a post-handshake response (`ct::eq` over a MAC, then `decrypt_error`); request contexts and chains are public.
* `dtls13_psk.rs` (`engine`, one `ct::eq`; 2026-12-06, `docs/notes/dtls13-rest.md`): the PSKs, the binder keys and the early traffic secret are `Secret` values or `resume::Secret`s
  (wiped on drop) fed to HKDF and HMAC. The one comparison of a secret-derived value is the PSK binder (`ct::eq` over the one selected identity, then `decrypt_error`); the
  identities are public labels and the loops over them branch on them. The ticket plaintext, which holds the PSK, is opened and wiped by `tls13_server_resume`.
* `dtls13.rs` (`engine`, no `ct::eq`): the framing branches on public header fields; the AEAD tag comparison is the one of `gcm` and `chacha`; the mask is applied by a zipped XOR. The
  reconstruction of the sequence number works on the decrypted (public after unmasking) low bits and the highest authenticated number. Where the receiver answers is public by
  design: a record that fails deprotection is discarded and counted, and the reason is the same for every cause of an authentication failure. The replay check follows the AEAD, as RFC 9147 section 4.5.1 says,
  so the discard is not a timing channel for the record number. Computing the full number from the partial one before the AEAD is a smaller channel the RFC names and accepts.

## The two ROADMAP rows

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

The trace instrument is `mont::trace` (a `cfg(test)` thread-local count and FNV hash of the kind of every field
operation, table select, constant-time swap and Montgomery product, in order). It sees an operation that is skipped, added
or reordered; it does not see which operands an operation reads, nor a branch that leaves the sequence unchanged.
Mutations (each run, each failed the named test, each reverted): `Curve::mul` skips the addition on a zero digit (both
curves, `ecdh` shape); `secret_pow` skips the select and multiplication on a zero digit; `Field::inv` returns early
when the input is one (both curves); `rsa_private_block` returns before the re-check when the result's low bit is
clear (the block that ends in a zero octet).

## ML-DSA (2026-12-06, `docs/notes/mldsa.md`)

Read in full for `src/mldsa.rs` at the commit of branch `mldsa` that adds it, and the ML-DSA arm of `src/sigverify.rs`. Decision D6 for a lattice signature: no `%` or `/` by a non-power-of-two on a secret, no branch or index on a secret
coefficient except the accept decisions below. Not disassembled; one compiler. The evidence for each row is the operation trace test (`mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret`),
the exhaustive arithmetic tests and the timing runs (`docs/notes/constant-time.md`).

| Public entry | Secret | Reaches | Verdict | Evidence |
|---|---|---|---|---|
| `MlDsaKey::from_seed`, `generate`, `try_from_seed` | the seed `xi`, `rho'`, `K`, then `s1`, `s2`, `t0` | `H = SHAKE256` (fixed-index permutation); `RejBoundedPoly` (rejects half-octets of the output on `rho'`: a branch on whether each half-octet is accepted, with a value computed without a branch: `z - 5 ((13 z) >> 6)` or `4 - z`); `compute_t` (Montgomery products, `reduce32`, `freeze`); `Power2Round` (shift and subtract) | CT except the rejection pattern of the sampler: the pattern depends on discarded half-octets only, the accepted ones are uniform whatever was rejected | trace test with a control (`the_recorder_sees_data_dependent_work_when_there_is_some`: the half-octet count differs by seed, everything else is equal); exhaustive `Power2Round` test |
| `MlDsaKey::from_private_key_bytes` | the private key | `skDecode` (shifts and subtraction), a range check of `s1` and `s2` accumulated by mask and branched on once, the recomputed `t`, `t0` compared by XOR-accumulation, `tr` by `ct::eq` | CT up to the one accept decision (the key is refused or not) | `private_key_import_checks_everything_it_can` |
| `MlDsaKey::sign*`, `sign_internal*`, `sign_mu` | `K`, `s1`, `s2`, `t0`, `rho''`, `y`, the attempt's `z`, `w`, `cs1`, `cs2`, `ct0`, `r0` | `ExpandMask` (fixed amount of output, `BitUnpack`), `NTT`, `NTT^-1`, pointwise Montgomery products, `Decompose` (shifts, multiplications by constants, masks), `MakeHint`, `center`, `freeze`, and the infinity norms of `z`, `r0` and `ct0` as running maxima (`norm_max`, arithmetic) compared in `attempt_rejected` (four arithmetic comparisons giving 0 or 1, OR-ed together, one of them the hint count); **one branch on the result**, after all four are computed. `HintBitPack` branches on `h` after acceptance (it is in the signature); `bit_pack` of `z` after acceptance. The loop count is visible in the time | CT per attempt; the accept or reject outcome and the number of attempts are public by FIPS 204 section 6.2 | trace test (six shapes of `s1`, `s2`, `t0` extremes, three messages, three parameter sets, attempts that rejected and attempts that accepted all have one trace); timing (fixed against random key, message class, `rnd` class) |
| `Signer::new` | `s1`, `s2`, `t0` | `ntt_all` (the NTT of each polynomial), `ExpandA` from the public `rho`, `rho'' = H(K \|\| rnd \|\| mu)` | CT | trace test (the prologue is the same for every shape) |
| `PublicKey::verify*`, `verify_core`, `mldsa::verify` | none (public key, message, signature) | `ExpandA`, `SampleInBall` on the public `c~`, the hint decode (branches on the signature), the norm check, the final `c~` comparison by `ct::eq` | VT by design (public data, section 3.6.3) | Wycheproof and ACVP vectors |
| `sigverify::verify` (ML-DSA arm) | none | key length, scheme and version checks on public values, `mldsa::verify` | VT by design | `mldsa::through_sigverify_*` |
| `MlDsaKey` `Drop`, `Vector` `Drop`, `Secret` guards | every secret above | `fill(0)` and `black_box` (`ct::zeroize` or `wipe_i32`) | best effort, as the rest of the crate | `noleak::every_type_that_owns_key_material_is_wiped_on_drop`, `mldsa::tests::wipe_zeroes_a_vector_and_a_vector_is_wiped_by_drop` |

Residue, not timing (hygiene, as R4 above): the compiler's own copies of the `[i32; 256]` temporaries on the stack (`Signer::attempt` builds each `cs1`, `cs2`, `ct0` in a local array that it wipes by hand before the function returns, but a spill is not reached), the
hash outputs `ctilde` and `w1e` (the first is public once the signature is released; `w1e` is held in a `Secret`), and the signature buffer, which is public.
Read when the ML-KEM groups were added to TLS 1.3 (`docs/notes/tls-mlkem.md`): `tls13_kem.rs` (class `engine`) branches only on public values: the group (a `match` on the code point), share lengths, and the result of the validation steps (`EncapsulationKey::from_bytes`, the traditional key agreement), whose failure aborts the handshake. The secrets are the ML-KEM seed and the encapsulation message `m` (`KemServer::m` is zeroized on drop), the traditional private key (an `Ephemeral`, wiped as before), the decapsulation key (`DecapsulationKey` wipes itself) and the concatenated shared secret (a `Secret`; the temporary `Vec` that joins the two parts is zeroized). No comparison of a secret is made here (the `ct::eq` count is 0); the decapsulation's own constant-time argument is in the `mlkem` section above. The seed octets in `ExtraSecrets::kem_secrets` are wiped by `into_ephemerals` and by `Drop`.
## ML-DSA in the handshake and the CNSA 2.0 presets (2026-12-06, `docs/notes/tls-cnsa2.md`)

Read against the questions above. `signer::MlDsaSigner` branches on the scheme code point and on whether it was built hedged or deterministic, both public, and hands the key to `mldsa` (argument above); its `Debug` prints the scheme only; the key wipes itself and the random source is the caller's. `tlskit-pki` loads a key: it branches on the algorithm and on which form the file has (public), compares the expansion of a seed with the `expandedKey` beside it with `ct::eq` (one secret comparison, constant time in the contents), and compares a `publicKey` with the derived one with `!=` (both public). The preset flags are public configuration; `cnsa2.rs` holds constants and checks of configuration values. The CNSA 2.0 DTLS server settings hold the cookie secret, wiped on drop. No new comparison of a MAC, tag or Finished value. Nothing was timed.

## An external PSK beside certificates, DTLS preset resumption (2026-12-12, `docs/notes/tls-cnsa2.md`)

Read against the questions above. The external PSK goes the way every external PSK goes (`Secret`, the key schedule, the binder compared with `ct::eq` or `Hmac::verify`); the mapping of a failed binder to `illegal_parameter` branches on the verdict, which the alert publishes anyway. The new decisions are on public values: the extension's presence and body, the companion extensions, the modes, the mode of `ExternalPskConfig`, the **length** of a PSK against 16 or 32 octets, a ticket's transport mark. `Resumption13::is_own_ticket` opens a presented identity (public) with the ticket AEAD, whose tag comparison is constant-time, wipes the plaintext and answers yes or no, which the alert publishes. `tlskit-cli` reads the key of `--external-psk-file` and decodes its hex with branches on the characters: a local file read once at start, as the PEM keys are, not reachable by a peer; the line it read is not wiped. No `Debug`, `Display` or error carries the key (`tests/noleak.rs`, `tlskit-cli/tests/cnsa2.rs`). No new `ct::eq` site; nothing was timed.

## Stateful hash-based signatures (2026-12-06, `docs/notes/lms-xmss.md`)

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
