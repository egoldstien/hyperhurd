# Stateful hash-based signatures: LMS, HSS (`lms`) and XMSS, XMSS^MT (`xmss`), 2026-12-06

Part of the CNSA 2.0 plan (`docs/notes/cnsa2.md`): CNSA 2.0 approves LMS and XMSS (SP 800-208) **for signing firmware and software only**, all
SP 800-208 parameter sets, with SHA-256/192 LMS recommended. Verification is the use case that matters to a device; signing needs the state
discipline of RFC 10033 and SP 800-208 section 8 and is a separate, guarded API.

## API for firmware verification

```rust
// public_key: the HSS public key u32str(L) || lms_public_key, as carried by an RFC 9802 SubjectPublicKeyInfo
tlskit::lms::verify(public_key, message, signature)?;          // HSS (L from 1 to 8); a bare LMS key is HSS with L = 1
tlskit::lms::verify_lms(lms_public_key, message, lms_signature)?; // bare LMS key and signature (the NIST ACVP form)
let mut v = tlskit::lms::Verifier::hss(public_key, signature)?;   // structure and the signed public keys checked here
for chunk in image_chunks { v.update(chunk); }                    // the message streams in: a firmware image need not fit in memory
v.finish()?;
// XMSS and XMSS^MT: the key is OID || root || SEED (RFC 8391), the OID names the parameter set
tlskit::xmss::verify(public_key, message, signature)?;
tlskit::xmss::verify_mt(public_key, message, signature)?;
```

Every function returns an `Error` (`Invalid` for malformed or not verifying, `Unsupported` for an unassigned typecode or OID) and never panics.
`lms::HssPublicKey::parse` and `LmsPublicKey::parse` give the parameter sets, `I` and the root and re-encode byte for byte.

## What was read

Through `primarysource` (`rfc_info`, `rfc_read`, `rfc_errata`, `nist_read`); the tools printed line ranges, not `cite:` lines, for the RFCs. The `nist_read` of
SP 800-208 printed `cite: NIST SP 800-208, lines 700-1100` and `... lines 1260-1620`.

| Source | Status | Facts used |
|---|---|---|
| RFC 8554 (INFORMATIONAL, current; erratum 7409 verified: Table 3 sizes; 7994 held: XDR names `n32` vs `m32`; 8907 rejected) lines 354-500 (section 3.1 to 3.3), 520-690 (3.3 XDR), 691-1805 (sections 4 to 6.3, Algorithms 0 to 8), 1760-1960 (6.3, 6.4, 7), 2515-2700 (Appendix A to D), `rfc_grep` of section 8 (IANA tables, typecodes 0x1 to 0x4 and 0x5 to 0x9), Appendix F as text through a script | read | the formats; `coef`; Algorithms 1, 2, 3, 4a, 4b, 5, 6, 6a, 7, 8; `D_PBLC` 0x8080, `D_MESG` 0x8181, `D_LEAF` 0x8282, `D_INTR` 0x8383; the Appendix B formulas for `p` and `ls`; Appendix A pseudorandom key derivation `x_q[i] = H(I \|\| u32str(q) \|\| u16str(i) \|\| u8str(0xff) \|\| SEED)`; the test cases |
| RFC 9858 (INFORMATIONAL, current; erratum 8749 verified: heading of A.3 is SHAKE256/256; 8896 reported: the ASCII rendering of the messages) lines 114-330 (sections 2 to 7), 596-1141 (Appendix A) | read | SHA-256/192, SHAKE256/256, SHAKE256/192; LM-OTS typecodes 0x5 to 0x10, LMS typecodes 0xA to 0x18 with `n` or `m` 24 and `p` 200, 101, 51, 26; the four test cases |
| NIST SP 800-208 lines 700-1620 (sections 4 to 9): its LMS tables have the identifiers "TBD" (RFC 9858 assigns them); XMSS Tables 9 to 17 (numeric identifiers 0xD to 0x15, 0x21 to 0x38 are the SP's own); sections 6 (random bit generation), 7.2.1 (Algorithm 10', 12'), 8 (conformance: the incremented index in non-volatile storage before the signature is exported), 9.1 | read | see `xmss` and the signer sections below |
| RFC 8391 (INFORMATIONAL, current; nine verified errata: argument orders of `WOTS_genPK`, `WOTS_sign`, `ltree`, `WOTS_pkFromSig` calls, the checksum bound text, `base_w` `bits = 8`, `treeHash` returns -1) lines 467-2300, 2300-2660, 2817-3056 | read | addresses (2.5), `base_w` (2.6), WOTS+ (3.1, Algorithms 2 to 6), `RAND_HASH`, `ltree`, `treeHash` (4.1.4 to 4.1.6), XMSS signature format and verification (4.1.8 to 4.1.10, Algorithms 13 and 14), XMSS^MT (4.2, Algorithms 15 to 17), the SHA-2 and SHAKE instantiations (5.1), parameter tables (5.2 to 5.4), the IANA registries (8) |
| RFC 9802 (PROPOSED STANDARD, current) lines 185-345 and Appendix A to B (755-1144) | read | the `hss_public_key`, `xmss_public_key` and `xmssmt_public_key` are the `subjectPublicKey` octets as is; the certificate examples |
| RFC 10033 (INFORMATIONAL, current, 2026-09; no errata) lines 196-310 (section 2: private key, state, backup, export and import), 420-515 (section 4: the requirements, ACID), 862-970 (section 6, the backup strategy beyond SP 800-208) | read | the signature must not be released without an irrevocable state update (section 4 paragraph 1: "atomic transaction"); atomicity, consistency, isolation and durability of the state; cloning and VM snapshots as the main hazard; hardware with rollback-resistant counters recommended; the verifier needs no state. Sections 3, 5 (the approaches) and 7 were not read beyond the outline; RFC 9708 (CMS) was not read. |

The numbering used by the owner's brief (Algorithm 14 for `XMSS_rootFromSig`) is off by one: `XMSS_rootFromSig` is Algorithm 13, `XMSS_verify` Algorithm 14 and
`XMSSMT_verify` Algorithm 17 (Algorithm 18 does not exist in RFC 8391); SP 800-208 section 8.2 itself cites Algorithms 14 and 17.

## Decisions (`lms`)

* The typecode tables are typed from RFC 8554 Tables 1 and 2 and RFC 9858 Tables 1 and 2; `p` and `ls` are computed from `n` and `w` by the formulas of RFC 8554 Appendix B
  at compile time (`const fn`), and `tests/lms.rs` compares every row with the tables as printed.
* `Verifier` is streaming. The message of a signature is hashed last (`Q = H(I || q || D_MESG || C || message)`), so the structure and, for HSS, every
  signed public key above the message are checked first and the message is fed afterwards.
* Strictness beyond RFC 8554 Algorithm 6, from SP 800-208 section 4: one hash function for the LMS and the LM-OTS parameter set of a key and for every level of an
  HSS key. RFC 8554 does not check this (it says SHOULD in 5.1); different `h` and `w` per level are accepted (RFC 8554 section 6). A signer that follows
  SP 800-208 never produces a mixed chain, so the check costs no valid signature.
* `L` is 1 to 8 (RFC 8554 section 6); `Nspk + 1` must equal `L`; `q` is below `2^h`; every length is exact; trailing octets are refused.
* Public data only: variable time is acceptable and documented; the final comparison uses `ct::eq` anyway.

## Decisions (`xmss`)

* The identifier tables are RFC 8391 section 8 (XMSS 1 to 12, XMSS^MT 1 to 32; the two registries overlap numerically, so the API says which scheme a key is: `verify` or
  `verify_mt`, as the X.509 algorithm identifier does) and SP 800-208 Tables 12 to 17 (XMSS 13 to 21, XMSS^MT 33 to 56). The rows were generated from the RFC and SP text by a script
  outside the repository (`n` and `len` of RFC 8391 Tables 2 and 4 checked against the names inside the script) and `tests/xmss.rs` holds a second copy that the module's table is
  compared with, plus the signature sizes of RFC 8391 Tables 3 and 5.
* The keyed functions follow RFC 8391 section 5.1 for SHA2-256 (`n = 32`), SHA2-512 (`n = 64`), SHAKE128 with 256 output bits and SHAKE256 with 512 (the last two are RFC 8391's SHAKE
  sets), and SP 800-208 sections 5.2 to 5.4 for the 192-bit sets: SHA-256/192 and SHAKE256/192 use a **4-octet** padding `toByte(x, 4)` (not `n`), SHAKE256/256 a 32-octet one. The
  SHA-256/192 hash is SHA-256 truncated to its first 24 octets (`T192`). **SP 800-208 approves only the SHA2-256, SHA-256/192, SHAKE256/256 and SHAKE256/192 sets** (footnote 5 of section 5):
  `XmssParams::sp800_208_approved` says which; the others verify (RFC 8391 requires SHA2-256 and makes the rest optional) but are not CNSA 2.0 material.
* `w = 16` only, as every defined set has. `len = 2 n + 3` is computed by the formula of RFC 8391 section 3.1.1.
* The index of an XMSS^MT signature is `ceil(h / 8)` octets (3 for `h = 20`, 5 for 40, 8 for 60) and must be below `2^h`; the tree and leaf numbers are the high and low bits
  (`idx >> (h/d)` and `idx mod 2^(h/d)`, repeated per layer): that is Algorithm 17 read once, and no outside vector covers it (see below).
* `H_msg` hashes the message last, so `Verifier::update` streams it exactly as in `lms`.
* RFC 8391 errata (nine verified) change argument order in the pseudocode (`WOTS_genPK`, `WOTS_sign`, `ltree` and `WOTS_pkFromSig` calls), the `base_w` `bits = 8` line, the bound text of the
  checksum (`len_1 (w - 1)`, not times `2^8`) and `treeHash`'s return; none changes an octet on the wire.

## What is not independently verified

* **XMSS and XMSS^MT:** the only outside signatures are the RFC 9802 Appendix B certificate (XMSS-SHA2_10_256) and Appendix C certificate (XMSSMT-SHA2_20/2_256), both at leaf index 0. So the
  right-hand branch of the authentication path, a leaf index above 0, the split of an XMSS^MT index and **every other family** (SHA2-512, SHAKE128, SHAKE256 with 512, SHA-256/192, SHAKE256/256,
  SHAKE256/192) are checked only by the crate's own signer and verifier agreeing (`tests/xmss_sign.rs`, and the unit tests inside `src/xmss.rs` at small heights). ACVP has no XMSS
  algorithm, RFC 8391 prints no vectors, and Git's OpenSSL 3.5.6 has no LMS or XMSS (`openssl list -signature-algorithms`, `-public-key-algorithms`, `-key-managers`).
* **LMS and HSS:** the RFC 8554 and RFC 9858 test cases, the RFC 9802 HSS certificate and 16 NIST ACVP sigVer verdicts cover verification; the SHAKE parameter sets have only the RFC 9858 A.2 and A.3
  vectors, and an independent LM-OTS maker in the test.

## Signing: the state store (`lms::StateStore`, shared by `xmss`)

The hazard is the whole design (RFC 8554 section 5.4.1, RFC 8391 section 4.1.9, SP 800-208 sections 8.1 and 9.1, RFC 10033 section 4): a one-time key that signs two messages lets an
attacker forge. The signer therefore **never owns the index**. `HssPrivateKey` (and `xmss::PrivateKey`) have no `Clone`, no accessor for a seed and no setter for an index.
Every signature starts with `StateStore::reserve(count)`, whose `Ok(first)` must mean that the indices `first .. first + count` are on non-volatile storage and will never be handed out again; only
then is the randomizer drawn and any hash computed, and the signature is returned after it is complete (advance, then sign). What the contract demands of a store is in the rustdoc of the trait: durable
(flushed), monotone, exclusive (one counter per key, no copy), and an `Err` may or may not have advanced it (indices are only ever lost). The signer asks for a **batch** of indices (the constructor's `batch`) to keep writes rare;
what is unused of a batch is lost on a restart, which is safe and is tested.

What the signer defends against and what it cannot: a store that **fails** yields no signature and no signing work (tested with a random source that panics if called); a store that **goes backwards or repeats**
within one run is refused (`SignError::Rollback`, the signer keeps a high-water mark); a key past its capacity answers `SignError::Exhausted` for ever (RFC 8554 section 6.2). A store that **loses writes** (acknowledges
and forgets, a cached write on power loss) cannot be detected across a restart: `tests/lms_sign.rs` shows the reuse such a store causes, as a demonstration and not a defence. Cloning (a forked process, a VM snapshot, a restored
backup) is the other way to reuse an index; RFC 10033 sections 4 and 6 discuss it and no library can prevent it: restoring a key without its state is an operational error this crate has no way to see.

**HSS.** The global index numbers the leaves of the bottom trees of the whole hypertree (its low `h_{L-1}` bits are the leaf in the bottom tree, the bits above that the leaf of the tree above, ...). Trees below level 0
are derived from the level's seed, built when the index first enters them, and their public key is signed by the parent leaf the index selects, once per run, with a **deterministic randomizer** (`H(I || q || 0xFFFF || 0xFF || SEED)`,
outside the `x_q[i]` inputs of Appendix A). A restart that signs the same child again reproduces the same signature, so the parent's one-time key still signs one message (SP 800-208 footnote 9 requires the root of each tree to be
signed only once; this is the stateless-restart variant of that, and the text of the footnote asks for storing the signature, which this crate leaves to the caller). The constructor builds only the level 0 tree.
The whole tree of each level is kept in memory (`2^(h+1)` nodes): `h` up to 20 (64 MB for `m = 32`); `h = 25` verifies but is not signed here. The sum of the heights must not exceed 62 (the index is a `u64`).
Key generation (`generate`) derives each level's seed and identifier from one master secret of `n` octets by hashing with distinct tags; this is this crate's construction (SP 800-208 section 6.1 wants separately generated random
`I` and `SEED` per tree from an approved bit generator: a caller that wants that uses `from_level_seeds`).

**XMSS and XMSS^MT** follow the same shape in `xmss::PrivateKey`: three secrets (`SK_PRF`, `S_XMSS`, the public `SEED`), the WOTS+ elements `sk[j] = PRFkeygen(S_XMSS, SEED || ADRS)` of SP 800-208 section 6.2 and Algorithm 10',
`r = PRF(SK_PRF, toByte(idx, 32))` (no randomness at signing time), the upper layers of an XMSS^MT signature recomputed deterministically.

## Constant time, what is and is not

Verification: public data only (above). Signing: the seeds are used only as hash input; no branch, index or loop count depends on a seed octet; the number of chain steps, the leaf and the authentication path are functions of the message hash and
the index, which are in the signature. The hash functions are the crate's constant-time ones (`docs/notes/secret-flow.md`). Chain values start secret and are wiped after use (best effort, `ct::zeroize`); `Secret` wipes on drop; `Debug` of every key type prints no octet.
**Not claimed:** nothing was measured (the timing harness was not extended to a signer), no disassembly was read, and the in-memory trees and signature buffers are not locked or wiped in full (the nodes are public). A fault attack on the
upper-layer signatures of an HSS or XMSS^MT key (SP 800-208 footnote 9) is not defended beyond the determinism above.

## Evidence for signing (`tests/lms_sign.rs`)

* NIST ACVP `LMS-keyGen-1.0`: nine `(seed, I) -> public key` vectors (SHA-256/192, `h` 5 and 10, `W2` and `W1`) reproduced (`acvp_lms_keygen_public_keys_match`).
* RFC 9858 Appendix A.1 to A.3 (SHA-256/192, SHAKE256/192, SHAKE256/256, `W8`, `h` 5): the private seeds and identifiers of the RFC give the public key **and the whole signature byte for byte** with the vector's randomizer
  (`rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte`); A.4 (`h = 20`) is not reproduced (2^20 leaves). RFC 8554 Appendix F test case 2: the second-level public key and signature are the RFC's octets, the first-level signature
  verifies (`rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte`).
* Round trips for one, two and three levels across tree boundaries, every hash family, exhaustion, and the state store behaviours: durable before work, failing store, crash after reservation, lost batch, lost writes (demonstration), rollback,
  exhausted store, failing random source (`docs/notes/mutations-lms-xmss.md` lists the mutants each of these kills).

## Evidence for XMSS signing

`tests/xmss_sign.rs` signs with the standard sets XMSS-SHA2_10_256 (from leaf 5) and XMSSMT-SHA2_20/2_256 (across both layers and a tree boundary) and checks them with the public verifier, and the state discipline (reserve before work, a restart never repeats an index, exhaustion). The unit tests inside `src/xmss.rs` run all seven hash families at heights 2 to 6 and at `h = 36` with `d = 18` (an index above 2^32), pin `PRFkeygen` and `r` to the standards' formulas through `keyed_hash`, and run the same store failure cases as for LMS. There is no outside signature to compare a signer's octets with (see "What is not independently verified").

