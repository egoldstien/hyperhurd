# Round 12: RC4, the X9.63 and X9.42 KDFs, and the HKDF key floor

Date 2026-12-19. Worktree of cryptokit main; nothing committed. What each part is, what it rests on, what was checked and what was not.

## What was built

| Part | Where | Evidence |
|---|---|---|
| RC4, feature `rc4` (legacy, in `full`, not `default`) | `src/rc4.rs` | 252 RFC 6229 blocks (published), 312 OpenSSL rows (oracle), MS-NLMP 4.2.2.4 sealing (published), stream, clone, policy and FIPS tests |
| ANSI X9.63 KDF and `ECC-CMS-SharedInfo`, feature `x963kdf` | `src/x963kdf.rs`, `src/x9der.rs` | RFC 5753 7.2 DER by hand, 144 OpenSSL rows (also checked against `hashlib`), CAST in `fips-mode` |
| ANSI X9.42 ASN.1 KDF, feature `x942kdf` | `src/x942kdf.rs`, `src/x9der.rs` | RFC 2631 2.1.2 DER by hand, 118 OpenSSL rows (also `hashlib`), CAST in `fips-mode` |
| HKDF short PRK | `src/hkdf.rs`, `src/policy.rs` | `tests/audit_hash.rs::expand_prk_length_boundary`, 37 OpenSSL rows flipped to agree, `tests/fips_mode.rs` |

## What the evidence is not

* **RC4's algorithm is in no served source.** The code is `rdpkit`'s copy; the vectors and the oracle check what it computes, they do not
  show it is the algorithm of a text this project read. The OpenSSL rows cover every key length 1 to 256 and discards to 4096.
* **No document prints a vector for either X9 KDF.** `src/selftest/vectors.rs` (the CAST vectors) and `tests/data/ossl_x9kdf.tsv` are
  computed with Python `hashlib` from the RFC formulas and agreed by OpenSSL 3.5.6. They would catch a regression and an arithmetic
  slip; they would not catch a misreading that the three computations share. The formulas are RFC 8418 2.1, RFC 5753 7.2 and RFC 2631
  2.1.2 (erratum 5897); SEC 1, ANSI X9.63 and ANSI X9.42 themselves are not served.
* **The `OtherInfo` tags `[1]` partyBInfo and `[3]` suppPrivInfo** are OpenSSL's layout. RFC 2631 has `[0]` partyAInfo and `[2]`
  suppPubInfo; the builder offers all four and the docs say which are oracle-only.
* **OpenSSL accepts only the key-wrap object identifiers of RFC 3565 and RFC 3370 in `X942KDF-ASN1`**, so the table covers four of them;
  any other identifier is tested by hand-written DER only.
* **`Policy::FIPS` HKDF floor** mirrors the `fips-mode` refusal; no SP 800-56C or SP 800-108 text that was read states one.
* SP 800-56A Rev. 3 section 5.8.1 is not served; SP 800-135 Rev. 1 section 5.1 is cited for the approval of both KDFs.

## Mutation checks

Each row: one hand edit in a copy of the worktree (`mut12a`, its own target directory), `cargo test --all-features` over the tests that
should catch it (`tests/rc4.rs`, `tests/cipher.rs`, `tests/fips_mode.rs` for RC4; `tests/x9kdf.rs`, `tests/policy.rs` for the KDFs),
the file restored from the worktree. 41 of 43 were killed; the two that survived are equivalent mutants.

| Id | File | Mutation | Result |
|---|---|---|---|
| rc4.ksa_no_key | src/rc4.rs | `.wrapping_add(key[i % key.len()])` -> `(deleted)` | killed: encryption_and_decryption_are_the_same_operation, rc4, rc4_matches_openssl_for_every_key_length_and_discard |
| rc4.ksa_255 | src/rc4.rs | `for i in 0..256 {             j = j` -> `for i in 0..255 {             j = j` | killed: rc4, rc4_matches_openssl_for_every_key_length_and_discard, the_key_is_one_to_256_octets |
| rc4.i_plus2 | src/rc4.rs | `self.i = self.i.wrapping_add(1);         let si` -> `self.i = self.i.wrapping_add(2);         let si` | killed: rc4, rc4_matches_openssl_for_every_key_length_and_discard, rc4_seals_the_ms_nlmp_4_2_2_4_message |
| rc4.out_index | src/rc4.rs | `self.s[usize::from(si.wrapping_add(sj))]` -> `self.s[usize::from(si)]` | killed: rc4, rc4_matches_openssl_for_every_key_length_and_discard, rc4_seals_the_ms_nlmp_4_2_2_4_message |
| rc4.no_swap_i | src/rc4.rs | `self.s[usize::from(self.i)] = sj;` -> `(deleted)` | killed: rc4, rc4_matches_openssl_for_every_key_length_and_discard, rc4_seals_the_ms_nlmp_4_2_2_4_message |
| rc4.no_swap_j | src/rc4.rs | `self.s[usize::from(self.j)] = si;` -> `(deleted)` | killed: rc4, rc4_matches_openssl_for_every_key_length_and_discard, rc4_seals_the_ms_nlmp_4_2_2_4_message |
| rc4.key_max_excl | src/rc4.rs | `(1..=MAX_KEY_LEN).contains` -> `(1..MAX_KEY_LEN).contains` | killed: rc4_matches_openssl_for_every_key_length_and_discard, the_key_is_one_to_256_octets |
| rc4.key_min_0 | src/rc4.rs | `(1..=MAX_KEY_LEN).contains` -> `(0..=MAX_KEY_LEN).contains` | killed: the_key_is_one_to_256_octets, the_policy_decides_whether_rc4_may_be_keyed |
| rc4.discard_plus1 | src/rc4.rs | `for _ in 0..n {             core::hint::black_box(self.next());` -> `for _ in 0..=n {             core::hint::black_box(self.next());` | killed: a_clone_continues_the_same_stream, rc4, rc4_matches_openssl_for_every_key_length_and_discard |
| rc4.discard_noop | src/rc4.rs | `for _ in 0..n {             core::hint::black_box(self.next());` -> `for _ in 0..0 {             core::hint::black_box(self.next());` | killed: a_clone_continues_the_same_stream, rc4, rc4_matches_openssl_for_every_key_length_and_discard |
| rc4.clone_i0 | src/rc4.rs | `i: self.i,             j: self.j,         }     } }  impl Drop` -> `i: 0,             j: self.j,         }     } }  impl Drop` | killed: a_clone_continues_the_same_stream |
| rc4.clone_j0 | src/rc4.rs | `i: self.i,             j: self.j,         }     } }  impl Drop` -> `i: self.i,             j: 0,         }     } }  impl Drop` | killed: a_clone_continues_the_same_stream |
| rc4.keystream_nofill | src/rc4.rs | `out.fill(0);` -> `(deleted)` | killed: a_clone_continues_the_same_stream, the_stream_keeps_its_position |
| rc4.apply_assign | src/rc4.rs | `*b ^= self.next();` -> `*b = self.next();` | killed: encryption_and_decryption_are_the_same_operation, rc4_matches_openssl_for_every_key_length_and_discard, rc4_seals_the_ms_nlmp_4_2_2_4_message |
| rc4.policy_check_missing | src/rc4.rs | `policy.check_alg(crate::policy::Alg::Rc4)?;` -> `(deleted)` | killed: the_policy_decides_whether_rc4_may_be_keyed |
| rc4.fips_profile_allows | src/policy.rs | `.without(Alg::Rc4)` -> `(deleted)` | killed: the_policy_decides_whether_rc4_may_be_keyed |
| rc4.ssh_discard_1535 | src/rc4.rs | `pub const SSH_DISCARD: usize = 1536;` -> `pub const SSH_DISCARD: usize = 1535;` | killed: the_ssh_discard_is_1536_and_lands_on_the_rfc_6229_offset |
| x963.counter_from_0 | src/x963kdf.rs | `(1u32..).zip(out.chunks_mut(H::OUTPUT_LEN))` -> `(0u32..).zip(out.chunks_mut(H::OUTPUT_LEN))` | killed: the_self_tests_pass, the_x963_counter_follows_z_and_the_sp80056a_counter_precedes_it, the_x9_kdfs_match_openssl |
| x963.counter_le | src/x963kdf.rs | `h.update(&counter.to_be_bytes());` -> `h.update(&counter.to_le_bytes());` | killed: the_self_tests_pass, the_x963_counter_follows_z_and_the_sp80056a_counter_precedes_it, the_x9_kdfs_match_openssl |
| x963.no_info | src/x963kdf.rs | `h.update(shared_info);` -> `(deleted)` | killed: the_self_tests_pass, the_x963_counter_follows_z_and_the_sp80056a_counter_precedes_it, the_x9_kdfs_match_openssl |
| x963.counter_first | src/x963kdf.rs | `h.update(z);         h.update(&counter.to_be_bytes());` -> `h.update(&counter.to_be_bytes());         h.update(z);` | killed: the_self_tests_pass, the_x963_counter_follows_z_and_the_sp80056a_counter_precedes_it, the_x9_kdfs_match_openssl |
| x963.empty_ok | src/x963kdf.rs | `if out.is_empty() {         return Err(Error::Invalid("X9.63` -> `if false {         return Err(Error::Invalid("X9.63` | killed: x963_outputs_are_prefixes_and_the_limits_hold |
| x963.full_block_copy | src/x963kdf.rs | `chunk.copy_from_slice(&d.as_bytes()[..chunk.len()]);` -> `chunk.copy_from_slice(&d.as_bytes()[d.as_bytes().len() - chunk.len(...` | killed: the_self_tests_pass, the_x963_counter_follows_z_and_the_sp80056a_counter_precedes_it, the_x9_kdfs_match_openssl |
| x963.policy_alg_missing | src/x963kdf.rs | `policy.check_alg(crate::policy::Alg::X963Kdf)?;` -> `(deleted)` | survived: equivalent (see below) |
| x963.policy_floor_missing | src/x963kdf.rs | `policy.kdf_min_iterations,         out.len(),     )?;     derive::<...` -> `policy.kdf_min_iterations,         usize::MAX,     )?;     derive::...` | killed: the_policy_switches_and_floors_apply |
| cms.supp_tag_a1 | src/x963kdf.rs | `push_explicit_octets(&mut body, 2, &kek_bits` -> `push_explicit_octets(&mut body, 1, &kek_bits` | killed: ecc_cms_shared_info_is_the_der_of_rfc_5753_section_7_2 |
| cms.ukm_tag_a1 | src/x963kdf.rs | `push_explicit_octets(&mut body, 0, ukm);` -> `push_explicit_octets(&mut body, 1, ukm);` | killed: ecc_cms_shared_info_is_the_der_of_rfc_5753_section_7_2 |
| cms.seq_len_le | src/x963kdf.rs | `if der.len() == header + len {` -> `if der.len() <= header + len {` | killed: ecc_cms_shared_info_is_the_der_of_rfc_5753_section_7_2 |
| cms.no_seq_check | src/x963kdf.rs | `check_sequence(key_info)?;` -> `(deleted)` | killed: ecc_cms_shared_info_is_the_der_of_rfc_5753_section_7_2 |
| cms.tag_30 | src/x963kdf.rs | `let [0x30, first, rest @ ..] = der else` -> `let [_, first, rest @ ..] = der else` | killed: ecc_cms_shared_info_is_the_der_of_rfc_5753_section_7_2 |
| x942.counter_be_to_le | src/x942kdf.rs | `push_tlv(&mut key_info, 0x04, &counter.to_be_bytes());` -> `push_tlv(&mut key_info, 0x04, &counter.to_le_bytes());` | killed: other_info_is_the_der_of_rfc_2631_section_2_1_2, the_self_tests_pass, the_x9_kdfs_match_openssl |
| x942.order_swap | src/x942kdf.rs | `(0, self.party_a_info),             (1, self.party_b_info),` -> `(1, self.party_b_info),             (0, self.party_a_info),` | killed: other_info_is_the_der_of_rfc_2631_section_2_1_2, the_x9_kdfs_match_openssl |
| x942.tag_pub_3 | src/x942kdf.rs | `(2, self.supp_pub_info),             (3, self.supp_priv_info),` -> `(3, self.supp_pub_info),             (2, self.supp_priv_info),` | killed: other_info_is_the_der_of_rfc_2631_section_2_1_2, the_self_tests_pass, the_x9_kdfs_match_openssl |
| x942.zz_after | src/x942kdf.rs | `h.update(zz);         h.update(&der);` -> `h.update(&der);         h.update(zz);` | killed: the_self_tests_pass, the_x9_kdfs_match_openssl, x942_asn1_outputs_are_prefixes_and_zz_keeps_its_leading_zeros |
| x942.keybits_x4 | src/x942kdf.rs | `.and_then(\|n\| n.checked_mul(8))` -> `.and_then(\|n\| n.checked_mul(4))` | killed: bad_object_identifiers_and_lengths_are_refused, other_info_is_the_der_of_rfc_2631_section_2_1_2 |
| x942.counter_from_0 | src/x942kdf.rs | `(1u32..).zip(out.chunks_mut(H::OUTPUT_LEN))` -> `(0u32..).zip(out.chunks_mut(H::OUTPUT_LEN))` | killed: the_self_tests_pass, the_x9_kdfs_match_openssl, x942_asn1_outputs_are_prefixes_and_zz_keeps_its_leading_zeros |
| x942.no_oid_check | src/x942kdf.rs | `check_oid_content(algorithm_oid)?;` -> `(deleted)` | killed: bad_object_identifiers_and_lengths_are_refused |
| x942.policy_alg_missing | src/x942kdf.rs | `policy.check_alg(crate::policy::Alg::X942Kdf)?;` -> `(deleted)` | survived: equivalent (see below) |
| der.len_127 | src/x9der.rs | `if n < 128 {         out.push(` -> `if n <= 128 {         out.push(` | killed: the_x9_kdfs_match_openssl |
| der.len_octets_off | src/x9der.rs | `1 + (usize::BITS - n.leading_zeros()).div_ceil(8) as usize` -> `(usize::BITS - n.leading_zeros()).div_ceil(8) as usize` | killed: ecc_cms_shared_info_is_the_der_of_rfc_5753_section_7_2, the_x9_kdfs_match_openssl |
| der.len_octets_127 | src/x9der.rs | `pub(crate) fn len_octets(n: usize) -> usize {     if n < 128 {` -> `pub(crate) fn len_octets(n: usize) -> usize {     if n <= 128 {` | killed: the_x9_kdfs_match_openssl |
| der.oid_pad | src/x9der.rs | `if start && b == 0x80 {` -> `if start && b == 0x81 {` | killed: bad_object_identifiers_and_lengths_are_refused |
| der.oid_last | src/x9der.rs | `content.last().is_none_or(\|b\| b & 0x80 != 0)` -> `content.last().is_none()` | killed: bad_object_identifiers_and_lengths_are_refused |

Survivors, both equivalent: `x963.policy_alg_missing` and `x942.policy_alg_missing` deleted `policy.check_alg(Alg::X9..)`, which
`Policy::check_kdf` repeats (`if !self.algs.contains(alg)`), so no input can tell them apart. The redundant line was then removed from
both functions, and `the_policy_switches_and_floors_apply` still asserts that dropping the algorithm from `algs` refuses.

HKDF (part 3), killed by `tests/audit_hash.rs::expand_prk_length_boundary`: restoring the primitive's `prk.len() < OUTPUT_LEN` check
(M1); `<` to `<=` against the hash length in `Policy::check_hkdf_prk` (M2); `<` to `<=` against `hkdf_min_prk_len` (M3). The removal of
the policy call from `expand_under_policy` is covered by the `Err(Error::Policy(_))` assertions and was not run as a mutant.

The CASTs: `corrupt!` arms exist for both new tests in `src/selftest.rs`, and `the_self_tests_pass` and `tests/fips_mode.rs::x9_kdfs_in_the_mode`
check the known answers; a flipped octet in the vector makes the self-test fail (the corruption machinery is the existing one, see
`docs/notes/fips-selftests.md`).

## RC4 notes

* Keys of 0 and over 256 octets are refused: an empty key has no schedule, and octets past the 256th would be read by no step (the
  schedule reads `key[i mod len]` for 256 values of `i`; OpenSSL ignores them too, measured).
* `with_discard(key, SSH_DISCARD)` equals RFC 6229's keystream at offset 1536 (`tests/rc4.rs::the_ssh_discard_is_1536_and_lands_on_the_rfc_6229_offset`).
* The second keystream octet is zero about twice as often as uniform (over 2^17 random 16-octet keys: about 1024 against 512; the test accepts
  800 to 1300). That is a property of RC4 that only a real RC4 shows, and it is a cheap check that the first octets are not discarded.
  It costs 131 072 key schedules, so it is slow under Miri.
* `tests/ntlm.rs`, `tests/rdpsec.rs` and `tests/kerberos.rs` keep their own scaffolding RC4; they were not rewritten onto the crate's.
