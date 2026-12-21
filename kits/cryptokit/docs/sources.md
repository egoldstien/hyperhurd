# cryptokit sources: the specification spine

Started 2026-12-12. **Status** means `rfc_info` or `nist_info` confirmed number, title and status on that day, and the
text was not read here. Section numbers are cited only where a row below says the text was read. `tlskit/docs/sources.md` records the sections read for the code
that moved here; `docs/notes/sources-carried.md` lists the entries still to be copied into this file. Nothing here quotes
a specification.

| Document | Used for | State |
|---|---|---|
| FIPS 180-4, Secure Hash Standard | SHA-1, SHA-2 | Status: final |
| FIPS 197 (updated 2023-05), AES | AES | Status: final |
| FIPS 198-1, HMAC | HMAC | Status: final |
| FIPS 202, SHA-3 | SHA-3, SHAKE | Status: final |
| FIPS 186-5, Digital Signature Standard | ECDSA | Status: final |
| FIPS 203, ML-KEM | `mlkem` | Status: final |
| FIPS 204, ML-DSA | `mldsa` | Status: final |
| FIPS 205, SLH-DSA | `slhdsa` | Status: final. Read through `nist_read`: sections 3 to 11 (Table 1 and Figure 2 of section 4.2 for addresses; algorithms 1 to 24; Table 2 of section 11 for the parameter sets; sections 11.1 and 11.2 for the SHAKE and SHA-2 instantiations) and the pre-hash text of section 10.2.2. The math glyphs of the served text are garbled; the algorithm structure and every number of Table 2 were legible and are asserted against the section 9 formulas in code (`row`) |
| RFC 8017, section B.2.1 | MGF1 inside SLH-DSA H_msg | `rfc_read` |
| RFC 9909 | SLH-DSA OIDs (section 3), the SHA2-128s key and certificate (Appendix C) | `rfc_read`; the appendix is the only published SLH-DSA vector found (`tests/data/rfc9909_slhdsa_sha2_128s.tsv`) |
| SP 800-38A, block cipher modes | CBC, CTR (§6.5, found by `nist_search`) | Status: final |
| SP 800-38D, GCM | GCM | Status: final |
| SP 800-186, elliptic curve domain parameters | P-256, P-384, P-521, P-224 | Status: final. See "Curves beyond P-256" below for what was read for P-224, P-192, Brainpool and X448 |
| SP 800-208, stateful hash-based signatures | LMS, XMSS | Status: final |
| RFC 1320, MD4 | MD4 | Status: HISTORIC, obsoleted by RFC 6150 |
| RFC 1321, MD5 | MD5 | Status: informational; updated by RFC 6151 |
| RFC 2104, HMAC | HMAC | Status: informational; updated by RFC 6151 |
| RFC 3174, SHA-1 | SHA-1 | Status: informational |
| RFC 3526, MODP groups | SSH finite-field groups | Status: proposed standard |
| RFC 3962, AES for Kerberos 5 | the modes in `rdpkit::kerberos` | Status: proposed standard; updated by RFC 9141 |
| RFC 4344, SSH transport encryption modes | AES-CTR | Status: proposed standard |
| RFC 5869, HKDF | HKDF | Status: informational |
| RFC 6150, MD4 to Historic | MD4 | Status: informational |
| RFC 6229, RC4 test vectors | RC4 | Status: informational |
| RFC 6979, deterministic ECDSA | ECDSA signing | Status: informational |
| RFC 7748, elliptic curves | X25519 | Status: informational |
| RFC 7919, FFDHE groups | `ffdhe` | Status: proposed standard |
| RFC 8017, PKCS #1 v2.2 | RSA | Status: informational |
| RFC 8018, PKCS #5 v2.1 | PBKDF2 | Status: informational; updated by RFC 9579, 9879 |
| RFC 8032, EdDSA | Ed25519 | Status: informational. Read 2026-12-13: §5.1 to §5.1.7 (parameters, decoding, addition, key generation, sign, verify), §7.1 (vectors, extracted from the local mirror by script; TEST 3 is the known answer of the Ed25519 self-tests), and the errata list: none changes the algorithm as built (5519 and 5968 fix the range of `S`, `0 <= S < L`) |
| RFC 8032, EdDSA | Ed448 | Read 2026-12-16 through `rfc_read`: §5.2 (parameters, table 2), §5.2.1 to §5.2.7 (arithmetic, encoding, decoding, addition and doubling formulas, key generation, sign, verify), §2 (`dom4`), §7.4 (the nine vectors, extracted from the local mirror by script into `tests/data/rfc8032_ed448.tsv`; "1 octet" is the known answer of the Ed448 self-tests). The decimal and hexadecimal constants were checked by a script (`d`, `B` on the curve, `[L]B` the identity) and by unit tests. §5.2.7 allows either equation; the cofactored one is built. Ed448ph (§5.2, §7.5) was not read and is not built |
| RFC 7748 §4.2 (Curve448) | the constants of edwards448 | Read 2026-12-16 through `rfc_read`: `p`, `d = -39081`, `X(P)`, `Y(P)`, the order `2^446 - 0x8335dc16...` and the cofactor 4; a unit test recomputes `d`, `(p - 3) / 4`, `L` from both forms and the curve equation, and `[L]B` |
| FIPS 186-5 (Ed448) | §7.1, §7.6, §7.7 | Read 2026-12-16 through `nist_read`: SHAKE256 shall be used with Ed448, the context is at most 255 octets and empty by default, and the equation `[2^c t]G = [2^c]R + [2^c u]Q'` (`c = 2`). The IG's text for EdDSA self-tests (10.3.A Resolution 10) was NOT re-read for Ed448 on 2026-12-16; the Ed448 tests copy the Ed25519 ones |
| RFC 8080, EdDSA for DNSSEC | why Ed448 is built (a DNSSEC validator) | Read 2026-12-16 through `rfc_read`: §4, an Ed448 signature is 114 octets, made and verified as RFC 8032 sections 5.2.6 and 5.2.7. RFC 9904 (validators should support Ed448) was not read here |
| RFC 6376, DKIM | the canonicalisation in the RFC 8463 test | Read 2026-12-13: §3.4.2 (relaxed header), §3.7 (what is hashed), §5.4 (a name in `h=` with no field) |
| RFC 7748 §4.1 | the constants of edwards25519 | Read 2026-12-13: `d`, `X(P)`, `Y(P)`; a unit test recomputes `d`, `4/5` and the curve equation |
| RFC 8463, Ed25519 for DKIM | `ed25519-sha256` | Status: proposed standard. Read 2026-12-13: §3 and appendix A. Its one erratum (7930) is rejected; the appendix signature is reproduced |
| RFC 8268, more MODP groups for SSH | MODP groups | Status: proposed standard |
| RFC 8391, XMSS | XMSS | Status: informational |
| RFC 8439, ChaCha20 and Poly1305 | `chacha` | Status: informational |
| RFC 8554, LMS | LMS | Status: informational |
| FIPS 46-3, DES | `des` | Status: withdrawn (`nist_info`). Read 2026-12-18: the whole specification (lines 359 to 871 of the served text): the permutations IP, IP-1, E, P, PC-1, PC-2, the shift schedule and the eight selection functions, and the TDEA of the body. See "Block cipher modes and DES (2026-12-18)" below for how the damaged S-box layout was reassembled |
| OpenSSH `bcrypt_pbkdf.c` | `kdf.bcrypt_pbkdf` | Unverified: source code, not a specification (`sshkit/docs/extras.md`) |
| Blowfish | `bcrypt_pbkdf` | Unverified: no source identified |

## Policy and the widened limits (2026-12-16)

Read for `src/policy.rs` and `docs/notes/policy.md`. "Read" means the text was returned by the `primarysource` tools.

| Document | Read | Used for |
|---|---|---|
| RFC 5702 | §2.1 (RSA keys of 512 to 4096 bits, "for interoperability"), §6.1 (the 512-bit key, the DNSKEY, the RRSIG; reproduced by `tests/policy.rs`) | the RSA modulus floor is not a primitive's business |
| RFC 3110 | §2 (exponent and modulus each limited to 4096 bits "for interoperability") | the RSA exponent ceiling is not a primitive's business |
| RFC 4034 | the order of the signed data (RRSIG RDATA without the signature, then the canonical RRs); **not re-read this day**, the test's bytes are confirmed by the published signature verifying | the test of RFC 5702 §6.1 |
| RFC 8017 | §9.2 and note 1 (the `DigestInfo` of MD5, SHA-224, SHA-512/224, SHA-512/256 added to `rsa::HashAlg`) | the hash names a PKCS #1 v1.5 signature can carry |
| SP 800-38D | §5.2.1.2 (tag lengths 128, 120, 112, 104, 96 and, for certain applications, 64 and 32), §7.1 (`J0` for any IV length; `MSB_t`) | `gcm`: any IV, tags of 4, 8, 12 to 16 octets. Checked against the Wycheproof GCM and GMAC files (`tests/wycheproof_cipher.rs`) |
| RFC 4106 | §12 (ICV of 8, 12 and 16 octets), via search hits only | a protocol that uses a short GCM tag |
| RFC 4231 | §4.6 (test case 5, HMAC truncated to 128 bits) | `Hmac::verify_truncated` |
| `draft-becker-cnsa2-tls-profile-07` | §3 and §4 | the algorithm set of `Policy::CNSA2`. **A work in progress, second-hand.** The NSA's CNSA 2.0 advisory and FAQ are not in the corpora (`nist`, `rfc`, `draft`, `info` were searched) and were not read |
| RFC 8603, RFC 9212 | §1 of RFC 8603 only | CNSA 1.0 profiles; not used |

## Self-tests and the FIPS mode (2026-12-13)

Read for `docs/notes/fips-selftests.md`. The Implementation Guidance was read as a text conversion of the PDF; line
positions are not stable, so sections are cited.

| Document | Read | Used for |
|---|---|---|
| FIPS 140-3 Implementation Guidance, last updated 2026-12-03 (<https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf>) | 1.B, 10.2.A, 10.3.A, 10.3.B, 10.3.D, 10.3.E, C.H, C.K, C.M, C.N, D.F, D.G (parts); 10.3.A again for Ed25519 (Resolution 10 with Note11 and Note12, GeneralNote3, Additional Comment 1) | what is tested, gated and refused |
| SP 800-140 | §6.10 | the error state |
| SP 800-131A r2 | §3, §5, §8, §9, §10 | sizes and hashes that are disallowed or legacy |
| FIPS 186-5 | §5.1, §5.4, §6.3, §6.4.1, §7 (§7.1 to §7.7), §A.2.3, §A.3.3 | RSA and ECDSA restrictions; EdDSA is approved, with SHA-512 for Ed25519, and how its keys are made |
| FIPS 203 | §3.3 | internal functions, randomness, stored seeds |
| FIPS 204 | §3.6.1, §3.6.3, §5.4, §6.2 | the same for ML-DSA |
| FIPS 205 | §9.2, §10.2.2, §10.3 (deterministic variant, caller randomness, pre-hash strength) | the same for SLH-DSA: `opt_rand` other than `PK.seed` or a fresh `n` octets from the generator, the internal functions and key import by seeds are refused; a pre-hash with fewer than `16n` digest bits is refused as for ML-DSA (the strength rule is this crate's reading, not a sentence of the standard: unverified) |

The sources of the self-tests' expected values are beside each constant in `src/selftest/vectors.rs`.

## Hashes and derivations (2026-12-18)

Read through `rfc_read`, `rfc_grep`, `rfc_errata`, `nist_read` and `openspecs_read` for `md4`, `md2`, `pbkdf2`, `prf`,
`kbkdf`, `ikeprf`, `tlsprf`, `sshkdf`, `cshake`, `blake2` and `Sha512T`. Errata were listed with `rfc_errata` for every
RFC below that has any.

| Document | Read | Used for |
|---|---|---|
| RFC 1320 (MD4; Historic, obsoleted by RFC 6150) | §3.1 to §3.5 whole, the test suite of appendix A.5; errata 2163, 2164, 3131, 6998 (none changes a value) | `md4`. The reference implementation of the appendix was not read |
| RFC 1319 (MD2; Historic, obsoleted by RFC 6149) | §3.1 to §3.5 whole, the table `PI_SUBST` and the test suite of appendix A; **erratum 555 is verified and changes the algorithm**: the checksum is `C[j] = C[j] xor S[c xor L]`, as the appendix's code does; 554, 3575, 3576 editorial | `md2`. The table is typed from the appendix, and a unit test checks it is a permutation |
| RFC 8018 (PKCS #5 v2.1) | §5.1 (PBKDF1), §5.2 (PBKDF2); no erratum on either; appendices B and C not read | `pbkdf2` |
| RFC 6070 | §2, the five SHA-1 vectors and the 16,777,216-iteration one | `tests/common/base_hash_mac_kdf_pbkdf2.rs` and the Wycheproof file |
| RFC 7914 | §11, the two PBKDF2-HMAC-SHA-256 vectors | the same. scrypt itself was not read |
| SP 800-132 | §5, §5.1, §5.2, §5.3 | the limits of `Policy::FIPS` (salt 128 bits, "recommended" 1000 iterations, key of at least 112 bits). The IG's position on PBKDF in FIPS mode was not re-read |
| SP 800-108 Rev. 1 | §4.1 to §4.4 and the symbols (the pseudocode of the three modes and the KMAC form); the notes on CMAC key control (Appendix B) were read only as the notes under each mode | `kbkdf`, `cshake::kmac_kdf*`. The standard's r and L are in bits; the crate uses whole octets |
| RFC 8009 | §3 (`KDF-HMAC-SHA2`), appendix A (Kc, Ke, Ki and the PRF samples) | the published vectors of `kbkdf` counter mode |
| RFC 7296 | §2.13 (`prf+`) | `ikeprf`. No test vector is printed |
| RFC 5246 | §5 (`P_hash` and the PRF; the errata list has none on the section) | `tlsprf::prf_tls12`. No test vector is printed |
| RFC 2246 | §5 (the TLS 1.0 PRF with the two halves) | `tlsprf::prf_tls10`. **RFC 4346 §5 was not read**; the 1.1 PRF is assumed to be the 1.0 one |
| RFC 4253 | §7.2 | `sshkdf`. The `mpint` encoding of RFC 4251 was not read: the caller gives `K` encoded |
| RFC 8446 §7.1 | not read | `HKDF-Expand-Label` is **not** built here: it is `hkdf::expand` under the TLS 1.3 `HkdfLabel` structure and `"tls13 "` prefix, a protocol's. It stays in `tlskit` |
| SP 800-185 | §2.3.1 to §2.3.3 (encodings, `bytepad`), §3.2, §3.3 (cSHAKE), §4.2, §4.3, §4.3.1 (KMAC and its XOF), §5.2, §5.3, §5.3.1 (TupleHash) | `cshake`. §6 (ParallelHash) was read for its outline only and is **not built**. The standard's sample values are not served by the readers |
| FIPS 180-4 | §5.3.6 (SHA-512/t IV generation function; `t < 512`, not 384) | `Sha512T` |
| RFC 7693 (BLAKE2) | §2.1 to §2.7, §3.1 to §3.3, §4, appendices A, B and E (self-test). The reference code of appendices C and D was not read | `blake2` |
| MS-NLMP | §4.2.2.1.2 (NTOWFv1("Password", "User", "Domain")) | the MD4 vector of NTLM |

**Not built, because the text could not be read:** RIPEMD-160, Whirlpool, Tiger, SM3 (`docs/notes/protocol-coverage.md`
lists them as not served). **Not built, by decision:** ParallelHash (no protocol found that uses it), scrypt and Argon2
(a later row), `bcrypt_pbkdf` (Blowfish is not served), the TLS 1.3 labels (tlskit).

## Curves beyond P-256, X448 and the SEC1 forms (2026-12-18)

Read for `src/p224.rs`, `p192.rs`, `bp*.rs`, `x448.rs`, the general-`a` formulas of `src/weier.rs` and
`docs/notes/ec-curves.md`. "Read" means the text was returned by the `primarysource` tools or taken from the served
corpus text those tools index (`D:\reference\nist\corpus`, `D:\reference\rfc\mirror`); the parameter hex was extracted
from that text by script (not typed) and then checked by an independent Python group-law implementation (generator on the
curve, `[n]G` the identity) and again by the crate's tests.

| Document | Read | Used for |
|---|---|---|
| SP 800-186 | section 3.2.1 (the parameter list), 3.2.1.1 (P-192: "legacy-use only", no parameters printed), 3.2.1.2 (P-224: `p`, `n`, `a`, `b`, `Gx`, `Gy`), D.1.1.1 (partial public key validation: not the identity, coordinates in `[0, p-1]`, on the curve), D.2.1 (point compression and decompression, step 2.3 `y = 0` with `t = 1` is INVALID), E.3 (Tonelli-Shanks and the `p = 3 mod 4` root), appendix H.1 (the five Brainpool curves "allowed ... for interoperability reasons"), H.2 (secp256k1 "specified in SEC 2", allowed "for blockchain-related applications": no parameters) | `p224`, compressed points, `sqrt_vartime`, the FIPS decisions, the skip of secp256k1 |
| RFC 5114 (informational) | section 2.4, "192-bit Random ECP Group": `p`, `a`, `b`, `gx`, `gy`, `n`. No errata | `p192` |
| RFC 5639 (informational, independent stream) | sections 3.3 to 3.7 (`p`, `A`, `B`, `x`, `y`, `q`, `h = 1` of brainpoolP224r1, P256r1, P320r1, P384r1, P512r1), section 4 (the OIDs `1.3.36.3.3.2.8.1.1.N`, `N` = 5, 7, 9, 11, 13). The six verified errata were read: none touches section 3 (they are a typo in a decimal `p_320` in appendix A.1, the step numbering of A.2, a seed label, and editorial text) | `bp224r1` to `bp512r1`, the OIDs of the Wycheproof SPKI runner |
| RFC 7027 (informational) | `rfc_info` only: the Brainpool curves in TLS | why the curves are built |
| RFC 7748 | section 5 (the ladder, `a24 = 39081`, `decodeScalar448`, non-canonical `u` accepted, no masking for X448), 5.2 (vectors), 6.2 (the exchange). Errata of the document read: 5028, 7625 verified (editorial), 5568, 5651, 7824 and 7879 rejected (7824 says the second X448 vector's `u` is not on the curve: the vector is still the RFC's and the ladder reproduces it) | `x448` |
| FIPS 186-5 | section 6.1.1 table 1 (ECDSA needs `len(n)` of 224 or more: 224 to 255 gives at least 112 bits) | P-224 approved, P-192 not for signing |
| SP 800-131A rev. 2 | table 2 (ECDSA signature generation: `len(n) < 224` disallowed; verification with `160 <= len(n) < 224` is "legacy use", acceptable) | P-192 verifies in the FIPS mode, nothing else does |
| SP 800-56A rev. 3 | appendix D table 24 (approved curves for key agreement: P-224, P-256, P-384, P-521, the K and B curves; no Brainpool, no Curve25519 or Curve448) | the ECDH decisions of the FIPS mode |
| RFC 6979 | appendix A.2.3 to A.2.7 (every vector of P-192, P-224, P-256, P-384, P-521), copied into `tests/data/rfc6979_ecdsa.tsv` by script | the deterministic-signing tests of every NIST curve |
| RFC 6605 | sections 4 and 6 (the DNSKEY `X \| Y`, the RRSIG `r \| s`, both examples); RFC 4034 section 3.1.8.1 (the signed data) re-read | `from_xy`, `tests/data/rfc6605_dnssec.tsv` |
| Renes, Costello, Batina, "Complete addition formulas for prime order elliptic curves" (EUROCRYPT 2016) | **not served, not read.** Algorithms 4 and 6 (`a = -3`) were already in the crate; algorithms 1 and 3 (any `a`) were written from the paper and are held by tests only (`docs/notes/ec-curves.md`) | the general-`a` formulas: **unverified against the text** |
| SEC 2 | not served | secp160r1, secp160r2, secp160k1, secp192k1, secp224k1 and sect163, sect193, sect239 are not built; secp256k1's base point is derived from RFC 9591 instead (see below) |
| FIPS 186-4 | not served | P-192's legacy status is read from SP 800-186 and SP 800-131A only |

## Finite-field groups and DSA (2026-12-18)

Read for `src/dh.rs`, `src/modp.rs`, `src/dsa.rs` and `docs/notes/public_key.md`. "Read" means `rfc_read`, `nist_read` or
`iana_search` returned the text on 2026-12-18. The hexadecimal constants and the test data were then extracted **by script**
from the local mirror of the same RFC text (`D:\reference\rfc\mirror\rfc`; line numbers below) and never typed; each is
checked in `tests/dh.rs` or `tests/dsa.rs` against something other than the extraction (a formula, primality, a published
agreement).

| Document | Read | Used for |
|---|---|---|
| RFC 2409 (HISTORIC) | §6.1, §6.2 (the Oakley groups 1 and 2; `p` extracted from lines 1170 and 1196; the generator is 2). Errata: 7552 only, editorial and in appendix A | `modp::NamedGroup::{Oakley768, Oakley1024}`; IKE ids 1, 2; SSH `group1` is the second (RFC 4253 §8.1, read) |
| RFC 3526 | §2, §3 and §8 (the strength table, whose "exponent size" columns are `NamedGroup::rfc3526_exponent_sizes`), the outline, and the erratum list. §4 to §7 were extracted by script from lines 181, 237, 293 and 343 and **not read as text through the tool**. Erratum 7244 (Rejected): "2 is not a generator of the 3072-bit group because `2^((p-1)/2) = 1`" is true of every Oakley and MODP group here (`p = 7 mod 8`, so 2 is a quadratic residue and generates the subgroup of order `q`); the group is as intended and the exchange unaffected | `modp` groups 5 and 14 to 18 |
| RFC 5114 | §2.1 to §2.3 (the three modular groups: `p`, `g`, `q`), §4 (secret key "equal to the size of q"), appendix A and A.1 to A.3 (the key agreement test data). The five ECP groups (§2.4 on) are not used. `rfc_errata`: none | `NamedGroup::Rfc5114_*`; `tests/dh.rs::rfc5114_appendix_a_key_agreement` |
| RFC 6989 | §2.1 and §2.2 (`1 < r < p-1`; for the groups with small subgroups also `r^q = 1 mod p`, mandatory when private values are reused) | `Group::default_peer_check`. It cites SP 800-56A §5.6.2.4, which was **not** read (Rev. 3 §5.6.2.3.1 and .2 were) |
| RFC 4419 | §3 (paragraphs 1 to 11: safe primes, the three sizes, `[1, p-1]`, `1 < K < p-1`, "smallest group larger than the request"), §7, appendix A. Erratum 5567 (editorial) | `dh::gex`, `PeerRange::Closed`, `agree_confined`, `Group::safe_prime` |
| RFC 8270 | §3 (2048 bits is the minimum a client should ask for) | `gex::RECOMMENDED_MIN_BITS` |
| RFC 8268 | §3, §4 (the range is `1 < e < p-1`: RFC 4253 §8 and by the same wording RFC 4419 §3 had printed `[1, p-1]`) | `PeerRange::Open` is the default |
| RFC 4253 | §8.1 (`group1` is Oakley group 2) | |
| IANA, IKEv2 Parameters | transform type 4, values 1, 2, 5, 14 to 18 and 22 to 24 (22 and 23 and 24 are RFC 5114's; 22 is DEPRECATED, RFC 8247) | `NamedGroup::ike_id` |
| SP 800-56A Rev. 3 | §5.6.1.1.3 and §5.6.1.1.4 (private key by extra bits and by testing candidates: the second is built), §5.6.2.3.1 and §5.6.2.3.2 (full and partial validation), appendix D (approved FFC groups: RFC 3526 2048 to 8192 and RFC 7919) | `private_candidate`, `PeerCheck`, `dh::Group::is_fips_approved` (the FIPS mode). §5.5.1.1 (domain parameters) was not read |
| RFC 6979 | §2.1 to §2.4, §3.1 to §3.6, A.2.1 and A.2.2 (the DSA vectors; the 2048-bit set is the 256-bit `q` one, extracted by script from lines 1351 to 1575). Errata: 3812 (Verified: if `s = 0` choose another `k`) is built; 5963 (editorial) | `dsa::sign_deterministic`, `tests/data/rfc6979_dsa.tsv` |
| RFC 6955 | §5 to §5.4 (the discrete-log signature for any `p` and `q`: the verification of §5.3 is the DSA verification, with the primality tests of steps 1 to 3), and appendix C by script (lines 2134 to 2260, `p` 1024 bits, `q` 256 bits). §6 on (ECDH) and appendix A, B not read. `rfc_errata`: none | `dsa::verify`, `Parameters::validate_strong`, `verify_integer`; the digest expansion of §5.1 is **not built** (its `L` is ambiguous: prose `2^L <= q < 2^(L+1)`, example uses `L - 1 = 255` for a 256-bit `q`) |
| RFC 2536 | §2, §3 (KEY and SIG layouts, `T` 0 to 8, `Q` 20 octets, `P`, `G`, `Y` `64 + 8T` octets). `rfc_errata`: none; updated by RFC 6944 (not read) | `dsa::dns` |
| FIPS 186-5 | §1, §4 ("DSA may only be used to verify previously generated digital signatures"; the specification is FIPS 186-4), B.3.1 (Miller-Rabin), C.1 (rounds) | the legacy status; `is_probable_prime` |
| FIPS 186-4 | **not served** (`nist_info`: unknown document). DSA domain parameter generation and validation (A.1), key generation B.1 and the exact rule for a digest longer than `q` were not read. Not built: parameter generation | `pk.dsa.paramgen` is an open row |
| SP 800-131A Rev. 2 | §3, table 2 and the text below it (DSA: `(L, N)` of `(2048, 224)`, `(2048, 256)`, `(3072, 256)` to sign; verification legacy from `L >= 512`, `N >= 160`) | `Policy::check_dsa_sign`, `check_dsa_verify`, `Policy::FIPS` |
| Project Wycheproof, `c0cfeee0654850a5f407628a00381e6e685227cd` | the eight `dsa_*_test.json` files (DER and P1363). **No DH or FFDHE file exists at that commit** (`testvectors_v1` has only the `ecdh_*` files, and `doc/dh.md` is prose) | `tests/wycheproof_dsa.rs` |

Not read, so not claimed: FIPS 186-4; SP 800-56A §5.5.1.1 and §5.6.2.4; RFC 2631 (X9.42 DH key generation, which RFC 6955
cites for the `q` rule); RFC 3279 §2.2.2 (the DER `Dss-Sig-Value`, built from RFC 6955 §5.4's use of the same structure and
Wycheproof's files, not from RFC 3279's text); RFC 4253 §8.2 (group14); the SSH algorithm registry.

## Block cipher modes and DES (2026-12-18)

Read for `src/blockcipher.rs`, `des.rs`, `ctr.rs`, `cmac.rs`, `ccm.rs`, `keywrap.rs`, `cts.rs` and `docs/notes/cipher.md`.
"Read" means the text was returned by the `primarysource` tools (`nist_read`, `rfc_read`, `rfc_grep`) on that day; "oracle"
means a value computed by Python `cryptography` 46.0.7 over OpenSSL 3.5.6, used only as a differential check.

| Document | Read | Used for |
|---|---|---|
| FIPS 46-3 | the body (the cipher function, E, P, IP, IP-1, the TDEA definition) and appendix 1 (the S-boxes, P, PC-1, the shift table, PC-2). The served text has the S-box and some permutation rows split across lines (for example `S1` rows end in `0 7` printed as `07`, `S5` is in three fragments). Each S-box row was reassembled by position and checked to be a permutation of 0 to 15 (`des::tests::every_row_of_every_sbox_is_a_permutation_of_0_to_15`), `IP-1` was checked to invert `IP`, `S1(011011) = 0101` is the document's own example, and the 171 known answers below (which touch every S-box entry through table A.4) all pass | the DES tables |
| SP 800-67 Rev. 2 (withdrawn) | section 3.1 (TDEA forward `FKey3(IKey2(FKey1(d)))`, inverse; two-key TDEA is `Key3 = Key1` and "for legacy use only"; a bundle "shall not consist of three identical keys"), 3.3.2 (weak, semi-weak and possibly weak keys), 3.4 (the `2^20`-block limit) | `TripleDes`; none of the three restrictions is enforced (a policy's business) |
| SP 800-131A Rev. 2 | section 2, table 1 and the text under it: two-key TDEA encryption disallowed, three-key TDEA encryption deprecated through 2023 and disallowed after, TDEA decryption "legacy use" | why the FIPS mode refuses DES and TDEA (`docs/notes/fips-selftests.md`) |
| SP 800-20 (withdrawn) | appendix A, tables A.1 to A.4 (171 single-DES known answers) and the note that they work for Triple DES with `KEY1 = KEY2 = KEY3` | `tests/data/sp800_20_des.tsv`; the 14 rows 0 to 13 of table A.4 are interleaved with the key lines in the text and were paired with their keys in order of appearance, which every one of them confirms |
| RFC 3961 | section 5.1 (`DR` is `K1 | K2 | K3 ...` with `K1 = E(Key, n-fold(Constant))`, `Ki+1 = E(Key, Ki)`), section 6.3.1, appendix A.3 (nine `DR`/`DK` rows under independent keys; erratum 207 is about a code point in A.2 and does not touch them) | the three-key Triple DES check in `tests/cipher.rs::des`: `K2 = E(K1)` and `K3 = E(K2)` for the nine `DR` values |
| SP 800-38A section 6.5, appendix B.1, appendix E, F.5 | CTR (counter blocks, the standard incrementing function on `m` bits, `n <= 2^m`), "the CTR mode of the TDEA" is a mode of TDEA, the CTR-AES vectors | `ctr` |
| RFC 3686 | section 4 (the counter block: nonce, IV, block counter beginning at 1, 32-bit big-endian), section 6 (nine vectors) | `ctr::rfc3686_counter_block`, `tests/data/rfc3686_ctr.txt` |
| RFC 4344 | not re-read: the 128-bit big-endian increment of the whole block is `counter_bits = 128` | `ctr` |
| SP 800-38B | sections 5.3 (`R_128`, `R_64`, subkeys secret), 6.1, 6.2, 6.3. Appendix D (examples) is a reference to a web page: no example is served | `cmac` |
| RFC 4493 | section 4 (the subkeys and four messages) | `cmac` |
| RFC 4615 | section 3 and the three vectors of section 4 | `cmac::aes_cmac_prf_128` |
| SP 800-38C | sections 5.3, 5.4, 6.1, 6.2, appendix A (formatting, counter blocks, `t`, `q`, `n`), appendix C (four examples) | `ccm` |
| RFC 3610 | sections 2.1 to 2.6 and packet vectors 1 to 4 of section 8 (vectors 5 to 24 not read). Its erratum on file (unverified) was not read | `ccm` |
| SP 800-38F | sections 5.3, 6.1 (W, W^-1), 6.2 (KW), 6.3 (KWP). Section 7 (TKW) was not read and TKW is not built | `keywrap` |
| RFC 3394 | sections 2, 2.2 (both forms of wrap and unwrap), 2.2.3 and the six vectors of section 4. Errata 3671, 5777 and 6942 are editorial and verified; none touches a value | `keywrap` |
| RFC 5649 | sections 3, 4.1, 4.2, 6 (two examples) and its verified erratum 6943 (plaintext 1 to `2^32 - 1` octets) | `keywrap` |
| SP 800-38A addendum | the whole text: CBC-CS1, CS2 and CS3 encrypt and decrypt | `cts` |
| RFC 3962 | section 5 (ciphertext stealing, one block, the IV carried to the next message), section 6, appendix B (the six CBC-CS3 vectors with the next IV; the PBKDF2 part is not used here) | `cts` |
| RFC 8009 | not read (the abstract names CBC-CS3 for the AES-SHA2 types) | the mention in `cts` |
| RFC 6229, RFC 4757, RFC 7465, RFC 8429, RFC 6649 | searched and grepped for the RC4 key schedule and PRGA (`rfc_search`, `rfc_grep` `swap|KSA|PRGA|S\[|schedul` in RFC 6229): none gives the algorithm, which RFC 7465 attributes to Schneier | `rc4` (round 12): built **without** the algorithm text, see "Round 12" below |
| MS-NLMP section 3.1.5.1, MS-RDPELE 5.1.3, 5.1.4, MS-RDPBCGR 5.3.5.1 | searched with `openspecs_search`; they define how RC4 is used and cite Schneier and `[MSDN-RC4]`, not the algorithm | same |
| Wycheproof `c0cfeee` | `aes_ccm_test.json`, `aes_cmac_test.json`, `aes_kwp_test.json`, `aes_wrap_test.json` (their `notes` fields read) | `tests/wycheproof_modes.rs` |

**Not read, or unverified.** FIPS 46-3 figures 1 to 3 (the text has the tables and equations they illustrate). ANSI X9.52
(the TDEA modes; SP 800-38A appendix E says which are equivalent to SP 800-38A modes). The 3DES-CBC, 3DES-CTR and 3DES-CMAC
values in `tests/data/oracle_des_modes.tsv` are oracle values, not published ones; CMAC over Triple DES has no
published vector in the served corpus (SP 800-38B appendix D is a link). SP 800-38C section 6.2 step 1 returns INVALID when
`Clen <= Tlen`; RFC 3610 section 2.1 allows an empty message and so does this crate (`ccm` module documentation).

## GOST: Streebog and GOST R 34.10 (2026-12-19)

**Superseded in part by round 9 (the last section of this file):** the statements below that RFC 5830, RFC 5831, RFC 4357 section 11.2, RFC 5933, RFC 9367 and the RFC 9385 vectors were "not read", "not used" or "not built" described the state before round 9; those texts are now read and built.

Read through `rfc_read`, `rfc_errata` and, for the long tables and the vectors, the served corpus text itself
(`D:\reference\rfc\mirror\rfc`), which `tools/gen_gost_constants.py` and `tools/gost_oracle.py` parse. The constants of
`src/streebog_tables.rs` and `src/gost3410_params.rs` are **generated from that text**, not typed; the generator also
verifies every curve with Python integers (`p` and `q` prime, base point on the curve, `q G = O`, `q` divides the group order,
the Hasse bound, the Edwards-to-Weierstrass maps, and that `XchA` is `CryptoPro-A` and `XchB` is `CryptoPro-C`).

| Document | Read | Used for |
|---|---|---|
| RFC 6986 (GOST R 34.11-2012; no errata) | §5 to §10 whole: `Pi`, `Tau`, the matrix `A`, the constants `C[1..12]`, the IV, `E`, `g_N`, the padding and the finish, and the two examples with their 256 and 512 bit digests | `streebog`. The RFC prints values high-order octet first, the digest is the printed value reversed |
| RFC 7091 (GOST R 34.10-2012; no errata) | §6.1, §6.2 (signing and verification), §7 (the example: `d`, `Q`, `e`, `k`, `r`, `s` and the test curve) | `gost3410` signing, verification, the vector of `tests/gost3410.rs::rfc_7091_section_7_example` |
| RFC 7836 (GOST VKO, KDF, parameter sets) | §3 (little-endian point coordinates), §4.1 (HMAC), §4.3 (VKO 256 and 512), §4.4 (`KDF_TREE`), §4.5 (`KDF_GOSTR3411_2012_256`), appendix A (the parameter sets: 512A, 512B, 512C and 256A with their Edwards forms), appendix B (examples 1 to 10: the HMAC, TLS PRF and `prf+` vectors, VKO on `GC512A`, the KDFs; example 11, the key export `KEK_e`, is not built). **Errata 6197 to 6201 are verified and are applied**: `K = (m/q * (UKM * d mod q)) * Q` with `m/q` an integer multiplier outside the reduction (6198, 6199), the zero point is never hashed (6197), the peer's point is checked on the curve (6200, 6201) | `streebog` HMAC, `gost3410` VKO, KDF, parameter sets |
| RFC 4357 (CryptoPro parameters; errata 1467, 1473, 5927, 5928 are editorial or about the ASN.1 of the 94 and 2001 key parameters, none changes a number) | §11.4 (GOST R 34.10-2001 parameter sets: test, A, B, C, XchA, XchB, as `a`, `b`, `p`, `q`, `x`, `y`) | the CryptoPro sets. §11.2 (the 28147-89 S-boxes) and the rest were **not read** |
| RFC 9558 (GOST in DNSSEC; no errata) | §2 (the key: `x` then `y` little-endian), §2.2 (the DNSKEY example and the PKCS #8 private key), §3.1 (the RRSIG example), §4.1 (the DS example) | `tests/gost3410.rs::rfc_9558_dnssec_example`: the example's key tag, DNSKEY, RRSIG (with the example's `k`) and DS digest are reproduced. The private key is **little-endian** in that PKCS #8 and the RRSIG is `s` then `r` big-endian: both established by the vector, not stated by the RFC text I read |
| RFC 5933 (GOST in DNSSEC, 12; text read for the encodings only) | §2 (public key `x` then `y` little-endian), §3 (RRSIG: `s` then `r` big-endian), §2.2, §3.1, §4.1 (the examples, not reproduced) | the wire forms. The example of RFC 5933 needs GOST R 34.11-94 and is **not** reproduced |
| RFC 4490 | the paragraphs that give `s` then `r` big-endian | the same wire form. The CMS parts were not read |
| RFC 9189 (GOST TLS 1.2; no errata) | §8.3.1 (KEG, steps 1 to 5), table 2 and table 9 for the group names, appendix A.1.3.1 and A.1.3.2 (two handshakes: server key, ephemeral key, `H`, the export keys) | `gost3410::keg`, `tests/gost3410.rs::rfc_9189_appendix_a_keg` (two examples: a 256-bit cofactor-1 set and the 512-bit cofactor-4 `GC512C`), the set aliases |
| RFC 9385 (GOST IKEv2; no errata) | §6 (the shared secret: the `x` of `((m/q) d) Q`, little-endian; the key exchange data `x` then `y` little-endian), §7 (the signature value is `s` then `r`, big-endian), appendix A.2 (the private keys printed "little endian") | `gost3410::shared_x_le`. **The IKE test vectors of the appendix were not used** |
| RFC 9367 (GOST TLS 1.3) | §5.3 (the signature value is `r` and `s` in the little-endian format) and §6.1.1.3 (the key share `X` then `Y`, little-endian) | `Signature::from_r_s_le`. **No vector of RFC 9367 was used**; the form is implemented from the text |
| RFC 5832 (GOST R 34.10-2012 in PKIX, text served) | **not read for this change** | the ASN.1 forms are not built |
| RFC 4034 appendix B | the key tag computation | the key tag check of the DNSSEC test |
| RFC 5831, RFC 5830 (GOST R 34.11-94, GOST 28147-89) | **not read**: served, not built | |

**Not built, though the text is served:** GOST R 34.11-94 and GOST 28147-89 (DNSSEC 12 and DS type 3, both deprecated).
**Not built, because another agent owns it:** Kuznyechik, Magma, MGM and everything keyed on them (KExp15, KExp28147,
CPDiversify, CTR-OMAC, CNT-IMIT). **Not built, because no text is served** (`gm_search` and `gm_info`, 2026-12-19: only
unrelated automotive documents are in that corpus): SM2, SM3, SM4. The independent oracle (`tools/gost_oracle.py`) uses
Python integers and `hashlib` only for its pseudorandom inputs; it is oracle data, not a source of any constant.

## Symmetric modes and AEADs added 2026-12-19 (`ecb`, `cfb`, `ofb`, `xcbc`, `ocb`, `siv`, `gcm-siv`, `Gmac`)

Read through `primarysource` on 2026-12-19. "Oracle" means Python `cryptography` 46.0.7 (OpenSSL 3.5.6) or `openssl enc`, used
as a differential check only.

| Document | Read | Used for |
|---|---|---|
| SP 800-38A | section 6.1 (ECB), 6.3 (CFB with segment 1, 8 and 128 bits), 6.4 (OFB), appendix F.1.1, F.1.3, F.1.5 (ECB), F.3.1 to F.3.6 and F.3.13 to F.3.14 (CFB), F.4.1 (OFB); the CFB1 text served after the first 11 ciphertext bits is garbled | `ecb`, `cfb`, `ofb`; the CFB1 values beyond the 11 bits read, the CFB8 values past the first six segments and the 192/256-bit CFB1/CFB8/OFB values are **oracle** (`docs/vectors.md`) |
| SP 800-38D | section 5.2 (GMAC is GCM with the whole input as additional data) | `gcm::Gmac` |
| RFC 4543 | sections 2 and 3.2 (GMAC; nonce is a 4-octet salt then the 8-octet IV) | `gcm::Gmac`, `gcm::gmac_nonce`. The RFC's test vectors point to the GCM specification appendix B, which is not served: **not read** |
| RFC 3566 | section 4 (K1, K2, K3 from the constants 0x01.., 0x02.., 0x03..; K2 for a whole last block, K3 for a padded one), section 4.6 and test cases 1 to 7 | `xcbc` |
| RFC 4434 | section 2 and its vectors (a key not of 16 octets is padded with zeros or replaced by the MAC of itself under the zero key) | `xcbc::prf128` |
| RFC 7253 | sections 2 (`double`), 3.1 (the three AEAD sets), 3.2, 4.1 to 4.3 (L_*, L_$, L_i, Ktop, Stretch, Offset_0, HASH, tag), appendix A (16 sample tuples and the 128-iteration parameter-set outputs). The text has no patent statement; the patent position is **unverified** | `ocb` |
| RFC 5297 | sections 2.4 (S2V), 2.5 to 2.7 (SIV-ENCRYPT, SIV-DECRYPT, bits 31 and 63 of the counter cleared), 3 (vector of at most 126 strings and the nonce), 6 (the IANA entries), 7, appendix A.1 and A.2 | `siv` |
| RFC 8452 | sections 3 and appendix A (POLYVAL through GHASH), 4 (derived keys, 2^36 limits), 5, 6, 7 (the `dot` example), 8 (the worked example) and appendix C.3 (the counter-wrap vectors). Erratum 5854 touches appendix A text only | `gcmsiv` |
| Wycheproof `c0cfeee` | `aes_siv_cmac_test.json` (442 cases), `aead_aes_siv_cmac_test.json` (900), `aes_gcm_siv_test.json` (202), and the existing `aes_gmac_test.json` through the named `Gmac` API | `tests/wycheproof_siv.rs` |

Not built in that round, and built since in round 13 (the last section of this file): **AES-XTS**, **XChaCha20-Poly1305** (both against an
oracle). **`chacha20-poly1305@openssh.com`**: the OpenSSH `PROTOCOL.chacha20poly1305` text is not served. **UMAC** (RFC 4418): built in round 10.

## Block ciphers of round 8 (2026-12-19)

Read for `src/camellia.rs`, `aria.rs`, `seed.rs`, `kuznyechik.rs`, `magma.rs`, `mgm.rs`, `rc2.rs`, `cast128.rs`, `rc5.rs` and
the generic `GcmWith` of `gcm.rs`. "Read" means the RFC text was returned by `rfc_read`, `rfc_search`, `rfc_grep` or
`rfc_errata` of the `primarysource` server; the S-boxes and permutation tables (several hundred values each) were
extracted by script from the same RFC text as served (the local mirror `D:/reference/rfc/mirror/rfc/`), with the
consistency checks the structure allows (a permutation is a permutation, a published inverse table inverts it, a table
that the text prints twice agrees with itself). No constant in this change comes from memory or from a third-party
implementation.

| Document | Read | Used for |
|---|---|---|
| RFC 3713 | sections 2.2 to 2.4 (the key schedule with the `Sigma` constants, `F`, `FL`, `FLINV`, the S-boxes, the 18- and 24-round structure and its decryption), appendix A (three test vectors, 128, 192 and 256-bit keys). Errata: none. | `camellia` |
| RFC 5794 | the algorithm (round function with `FO` and `FE`, the diffusion layer `A`, the key schedule and its `C1`, `C2`, `C3`, the four S-boxes and the two types of substitution layer), appendix A (three vectors). Errata: one, in the OID section only. | `aria` |
| RFC 4269 | the algorithm (`G`, `F`, the key schedule with `KC0` to `KC15`, the S-boxes `S0`, `S1`), appendix B (four vectors with the round keys of B.1). Errata: none. | `seed` |
| RFC 7801 | sections 4 and 5 (the substitution `Pi`, the linear map `L` and its coefficients, the constants `C1` to `C32`, the key schedule, the encryption and decryption, and the test vectors of sections 5.1 to 5.6). **Errata read: four verified.** Erratum 6928 (the coefficient `a_14` of `L`) is applied and the corrected vector is what the test asserts; erratum 9234 (decryption applies `S^-1` after `L^-1`, in that order) is applied; the two others are editorial. | `kuznyechik` |
| RFC 8891 | the algorithm (the `t` transformation over eight 4-bit boxes, `g`, `G` and `G*`, the 32-round key schedule `K1..K8 K1..K8 K1..K8 K8..K1`), appendix A (the test vectors: `t`, `g`, the round keys and encryption and decryption). Errata: none. | `magma` |
| RFC 9058 | the construction (the nonce with its top bit, the two counters `Z` and `Y`, multiplication in `GF(2^n)` with the polynomials of 64 and 128 bits, the length block, the tag), appendix A (four examples, two over Kuznyechik and two over Magma, with ciphertext and tag). Errata: none. | `mgm` |
| RFC 2268 | the key expansion (`PITABLE`, `T`, `T1`, `TM`, the mash and mix rounds) and section 5 (eight vectors, including effective lengths of 63, 64, 128 and 129 bits). Appendix A (the trademark) is quoted in `docs/notes/protocol-coverage.md`. Errata: only the OID text. | `rc2` |
| RFC 2144 | the algorithm (sections 2.1 to 2.4: the round functions `f1`, `f2`, `f3`, the key schedule `z` and `x` steps, the 12-round form for keys up to 80 bits), appendix A (the eight S-boxes) and appendix B (B.1: three vectors; B.2: the maintenance test of a million iterations). Errata: none. | `cast128` |
| RFC 2040 | sections 2 to 6 (RC5 with `w` = 32: `P32` and `Q32`, key expansion, encryption and decryption) and section 9 (27 single-block vectors, and the RC5-CBC-Pad example). Errata read; those concern RC5-CBC-Pad, CTS and the ASN.1 module, which are not built here. | `rc5` |
| RFC 6229, RFC 4757, RFC 7465, `draft_search` | searched for the RC4 key schedule and PRGA: nothing gives the algorithm. | RC4 was built in round 12 from `rdpkit`'s copy and is held to RFC 6229 and OpenSSL ("Round 12" below) |

**Observed, not in the RFC.** RFC 2144 gives 12 rounds for keys of up to 80 bits, and the count follows the length of the
key as given: a 16-octet key made of an 80-bit key and zero padding runs 16 rounds and is not the 80-bit cipher. The test
that expects the 80-bit result for a padded key would fail; the two padded-key values in `tests/blockciphers.rs`
(`753de29f5d167d03` for an 11-octet key and `e37ebe711cb66038` for a 12-octet one) are **oracle values** (Python
`cryptography` 46.0.7 over OpenSSL, CAST5) and say so.

**Oracle data.** `tests/data/oracle_blockciphers_modes.tsv` (151 rows) holds ECB, CBC and CMAC over Camellia (all three key
sizes), SEED and CAST-128 (5, 10 and 16-octet keys) computed by Python `cryptography` 46.0.7 over OpenSSL, and CTR, GCM
and CCM built in Python from that library's ECB (it has no Camellia or SEED in those modes); the Python GCM and CCM were
first checked against the same library's AES-GCM and AES-CCM. They are differential checks, not published vectors.

**Not read, so not built.** The KTREE and external re-keying of RFC 9189 and RFC 9367 (the section was not read in this
change). Twofish, Serpent, IDEA, Blowfish and SM4 (GB/T 32907) are not in any served corpus. RC5 with 64-bit words and 16-bit
words (no vector is served, the RFC defines `w` = 32 only for the algorithm it specifies in detail), and RC4 (above).

## Key derivation and legacy protocol functions (2026-12-19)

Read for `src/scrypt.rs`, `argon2.rs`, `sp80056c.rs`, `pkcs12.rs`, `pbes.rs`, `kerberos.rs`, `ntlm.rs`, `rdpsec.rs`,
`crc32.rs`, `streamcipher.rs` and `docs/notes/kdf-round8.md`. "Read" means returned by `rfc_read`, `rfc_grep`, `nist_read` or
`openspecs_read` on that day. "Oracle" means a value computed by an independent Python script (`hashlib`, `zlib`,
`cryptography`, the OpenSSL command line) from the same text, used only as a differential check and labelled in the tests.

| Document | Read | Used for |
|---|---|---|
| RFC 7914 | sections 2 to 8, 11, 12 (the four vectors), 13 | `scrypt` |
| RFC 9106 | sections 3.1 to 3.4 (H0, H', G, indexing), 5.1 to 5.3 (the three vectors). The order of the reference set `W` is not spelled out in the text; it was confirmed only by the three vectors passing | `argon2` |
| SP 800-56C rev 2 | sections 4 (one-step) and 5 (two-step); RFC 7518 appendix C (Concat KDF vector) | `sp80056c` |
| RFC 7292 | appendix B.1 to B.3 and erratum 4356 | `pkcs12` |
| RFC 8018 | sections 5.1, 5.2, 6.1, 6.2, 7.1, appendix A.2 (PRF names) | `pbes` |
| RFC 9579, RFC 9879 | RFC 9579 is OBSOLETE (RFC 9879 supersedes it). RFC 9879 section 6 and appendix A.1: the password is UTF-8, not BMPString; the A.1 file verifies and decrypts only that way | `pbes` |
| SP 800-132 | section 5 (salt 128 bits "shall", iteration count "recommended", key length) | `policy` floors, `docs/notes/kdf-round8.md` |
| RFC 3961 | sections 5.1 (n-fold, DR, DK), 5.3 (simplified profile), 5.4, 6.3.1 (des3 random-to-key, string-to-key), appendix A.1 (n-fold), A.3 (DR and DK), A.4 (des3 string-to-key) | `kerberos` |
| RFC 3961 appendix A.4 | the fifth vector writes the G clef as U+1011E; the printed key is reproduced only by U+1D11E (UTF-8 f0 9d 84 9e), as RFC 3962 appendix B does. No verified erratum covers it (`rfc_errata`) | `tests/kerberos.rs::rfc3961_a4_des3_string_to_key` |
| RFC 3962 | sections 4 to 6 and appendix B (the PBKDF2 and AES key vectors) | `kerberos` |
| RFC 8009 | sections 3 to 6, appendix A (string-to-key with `saltp`, Kc/Ke/Ki, the encryptions (four per type are in the tests), two checksums, two PRF values) | `kerberos` |
| RFC 4757 | sections 2 to 5, erratum 2628 (the checksum is over `confounder || data`) and erratum 1646 (`memset (K1 + 7, 0xAB, 9)`); the `"foo"` string-to-key. The RFC's message type `T` is not the key usage number | `kerberos` |
| SP 800-67 rev 2 | section 3.3.2 (the DES weak and semi-weak keys): the DES specification itself is not served | `kerberos::WEAK_KEYS` |
| MS-NLMP | sections 3.3.1, 3.3.2, 3.4.3 to 3.4.5, 4.2.1 to 4.2.4. **Not read:** 2.2.2.9.1. Two discrepancies: the 3.4.4.1 pseudocode zeroes `RandomPad` while the 4.2.2.4 example keeps the RC4-encrypted pad (`45 c8 44 e5`), and the code follows the example; the 4.2.3.4 example prints the signing key as derived from `RandomSessionKey` but the printed value derives from the key exchange key (`sign_key (&kk, ..)`) | `ntlm` |
| RFC 1952 appendix 8 | the CRC-32 (reflected polynomial 0xedb88320); MS-NLMP 4.2.2.4 for the signature | `crc32` |
| MS-RDPBCGR | sections 5.3.5.1, 5.3.5.2, 5.3.6.1, 5.3.6.1.1, 5.3.6.2, 5.3.7.1, 5.3.7.2. The only numeric example is the 168-to-192-bit key expansion; every other value is oracle data | `rdpsec` |
| SP 800-232 (Ascon) | searched: the text renders its mathematical symbols as replacement characters, the permutation and the padding rules could not be read, so nothing was built | open row `hash.ascon` |
| Python `hashlib`, `zlib`, `cryptography`, OpenSSL CLI | oracle only: RDP key and MAC table, PKCS #12 table, PBES1 and PKCS #12 files made by OpenSSL, CRC-32 check values, Argon2id table, Kerberos des3 and AES-SHA1 encryptions and RC4-HMAC | tests named in `docs/vectors.md` |
| OpenSSL 3.5.6 `libcrypto` through Python `ctypes` (default and legacy providers), `hashlib`, `zlib` | oracle only (round 11): `tests/data/ossl_sym_*.tsv`, made by `tests/data/ossl_sym_oracle.py`: ciphers and modes, hashes, MACs, KDFs, NTLM pieces and CRC-32, never a source of a constant or a layout | `tests/crosscheck_sym.rs`; `docs/notes/crosscheck-sym.md` |

**Not read, or unverified.** `Uppercase (User)` of NTOWFv2 uses Unicode `to_uppercase`, not the Windows table. The PKCS #12
`v` of a SHA-3 hash is unverified (the RFC names MD2, MD5, SHA-1 and the SHA-2 family; the block size of the hash is used).
RFC 6803 (Camellia) and the PRF of the des3 and AES-SHA1 types were not read or built.

## RSAES-OAEP, CRT keys, key generation, the wider hash set, Ed25519ctx/ph and Ed448ph (2026-12-19)

Everything below was read through `rfc_read`, `nist_read` or `nist_search` on 2026-12-19; a claim not listed was not read. The
decisions and what was not verified are in `docs/notes/rsa-ext.md`.

| Document | Read | Used for |
|---|---|---|
| RFC 8017 | §7.1.1, §7.1.2 (EME-OAEP encoding and decoding, the error rule), §9.2 note 1 (the `DigestInfo` prefixes and MD2), appendix B.2.1 (MGF1). The CRT private key of §3.2 was not re-read: the Garner combination is checked against the plain exponentiation instead | `rsa::encrypt` (`RsaPublicKey::encrypt_oaep`, `RsaPrivateKey::decrypt_oaep`), `mgf1`, `HashAlg::Md2`, the CRT key |
| RFC 8692 | §3, §4.1.1 (RSASSA-PSS with SHAKE: the XOF is the MGF, the hash output is 32 or 64 octets, the salt is as long) | `HashAlg::Shake128`, `HashAlg::Shake256`, `RsaHasher::xof` |
| RFC 9688 | §2, §3.1 (the OIDs of SHA-3 for `DigestInfo`; the parameters are NULL or absent) | `HashAlg::Sha3_*` prefixes (the independent test `tests/rsa_ext.rs::every_digest_info_matches_the_one_built_from_the_oids`, which also agrees with OpenSSL and Wycheproof) |
| FIPS 186-5 | A.1.3 (probable primes, with the bounds on `p`, `q`, `|p - q|`, `d`, the iteration limits `5 nlen` and `10 nlen`), A.1.1 (key sizes), B.3.1 (Miller-Rabin), table B.1 (rounds), B.7 (trial division limit) | `rsa::keygen`; the iteration limits, the bounds and the pair-wise test. A size under 1024 bits has no row in table B.1: this crate uses 16 rounds there |
| SP 800-56B Rev. 2 | appendix C.1 (recovering `p` and `q` from `n`, `e`, `d`) | `RsaPrivateKey::from_be_bytes_with_factors`: the "random" `g` of the text is the sequence 2, 3, ..., 101 (they need not be secret; documented deviation) |
| RFC 8032 | §2 (`dom2`, `dom4`), §5.1 (Ed25519ctx and Ed25519ph: flag, context, `PH` is SHA-512, the context of 255 octets, "SHOULD NOT be empty" for ctx), §5.2, §5.2.6 (Ed448ph: `PH` is `SHAKE256(x, 64)`, flag 1), §7.2 (Ed25519ctx vectors: foo, bar, foo2, foo3), §7.3 (Ed25519ph "abc"), §7.5 (Ed448ph "abc", empty context and "foo") | `ed25519::{sign_ctx, sign_ph, verify_ctx, verify_ph}`, `ed448::{sign_ph, verify_ph}`; `tests/eddsa_variants.rs` |
| FIPS 186-5 (EdDSA) | §7.1 (Ed25519 with SHA-512, Ed448 with SHAKE256; HashEdDSA exists) and §7.8 (Ed25519ph and Ed448ph named). §7 was not re-read for a context-string variant of Ed25519: none was seen in §7.1 or §7.8 | `Policy::FIPS` leaves out `Alg::Ed25519Ctx` (unverified: see the note); fips-mode refuses the ph forms for want of a self-test of their own |
| Wycheproof `c0cfeee` | 44 more files, byte-identical: `rsa_oaep_*` (21 plus the misc file), `rsa_three_primes_oaep_*` (3), seven `rsa_pss_*` for SHA-512/224, SHA-512/256 and SHAKE, twelve `rsa_signature_*` for SHA-224, SHA-512/224, SHA-512/256 and SHA-3 | `tests/wycheproof_rsa.rs`, `tests/data/wycheproof/manifest/public-key.tsv` |
| python `cryptography` 46.0.7 over OpenSSL 3.5.6 | **an oracle, not a source**: `tests/data/rsa_ext_oracle.tsv` made by `tests/data/rsa_ext_oracle.py` | `tests/rsa_ext.rs`: OAEP, PKCS #1 v1.5 and PSS for every hash OpenSSL offers |

**Not read or not built.** RIPEMD-160 (no served text of the algorithm, and RFC 8017 gives no `DigestInfo` for it; recorded in
`docs/notes/protocol-coverage.md`). A PKCS #1 v1.5 `DigestInfo` for SHAKE (no RFC defines one; `Unsupported`). RFC 8017 §7.2
(RSAES-PKCS1-v1_5) was not re-read: that scheme was already here, and the implicit-rejection form is `decrypt_pkcs1_v15_fixed`.
FIPS 186-5 appendix A.1.2 (probable primes from auxiliary primes) and the provable-prime methods are not built.

## GOST 28147-89, GOST R 34.11-94 and the GOST symmetric protocols (round 9, 2026-12-19)

Read through `rfc_read`, `rfc_errata` and `rfc_grep` (the `primarysource` server). Where a value is printed as a long
table, it is the RFC text as served; nothing is from memory. "Vector" means a value the RFC prints that a test reproduces.

| Document | Read | Used for |
|---|---|---|
| RFC 5830 (GOST 28147-89) | the round function, the 32-round order of keys, the counter mode (`C1 = 01010104`, `C2 = 01010101`, `N4` modulo `2^32 - 1`), CFB, the MAC mode (16 rounds) | `gost28147` |
| RFC 4357 (CryptoPro parameters; errata 1467, 1473, 5927, 5928 do not change a number) | §11.1 (the S-boxes: test, CryptoPro A to D, the two GOST R 34.11-94 sets) as the 64-octet `OCTET STRING` of each, §2.3.2 (the key meshing and its constant `C`), §6.5 (`CPDivers`), §6.4 (key wrap), §7 (the key diversification `D`) | `gost28147` S-box tables (`tests/gost28147.rs`, and a unit test that unpacks every table to the printed columns); **§7 `cryptopro_diversify` has no vector and is unverified** |
| RFC 5831 (GOST R 34.11-94) + errata 2863, 4262, 5739 | §5 (`A`, `P`, `PSI`, `chi`), §6 (the step function and the finish), §7.3.1 and §7.3.2 (the two examples with `s[1..4]`). **Erratum 2863 is applied**: `K[1]` of the second step in 7.3.2 | `gost341194`. The RFC prints numbers high-order first: the digest octets are the printed value reversed |
| RFC 8645 (re-keying) | §6.2.1 (`ACPKM`, `D = 80 81 ... FF`), §6.2.2 (`CTR-ACPKM`: counter `ICN | 0^c` continuing across sections), §6.3 (`ACPKM-Master`, `OMAC-ACPKM-Master`), appendix A.2.1 and A.2.2 (**AES-256 only**: RFC 8645 prints no Kuznyechik or Magma vector) | `gostsym::acpkm`, `CtrAcpkm`, `acpkm_master`, `omac_acpkm_master`. The partial final block of OMAC-ACPKM-Master has no RFC vector: it is checked against a model of the CMAC rule |
| RFC 9189 (GOST TLS 1.2; no errata) | §4.1.1, §4.3.3 (section sizes 4 KB and 1 KB, MAC lengths), §8.1 (`TLSTREE`), §8.2 (`KExp15`/`KImp15`), §8.3 (`KEG`), appendix A.1.1 (14 `TLSTREE` keys), A.1.2 (the Magma and Kuznyechik records), A.1.3 (`KExp15`), A.2.1 (CNT and IMIT records with meshing, parameter set `id-tc26-gost-28147-param-Z`), A.2.2 (`KEG_28147`, `CPDivers`, `KExp28147`) | `gostsym`, `gost28147`. In A.2.2 the printed `K_EXP` is the VKO_256 output itself and the cipher key is `CPDivers (K_EXP, UKM)` with set Z; the TLS record header length is the fragment plus the MAC |
| RFC 9227 (GOST in ESP/IKEv2; no errata) | §4.1 to §4.8 (the `KTREE` levels, nonce, IV, 44 and 36 octet transform keys, ICV 12 and 8, AAD) and appendix A (all eight examples) | `gostsym::KtreeSa` |
| RFC 9367 (GOST TLS 1.3; no errata) | §4.1.1 (the nonce: `iv` xor `seqnum`, first bit cleared), §4.1.2 table 1 (the `TLSTREE` constants), §5.3 (the signature), appendix A (examples 1 and 2, the `CertificateVerify` of example 1) | `gostsym::tls13_seal/open`, `tests/gost_tls13.rs`. The RFC elides the middle of some ciphertexts: only the printed heads and tails were compared there |
| RFC 9385 (GOST IKEv2; no errata) | §5, §6 (the shared key), appendix A.1.1 steps 1 to 37 (the 512-bit key exchange, `SKEYSEED`, `prf+`, the `KTREE` keys, the protected `IKE_AUTH`) | `tests/gost_ike.rs`. Appendix A after step 37 of scenario 1 sub-scenario 1 (the later sub-scenarios of scenario 1, which end at line 2529 of the served text, rekeying, and scenario 2, lines 2530 to 6740) was **not run** |
| RFC 5933 (GOST DNSSEC, 12; no errata) | §2, §2.2, §3, §3.1, §4, §4.1 | `tests/gost_dnssec.rs`: the DNSKEY and its key tag (59732, 40692), the RRSIG verified, the DS digest of type 3 reproduced. The RFC says the signature differs between runs; the printed one is verified, not regenerated |
| RFC 6803 (Camellia in Kerberos; erratum 4326 on file, "reported": the encryption samples lack their key usage) | §2 to §7, §9, §10 (every sample) | `kerberos_camellia`, `tests/kerberos_camellia.rs`. The usage of each encryption sample is found by trying 0 to 31; one number reproduces each, so the pairing is data of the test, not of the RFC |
| RFC 7836 | the `KDF_GOSTR3411_2012_256` that `TLSTREE` and `KTREE` iterate | see the section above |

**Skipped or unverified, with the reason.** RFC 4357 §7 `CPDiversify`: no published vector. `OMAC-ACPKM-Master` over a
partial final block: no vector (model only). RFC 9367 records whose ciphertext the RFC prints only in part. RFC 9385
rekeying and scenario 2 of its appendix A. A Kuznyechik or Magma vector for RFC 8645: none exists in the RFC, the A.1.2
records of RFC 9189 stand in for them.

## Hybrid and composite (2026-12-19, `docs/notes/hybrid.md`)

| Source | Sections read | Used for |
|---|---|---|
| RFC 10024 | sections 3, 4.1 to 4.3, 5, 6 (the groups, share layout and order, the shared secret, the FIPS note; code points 4587, 4588, 4589); no test vectors, no errata | `hybrid::TlsGroup`, `TlsClientKey`, `tls_encapsulate` |
| RFC 10042 | sections 2 to 4 and appendix B (methods, messages 30 and 31, `C_INIT`, `S_REPLY`, `K = HASH(K_PQ \|\| K_CL)`, the exchange hash, compressed points allowed, length checks); errata 9159 and 9160 (verified, not material) | `hybrid::SshMethod`, `SshClientKey`, `ssh_server_reply`, `ssh_exchange_hash` |
| RFC 9980 | sections 4 (composite KEMs, algorithm IDs 35 and 36, `multiKeyCombine` with the domain separator `OpenPGPCompositeKDFv1`, key and PKESK formats) and 5 (composite signatures, algorithm IDs 30 and 31, both halves over the data digest, key and signature formats), appendices A.3 and A.4 (sample keys, messages, detached signatures, intermediate values) | `hybrid::OpenPgpKem*`, `composite::*`; `tests/hybrid_rfc9980.rs`, `tests/composite_rfc9980.rs` |
| RFC 9580 | section 5.2.4 (the v6 signature digest) | the test helper that recomputes the data digest of the RFC 9980 samples |
| SP 800-227 | section 4.6, 4.6.2 (a key-derivation over two shared secrets is approved when one comes from an approved scheme; equation 15) | the policy note: a hybrid still needs both components allowed, which is stricter |
| RFC 3394 | read earlier for `keywrap`; used by the RFC 9980 test to unwrap the session key | `tests/hybrid_rfc9980.rs` |

**Not read because not served (2026-12-19):** X-Wing (no C2SP document, no draft), `draft-ietf-lamps-pq-composite-sigs`, the SSH
`sntrup761x25519-sha512` specification (RFC 9941 is cited by RFC 10042 and has no served sntrup761 text), the TLS drafts for
`MLKEM512X25519`, `SecP256r1MLKEM512` and `MLKEM1024X448`, `curveSM2MLKEM768`, IKEv2 ML-KEM. Skipped, not built from memory.

## secp256k1 and the binary-field curves (2026-12-19, round 9)

Read for `src/secp256k1.rs`, `src/gf2m.rs`, `src/sectk*.rs`, `src/sectb*.rs`, `src/ecdsa_binary.rs` and
`docs/notes/ec-binary.md`. The parameters of the binary curves were hand-transcribed from the SP 800-186 text returned by
`nist_read` (not extracted by script, unlike the prime curves) and verified by `tests/data/binary_oracle.py` (generator on the
curve, `[n]G` the identity, decimal and hex `n` equal) and, for `n`, against the order RFC 6979 prints for each curve.

| Document | Read | Used for |
|---|---|---|
| RFC 9380 | section 8.7 (secp256k1: `p = 2^256 - 2^32 - 2^9 - 2^8 - 2^7 - 2^6 - 2^4 - 1`, `y^2 = x^3 + 7`) | `secp256k1` `p`, `a`, `b` |
| RFC 9591 | section 6.5 (`Order()` of the secp256k1 group); appendix E.5 (five scalar and compressed-point pairs) | `secp256k1` `n`; `G` derived as `s^-1 (s G)` by `tests/data/secp256k1_derive_g.py`, a derivation and not a copy |
| SP 800-186 | section 3.3 (curves over binary fields, deprecated: K-233, K-283, K-409, K-571, B-233, B-283, B-409, B-571; polynomial basis; K-163 and B-163 "legacy-use only, see FIPS 186-4"); appendix A.2.1 (the affine group law; the formula glyphs of the served text are garbled and were read for their content: `x3 = l^2 + l + a + x1 + x2`, `y3 = l (x1 + x3) + x3 + y1`, `l = (y1 + y2) / (x1 + x2)`, doubling `l = x1 + y1 / x1`, `-P = (x, x + y)`); D.1.4.1 and D.1.4.2 (partial and full public-key validation); D.2.2 (compression: `t` is the lowest coefficient of `y / x`; decompression through `w = x + a + b / x^2`, `alpha^2 + alpha = w`, `y = alpha x`; `x = 0` gives `y = sqrt(b)` and `t = 1` is invalid); E.1 (square root), E.2 (half-trace solution of `alpha^2 + alpha = w` for odd `m`, invalid when the trace is 1); H.2 (secp256k1 allowed "for blockchain-related applications") | `gf2m`, the curve files, the validation and compression code, the FIPS decisions |
| SP 800-56A rev. 3 | appendix D table 24 (K and B curves 233 to 571 listed for key agreement) | recorded in `docs/notes/ec-binary.md`: the crate still refuses them in the FIPS mode (no self-test) |
| SP 800-131A rev. 2 | table 2 (ECDSA generation needs `len(n) >= 224`; legacy verification of B-163, K-163, P-192) | same |
| RFC 6979 | appendix A.2.9 to A.2.12 and A.2.14 to A.2.17 (K and B 233, 283, 409, 571: ten signatures each and the order `q`), copied by `tests/data/rfc6979_binary_extract.py`; A.2.8 and A.2.13 (163) read: key pairs without the field polynomial or base point | `tests/data/rfc6979_ecdsa_binary.tsv` (80 vectors) |
| RFC 5480 | section 2.2 (ECPoint forms `04`, `02`, `03`; hybrid forms not used) | the SEC1 forms accepted |
| RFC 5656 | section 4 (paragraph 2: "ECDH with cofactor multiplication", SEC 1 3.3.2; the output is the field element `xp`, to an integer by SEC 1 2.3.9), read 2026-12-19 | `ecdh_cofactor` exists because of it; `ecdh` is the non-cofactor primitive |
| SP 800-56A rev. 3 | section 5.7.1.2 (ECC CDH: `P = h d_A Q_B`; the identity is an error; `Z` is `x_P`), read 2026-12-19 | `ecdh_cofactor`. SEC 1 3.3.1 and 3.3.2 are not served; the K and B curves' `h` is SP 800-186 3.3 (4 and 2), already in the curve files. The test data are OpenSSL's (`pkeyutl -derive -pkeyopt ecdh_cofactor_mode:1`), an oracle |
| RFC 5656 | section 10.2 (SSH names `nistk233`, `nistb233`, `nistk283`, `nistk409`, `nistb409`, `nistt571`) | which binary curves SSH names; sect283r1 and sect571r1 are not in that table |
| RFC 4492, RFC 8422 | appendix A (equivalence of the NIST, SEC 2 and X9.62 names) | the curve names in `docs/notes/ec-binary.md` |
| SEC 1 | not served | the `02`/`03` octet mapping for binary curves (`2 + t`) is SEC 1's and is not read here; it is **confirmed against OpenSSL 3.5.6** (`-ec_conv_form compressed`, `tests/crosscheck_ec.rs`, 2026-12-19: test data, not a specification); the compression bit `t` itself is SP 800-186 D.2.2 |
| FIPS 186-4 | not served | K-163, B-163, sect193 and sect239 are not built |
| Lopez and Dahab, "Improved algorithms for elliptic curve arithmetic in GF(2^n)" | **not served, not read**; the projective formulas in `gf2m` were derived from the affine law of SP 800-186 A.2.1 and are proved against an affine implementation of that law in `src/gf2m.rs`'s tests | `gf2m` |

## Round 10 (2026-12-19): CASTs for the derivations, DSA verification and OAEP, and the panic latch

| Document | Section read | Used for |
|---|---|---|
| CMVP IG 10.3.A (12/03/2026, the PDF read as text) | item 1 (AES), item 3 (one CAST on a FIPS 202 or SP 800-185 function when the Keccak-p permutation is shared; Note3), item 8 (KBKDF one mode and one PRF; PBKDF: CAST of the master-key derivation, iteration count 2 or more; KDA one-step and two-step each with at least one auxiliary function, auxiliary functions need no CAST of their own), item 10 (signature CASTs; verification only needs the verification CAST), item 11 Notes 18 to 20 (SSH KDF: the hash self-tests suffice; IKEv1 KDF; TLS 1.0/1.1, 1.2 and 1.3 KDFs each their own CAST), GeneralNote3 to 8, AS10.07 as quoted | which functions get a CAST of their own and what each covers (`docs/notes/fips-selftests.md`, "Round 10") |
| CMVP IG D.G | RSA key transport: the OAEP CAST; the signature CAST suffices when the same implementation does the primitive and runs before first use of either | OAEP encrypt rides on `RsaVerify`, decrypt on `RsaSign` |
| SP 800-132 | section 5 (master key at least 112 bits), 5.1 (salt random part at least 128 bits), 5.2 (1000 iterations only "recommended"), 5.3 (PBKDF2 over an approved HMAC) | PBKDF2 gate: salt 16 octets, key 14 octets, no iteration floor |
| SP 800-135 Rev. 1 | 4.1.2 (IKEv2 KDFs), 4.2.2 (TLS 1.2 KDF with SHA-256, 384, 512), 5.2 (SSH KDF over a FIPS 180 hash) | gates of `ikeprf`, `tlsprf`, `sshkdf` |
| SP 800-56B Rev. 2 | 5.1 and 7.2.2.1 (approved hash for H and MGF, which may differ), 6.3 (even-bit modulus of 112-bit strength) | the OAEP gate |
| RFC 8009 | appendix A, Kc: key `3705d960...`, label `0000000299`, empty context | the KBKDF vector |
| RFC 7518 | appendix C (Concat KDF, Z, OtherInfo, 16-octet key) | the one-step vector |
| RFC 6979 | A.2.2 (DSA 2048/256, SHA-256 "sample", `tests/data/rfc6979_dsa.tsv`) | the DSA verification vector |
| Project Wycheproof | `pbkdf2_hmacsha256_test.json` tcId 6; `kmac128_no_customization_test.json` tcId 2; `rsa_oaep_2048_sha256_mgf1sha256_test.json` | the PBKDF2 vector; the `fips_mode.rs` KMAC and OAEP tests |
| RFC 5246 section 5, RFC 7296 section 2.13 | the TLS 1.2 PRF and IKEv2 `prf+` definitions | **no published vector found** (rfc_search); the `TlsPrf12` and `IkePrfPlus` vectors, and the `KdfTwoStep` one, are computed by an independent Python `hmac` implementation and are labelled so in `src/selftest/vectors.rs` |

## Round 10 (open review items)

| Document | Read | Used for |
|---|---|---|
| FIPS 186-5 | appendix B.3 and B.3.1 (Miller-Rabin with `iterations` bases "obtained from a DRBG", `1 < b < w - 1`, redrawn when out of range; Table B.1); appendix C.1 (`p_k,t <= 4^-t` for `k >= 51` "under the same assumptions", which are candidates chosen uniformly at random and randomly generated bases; the warning that a validator's probability is another quantity) | `Uint::is_probable_prime_random`; what `Uint::is_probable_prime` does not prove. Rabin's bound of one quarter of the bases is textbook and **not read in a served text** |
| FIPS 186-5 | section 6.4 (an approved hash function or XOF; XOF output 256 and 512 bits; the leftmost `n` bits); section 3.3 (the verifier digests with the hash of the generation) | the digest lengths the FIPS mode accepts for ECDSA verification |
| SP 800-131A rev. 2 | section 9, table 8 (SHA-1: signature generation disallowed, verification "Legacy use"; SHA-2 and SHA-3 acceptable) | 20 octets stay accepted for verification |
| MS-NLMP | section 6 (`UpperCase(string)` is "the uppercase representation of string": no table); sections 3.3.1 and 3.3.2 | `ntowf_v2`; the mapping is not specified |
| MS-FSCC | section 5.3 (`$UpCase` named, "table of uppercase characters used for collating"; no table) | the table is not served |
| MS-UCODEREF | not served (only its errata topic is) | why no Windows upcase table is in the crate |
| MS-CFB | section 2.6.4 (per-UTF-16-code-unit simple case conversion for directory names, surrogates never uppercased) | read; **not used**: a different protocol |
| RFC 9879 | sections 5 and 9 (already cited): `keyLength` required | `pbmac1_pkcs12_under_policy` |
| Test fixtures (computed) | the strong pseudoprimes to the first k prime bases (1373653, 25326001, 3215031751, 2152302898747, 3474749660383, 341550071728321, 3825123056546413051, 318665857834031151167461) and their factorisations were **computed** with Python integer arithmetic and `sympy.factorint`, not read from a served text | `tests/round10_open.rs` |

## Robustness and property tests (round 10, `docs/notes/fuzz-round10.md`)

| Document | Read | Used for |
|---|---|---|
| RFC 9227 | section 4.5 (the ICV is 96 bits for the Kuznyechik transforms and the full block, 64 bits, for Magma; the MGM tag length "MUST be fixed" per RFC 9058 section 4) | `KtreeSa::open` refuses an ICV of any other length |
| RFC 3962 | section 8 (the iteration count multiplies the work of the legitimate user as well; chosen by the site) | the reason `kerberos::aes_sha1_string_to_key_under_policy` bounds the count |

No test vector is new: the fuzz targets reuse the fixtures already cited (`tests/data/rfc6979_dsa.tsv`, the key generator of
`tests/common/cross_rsa.rs`) and compute the rest from the library's own round trips and from a schoolbook reference.

## UMAC, Ascon, BLAKE3 and XAES-256-GCM (round 10, 2026-12-19, `docs/notes/round10-umac-ascon-blake3-xaes.md`)

| Document | Read | Used for |
|---|---|---|
| RFC 4418 (`rfc`) | sections 2 to 5 in full (notation, KDF, PDF, UMAC, UHASH, L1 NH, L2 POLY, L3), section 6.5 (tag-prefix verification) and 6.6 (side channels), the appendix (test vectors), the Intellectual Property section (lines 1505-1528 of the served text) | `src/umac.rs`: every constant (`2^64-59`, `2^128-159`, `2^36-5`, the key masks, the POLY word ranges), the KDF and PDF layouts, the vectors |
| RFC 4418 errata, ID 3507 (`rfc_errata`, verified) | the corrected tags of the `'a'*2^25` test vector | `tests/umac.rs`: the printed 32 MiB row is not what the RFC text says; the errata values are used and exercise the 128-bit POLY path |
| RFC 4418 section 1 and the Intellectual Property section | read again | The RFC says "no intellectual property claims made by any of the authors" (section 1) and the IP section is the IETF's standard statement that it takes no position on the validity or scope of any rights. **Neither is a clearance**; no IETF IPR disclosure is served |
| NIST SP 800-232 (`nist`, `sp800-232`) | Tables 5 (round constants), 6 (S-box), 12 (post-initialization states of the permutation), 14 (initial values); equations 7 to 12 (S-box and linear layer); Algorithms 1 to 4 (hash, XOF, CXOF, AEAD) in the garbled-symbol text (digits, tables and hexadecimal are intact; the algorithms were read against the tables and the two readings agreed); Appendix A (byte and word order, little-endian) and Appendix B | `src/ascon.rs`. The earlier rounds called this text unreadable: it is readable. **No example input and output is in the SP**, and the CAVP vectors are not served, so the AEAD has no published vector here (`docs/notes/round10-umac-ascon-blake3-xaes.md`) |
| C2SP `BLAKE3@09f3e51` (`c2sp`) | the whole specification and its two worked traces (the single-block "IETF" and the keyed two-chunk) | `src/blake3.rs`: IV, message permutation, flags, G, the chunk and tree rules, the three modes, the XOF; `tests/data/blake3_oracle.tsv` is **our own oracle** from the python `blake3` package 1.0.8, generated for 28 lengths with the input `i % 251`; it is not a source of constants |
| C2SP `XAES-256-GCM@09f3e51` (`c2sp`) | the overview, the detailed key derivation (CMAC subkey `K1`, `M1`, `M2`, `Kx`, `Nx`), the two single vectors and the accumulated-hash vectors (10 000 and 1 000 000 iterations, SHAKE-128 as the generator) | `src/xaes.rs`, `tests/xaes.rs` |
| NIST SP 800-38B section 6.1 | named by the C2SP text for the subkey derivation; **not re-read in this round** (the derivation was taken from the C2SP text) | `Xaes256Gcm::new` |
| IEEE 1619 (AES-XTS), GB/T 32905, 32907, 32918 (SM3, SM4, SM2), GM/T 0003, XChaCha20 (the IETF draft), Blowfish, Twofish, Serpent, IDEA, RIPEMD-160, Whirlpool, Tiger, Kalyna, RC4, the OpenSSH `PROTOCOL.chacha20poly1305`, the sntrup761 specification (NTRU Prime) | **not served; searched again with different queries** (`docs/notes/protocol-coverage.md`, last section). **Round 13 built AES-XTS, XChaCha20-Poly1305, SM3, SM4, RIPEMD and Whirlpool anyway, against OpenSSL as a labelled oracle** (section below); Blowfish, Twofish, Serpent, IDEA, Tiger, Kalyna, SM2 and the OpenSSH ChaCha are still not built | see the round 13 section |

## Round 13: the SSH ciphers (2026-12-19)

| Document | Read | Used by |
|---|---|---|
| RFC 4253 | section 6.3 (the SSH cipher names `3des-cbc`, `blowfish-cbc`, `twofish*-cbc`, `serpent*-cbc`, `idea-cbc` and their key sizes as the RFC lists them) | the key-length rules and the test names; nothing about the algorithms |
| RFC 4344 | section 4 (the `-ctr` names: the counter is the big-endian block, incremented as an integer) | `ctr` over the new ciphers in `tests/ssh_ciphers.rs` |
| Blowfish, Twofish, Serpent, IDEA | **not served; searched** with `rfc_search`, `draft_search`, `man_search`, `iso_search`, `nist_search` (names, "Feistel", "S-box", "64-bit block") on 2026-12-19: nothing defines any of them. The code is the author's knowledge of each algorithm, **checked against oracle data, not against a specification** | `blowfish`, `twofish`, `serpent`, `idea` |
| Blowfish's pi constants | computed, not copied: `tests/data/blowfish_pi.py` evaluates the fractional hexadecimal digits of pi (Machin's formula over integers) and writes `src/blowfish_tables.rs`; the 1042 words are the first 1042 of them. The generator output and the file agree byte for byte after `cargo fmt` | `blowfish_tables.rs` |
| OpenSSH `bcrypt_pbkdf.c`, `PROTOCOL.chacha20poly1305`, `PROTOCOL.key`, the bcrypt paper | **not served** (`draft_search`, `man_search`, `rfc_search`); recollection only, held to Python `bcrypt.kdf` and to four key files made by OpenSSH 10.3p1 `ssh-keygen` | `bcrypt_pbkdf`, `sshchacha` |

The oracles are named in `docs/vectors.md`. None is a specification and none is a second independent reading of one.

## Timing harness extension (2026-12-19)

| Source | Read | Used for |
|---|---|---|
| RFC 6979 | §3.2 step h (read through `primarysource`: candidates are drawn again until `k` lies in [1, q-1] and gives `r` != 0) | the explanation of the brainpool `sign_deterministic` timing rows in `docs/notes/constant-time.md`, and the counting test `rfc6979_rounds_vary_with_the_digest_on_curves_with_a_low_order` in `tests/timing_new.rs`; no layout or constant is taken from it |

The timing harness and the structural scan take no layout, constant or vector from a specification. The ratio of curve order to
2^bits quoted in the notes (0.55 to 0.83) was computed from the orders already in the code, not read from a document.

## OpenSSL cross-check (2026-12-19)

Not a source: no constant, layout or algorithm in `src/` comes from OpenSSL. `OpenSSL 3.5.6 7 Apr 2026` and Python `cryptography`
46.0.7 produced labelled test data (`tests/data/ossl_*.tsv`) and checked cryptokit's output; the parameters, sizes and layouts
tested were read from the documents already listed above (FIPS 203, 204, 205, SP 800-186, RFC 8017, RFC 8032, RFC 7748, RFC 5114,
RFC 3526, RFC 7919, RFC 10024, RFC 8446 section 7.1 for the key schedule the hybrid check recomputes, which was checked against a
plain X25519 handshake). Where OpenSSL's `genpkey -genparam` named groups were compared with `modp`/`ffdhe`, the equality is the
check, not a source. See `docs/notes/crosscheck-pk.md`.

## RDP licensing, the RDP RSA, PKINIT and CredSSP (round 12, 2026-12-19)

Read through `openspecs_read`, `openspecs_search` and `rfc_read` on 2026-12-19 for `src/rdplic.rs`, `src/credssp.rs`, the RSA
helpers of `src/rdpsec.rs` and `kerberos::octetstring2key`. "Oracle" means an independent Python script (`hashlib`, integer
arithmetic) written from the same text. The call map is `docs/notes/rdp-support.md`.

| Document | Read | Used for |
|---|---|---|
| MS-RDPELE | 4.1 (server random, premaster secret), 4.2 (client random), 4.4 and 4.5 (the MAC and encrypted examples), 5.1.1 to 5.1.5 | `rdplic`. **The 4.4 and 4.5 dumps do not reproduce** under any variant tried (A/BB/CCC or X/YY/ZZZ per pass, either order of the randoms per pass and in the final hash, premaster forward or reversed, either half as salt); they come from a different session than 4.1 and 4.2. Every licensing vector is therefore computed oracle data, labelled in `tests/rdplic.rs`. 5.1.2 uses the labels A, BB, CCC (not the X, YY, ZZZ of MS-RDPBCGR 5.3.5.1) and swaps the randoms in the second pass |
| MS-RDPBCGR | 2.2.1.4.3.1.1 and 2.2.1.4.3.1.1.1 (proprietary certificate), 5.3.1, 5.3.3.1.1 (the Terminal Services signing key: modulus, private exponent, public exponent `5b 7b 88 c0` little-endian, which is 0xC0887B5B and **not** 65537), 5.3.3.1.2 and 5.3.3.1.3 (hash and signature block), 5.3.4.1 (client random, `bits/8 + 8` octet buffer), 4.1.4 (a complete 184-octet proprietary certificate with its 72-octet signature), 4.1.9 (Security Exchange PDU: encrypted random only, no plaintext, so no decryption vector), 4.8 and 4.9 (Java programs with a key, a sample client random and a sample hash; **no printed output**) | `rdpsec` RSA helpers. The 4.1.4 signature verifies and is reproduced byte for byte; the 4.8 and 4.9 outputs are oracle data |
| MS-CSSP | 3.1.5 (the two binding hashes, the magic strings with their terminating NUL, the version 2 to 4 echo), 4 (examples: an `authInfo` dump only, no hash). The prose names the public key first, the defined process hashes magic, nonce, then key; the process is followed | `credssp` |
| RFC 4556 | 3.2.3.1 (octetstring2key, `DHSharedSecret` padded to the modulus size), appendix B (four vectors) | `kerberos::octetstring2key` |
| RFC 5349 | 4 (the x coordinate of the ECDH point is the shared secret) | the doc of `pkinit_dh_reply_key` |
| RFC 3962 6, RFC 8009 5, RFC 6803 6, RFC 3961 6.3.1 | seed lengths: AES and Camellia use the key size with the identity random-to-key, des3 uses 168 bits and the des3 random-to-key | `octetstring2key` |
| RFC 8636 | 6 (KDF agility: SP 800-56A one-step hash KDF with an ASN.1 `OtherInfo`), 8 (vectors), errata 8638, 8639, 8642, 8643, 8651. **Read, not built** (`ROADMAP.md` `kerberos.pkinit_kdf_agility`): the section 8 vectors were made with an `OtherInfo` that still carries a `ticket` field (erratum 8638), eight reconstructions of the DER failed to reproduce 8.2, and the SHA-512 vector of 8.4.2 is corrected by erratum 8642. `sp80056c` already gives the one-step KDF; the caller builds `OtherInfo` |
| Unverified | RFC 4757 states no seed length, so `rc4-hmac` is not covered by `octetstring2key`; MS-PKCA (Microsoft's PKINIT profile) was not read; CMS (`SignedData`, `KeyTransport`) is the caller's |

**Answer to "does `cbc` need its own feature?"** No. The `cbc` module is compiled when any block-cipher feature (`aes`, `des`, ...)
is on, so a downstream crate that enables `des` for the FIPS Standard Security chain gets `cbc`. Nothing was changed.
## Round 12: RC4, the X9.63 and X9.42 KDFs, the HKDF key floor

| Document | Read | Used by |
|---|---|---|
| RFC 6229 | section 2 (the 14 keys of 40 to 256 bits, 18 offsets each: 252 sixteen-octet blocks, copied by `tests/data/rfc6229_extract.py` into `tests/data/rfc6229_rc4.tsv`), section 3 (the security note: the first octets are biased) and section 4 (the document is a Code Component under the Simplified BSD License, noted in the table's header). **Not read, because not there: the algorithm.** | `rc4`, `tests/cipher.rs::rc4`, `tests/rc4.rs` |
| RFC 4345 | section 4 (arcfour128 and arcfour256 discard the first 1536 octets of keystream) | `rc4::SSH_DISCARD` |
| RC4 key schedule and generator | **not served and not read** (RFC 7465 cites Schneier, MS-NLMP and MS-RDPBCGR cite `[MSDN-RC4]`). The crate's code is the copy in `rdpkit`'s `credssp.rs`, moved under D6 (owner decision, `ROADMAP.md`), checked against 252 RFC 6229 blocks, 312 OpenSSL rows (`tests/data/ossl_sym_rc4.tsv`, oracle data; also asserted equal to a textbook RC4 in `tests/data/ossl_sym_oracle.py`) and MS-NLMP 4.2.2.4. Keys over 256 octets are refused (the key schedule would ignore the excess); this is the crate's choice, not a text's | `rc4` |
| RFC 8418 | section 2.1 (the X9.63 KDF: `Hash(Z \|\| INT32(counter) \|\| SharedInfo)`, counter from 1) | `x963kdf` |
| RFC 5753 | section 7.2 (`ECC-CMS-SharedInfo ::= SEQUENCE { keyInfo AlgorithmIdentifier, entityUInfo [0] EXPLICIT OCTET STRING OPTIONAL, suppPubInfo [2] EXPLICIT OCTET STRING }`; `suppPubInfo` is the KEK length in bits, 32 bits big-endian; "00 00 01 00" for AES-256) | `x963kdf::ecc_cms_shared_info` |
| RFC 2631 | section 2.1.2 (the X9.42 KDF over `ZZ` and `OtherInfo` with the counter inside `keyInfo`), and erratum 5897 (verified) | `x942kdf` |
| RFC 3565 | section 2.3.2 (`id-aes128-wrap` is `{ aes 5 }`, `id-aes256-wrap` `{ aes 45 }`; DER content `60 86 48 01 65 03 04 01 05` for the first) | the object identifiers in the tests |
| RFC 3370 | section 4.3.1 (the 3DES wrap identifier and its NULL parameters) | the 3DES example of `ecc_cms_shared_info` |
| SP 800-135 Rev. 1 | section 5.1 (the X9.42 and X9.63 hash-based KDFs are approved, with a FIPS 180 hash, in the schemes of those standards; RFC 2631 2.1.2 and RFC 3278 are named) | the `fips-mode` gate and `Policy::FIPS` |
| RFC 5869 | section 2.3 (HKDF-Expand: PRK "of at least HashLen octets") | `Policy::hkdf_prk_at_least_hash_len` |
| OpenSSL 3.5.6 (`X963KDF`, `X942KDF-CONCAT`, `X942KDF-ASN1`) | **oracle only**: `tests/data/ossl_x9kdf.tsv` (262 rows, each also equal to Python `hashlib` over DER written in the generator). X942KDF-CONCAT gives the X9.63 bytes. The `[1]` partyBInfo and `[3]` suppPrivInfo tags of `OtherInfo` are OpenSSL's layout; no served text has X9.42. OpenSSL accepts only the AES and 3DES wrap object identifiers in `cekalg`, so other OIDs are tested by hand-written DER only | `x942kdf`, `x963kdf` |

**Not read, or unverified.** SEC 1 section 3.6.1, ANSI X9.63 and ANSI X9.42 (not served: the KDFs follow RFC 8418, RFC 5753 and RFC 2631, which restate them); SP 800-56A Rev. 3 section 5.8.1 (not served: SP 800-135 Rev. 1 is cited for the approval); the CAST vectors for both KDFs are computed with `hashlib` (no published vector exists); whether a CMVP lab would accept that CAST is unknown. The `Policy::FIPS` HKDF floor mirrors the `fips-mode` refusal; no SP 800-56C or SP 800-108 text that was read states a floor for HKDF-Expand.
## Round 12 fuzz layer (2026-12-19)

No constant, layout or algorithm in `src/` comes from this round. The one specification text read for a test is MS-RDPBCGR
section 5.3.5.2 (`openspecs_read`, read on 2026-12-19): its three-step expansion of a 168-bit key to 192 bits, and its worked
example (`0x51 0x3D 0x10 0x76 0x26`), are the reference of `rdpsec_keys_signatures_and_the_parity_of_the_expansion` in
`tests/fuzz_round12_proto.rs`. The relation `y1 + y2 = x` of the two ordinates of an abscissa on a binary curve and `y1 + y2 = p`
on a prime curve are properties of the group law checked as invariants (a constant across abscissas), not constants taken from a
document. See `docs/notes/fuzz-round12.md`.

## Round 13: XChaCha20-Poly1305, AES-XTS, SM3, SM4, RIPEMD, Whirlpool (2026-12-20)

**The rule this round worked under (owner): cryptokit is an implementation, not a preference.** A primitive that a protocol uses is built
even when no served text states it, and its evidence class is then written down. Nothing below was copied from or wraps a third-party
implementation; OpenSSL 3.5.6 and Python `cryptography` 46 / `hashlib` are used **only** to make test data (`tests/data/new_algos_oracle.py`
writes `xchacha_oracle.tsv`, `xts_oracle.tsv`, `sm3_oracle.tsv`, `sm4_oracle.tsv`, `ripemd_oracle.tsv`, `whirlpool_oracle.tsv`; the Rust tests read the
`.tsv` files and need neither). Constants that the standards define (the SM4 S-box, the SM3 and RIPEMD constants, the Whirlpool mini-boxes) were typed
from the algorithms as known to the author and **then verified entry by entry against the oracle**; none is read from a served document, and the
modules say so. The checked searches for a served source: `draft_list` (no `draft-irtf-cfrg-xchacha`), `gm_search` (the `gm` collection is a motor
vehicle one, not GM/T), `nist_search` and `iso_docs` (no IEEE 1619, no ISO/IEC 10118-3), `rfc_search` ("SM4 S-box SM3", "RIPEMD-160").

| Primitive | Served text read | Evidence class and what the vectors are |
|---|---|---|
| HChaCha20, XChaCha20, XChaCha20-Poly1305 (`xchacha`) | RFC 8439 (ChaCha20 and Poly1305, through `chacha`) | **Oracle.** The draft is not served. HChaCha20 is derived from the pre-addition state of OpenSSL's ChaCha20; the AEAD from OpenSSL's ChaCha20-Poly1305 under the subkey; the draft's A.3.1 examples as recalled agree (the generator asserts it) |
| AES-XTS (`xts`) | SP 800-38E in full: the 2^20-block limit (section 4), the swapped order of the last two blocks (section 5). It does not state the algorithm | **Oracle**: OpenSSL AES-128-XTS and AES-256-XTS, 142 data units. IEEE 1619-2007 annex B vector 1 as recalled is a unit test. The "two different keys" rule is IEEE 1619-2018 and FIPS 140-3 IG C.I, **not read**: it is a policy item |
| SM3 (`sm3`) | RFC 8998 section 3.5 and RFC 9563 section 2 (they use SM3, they do not define it) | **Oracle**: OpenSSL SM3 and `hashlib`, 139 messages; the standard's two examples as recalled |
| SM4 (`sm4`) | RFC 8998 sections 3.5.1, 3.5.2 and appendix A | **Published**: the SM4-GCM and SM4-CCM vectors of appendix A through `GcmWith<Sm4>` and `Ccm<Sm4>`. **Oracle**: OpenSSL SM4 ECB over 2000 random keys, CBC and CTR |
| RIPEMD-160, RIPEMD-128 (`ripemd`) | RFC 2286 (all 14 HMAC test cases), RFC 2857 (HMAC-RIPEMD-160-96 named); RFC 9580 section 9.5 and RFC 5126 I.1.2 (where the hashes are used) | **Published** (through HMAC) and, for RIPEMD-160, **oracle** (OpenSSL and `hashlib`, 139 messages) |
| RIPEMD-256, RIPEMD-320 (`ripemd`) | none | **Recalled digests only** (empty string and "abc") and the structural identity with the narrow ones; no source and no oracle: row `hash.ripemd256_320` is `[open]` |
| Whirlpool (`whirlpool`) | none | **Oracle**: OpenSSL 3.5 legacy provider, 139 messages; the designers' empty and "abc" digests as recalled |

| SM2 signature and encryption (`sm2`) | RFC 8998 section 3.2.1: the curve parameters and the identities `TLSv1.3+GM+Cipher+Suite` and `1234567812345678` | **Oracle**: OpenSSL 3.5.6 SM2 and a textbook big-integer SM2 in `tests/data/sm2_oracle.py` agree in both directions on 42 rows; GB/T 32918.2 and .4 are not served |

The SM2 **key exchange** (GB/T 32918.3) is not built: no served text and no oracle. See ROADMAP `pk.sm2.key_exchange`.
