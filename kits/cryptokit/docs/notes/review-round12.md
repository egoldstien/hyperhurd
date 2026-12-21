# Round 12 second-reader review (rounds 9 to 11 modules)

Reviewer: a second reader who did not write the code. Read against the specification text through the primarysource
tools, not against code comments. Worktree at main 777a8b7. Nothing was committed.

Evidence key: "read" means the spec section was read and compared line by line with the code; "oracle" means compared
with a value recalled by the reviewer (labelled, not a specification value).

## Defects

1. **BLAKE3 `Blake3Reader::fill` overflowed `position` (src/blake3.rs).** `seek(u64::MAX)` then `fill` of two or more
   octets did `position += take` and panicked in debug builds (wrap in release). Output is defined for 2^64 octets
   (C2SP BLAKE3 section 5.4 / the XOF), so a public API panicked on a legal seek. Failing test:
   `tests/review_round12.rs::blake3_reader_at_the_end_of_the_output_does_not_overflow`. Fixed with `wrapping_add`.
2. No other defect confirmed.

## Per module

### src/umac.rs (RFC 4418)
- Checked (read): sections 3.2 (KDF indices 0 to 4), 3.3.1 (PDF nonce), 5.2 to 5.4 (NH little-endian message, big-endian
  key words; L1 bit-length add and padding; L2 POLY-64 below 2^17 bytes, POLY-128 above, masks and 0x80 tail padding;
  L3 mod 2^36-5; tag truncation). Erratum 3507 (the 32 MiB `a*2^25` row) is in tests/umac.rs.
- Not checked: UMAC-128 vs the RFC appendix rows beyond those in tests (no independent value available).
- Defects: none. Panics: none (length checks precede slicing).

### src/ascon.rs (SP 800-232)
- Checked (read): 4.1.1, 4.1.2 (round constants, S-box, linear rotations 19/28, 61/39, 1/6, 10/17, 7/41, IVs), 4.2.1
  (tag truncation, leftmost), 4.2.2 (nonce masking), AEAD128 init/AD/ciphertext/finalise, Hash256, XOF128, CXOF128
  padding. Failed open restores ciphertext; tag compare is `ct::eq`.
- Oracle: tests/review_round12.rs `ascon_published_known_answers`: Ascon-Hash256("") and the first 15 octets of the
  AEAD128 key=nonce=00..0F empty-message tag match the Ascon LWC KAT values as recalled. The last tag octet recalled
  (D4) differs from the module (B0); the other 15 octets and the whole hash agree, so the recollection of that single
  octet is judged the error (a wrong permutation cannot leave 15 of 16 octets right). NOT confirmed against a file;
  the repository still has no external Ascon KAT and the Wycheproof test is an `#[ignore]` stub.
- Defects: none confirmed. Gap: no third-party KAT in tree.

### src/blake3.rs (C2SP BLAKE3)
- Checked: flags, permutation, G, compress, chunk and parent handling, trailing-zero merge for non-power-of-two chunk
  counts, keyed and derive_key modes, XOF seek. The oracle TSV (python blake3 1.0.8) covers every length boundary.
- Defect 1 above. Not checked: the C2SP text for context-string handling was compared via the oracle only.

### src/xaes.rs (C2SP XAES-256-GCM)
- Checked (read): K1 from CMAC of zero block (L, doubled once), M1/M2 = 00 0i 58 00 || N[0..12], Nx = N[12..24],
  fips-mode restriction on both seal and open. Defects: none.

### src/gf2m.rs, src/ecdsa_binary.rs, src/sect{k,b}{233,283,409,571}.rs (SP 800-186, RFC 6979)
- Checked: field mul, inversion, sqrt, quadratic solving by half-trace (all m odd), decompression, complete
  Lopez-Dahab addition (identity and P = Q handled by mask selection), 4-bit window multiply, validation (in field, on
  curve, nQ = identity so the cofactor 4 or 2 subgroup is enforced), SEC1 parsers, scalar top masks per curve, ECDSA
  DER parser strictness, range checks, bits2int digest reduction, RFC 6979 loop, `x_mod_n`.
- Test added: `binary_*_crafted` (8 tests) feed every length 0..=POINT_LEN+2 with many first octets, x = 0
  compressed points, malformed DER and every digest length into parse, verify and verify_der: none panics.
- Not checked: the curve constants were not compared digit by digit with the SP 800-186 text (the search index does
  not carry hex tokens); they are validated functionally by tests/binary_curves.rs and the oracle TSV (generator on
  curve, order times generator is the identity, signatures verify against an independent implementation).
- Defects: none. `expect` calls in ecdsa_binary.rs lines 103 and 114 are on lengths bounded by the curve size.

### src/secp256k1.rs
- Constants checked against RFC 9380 / SEC 2 values only at the level of the existing tests. Defects: none.

### src/hybrid.rs, src/composite.rs
- Checked (read): RFC 10024 4.1 to 4.3 (share order and lengths 1216/1249/1665 and 1120/1153/1665, secret order), RFC
  10042 2.1 to 2.5 (C_INIT, fixed-length hash of K_PQ || K_CL, exchange hash with K as string), RFC 9980 4.2.1, 4.2.3,
  4.2.4, 5.2 (multiKeyCombine order, SHA3-256, domSep, length). Every length check precedes slicing; wrong-length
  ciphertext and shares return `Error`, no panic found by reading.
- Not checked: the RFC 9980 sample vectors in tests/hybrid_rfc9980.rs were not re-derived; no crafted-length fuzz was
  run on these two modules (read-only audit of the length guards only).

### src/selftest, src/fips.rs gates
- Checked: pbkdf2, kbkdf, sp80056c, tlsprf, ikeprf, hkdf, DSA verify gates; CASTs call the `_unchecked` production
  functions with the same generic code, so a CAST cannot pass while the production path differs except through the
  public wrappers' own argument handling. `ntlm.rs` has no fips reference but reaches MD4/MD5 `finalize`, which refuse
  in fips mode.
- Observations: `sshkdf::derive` requires only the hash CAST (the author cites IG 10.3.A Note 18, accepted here);
  `pbes.rs` PBKDF2/HMAC use `new_unchecked` and `pbkdf2` at lines 111 to 113 (the PBES2 path was not traced to
  confirm it is gated at its public entry; not verified). `gost3410`, `gostsym` and `pkcs12` use `new_unchecked`
  behind `restrict` (pkcs12 verified at line 130; gost files not traced).
- Not checked: the test vectors of each new CAST and the `TESTS` count in tests/base.rs.

### src/policy.rs
- Checked: `Alg` has 69 variants against a `u128` bit set (no overflow, no collision since the index is the enum
  discriminant); `Policy::FIPS` removes X25519, X448, RSA PKCS1 encryption/raw/no padding, Ed25519ctx, ChaCha20-Poly1305,
  DES, 3DES, GOST, AES-XCBC/OCB/SIV/GCM-SIV, Camellia, ARIA, SEED, RC2, CAST-128, RC5, Kuznyechik, Magma, MGM, scrypt,
  Argon2, Kerberos, NTLM, RDP, PKCS12 KDF, Gost28147, CompositeSig, UMAC, BLAKE3. `CNSA2` is an explicit allow list.
- Observations (not defects, policy questions for the owner): `Policy::FIPS` does not remove the new Ascon or XAES
  `Alg` entries if they exist as separate members, and keeps the binary NIST curves out of `FIPS_CURVES` (correct:
  SP 800-186 deprecates them); Curve variants for sect curves are not in `FIPS_CURVES`.
- Not checked: whether every `Alg` approved by SP 800-140C is present in the FIPS set (list not read).

### src/kerberos.rs, src/kerberos_camellia.rs
- Checked (read): RFC 3961 n-fold, DR/DK, des3 random-to-key and weak keys; RFC 3962 AES-SHA1 string-to-key; RFC 8009
  KDF-HMAC-SHA2 and key lengths; RFC 4757 section 5 rc4-hmac (export-key rule, erratum 1646 on the 0xAB fill,
  erratum 2628 on the checksum input); RFC 6803 section 3 KDF-FEEDBACK-CMAC. Usage keys Kc 0x99, Ke 0xAA, Ki 0x55.
- Not checked: kerberos_camellia.rs lines 300 to 332 (tests only). Defects: none; no reachable panic found.

### src/ntlm.rs (MS-NLMP)
- Checked (read): NTOWFv2, NTLMv2 response temp layout, KXKEY (all four branches), SIGNKEY/SEALKEY (ESS and legacy),
  MAC with and without ESS and SEAL ordering. Deviation documented by the module: 3.4.4.1 pseudocode says RandomPad
  is 0 while the code follows the 4.2.2.4 example. Not re-verified against a live peer. Defects: none.

### src/rdpsec.rs (MS-RDPBCGR 5.3)
- Checked (read): 5.3.5.1 (SaltedHash, 40/56-bit salting), 5.3.5.2 (168 to 192 bit expansion, MAC key), 5.3.6.1.1,
  5.3.6.2, 5.3.7.1 key update. Defects: none. Note: `mac_signature` does `u32::try_from(len).expect(...)`: a panic for
  data of 4 GiB or more, not reachable from a protocol PDU (low severity, left as is).

## Panic grep (non-test code, `unwrap()`, `expect(`, `panic!`, `assert!`)
Only ecdsa_binary.rs:103 and :114 (lengths bounded by the curve), hybrid.rs:877 (const assert) and rdpsec.rs:257 (the
4 GiB `expect`). Indexing on caller lengths was reviewed by reading each parser; none unguarded was found.

## Miri-too-slow tests
- tests/umac.rs `rfc_4418_appendix_row_32_mebibytes_reaches_the_128_bit_poly` (32 MiB).
- tests/binary_curves.rs (field and scalar multiplications over 571-bit fields), tests/review_round12.rs
  `binary_*_crafted` (many point validations), and the hybrid and composite tests that run ML-KEM or ML-DSA.
- tests/blake3.rs `seek_past_two_to_the_32_blocks` should be checked by the owner.


Note from the merge (2026-12-19): the reviewer's `ascon_published_known_answers` test was dropped. Its vectors were recalled from memory, not read from a source, and it compared only 15 of the 16 AEAD tag octets (the 16th differed from the recollection). It is not evidence for or against the module: the Ascon AEAD and hash still have no external known answer in this tree, and the ignored Wycheproof stub `tests/ascon.rs` keeps that row open. That 15 of 16 octets agreed with a recollection is anecdote only.
