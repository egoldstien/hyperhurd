# Protocol coverage: what real protocols use that `cryptokit` does not implement

Written 2026-12-16 at the owner's request, from `main` at `b564676`, to order the work. The owner's rule of the same
day: **`cryptokit` is an implementation, not a preference.** If DNSSEC, TLS, SSH, IPsec/IKE, X.509/CMS/PKCS, Kerberos,
Windows/RDP (CredSSP, NTLM, Schannel), WebAuthn/FIDO or any protocol supports an algorithm, parameter or encoding, the
crate should too, and restrictions belong in policy layers, not in the primitives. This note does **not** change
`ROADMAP.md` rows or code; it is the list the rows will be cut from.

## How to read this

- **Status**: `built` (on `main`), `progress` (another agent is building it now: Ed448 and the policy layer; nothing
  else was found in progress, and the other agents' trees were not read), `missing`, `out` (out of scope by `PLAN.md`
  or `AGENTS.md`, with the reason). "open row" means `ROADMAP.md` already has an `[open]` row and `#[ignore]` stub.
- **Text** (can the repo's rule 3 be met, that no constant or layout comes from memory?): `ok` a sound specification
  text is served by a primarysource reader; `partial` the algorithm or its parameters are served only in part (what is
  missing is named); `NONE` no reader serves it, so under `AGENTS.md` invariant 3 it **cannot be built from sources**
  until a source is added.
- **Size**: small (a module of a few hundred lines on existing parts), medium (about 500 to 1500 lines or a new
  arithmetic), large (more than that). These are estimates from the line counts in `docs/inventory.md`; none was
  measured on a prototype.
- Readers: `rfc` (`rfc_*`), `nist` (`nist_*`), `openspecs` (Microsoft), `iana`, `fido`/`w3c` (WebAuthn). The `iso` reader
  holds no cryptographic standard (its catalogue was listed on 2026-12-16: no 10118, 18033 or 14888). The `gm` reader is
  General Motors diagnostics, not the Chinese GM/T standards. The `draft` reader holds eleven drafts, one a CNSA 2.0 TLS profile and none defining a primitive. The `iana` reader has no SSH, COSE, JOSE or Kerberos registry (see the end).
- Statuses, readers and RFC state were read through the tools on 2026-12-16 (`rfc_info`, `iana_read`, `nist_info`);
  section numbers appear only where a section was opened.

## Findings that change the plan

1. **The modes are welded to AES.** `cbc::encrypt_in_place` takes `&Aes` and the GCM types are AES-only. Every
   non-AES cipher below (3DES, Camellia, ARIA, SEED, Kuznyechik, Magma, SM4, RC2, CAST-5) needs a `BlockCipher` trait
   (128-bit and 64-bit blocks) before CBC, CTR, CCM, GCM, CMAC and key wrap can be shared. Do this with CTR, the first
   mode that is new.
2. **`weier` was `a = -3` only.** *Done 2026-12-18:* it takes any `a` (`docs/notes/ec-curves.md`); P-224, P-192 and the
   Brainpool curves are built on it. secp256k1 is built on it (2026-12-19: `G` derived from RFC 9591 appendix E.5).
3. **`ffdhe::Group` is a closed enum** of five TLS groups. SSH group exchange, the RFC 5114 groups and DNSSEC/PKIX DH
   need an arbitrary `(p, g, q)` group with the same peer-value checks.
4. **Hard-coded restrictions inside primitives** that the new rule says belong in the policy layer: RSA
   `MIN_MODULUS_BITS = 1024` and `MAX_EXPONENT_BITS = 256` (`src/rsa.rs`), RSA-PSS salt length capped at the digest
   length (`salt_len <= alg.digest_len()`), `RsaVerifyPolicy`. Coordinate with the policy agent before touching them.
5. **Specifications that are not served** (full list in the last section): RC4's algorithm (RC4 is built since round 12, from `rdpkit`'s copy, on vectors and an oracle), SM2/SM3/SM4, RIPEMD-160,
   Whirlpool, Blowfish, Twofish, Serpent, IDEA, BLAKE3, XChaCha20, SEC 2 (secp256k1's base point was derived from RFC 9591 instead),
   FIPS 186-4 (DSA parameter generation), FIPS 206 and 207, every SSH-specific construction that has no RFC
   (`chacha20-poly1305@openssh.com`, `sntrup761x25519`), X-Wing and the X.509 composite ML-DSA (`mlkem768x25519` is RFC 10042, built 2026-12-19).
6. **DNSSEC and TLS registries already moved past the old list.** DNSSEC algorithm 18 is ML-DSA-44 and 19 is
   MTL-ML-DSA-44 (both drafts); the TLS groups include `X25519MLKEM768` (value 4588) now defined by RFC 10024; the TLS
   signature schemes include `mldsa44/65/87` (0x0904 to 0x0906) and twelve `slhdsa_*` (0x0911 to 0x091C).

## DNSSEC

Registry read: `iana_read dns-sec-alg-numbers` (28 records, file updated 2026-12-03) and `ds-rr-types` (11 records,
2026-01-13); RFC 9904 moved the requirement levels into those registries. The "use for signing/validation" columns are
the policy-layer input. A deprecated or MUST NOT entry is still implemented under the owner's rule.

| Status | Item | Used by | Reference (reader) | Text | Size | Reuse and notes |
|---|---|---|---|---|---|---|
| missing | 1 RSAMD5 (MD5 DigestInfo under PKCS#1 v1.5) | DNSSEC (MUST NOT), TLS 1.0 uses raw MD5+SHA-1 | RFC 3110, RFC 4034 per the registry (`rfc`); the RSA/MD5 SIG format was RFC 2537, which RFC 3110 obsoletes | ok | small | `rsa::HashAlg` has no MD5; `md5` exists. Add MD5 (and MD2) to `HashAlg`. |
| built | 5 RSASHA1, 7 RSASHA1-NSEC3-SHA1, 8 RSASHA256, 10 RSASHA512 | DNSSEC | RFC 3110, RFC 5155, RFC 5702 per registry | ok | | `rsa` PKCS#1 v1.5. DNSKEY key encoding is `dnskit`'s. |
| built (2026-12-18) | 3 DSA/SHA1 and 6 DSA-NSEC3-SHA1 | DNSSEC (MUST NOT), SSH `ssh-dss`, TLS `DHE_DSS`/`DH_DSS` suites, X.509, OpenPGP | RFC 2536 section 3 (`rfc`, signature generation read); RFC 6979 section 2.4 (deterministic DSA); RFC 6955 section 5.3 (verification, read); RFC 5758, RFC 3279 (identifiers) | partial | medium | `dsa` (feature, legacy, in `full`): sign and verify, `dsa::dns` for the RFC 2536 KEY and SIG layouts. FIPS 186-4 is not served; FIPS 186-5 section 4 says DSA may only verify and points to 186-4. Parameter generation is not built (open row `pk.dsa.paramgen`). |
| built | 13 ECDSAP256SHA256, 14 ECDSAP384SHA384 | DNSSEC | RFC 6605 | ok | | `ecdsa`. |
| built | 15 ED25519 | DNSSEC | RFC 8080 | ok | | `ed25519`. |
| progress | 16 ED448 | DNSSEC, TLS, SSH (RFC 8709), X.509 (RFC 8410), WebAuthn/COSE | RFC 8032 | ok | | Other agent. Whether Ed448ph and the contexts are included was not checked. |
| built | 18 MLDSA44 | DNSSEC (draft) | `draft-westerbaan-dnssec-mldsa-03` per registry | NONE for the DNS encoding | | The primitive is `mldsa`; only the DNS format is a draft that is not served. |
| missing | 19 MTL-ML-DSA-44 | DNSSEC (draft) | `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` per registry | NONE | unknown | Not served; cannot be sized. |
| built (2026-12-19) | 12 ECC-GOST (GOST R 34.10-2001) | DNSSEC (RFC 9906 deprecates it), TLS, X.509 | RFC 5832, RFC 4357 parameter sets, RFC 5831 (`rfc`) | ok | medium | `gost3410` (the CryptoPro sets and the signature over them) and, since round 9, its digest GOST R 34.11-94 (`gost341194`): the RFC 5933 DNSKEY, RRSIG and DS examples run end to end (`tests/gost_dnssec.rs`). |
| built (2026-12-19) | 23 ECC-GOST12 (GOST R 34.10-2012) | DNSSEC, TLS 1.2/1.3, IKEv2 | RFC 9558 (key and signature wire format: little-endian, curve paramSetA of RFC 7836), RFC 7091, RFC 7836 | ok | medium | `gost3410` with `streebog`; the RFC 9558 example (key, DNSKEY, RRSIG, DS) is reproduced. |
| missing | 17 SM2SM3 | DNSSEC (RFC 9563), TLS 1.3 (RFC 8998) | RFC 9563 cites GM/T 0003.2-2012 and ISO/IEC 14888-3 for SM2 and GM/T for SM3; RFC 8998 cites GB/T 32918, 32905, 32907 | NONE | medium | The RFCs describe only the DNS and TLS usage (RFC 8998 section 3.2.1 gives the default user ID). The algorithms are not served. |
| built (2026-12-18) | 2 DH (RFC 2539, transaction security only) | TKEY | `iana_read dns-sec-alg-numbers` | partial | small | `dh` (generic FFDH). The RFC 2539 KEY layout itself is not built. |
| out | 0 DELETE, 252 INDIRECT, 253/254 private, 255 reserved | DNSSEC | registry | | | Not algorithms. |

DS digest types (`ds-rr-types`): 1 SHA-1 and 2 SHA-256 and 4 SHA-384 are **built**; 3 GOST R 34.11-94 (RFC 5831,
deprecated by RFC 9906) is **built** (2026-12-19, round 9, feature `gost341194`, the RFC 5933 example reproduced); 5 GOST R 34.11-2012 "Streebog" (RFC 6986, used by RFC 9558) is
**built** (2026-12-19, feature `streebog`); 6 SM3 (RFC 9563) is **missing**, `NONE`. NSEC3 hashing is SHA-1 and **built**. TSIG uses
HMAC over MD5 and the SHA family, **built** through `hmac`.

## Hashes and XOFs

| Status | Item | Used by | Reference (reader) | Text | Size | Reuse and notes |
|---|---|---|---|---|---|---|
| built | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256 | everything | FIPS 180-4 | ok | | `sha1`, `sha2` (`Sha512_224`, `Sha512_256` exist). The owner's list asked for these three; they are built. |
| built | SHA3-224/256/384/512, SHAKE128/256 | X.509 (RFC 8692), ML-KEM, ML-DSA | FIPS 202 | ok | | `sha3`. |
| built | MD5 | TLS 1.0, NTLM, HMAC-MD5, IKE legacy | RFC 1321 | ok | | `md5`, opt-in. |
| missing | MD4 (open row `hash.md4`) | NTLM, MS-CHAP (RFC 2433, RFC 2759), Kerberos RC4-HMAC (RFC 4757), CredSSP | RFC 1320 (`rfc`; HISTORIC), RFC 6150 | ok | small | Move from `rdpkit` per D6. Feature `md4`, opt-in. |
| missing | MD2 | PKIX `md2WithRSA` (RFC 3279), PBES1, PEM | RFC 1319 (`rfc`; HISTORIC, obsoleted by RFC 6149) | ok | small | Legacy opt-in feature. |
| missing | RIPEMD-160 | OpenPGP (RFC 9580 names it), IPsec RFC 2857, XML DSig (RFC 9231), Bitcoin-style hashing | RFC 2857 and RFC 9231 cite ISO/IEC 10118-3 only | NONE | small | No served text of the algorithm. |
| missing | Whirlpool | no protocol found: an `rfc_search` for "Whirlpool" returned no RFC that uses it | none | NONE | | Treat as out unless the owner names a protocol. Not served either. |
| missing | Tiger | IKEv2 `PRF_HMAC_TIGER` (deprecated, RFC 9395, "UNSPECIFIED" reference) | IKEv2 registry | NONE | small | |
| missing | SM3 | DNSSEC DS 6, TLS 1.3 SM suites (RFC 8998), SM2 signatures | GB/T 32905-2016 per RFC 8998 | NONE | small | |
| built (2026-12-19) | Streebog (GOST R 34.11-2012, 256 and 512) | DNSSEC DS 5, TLS GOST (RFC 9189, RFC 9367), IKEv2 `PRF_HMAC_STREEBOG_512` (RFC 9385), X.509 | RFC 6986 | ok | medium | `streebog`: all RFC 6986 vectors; the S-box and `L` are applied without a secret-indexed table, so it is slow (about 1.5 MB/s, `docs/notes/gost.md`). |
| built (2026-12-19) | GOST R 34.11-94 and the 28147-89 cipher it needs | DNSSEC 12 and DS 3, old TLS/X.509 GOST | RFC 5831, RFC 5830, parameters in RFC 4357 | ok | medium | Deprecated. `gost341194`, `gost28147` (round 9): RFC 5831 7.3, RFC 9189 A.2, RFC 5933. |
| missing | BLAKE2b, BLAKE2s (keyed too) | Argon2 (RFC 9106), Noise-style protocols (unchecked) | RFC 7693 | ok | small | Prerequisite of Argon2. |
| built (2026-12-19, round 10) | BLAKE3 | no protocol found in the RFCs (one non-normative mention in RFC 9415) | C2SP `BLAKE3@09f3e51` (`c2sp`, served) | ok | medium | `blake3`: the specification's two traces and an 84-row oracle table from the python package (an oracle, not a source). Not approved; refused in the FIPS mode. |
| missing | cSHAKE, KMAC, TupleHash, ParallelHash | SP 800-56C/108 KMAC KDFs, X.509/CMS KMAC (RFC number not checked) | SP 800-185 (`nist`) | ok | small | Reuse `sha3` sponge. |
| built (2026-12-19, round 10) | Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128, Ascon-AEAD128 | TLS registry cipher suite `TLS_AES_128_CCM_ASCONHASH256` (0x00,0x71) cites SP 800-232 | SP 800-232 (`nist`) | ok | medium | Low protocol use; do after the rest of the AEADs. |
| built (2026-12-19) | CRC-32 (not cryptographic) | NTLM signing without extended session security (MS-NLMP section 3.4.4.1), Kerberos checksums | `openspecs` names it; the polynomial was not read | partial | small | Not a cryptographic primitive; owner decision whether it belongs here (`rdpkit` has a copy). `crc32` (2026-12-19): reflected 0xedb88320, `update` for streaming; used by `ntlm`. Not a cryptographic primitive; kept because NTLM signing needs it. |

## MACs

| Status | Item | Used by | Reference (reader) | Text | Size | Reuse and notes |
|---|---|---|---|---|---|---|
| built | HMAC over any hash of the crate (truncation is the caller's: HMAC-SHA1-96, SHA2-256-128) | TLS, SSH, IKE, ESP (RFC 4868), Kerberos | RFC 2104, RFC 4868 | ok | | `hmac`. |
| built | Poly1305, standalone one-time authenticator | TLS, SSH, IKE (RFC 7634 per registry) | RFC 8439 | ok | | `chacha::poly1305`, `Poly1305`. |
| built | AES-CMAC (and CMAC over 3DES, Camellia) | IKE `AUTH_AES_CMAC_96` and `PRF_AES128_CMAC`, Kerberos Camellia (RFC 6803), SP 800-108 CMAC KDF | SP 800-38B, RFC 4493 (`nist`, `rfc`) | ok | small | `cmac` (2026-12-18): AES and Triple DES, truncated tags, `aes_cmac_prf_128`; any other 128- or 64-bit cipher with a `BlockCipher` impl; Camellia, ARIA, SEED, Kuznyechik, Magma, RC2, CAST-128 and RC5 have one since round 8 (CMAC over Camellia and SEED against oracle data, `tests/data/oracle_blockciphers_modes.tsv`). |
| missing | GMAC (GCM with empty plaintext; reachable but not named or tested) | IKE `AUTH_AES_*_GMAC`, `ENCR_NULL_AUTH_AES_GMAC`, ESP/AH (RFC 4543) | SP 800-38D, RFC 4543 | ok | small | Reachable through `gcm` with empty data; no named API and no test. Not verified that nothing refuses empty input. |
| missing | AES-XCBC-MAC-96, AES-XCBC-PRF-128 | IKE (`AUTH_AES_XCBC_96`, `PRF_AES128_XCBC`) | RFC 3566, RFC 4434 | ok | small | `aes`. |
| missing | UMAC-32/64/96/128 | SSH (`umac-*` names not verified: no SSH registry served) | RFC 4418 | ok | medium | `umac` (round 10): the whole RFC 4418 appendix and errata 3507. RFC 4418 section 1 says no intellectual property claims are made by the authors and its Intellectual Property section is the IETF's standard no-position statement (both read); neither is a clearance. |
| progress (2026-12-19) | GOST MACs: CTR-OMAC (TLS), `HMAC_GOSTR3411` | TLS GOST (RFC 9189), IKE (RFC 9385) | RFC 9189, RFC 7836, RFC 9385 | ok | small | `HMAC_GOSTR3411_2012_256/512` is `Hmac<Streebog256/512>`, with the RFC 7836 appendix B vectors, the TLS PRF and IKEv2 `prf+` over it. Round 9 built **CTR-OMAC (with `TLSTREE` and `CTR-ACPKM`), `OMAC-ACPKM-Master`, KExp15, KExp28147 and CNT-IMIT** (`gostsym`, `gost28147`), against RFC 9189 appendix A and RFC 8645 appendix A. |

| built | GMAC (GCM with empty plaintext; reachable but not named or tested) | IKE `AUTH_AES_*_GMAC`, `ENCR_NULL_AUTH_AES_GMAC`, ESP/AH (RFC 4543) | SP 800-38D, RFC 4543 | ok | small | `gcm::Gmac` and `gmac_nonce` (2026-12-19); Wycheproof `aes_gmac` through the named API; RFC 4543 vectors not served. |
| built | AES-XCBC-MAC-96, AES-XCBC-PRF-128 | IKE (`AUTH_AES_XCBC_96`, `PRF_AES128_XCBC`) | RFC 3566, RFC 4434 | ok | small | `xcbc` (2026-12-19): RFC 3566 4.6 cases 1 to 7, RFC 4434 vectors. |
| built (2026-12-19, round 10) | UMAC-32/64/96/128 | SSH (`umac-*` names not verified: no SSH registry served) | RFC 4418 | ok | medium | See the row above and `docs/notes/round10-umac-ascon-blake3-xaes.md`. |
| missing | GOST MACs: CTR-OMAC (TLS), `HMAC_GOSTR3411` | TLS GOST (RFC 9189), IKE (RFC 9385) | RFC 9189, RFC 7836, RFC 9385 | ok | small | After Streebog and Kuznyechik. |
| missing | DES-MAC, KPDK-MD5 | IKE `AUTH_DES_MAC`, `AUTH_KPDK_MD5` (deprecated, reference "UNSPECIFIED") | IKEv2 registry | NONE | | Only DES-MAC is derivable once DES exists; no text. |

## Ciphers and AEAD

| Status | Item | Used by | Reference (reader) | Text | Size | Reuse and notes |
|---|---|---|---|---|---|---|
| built | AES-128/192/256, CBC | TLS, SSH, IKE, CMS, Kerberos | FIPS 197, SP 800-38A | ok | | `aes`, `cbc`. |
| built | AES-GCM (96-bit nonce, 128-bit tag) | TLS, SSH (RFC 5647), IKE, ESP | SP 800-38D | ok | | `gcm`. |
| built | ChaCha20-Poly1305 | TLS, IKE, ESP | RFC 8439 | ok | | `chacha`. |
| built | AES-CTR (open row `cipher.ctr`) | SSH (RFC 4344), ESP (RFC 3686), IKE ID 13, Kerberos | SP 800-38A, RFC 4344, RFC 3686 | ok | small | `ctr` (2026-12-18): any counter width, `rfc3686_counter_block`; a counter that would wrap is refused. |
| built | AES-CCM, CCM-8, CCM-12, CCM-16 | TLS (`TLS_AES_128_CCM_SHA256`, value 0x13,0x04 in the registry), ESP (RFC 4309), IKE IDs 14 to 16, CMS, SM4-CCM | SP 800-38C, RFC 3610, RFC 4309 | ok | small | `ccm` (2026-12-18): every nonce length 7 to 13 and tag length 4 to 16 per call; `AeadCcm<N, T>`, `AesCcm`, `AesCcm8` for the `Aead` trait. |
| built | GCM with truncated tags (8, 12) and non-96-bit IVs | IKE `ENCR_AES_GCM_8/12` (IDs 18, 19), ESP RFC 4106 | SP 800-38D, RFC 4106 | ok | small | Already built before 2026-12-19: tags 4, 8, 12 to 16 and any IV length; this row was stale. |
| built | AES-OCB3 | OpenPGP (RFC 9580, not opened), TLS has none | RFC 7253 | ok | small | `ocb` (2026-12-19): RFC 7253 appendix A. Patent position **unverified**. |
| built | AES-SIV (and AES-SIV-PRF) | CMS/JOSE-style deterministic AEAD, no network protocol checked | RFC 5297 | ok | small | `siv` (2026-12-19): RFC 5297 A.1, A.2, Wycheproof 1342 cases. The S2V is public. |
| built | AES-GCM-SIV | no protocol checked | RFC 8452 | ok | medium | `gcmsiv` (2026-12-19): RFC 8452 sections 7, 8, C.3, Wycheproof 202 cases; POLYVAL rides the GHASH multiplier. |
| built | AES key wrap, key wrap with padding | CMS, IKE group key transform IDs, PKCS #12, JOSE (unchecked) | RFC 3394, RFC 5649, SP 800-38F | ok | small | `keywrap` (2026-12-18): KW and KWP, alternative initial values; TKW (Triple DES) is not built. |
| built | AES-CTS (CBC with ciphertext stealing) | Kerberos AES (RFC 3962, RFC 8009) | RFC 8009 abstract names it; RFC 3962 (`rfc`), SP 800-38A addendum (`nist`) | ok | small | `cts` (2026-12-18): CBC-CS1, CS2 and CS3 over any block cipher; `cs3_next_iv` for Kerberos. |
| missing | AES-XTS | disk encryption; IKE ID 22 is "Reserved for IEEE P1619 XTS-AES" | SP 800-38E | ok | small | Not built (2026-12-19): SP 800-38E does not state the algorithm and IEEE 1619 is not served. |
| built | AES-ECB, CFB, OFB as named modes | OpenPGP, legacy (not opened) | SP 800-38A | ok | small | `ecb`, `cfb` (1, 8, 128), `ofb` (2026-12-19), SP 800-38A F.1 to F.4. |
| missing | XChaCha20-Poly1305 | libsodium-style protocols; no RFC | none (`rfc_search` found nothing; the stored drafts do not include it) | NONE | small | Skipped 2026-12-19: `draft_search` found no draft; nothing to read. Tried again in round 10 (last section): still not served. XAES-256-GCM (C2SP) was built instead as the extended-nonce AEAD that is served. |
| built (2026-12-19, round 13), `ssh-chacha`, **spec unserved** | ChaCha20-Poly1305 as SSH uses it (`chacha20-poly1305@openssh.com`, two keys, 64-bit sequence nonce, encrypted length) | SSH | OpenSSH `PROTOCOL.chacha20poly1305`, not served | partial | small | `sshchacha::SshChaCha20Poly1305`. The key-file path (`aad_len` 0: main key, counter 1, tag over the payload) is checked against real `ssh-keygen` output; the packet path (the header key, the encrypted length) only by composition from RFC 8439 primitives, so **unverified against OpenSSH**. `docs/notes/ssh-ciphers.md`. |
| built | DES (open row `cipher.des`) | NTLM/LM, Kerberos DES (RFC 3961, RFC 6649 deprecates), IKE ID 2, RDP, ESP RFC 2405 | FIPS 46-3 (`nist`, withdrawn) | ok | medium | `des` (2026-12-18, legacy: in `full`, never in `default`): bitsliced, constant time, slow for one block; no parity, weak-key or block-count check; refused in the FIPS mode. |
| built | 3DES (EDE) | TLS `*_3DES_EDE_CBC_SHA`, SSH `3des-cbc`, IKE ID 3, Kerberos des3, RDP FIPS mode, CMS, PKCS #12 | SP 800-67 rev 2 (`nist`, withdrawn), RFC 2451 | ok | small once DES exists | `des::TripleDes` (2026-12-18): 16 or 24 octet keys; CBC, CTR and CMAC over it. |
| built (round 12) | RC4 (feature `rc4`) | NTLM sealing, RDP Standard Security (MS-RDPBCGR section 5.3.5.1, 5.3.7.1), Kerberos RC4-HMAC (RFC 4757), MPPE (RFC 3079), old TLS/SSH (RFC 7465, RFC 4345, RFC 8758 prohibit) | RFC 6229 (test vectors only); RFC 4345 section 4 (discard); RFC 7465 cites Schneier for the algorithm | **partial: the algorithm text is not served** | small | Moved from `rdpkit` per D6 in round 12 and held to the 252 RFC 6229 blocks, 312 OpenSSL rows and MS-NLMP 4.2.2.4; the algorithm itself is still unread (checked again 2026-12-18: `rfc_grep` finds none of `swap`, `KSA`, `PRGA`). Not constant time. |
| built | RC2 (r) | PKCS #12, S/MIME, TLS export suites | RFC 2268 | ok | small | `rc2` (round 8, legacy, `full` only): every key length 1 to 128 octets and effective length 1 to 1024 bits, the eight vectors of RFC 2268 section 5; PITABLE and the mash step scan their tables. RFC 2268 appendix A (read): RC2 is a registered trademark of RSA Data Security and its software is licensed; nothing there restricts an independent implementation, which was not assessed. |
| built | RC5-32/R/b | IKE ID 4 (deprecated), S/MIME | RFC 2040 | ok | small | `rc5` (round 8, legacy, `full` only): 64-bit block, 0 to 255 rounds, keys of 1 to 255 octets, the 27 single-block vectors of RFC 2040 section 9 and its two-block CBC example. **Not built:** RC5 with a 128-bit block (`W = 64`) and 16-bit words, because the served text has no vector for them, and a zero-length key (the RFC code divides by zero). RC5-CBC-Pad and RC5-CTS padding and stealing are not part of the cipher; `cbc` runs over it. |
| built | CAST-128 (CAST5) | OpenPGP, IKE ID 6 (deprecated) | RFC 2144 | ok | small | `cast128` (round 8, legacy, `full` only): keys of 5 to 16 octets with the 12- and 16-round forms, the three vectors of appendix B.1 and the full maintenance test of B.2 (a million iterations, `#[ignore]`d, run once: see `docs/notes/blockciphers-round8.md`). |
| built | Camellia (CBC, CTR, CMAC, CCM, GCM) | TLS (RFC 5932 per registry), IKE IDs 23 to 27, Kerberos (RFC 6803), CMS | RFC 3713 | ok | medium | `camellia` (round 8): 128, 192 and 256-bit keys, RFC 3713 appendix A, and the generic modes over it against oracle data (Python `cryptography`/OpenSSL for ECB, CBC, CMAC; CTR, GCM and CCM built on its ECB). `gcm::GcmWith` is the new generic GCM. Round 11 (`docs/notes/crosscheck-sym.md`): ECB, CBC, CFB, CFB8, CFB1, OFB, CTR, CMAC and CBC-CS1/2/3 at lengths 0 to 1000 agree with OpenSSL 3.5.6 (520 rows); OpenSSL has no Camellia GCM or CCM, so those stay on the constructed oracle. |
| built | ARIA | TLS (RFC 6209 per registry), IPsec | RFC 5794 | ok | medium | `aria` (round 8): 128, 192 and 256-bit keys, RFC 5794 appendix A (all three), round keys of A.1 checked in unit tests. Round 11 (`docs/notes/crosscheck-sym.md`): OpenSSL 3.5.6 does have ARIA, and ECB, CBC, CFB, CFB8, CFB1, OFB, CTR, CMAC, GCM and CCM at lengths 0 to 1000 (all three key sizes, GCM IVs and tags, CCM nonces and tags, AAD up to 70 000 octets) agree with it (503 rows); OpenSSL has no ARIA CTS. |
| built | SEED | TLS (RFC 4162 per registry), CMS | RFC 4269 | ok | small | `seed` (round 8): RFC 4269 appendix B.1 to B.4 with the round keys of B.1, and the modes against oracle data. Round 11 (`docs/notes/crosscheck-sym.md`): ECB, CBC, CFB, OFB and CMAC agree with OpenSSL 3.5.6 at lengths 0 to 1000 (215 rows); CTR, GCM and CCM have no OpenSSL counterpart (the build has no SEED CFB1, CFB8 or AEAD) and stay on the constructed oracle. |
| missing | SM4 (CBC, GCM, CCM) | TLS 1.3 `TLS_SM4_GCM_SM3` (0x00,0xC6) and `TLS_SM4_CCM_SM3` (0x00,0xC7) (RFC 8998) | GB/T 32907-2016, not served | NONE | small | |
| partial | Kuznyechik (128-bit) and Magma (64-bit), MGM AEAD; **KTREE, TLSTREE and ACPKM built in round 9 (`gostsym`)** | TLS 1.3 (RFC 9367), TLS 1.2 (RFC 9189), IKEv2/ESP (RFC 9227) | RFC 7801, RFC 8891, RFC 9058, RFC 9227 | ok | medium | `kuznyechik`, `magma`, `mgm` (round 8): RFC 7801 sections 5.1 to 5.6 (S, R, L, the constants and round keys, the test encryption), RFC 8891 appendix A (t, g, round keys, encryption), RFC 9058 appendix A (all four examples, both ciphers). Round 9 read and built the re-keying: `TLSTREE` (RFC 9189 A.1.1, RFC 9367), `KTREE` (RFC 9227 appendix A, all eight examples; RFC 9385 A.1.1), the TLS 1.3 records of RFC 9367 appendix A. |
| built (2026-12-19, round 13), `blowfish` | Blowfish | IKE ID 7, SSH `blowfish-cbc`/`-ctr`, `bcrypt_pbkdf` | none served | oracle | small | The algorithm is in no served source; the 1042 constants are computed from pi and the code is held to OpenSSL and pycryptodome (two libraries, agreeing). Not constant time. `docs/notes/ssh-ciphers.md`. |
| built (2026-12-19, round 13): Twofish (`twofish`), Serpent (`serpent`), IDEA (`idea`); **3IDEA not built** | Twofish, Serpent, IDEA, 3IDEA | SSH `twofish*`, `serpent*`, `idea-*`, OpenPGP, IKE (IDs 5 and 8, deprecated), TLS IDEA suite | none served | oracle | small each | No served source for any. Twofish and Serpent are held to GNU Nettle (one implementation), IDEA to OpenSSL. 3IDEA (two or three IDEA keys in a chain) has no definition anywhere readable and no protocol in this tree uses it. `docs/notes/ssh-ciphers.md`. |
| out | NULL cipher | IKE ID 11, ESP | RFC 2410 per registry | | | No computation; a caller's identity. |

## Key exchange, key derivation and groups

| Status | Item | Used by | Reference (reader) | Text | Size | Reuse and notes |
|---|---|---|---|---|---|---|
| built | X25519 | TLS (29), SSH, IKE ID 31, HPKE | RFC 7748 | ok | | `x25519`. |
| built 2026-12-18 | X448 | TLS group 30, SSH (RFC 8731), IKE ID 32, CMS/X.509 (RFC 8410), HPKE | RFC 7748 | ok | small-medium | `mont` field; shares the 448-bit field with the Ed448 agent. Coordinate. |
| built | ECDH P-256, P-384, P-521 | TLS, SSH, IKE IDs 19 to 21 | SP 800-186 | ok | | `p256`, `p384`, `p521`. |
| built 2026-12-18 | P-224 (secp224r1) | TLS group 21 (discouraged), IKE ID 26 | SP 800-186 section 3.2.1.2 | ok | small | `a = -3`, fits `weier`. |
| built 2026-12-18 | P-192 (secp192r1), feature `ecc-p192`, parameters from RFC 5114 2.4 | TLS group 19, IKE ID 25 (RFC 5114) | RFC 5114 (parameters; section not opened); SP 800-186 does not list it | partial | small | `a = -3`. |
| built 2026-12-19 (round 9), `secp256k1` (feature, default and `full`) | secp256k1 | TLS group 22, WebAuthn/COSE ES256K (RFC 8812), SSH-adjacent, blockchain | `p` and `y^2 = x^3 + 7`: RFC 9380 section 8.7; the order `n`: RFC 9591 section 6.5 (`Order()`); **the base point `G` is derived, not read**: SEC 2 is not served, so `G = s^-1 (s G)` was computed from the five (secret scalar, compressed point) pairs of RFC 9591 appendix E.5 (`tests/data/secp256k1_derive_g.py`; all five agree and `n G` is the identity). SP 800-186 H.2 (allowed "for blockchain-related applications") | ok | medium | `secp256k1` on `weier` with `a = 0`; ECDH and ECDSA (`ecdsa::secp256k1`), refused by the FIPS mode and by `Policy::FIPS` (H.2). Evidence: `tests/data/secp256k1_oracle.tsv` (our own big-integer oracle, labelled), the five RFC 9591 pairs through the crate (`tests/ec_curves.rs::secp256k1_generator_reproduces_the_rfc_9591_appendix_e_5_points`). **Project Wycheproof's `ecdh_secp256k1*` and `ecdsa_secp256k1_*` files are in the pinned `UPSTREAM.tsv` but are not vendored and were not run** (fetching them needs the owner's permission). secp160r1, secp160r2, secp160k1, secp192k1 and secp224k1 stay unbuilt: no served text prints their parameters (searched again 2026-12-19). |
| missing, skipped 2026-12-18 (SEC 2 not served) | secp160r1, secp160r2, secp160k1, secp192k1, secp224k1 | TLS groups 15 to 18, 20 (all marked discouraged) | SEC 2, not served | NONE | small each | General `a`. |
| built 2026-12-18 for P224r1, P256r1, P320r1, P384r1, P512r1; the 160, 192 and `t1` curves are not | Brainpool P/R 256, 384, 512 (and 224, 160, 192, 320) | TLS 1.2 groups 26 to 28 (RFC 7027 per registry), TLS 1.3 groups 31 to 33 and signature schemes 0x081A to 0x081C (RFC 8734), IKE IDs 27 to 30 (RFC 6954), X.509, CMS | RFC 5639 (parameters, 6 verified errata), RFC 8734, RFC 6954 | ok | medium | General-`a` complete formulas in `weier`. The registries read list 256, 384, 512 for TLS and 224 to 512 for IKE; RFC 5639 has the rest. |
| built 2026-12-19 (round 9) for K/B-233, 283, 409, 571; **not built** for sect163k1, sect163r1 (SP 800-186 prints neither: "legacy-use only, see FIPS 186-4", not served; RFC 6979 A.2.8 and A.2.13 print only a key pair and the order), sect193 and sect239 (in no served text) | Binary curves: `sectk233`, `sectk283`, `sectk409`, `sectk571`, `sectb233`, `sectb283`, `sectb409`, `sectb571` (feature `ecc-binary`, default and `full`) | TLS groups 1 to 14 (discouraged or "N"; the 163, 193, 239 groups are among the unbuilt), SSH nistk/nistb names (RFC 5656 section 10.2: `nistk233`, `nistb233`, `nistk283`, `nistk409`, `nistb409`, `nistt571`; the sect283r1 and sect571r1 names are not in that table, see `docs/notes/ec-binary.md`) | SP 800-186 section 3.3 (parameters, polynomial basis), A.2.1 (affine group law), D.1.4 (validation), D.2.2 (compression), E.1 and E.2 (square root, half-trace); RFC 6979 A.2.9 to A.2.12 and A.2.14 to A.2.17 | ok | large | `gf2m` (GF(2^m), constant-time bit-serial carry-less multiply with the reduction folded in), Lopez-Dahab projective points whose formulas were **derived from the affine law** and proved against an affine implementation of it in the unit tests (no paper formula was read), ECDH, ECDSA, SEC1 uncompressed, compressed and bare `X || Y`, full public-key validation (`n Q = infinity`). Evidence: 80 RFC 6979 vectors, `tests/data/binary_curves_oracle.tsv` (own oracle, labelled), a cross-check against OpenSSL 3.5.6 (2026-12-19: keys, ECDSA, ECDH and the `02`/`03` octet, `tests/crosscheck_ec.rs`), mutation table in `docs/notes/ec-binary.md`. Refused by the FIPS mode and `Policy::FIPS` (no self-test; SP 800-186 deprecates them). Wycheproof `ecdh_sect*` files are listed in the pin but not vendored: not run. |
| built (2026-12-19) | GOST curves (`GC256A` to `GC512C`, `id-tc26-*`), VKO key agreement | TLS (RFC 9189 groups 34 to 40), IKE IDs 33, 34 (RFC 9385), DNSSEC 23 | RFC 7836, RFC 9189, RFC 9385 | ok | medium | `gost3410::ParamSet` (eight sets: the test set, 256A, the CryptoPro A to C, 512A to 512C), VKO 256 and 512, KDF, KDF_TREE, KEG, the IKEv2 shared `x`. `id-tc26-gost-3410-2012-256-paramSetB to D` are the CryptoPro sets under another name (RFC 9189 table 2). |
| missing | curveSM2, SM2 key exchange and encryption | TLS group 41 (RFC 8998), `curveSM2MLKEM768` (draft) | GM/T, not served | NONE | medium | |
| missing | `bign-curve*` | TLS drafts (STB) | `draft-kalosha-stb-tls13`, not served | NONE | unknown | |
| built | FFDHE groups (RFC 7919) | TLS | RFC 7919 | ok | | `ffdhe`. |
| built (2026-12-18) | MODP groups, RFC 3526 (1536 to 8192) and the Oakley groups 1 and 2 (768, 1024) (row `pk.modp`) | SSH `diffie-hellman-group*` (RFC 8268 adds more), IKE IDs 1, 2, 5, 14 to 18 | RFC 3526, RFC 8268; the Oakley groups come from RFC 2409 (`rfc`; obsolete, replaced by RFC 7296) | ok | small | `modp::NamedGroup` over `dh::Group`. |
| built (2026-12-18) | RFC 5114 groups: 1024-bit/160, 2048-bit/224, 2048-bit/256 | IKE IDs 22 to 24, TLS/CMS | RFC 5114 (parameters; section not opened) | ok | small | `modp::NamedGroup::Rfc5114_*`; the peer value is tested in the subgroup (RFC 6989 2.2). |
| built (2026-12-18) | Arbitrary `(p, g, q)` finite-field DH with validation | SSH group exchange (RFC 4419), PKIX DH (RFC 3279), DNS DH (RFC 2539) | RFC 4419, RFC 3279 | ok | small | `dh::Group`; `dh::gex` holds the RFC 4419 size rules, the wire format is `sshkit`'s. |
| built 2026-12-19 (`hybrid`) | Hybrid KEMs: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | TLS 1.3 groups 4588, 4587, 4589 | RFC 10024 (read; no test vectors in the RFC) | ok | small | `hybrid::TlsGroup`, `TlsClientKey`, `tls_encapsulate`: shares, order and secret as RFC 10024 section 3 to 4. Cross-checked against OpenSSL 3.5.6 in both roles on 2026-12-19 (shares, order, secret: `docs/notes/crosscheck-pk.md`); no published vector. |
| partial 2026-12-19 (`hybrid`, `composite`) | Other hybrids: SSH `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` (RFC 10042); OpenPGP ML-KEM-768+X25519 and ML-KEM-1024+X448 KEMs and ML-DSA-65+Ed25519, ML-DSA-87+Ed448 signatures (RFC 9980) built. **Not built, nothing served:** `MLKEM512X25519`, `SecP256r1MLKEM512`, `MLKEM1024X448` (TLS), `curveSM2MLKEM768`, X-Wing, `sntrup761x25519-sha512`, IKEv2 ML-KEM | TLS, SSH, OpenPGP, IKEv2 | RFC 10042 and RFC 9980 are served (checked 2026-12-19); X-Wing, sntrup761, the other TLS hybrids and IKEv2 ML-KEM are not | partial | small each | RFC 9980 appendices A.3 and A.4 are independent vectors (`tests/hybrid_rfc9980.rs`, `tests/composite_rfc9980.rs`). |
| built | ML-KEM-512/768/1024 | TLS groups 512 to 514, CMS (RFC 9936), IKEv2 | FIPS 203 | ok | | `mlkem`. |
| missing | Classic McEliece, FrodoKEM, HQC | not in the tool set | none | NONE | | Out until a standard is served. |
| built | HKDF (extract, expand) | TLS 1.3, HPKE, IKE-adjacent | RFC 5869 | ok | | `hkdf`. TLS labels stay in `tlskit`. |
| built (2026-12-19) | PBKDF2 (open row `kdf.pbkdf2`), PBES2, PBMAC1 | PKCS #5/#8/#12, CMS, Kerberos AES (RFC 3962), OpenSSL files | RFC 8018, RFC 9579, RFC 9879, SP 800-132 | ok | small | `hmac`. The row's iteration cap is a policy matter under the new rule. `pbes` (2026-12-19): PBES1 key and IV, PBES2 key from PBKDF2-params, PBMAC1 of PKCS #12 (RFC 9879: the password is UTF-8), no ASN.1; SP 800-132 note in `docs/notes/kdf-round8.md`. RFC 9579 is obsolete (RFC 9879). |
| built (2026-12-19) | scrypt | PKCS #8 encrypted keys, password files | RFC 7914 | ok | medium | Needs PBKDF2; Salsa20/8 core is new. `scrypt` (2026-12-19): RFC 7914 vectors 1 to 4 (4 is `--ignored`, 1 GiB), memory bound and `Policy` floors. |
| built (2026-12-19) | Argon2d/i/id | OpenPGP v6 S2K (RFC 9580, not opened), password files | RFC 9106 | ok | medium | Needs BLAKE2b. `argon2` (2026-12-19): the three RFC 9106 vectors, an oracle table, memory bound; needs `Blake2b::new_with_runtime_output_len`. |
| built (2026-12-19, round 13), `bcrypt-pbkdf` | `bcrypt_pbkdf` (the `kdf.bcrypt_pbkdf` row, now `[ok]`) | OpenSSH private key files | OpenSSH source and the bcrypt paper, not served | oracle | small | Held to Python `bcrypt.kdf` over 23 parameter sets and four real `ssh-keygen` key files (`aes128-ctr`, `aes256-ctr`, `aes256-cbc`, `chacha20-poly1305@openssh.com`). |
| built (2026-12-19) | SP 800-108 KBKDF (counter, feedback, double pipeline), SP 800-56C one-step and two-step, Concat KDF | Kerberos AES-SHA2 (RFC 8009), CMS, JOSE ECDH-ES (unchecked), HPKE-adjacent | SP 800-108 rev 1, SP 800-56C rev 2, SP 800-56A rev 3 (`nist`, all served) | ok | small | `hmac`, CMAC, KMAC. `sp80056c` (2026-12-19): one-step (hash, HMAC, KMAC), two-step (HMAC, AES-CMAC), Concat KDF with the RFC 7518 appendix C vector; in the FIPS mode (2026-12-19, round 10): works after the CASTs `KdfOneStep` and `KdfTwoStep` (and SHAKE256 for KMAC); shared secret 14 octets or more. |
| missing | SSH key derivation (`K`, `H`, letters `A` to `F`) | SSH | RFC 4253 section 7.2 (not opened) | ok | small | Hash-only; `sshkit` can also hold it. |
| missing | IKEv2 `prf` and `prf+`, IKEv1 PRF | IKEv2 | RFC 7296 (INTERNET STANDARD; the section was not opened) | ok | small | `hmac`. |
| missing | TLS PRF: 1.0/1.1 (MD5 xor SHA-1) and 1.2 | TLS | RFC 5246 (obsolete; the only text of the 1.2 PRF), RFC 9846 is TLS 1.3 | ok | small | `PLAN.md` leaves `prf` in `tlskit`; owner decision whether to move it. |
| built (2026-12-19) | Kerberos: n-fold, DK/DR, DES string-to-key, 3DES, AES PBKDF2 string-to-key, Camellia, AES-SHA2, RC4 string-to-key | Kerberos, Windows | RFC 3961 (updated by RFC 8429), RFC 3962, RFC 6803, RFC 8009, RFC 4757 (HISTORIC), RFC 6649, RFC 8429 | ok | medium | After DES/3DES, CTS, CMAC, KBKDF. `rdpkit::kerberos` has a copy with its own AES. `kerberos` (2026-12-19, legacy, in `full`): n-fold, DR/DK, des3, AES-SHA1, AES-SHA2 and RC4-HMAC with a caller-supplied stream cipher. Camellia (RFC 6803) is built since round 9 (`kerberos_camellia`, feature `kerberos-camellia`, every sample of its section 10); the des3/AES-SHA1 PRF is not built (open row). |
| built (2026-12-19) | NTLM: NTOWFv1/v2, LMOWF, NTLMv1/v2 responses, session keys, sign and seal | Windows (NTLM, CredSSP) | MS-NLMP sections 3.3.1, 3.3.2, 3.4.3, 3.4.4.1, 5.2 (`openspecs`) | partial (RC4 text) | small | MD4, MD5, HMAC-MD5, RC4, DES, CRC-32. Whether this is protocol (`rdpkit`) or primitive is the owner's call; the building blocks are primitives. `ntlm` (2026-12-19, legacy, in `full`): MS-NLMP 3.3 and 3.4 with every 4.2 value; RC4 is the caller's (`streamcipher::StreamCipher`). |
| built (2026-12-19) | RDP Standard Security key derivation and MAC (SHA-1/MD5 salting, 40/56/128-bit RC4 keys, FIPS 3DES) | RDP | MS-RDPBCGR sections 5.3.1, 5.3.2.1, 5.3.5.1, 5.3.6, 5.3.6.2, 5.3.7.1 | partial (RC4 text) | small | Same note. `rdpsec` (2026-12-19, legacy, in `full`): MS-RDPBCGR 5.3.5 to 5.3.7 (the only numeric example in the document is the 168-to-192-bit key expansion; the rest is oracle data), RC4 is the caller's. |
| built (2026-12-19, round 12) | RDP licensing key schedule and MAC (`rdplic`), the little-endian RSA of the proprietary certificate and the Security Exchange (`rdpsec`), PKINIT `octetstring2key` (`kerberos`), CredSSP binding hashes (`credssp`) | RDP, Kerberos PKINIT, CredSSP | MS-RDPELE 5.1, MS-RDPBCGR 5.3.3.1 and 5.3.4.1, RFC 4556 3.2.3.1, MS-CSSP 3.1.5 | ok (RC4 absent; RFC 8636 KDFs read, not built) | small | See `docs/notes/rdp-support.md`. |
| built (2026-12-19) | PKCS #12 key and MAC derivation, PBES1 (PBKDF1) | PKCS #12 (RFC 7292), PKCS #5 (RFC 8018) | RFC 7292 appendix B (not opened), RFC 8018 | ok | small | `sha1`, `md5`, MD2, `hmac`. `pkcs12` (2026-12-19) and `pbes`: RFC 7292 appendix B with the Beavis vector, OpenSSL-made files as oracle data. |
| out | DRBG (SP 800-90A), entropy | all | SP 800-90A rev 1 is served | | | `AGENTS.md` invariant 8: the caller supplies randomness. A DRBG would need an owner decision (ROADMAP D11 mentions it). |
| out | SRP, SPAKE2, OPAQUE, EDHOC, WireGuard/Noise handshakes | various | | | | Protocols built from the primitives, not primitives. |

## Signatures

| Status | Item | Used by | Reference (reader) | Text | Size | Reuse and notes |
|---|---|---|---|---|---|---|
| built | RSASSA-PKCS1-v1_5 (SHA-1, SHA-256, SHA-384, SHA-512), RSASSA-PSS, RSAES-PKCS1-v1_5 | TLS, SSH (RFC 8332), DNSSEC, X.509, WebAuthn RS256/RS384/RS512/RS1 and PS* | RFC 8017 | ok | | `rsa`. |
| built | PKCS#1 v1.5 and PSS with MD5, MD2, SHA-224, SHA-512/224, SHA-512/256, SHA3, SHAKE (PSS only), RIPEMD-160 | DNSSEC RSAMD5, X.509 (RFC 3279, RFC 4055, RFC 5758, RFC 8692), TLS 1.0 | RFC 8017, RFC 4055, RFC 8692 | ok (RIPEMD: NONE) | | Built 2026-12-19 as `HashAlg` variants with the Wycheproof files and an OpenSSL oracle table. **RIPEMD-160 is not built** (no served text). SHAKE has no PKCS #1 v1.5 form: no RFC defines a `DigestInfo` for it. `docs/notes/rsa-ext.md`. |
| built | RSAES-OAEP encryption and decryption | CMS (RFC 4055), JOSE, PKCS #11 | RFC 8017, RFC 4055 | ok | | Built 2026-12-19: any hash and MGF1 hash, labels, one error, Manger battery, 24 Wycheproof files, OpenSSL oracle. Refused in the FIPS mode (2026-12-19, round 10): works with `ModuleHasher`, a 2048-bit or larger even modulus and SHA-1/2 for H and MGF1; rides on the RSA sign and verify CASTs (IG D.G). |
| built | RSA key generation, CRT private keys (`p`, `q`, `dP`, `dQ`, `qInv`) | every RSA user | RFC 8017, FIPS 186-5 | ok | | Built 2026-12-19: FIPS 186-5 A.1.3 probable primes from the caller's random octets, CRT with a result check, keys from components or recovered from `(n, e, d)`. Not built: provable primes, A.1.2 auxiliary primes. |
| built | RSA with moduli below 1024 bits and exponents above 256 bits | RDP proprietary certificates (MS-RDPBCGR section 5.3.3.1.2 mentions an RSA signature in little-endian form; the modulus size was not read), TLS export suites, old SSH host keys | RFC 8017 | ok | | Checked 2026-12-19: `tests/rsa_ext.rs` runs keys of 12 bits (`n = 3233`), 16 to 1024 bits generated, and a 65-bit exponent; the minimum lives in `Policy`. The README names a 4096-bit exponent. Little-endian RDP forms are the caller's. |
| built | ECDSA P-256, P-384, P-521 (raw, DER, RFC 6979) | TLS, SSH, DNSSEC, WebAuthn ES256/ES384/ES512, IKE | FIPS 186-5, RFC 6979 | ok | | `ecdsa`. |
| built 2026-12-18 for Brainpool and P-224/P-192; missing for secp256k1 and the binary curves | ECDSA over secp256k1, Brainpool, P-224/P-192, binary curves | TLS 1.3 (`ecdsa_brainpoolP*r1tls13_*` 0x081A to 0x081C), WebAuthn ES256K, X.509 | follows the curves above | ok/partial | small each | `ecdsa` is macro-built per curve. |
| missing | DSA sign and verify (L, N from 512/160 to 3072/256) | DNSSEC 3, 6; SSH `ssh-dss`; TLS DSS suites; X.509; OpenPGP; IKE | RFC 6979, RFC 2536, RFC 6955, FIPS 186-5 section 4; **FIPS 186-4 not served** | partial | medium | `bignum` secret-exponent modexp, `hash`. Decision: parameters are caller-supplied and validated, never generated here. |

| built 2026-12-19 | ECDSA over secp256k1 and the binary curves K/B-233, 283, 409, 571 (and, earlier, Brainpool, P-224/P-192) | TLS 1.3 (`ecdsa_brainpoolP*r1tls13_*` 0x081A to 0x081C), WebAuthn ES256K, X.509 | follows the curves above | ok/partial | small each | `ecdsa` is macro-built per curve; the binary curves have `ecdsa_binary` (same surface: nonce, RFC 6979, raw, DER, policy). sect163, 193, 239 and secp160/192k1/224k1 are not built (parameters not served). |
| built (2026-12-18) | DSA sign and verify (L, N from 512/160 to 3072/256) | DNSSEC 3, 6; SSH `ssh-dss`; TLS DSS suites; X.509; OpenPGP; IKE | RFC 6979, RFC 2536, RFC 6955, FIPS 186-5 section 4; **FIPS 186-4 not served** | partial | medium | `dsa`: any `(p, q, g)`, raw and DER, RFC 6979 nonces. Decision: parameters are caller-supplied and validated, never generated here. |
| built | Ed25519 (pure) | TLS, SSH, DNSSEC, X.509, WebAuthn EdDSA | RFC 8032 | ok | | `ed25519`. |
| built | Ed25519ctx, Ed25519ph | RFC 8032 section 5.1 variants | RFC 8032 | ok | | Built 2026-12-19 with the RFC 8032 vectors. |
| built | Ed448 and Ed448ph | TLS 0x0808, SSH (RFC 8709), DNSSEC 16 | RFC 8032 | ok | | Ed448ph built 2026-12-19 with the section 7.5 vectors. |
| built (2026-12-19) | GOST R 34.10-2001 and -2012 signatures | TLS, DNSSEC 12 and 23, X.509 | RFC 5832, RFC 7091, RFC 4357, RFC 7836 | ok | medium | `gost3410`. The ASN.1 key and signature structures (RFC 4491, RFC 5832) are not built. |
| missing | SM2 signature and encryption | TLS, DNSSEC 17, WebAuthn/FIDO registry (not opened) | GM/T, not served | NONE | medium | |
| built | ML-DSA-44/65/87 and HashML-DSA | TLS 0x0904 to 0x0906, X.509 (RFC 9881), DNSSEC 18 | FIPS 204 | ok | | `mldsa`. |
| built | SLH-DSA (12 parameter sets: SHA-2 and SHAKE, 128/192/256, s and f), pure and pre-hash | TLS 0x0911 to 0x091C (draft), X.509, CMS | FIPS 205 (`nist`, 45 sections); RFC 9909 | ok | | `slhdsa`; `docs/notes/slhdsa.md` (evidence: RFC 9909 for one set, an independent oracle for all). |
| built | LMS/HSS, XMSS, XMSS^MT | CMS (RFC 9708 per search), COSE | RFC 8554, RFC 8391, SP 800-208 | ok | | `lms`, `xmss`. |
| partial (composite ML-DSA built for OpenPGP only, 2026-12-19) | FN-DSA (FIPS 206), composite ML-DSA, MTL-ML-DSA | X.509, DNSSEC 19 | not served (`nist_info` lists no FIPS 206; `draft-ietf-lamps-pq-composite-sigs` and MTL are not stored; RFC 9980 section 5 is, and is built) | NONE | | |

## Encodings a primitive consumer needs

`PLAN.md` ("Not in scope") excludes certificates, keys on disk and DER, which belong to `pemkit`, `x509kit` and
`berkit`; `sshkit` owns the SSH wire format. The owner's rule is about algorithms, parameters and encodings **of the
primitives**. Recommendation: keep ASN.1 containers out and make every key and value type expose and accept the raw
octet forms the protocols use, so that the container layers need no arithmetic.

| Status | Item | Used by | Reference | Text | Size | Note |
|---|---|---|---|---|---|---|
| built | ECDSA `r || s` and DER `Ecdsa-Sig-Value` | TLS, X.509, SSH (as mpints, by the caller) | RFC 5480, FIPS 186-5 | ok | | `ecdsa`. |
| built | Ed25519 seed, public key, signature octets | all | RFC 8032 | ok | | |
| built 2026-12-18 for every prime curve (compressed, bare `X \| Y`; no hybrid forms) | SEC1 uncompressed and compressed points; fixed-width scalars for every curve | TLS, SSH (RFC 5656), IKE, COSE | SP 800-186, RFC 8812 | ok | small | Whether the existing curves accept compressed points was not checked. |
| missing | PKCS #1 `RSAPublicKey`/`RSAPrivateKey`, PKCS #8 (RFC 5958 replaced RFC 5208), SEC1 `ECPrivateKey` (RFC 5915), `SubjectPublicKeyInfo`, RFC 8410 keys, encrypted PKCS #8 | files, certificates | RFC 8017, RFC 5958, RFC 5915, RFC 8410 | ok | medium | **out**: `PLAN.md` leaves them to `x509kit`/`berkit`/`pemkit`. Needs an owner decision if the rule is read to override. |
| out | SSH wire formats (`string`, `mpint`, `ssh-ed25519` blobs, `ecdsa-sha2-*` blobs, certificates, `sk-*` keys) | SSH | RFC 4251, RFC 4253, RFC 5656, RFC 8709 | | | `sshkit`; not primitives. The SSH algorithm registry is not served, so no name was checked. |
| out | DNSKEY/DS/RRSIG formats (RFC 3110, RFC 6605, RFC 8080, RFC 9558) | DNSSEC | RFCs | | | The DNS library; a primitive consumer needs only the raw forms above. |
| out | COSE/JOSE key and algorithm identifiers (RFC 8812, RFC 9053, RFC 9864) | WebAuthn, FIDO | RFCs | | | Names and CBOR belong to the WebAuthn code. The identifiers are all reachable once secp256k1 and the RSA hash set exist (RFC 9864's `ESP256` family is ECDSA with a fixed hash). |
| out | CMS/PKIX algorithm identifier OIDs | X.509, CMS | RFC 3279, RFC 4055, RFC 5758, RFC 8692, RFC 9881, RFC 9936 | | | `x509kit`; `mldsa` already carries the HashML-DSA OIDs of FIPS 204. |

## Counts

Rows above, counted by the Status column (a family written as one row counts once; the DNSSEC digest-type paragraph and
the sentences that restate table rows are not counted):

| Status | Rows |
|---|---|
| built | 30 |
| progress (another agent) | 2 |
| missing | 86 |
| out of scope | 8 |
| total | 126 |

Of the 92 missing rows counted on 2026-12-12 (86 after the six rows built on 2026-12-18: two DNSSEC rows, DSA, MODP, RFC 5114 and the generic group), 62 had a served specification text, 9 have it only in part and 21 have none.

By text: the `NONE` rows are the ones that cannot be built from sources today (list in the last section).

## Recommended order

Order is by (a) how many of the listed protocols need it, (b) whether the text is served, (c) how much of the existing
crate it reuses, and (d) whether a Windows or SSH consumer is blocked on it (`PLAN.md` M4 and M5).

0. **Shared plumbing, no new algorithm.** A `BlockCipher` trait over `Aes`, with 64-bit block support; general-`a`
   complete formulas in `weier`; an arbitrary-group FFDH type; move the RSA minimum modulus, exponent cap and PSS salt
   cap to the policy layer being built. Everything below leans on these; none needs a new specification.
1. **The open rows plus their direct neighbours (all `ok` but RC4's text, all small; RC4 itself landed in round 12).** `md4`, `ctr`, `pbkdf2`, `modp`,
   `des` and 3DES, `rc4`, then AES-CMAC, AES-CCM, GCM tag and IV lengths, AES key wrap, AES-CTS, MD5/MD2/SHA-224/
   SHA-512-t in `rsa::HashAlg`, SP 800-108, the SSH KDF, IKE `prf+`, PKCS #12/PBES1. This unblocks `sshkit` (D3, D4), the `rdpkit`
   and `pemkit-crypt` copies (M5), IKE's mandatory transforms and CMS/PKCS #12 files. `rc4` is blocked on text, not on
   work: move the `rdpkit` implementation under D6 and keep the RFC 6229 vectors as the test, noting in
   `docs/sources.md` that the algorithm itself was not read.
2. **Windows and Kerberos assemblies** on the pieces from step 1: NTLM functions, RDP Standard Security derivation,
   Kerberos DK/n-fold/string-to-key for DES, 3DES, AES-SHA1, AES-SHA2, Camellia, RC4-HMAC. Medium and `ok`.
3. **Curves and public key breadth.** X448 (with the Ed448 agent), P-224/P-192, Brainpool, DSA, RSA-OAEP and key
   generation, Ed25519ctx/ph, ECDSA on the new curves, the RFC 10024 hybrids (built 2026-12-19). secp256k1 waits for a source of its base
   point and order (`partial`).
4. **More AEAD and KDF.** OCB, AES-SIV, AES-GCM-SIV, KMAC/cSHAKE, BLAKE2, scrypt, Argon2, XTS, Ascon.
5. **SLH-DSA.** Built 2026-12-19 (`slhdsa`).
6. **Regional and legacy clusters (all `ok`)**: Camellia, ARIA, SEED; then the GOST cluster as a unit (Streebog,
   Kuznyechik, Magma, MGM, GOST R 34.10-2001/2012, the curves, VKO, DNSSEC 12 and 23, DS 3 and 5, IKE and TLS
   transforms), since each part is useless alone; then RC2, RC5, CAST-128; last the binary-field curves.
7. **Blocked until a source is served** (the `NONE` rows): SM2/SM3/SM4 (DNSSEC 17, DS 6, TLS SM suites), RIPEMD-160,
   Blowfish and `bcrypt_pbkdf`, Twofish, Serpent, IDEA, XChaCha20, the OpenSSH ChaCha20 layout, the SSH and TLS hybrid
   drafts, X-Wing, composite and MTL ML-DSA, FN-DSA, secp160/192k1/224k1 and the SEC 2 base points, DSA parameter
   generation.

## Licence and patent notes that could be verified

Few could. What the served texts say:

- RFC 2268 appendix A (read): RC2 is a registered trademark of RSA Data Security, and its copyrighted software is
  licensed by RSA. Nothing about patents.
- RFC 4418 section 1 (matched, not read in full): no intellectual property claims by the authors of UMAC.
- RFC 3713 (Camellia), RFC 4269 (SEED), RFC 5794 (ARIA), RFC 7253 (OCB), RFC 7801 (Kuznyechik), RFC 8452: a search for
  "patent" and "licence" matched only the IETF boilerplate. That is **not** a clearance; the IETF IPR disclosures are
  not in the tool set.
- RFC 9367, RFC 9189 and RFC 9385 (GOST), RFC 8998 (SM) and RFC 9563: each says the IETF does not endorse the algorithms,
  or that it is an independent-stream document.
- SP 800-186 H.2: secp256k1 is allowed "for blockchain-related applications" only, which the FIPS mode must respect.
- Status flags worth carrying into `docs/sources.md`: SP 800-67 rev 2 and FIPS 46-3 are withdrawn; RFC 1319 (MD2) is
  HISTORIC and obsoleted by RFC 6149; RFC 4345 and RFC 4757 are HISTORIC; RFC 5246 is obsolete (replaced by RFC 9846
  for TLS 1.3, but it is the only text of the TLS 1.2 PRF); RFC 5208 is replaced by RFC 5958; RFC 2409 by RFC 7296.

## What is not served, and what was not checked

Not served (so rows marked `NONE` or `partial` above cannot be built under invariant 3): the RC4 algorithm; SM2, SM3,
SM4 (GB/T 32905, 32907, 32918; GM/T 0003); RIPEMD-160 and Whirlpool (ISO/IEC 10118-3); Blowfish, Twofish, Serpent,
IDEA, Tiger; XChaCha20; SEC 2 (secp160r1, secp160r2, secp160k1, secp192k1, secp224k1; sect163, sect193, sect239), FIPS 186-4 (K-163, B-163); FIPS 186-4; FIPS 206, 207;
the OpenSSH protocol files; every Internet-Draft except the eleven stored (one is a CNSA 2.0 TLS profile; none defines a primitive): X-Wing, the SSH and TLS
hybrid drafts, `draft-ietf-tls-mlkem`, IKEv2 ML-KEM, composite and MTL ML-DSA, SLH-DSA in TLS; Streebog-style
test-vector sets (RFCs carry some).

Not checked:

- The **SSH algorithm and key-exchange name registries** (not imported into `iana`); no SSH name was verified and none
  is stated as a registry fact. The SSH RFCs were confirmed to exist (4253, 5656, 5647, 6668, 8268, 8332, 8709, 8731,
  9142, 4419, 4344, 4345, 8758) but their algorithm lists were not read.
- The COSE, JOSE, Kerberos encryption-type and PKIX OID registries; `pkix-parameters` and the `oid` tools were not read.
  The FIDO registry (`fido` section 3.6.1) was seen only through one search hit.
- Only the DNSSEC algorithm and DS digest registries, the TLS supported groups registry and the IKEv2 transform types
  1 to 4 were read in full; TLS cipher suites (450 records) and signature schemes (the first 258 of 563 records) were
  searched for specific names, not read through. IKEv2 authentication methods, hash algorithms and the other
  registries were not read.
- MS-KILE, MS-TLSP (Schannel suites) and the rest of MS-NLMP, MS-RDPBCGR and MS-CSSP; the RDP proprietary-certificate
  modulus size.
- The source of `cryptokit` was not audited beyond the module headers and the constants named above (`gcm` tag and
  nonce lengths, `rsa` limits, `weier` `a = -3`, `cbc` taking `&Aes`, `ed25519` doc comment, `HashAlg`); whether
  compressed points, RSA CRT or empty-plaintext GCM work was not run. The other agents' worktrees (Ed448, policy,
  and two others) were not read, so "progress" covers only what the owner named. No `cargo` command was run.
- Sizes are estimates. No `ROADMAP.md` row was added (see the note in `ROADMAP.md`, D13).

## Update 2026-12-18: built since

`md4`, `md2`, `blake2`, `pbkdf2` (with PBKDF1), `kbkdf` (SP 800-108 counter, feedback, double pipeline over any `Prf`),
`ikeprf` (`prf+`), `tlsprf` (TLS 1.0 to 1.2), `sshkdf`, `cshake` (cSHAKE, KMAC, TupleHash and the KMAC KDF) and
`sha2::Sha512T` are in the tree; `docs/sources.md` and `docs/vectors.md` say what was read and what each is checked against.
Still not built from this note's rows: ParallelHash, scrypt, Argon2 (needs the BLAKE2b that now exists), SP 800-56C
one-step and two-step KDFs, the Kerberos functions, PKCS #12 derivation, `HKDF-Expand-Label` (a protocol's), `bcrypt_pbkdf`
(Blowfish not served), and every `NONE` row.

## Round 10: the unserved algorithms tried again (2026-12-19)

The corpora served on this date (`primarysource_collections`): bluetooth, c2sp, can, card, chm, cimschema, dotnet, draft,
dwarf, ecma, elf, fido, gm, iana, iec, ieee802, info, iso, itu, man, msdocs, msos, nist, oid, openspecs, plan9, posix, rfc,
sae, sysvabi, tcg, tianocore, truststore, uefi, usb, virtio, w3c. The `gm` corpus is General Motors diagnostics (as
noted above), not GM/T.

**Found and built:** Ascon (`nist`, `sp800-232`: readable; the earlier note that its symbols are lost was wrong for the
tables, equations and hexadecimal constants, which are what the build needs), BLAKE3 (`c2sp`, `BLAKE3@09f3e51`, with two
worked traces), XAES-256-GCM (`c2sp`, `XAES-256-GCM@09f3e51`, with vectors), UMAC (RFC 4418, already served).

**Found, not built:** RFC 4503 (Rabbit stream cipher, `rfc`) turned up in an RC4 search; it is a stream cipher with an
algorithm description and vectors, not on the owner's list and no protocol in this tree uses it. RFC 9941 (SSH
`sntrup761x25519-sha512`) is served but only cites NTRU Prime for the KEM; RFC 9958 and RFC 10042 mention sntrup761.
SP 800-38E (XTS) is served and defers the algorithm to IEEE 1619.

**Not found (queries and corpora; "none" means no section matched, or matches were incidental):**

| Algorithm | Queries tried | Corpora | Result |
|---|---|---|---|
| RC4 | "RC4", "ARC4", "mod 256", key-scheduling and PRGA phrases; `rfc_grep` of RFC 4345, 6229, 7465 | rfc, openspecs, plan9, man, dotnet, chm, ecma, tianocore, nist, posix | RFC 6229 has vectors only; MS-NLMP, MS-SPNG and MS-RDPBCGR cite RC4; plan9 `rc4(2)` is an API page; the tianocore CryptoPkg readme lists `Arc4`; nothing states the algorithm |
| SM3, SM4, SM2 | "SM3 compression", "SM4 S-box", "SM2 curve parameters", GB/T and GM/T numbers | gm, draft, rfc, iso, c2sp, nist, iana, tianocore, uefi, truststore | RFC 8998, 9563 and the IANA registries name the algorithms and cite GB/T; none restates SM3 or SM4; `draft` holds eleven drafts, none about SM |
| XChaCha20-Poly1305, HChaCha20 | "XChaCha20", "HChaCha20", "extended nonce" | rfc, draft, c2sp, iana | only a mention in the C2SP `chacha20-poly1305-siv` document; no definition |
| AES-XTS (IEEE 1619) | "XTS", "tweakable block cipher", "ciphertext stealing" "1619" | nist, ieee802, rfc, iso | SP 800-38E defers to IEEE 1619; `ieee802` holds 802.1 content only; the Wycheproof `aes_xts_test.json` is in `UPSTREAM.tsv` and is not on disk |
| Blowfish, Twofish, Serpent, IDEA | the names, "64-bit block cipher", "Feistel" | rfc, iso, nist, man, ecma, tianocore | only the `crypt(3)` man page's mention of Blowfish ($2a$) |
| RIPEMD-160, Whirlpool, Tiger | the names, "ISO/IEC 10118-3" | rfc, iso, nist, tianocore | RFC 2857 and RFC 9231 cite ISO/IEC 10118-3; the `iso` corpus has no 10118 |
| Kalyna | "Kalyna", "DSTU 7624" | rfc, iso, nist, draft | none |
| `chacha20-poly1305@openssh.com` (OpenSSH layout) | the name, "PROTOCOL.chacha20poly1305", "packet length encrypted" | rfc, draft, man, c2sp | none (RFC 9941 and the SSH RFCs do not define it) |
| sntrup761 (the KEM itself) | "sntrup761", "NTRU Prime", "Streamlined NTRU Prime" | rfc, draft, iana, nist, c2sp | the SSH hybrid RFCs (RFC 9941, 9958, 10042) cite it without restating it |

The corpus column lists the corpora searched for that group of algorithms in this round; the searches were run per group of related names, not every query against every corpus (the transcript of the round is not kept in the repository). The rows above stay `NONE`. Built from this round: UMAC, Ascon, BLAKE3, XAES-256-GCM. The Wycheproof files for Ascon,
XTS, XChaCha20, HMAC-SM3 and SM4 are listed in the pin and **not vendored**; fetching them needs the owner's permission and
was not attempted.

## Round 12 (2026-12-19): RC4, X9.63, X9.42, HKDF

| Status | Row | Evidence |
|---|---|---|
| built | RC4 (`rc4`): the stream behind NTLM sealing, RDP Standard Security and Kerberos RC4-HMAC now has a crate implementation of `StreamCipher`; the modules' own tests may still use their scaffolding RC4 | RFC 6229 (252 blocks), OpenSSL, MS-NLMP 4.2.2.4 |
| built | ANSI X9.63 KDF with the CMS `ECC-CMS-SharedInfo` (`x963kdf`): ECDH in CMS (RFC 5753, RFC 8418), SEC 1 | RFC 8418 2.1, RFC 5753 7.2 read; SEC 1 and X9.63 not served; OpenSSL oracle |
| built | ANSI X9.42 ASN.1 KDF (`x942kdf`): DH in CMS (RFC 2631, RFC 3370) | RFC 2631 2.1.2 read; X9.42 not served; OpenSSL oracle |
| changed | HKDF: the short-PRK refusal is the policy's (`expand_under_policy`) | RFC 5869 2.3 |
