# Decryption rows: which primitives they need, and why `pemkit` has none

Recorded 2026-12-04; **superseded 2026-12-05 by the build** (`docs/notes/pemkit-crypt.md`): the two rows were built in the
separate package `extras/pemkit-crypt`, over tlskit's primitives, and are `[ok]` in ROADMAP M8 (decision D1). The analysis below
is kept as written: it is why the core itself still implements no cryptography, depends on no crypto crate and returns
`KeyError::Encrypted`, and it lists what the extra had to provide. Its statement that the legacy derivation is "not in any RFC
read" still holds: the extra implements it as OpenSSL's format, not as an RFC rule. Text below that says "nothing is
implemented" describes the core.

## 1. `ENCRYPTED PRIVATE KEY` (RFC 5958 section 3, RFC 8018)

Structure (RFC 5958 section 3, read): `EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier,
encryptedData OCTET STRING }`; `encryptedData` is the encryption of the encoded `PrivateKeyInfo` (DER preferred, BER must be
accepted). `pemkit` already recognises the shape (`parse_pkcs8` returns `Encrypted` for it).

PBES2 (RFC 8018 section 6.2, Appendix A.4, read): `encryptionAlgorithm.algorithm` is `id-PBES2` (`{ pkcs-5 13 }`) and its
`parameters` are `PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier, encryptionScheme AlgorithmIdentifier }`.
Decryption (section 6.2.2): obtain salt, iteration count and dkLen; `DK = KDF(P, S, c, dkLen)`; decrypt with the scheme under
`DK`; a "decryption error" stops. The KDF is **PBKDF2** only in this version (A.4: "shall consist of id-PBKDF2").

| Primitive | Needed for | RFC 8018 text read |
|---|---|---|
| **PBKDF2** (section 5.2: `F = U_1 xor ... xor U_c`, `INT(i)` four octets big endian, `dkLen <= (2^32 - 1) * hLen`) | every PBES2 key | section 5.2, Appendix A.2 (`PBKDF2-params`: salt, iterationCount, optional keyLength, `prf` default `hmacWithSHA1`) |
| **HMAC** with the PRF's hash | PBKDF2's PRF | Appendix A.2 (the set: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256), B.1.1, B.1.2 (OIDs `digestAlgorithm 7` to `13`) |
| **SHA-1** and the **SHA-2** family (at least SHA-256; SHA-1 is the default PRF so old files need it) | the HMACs | B.1 |
| **AES-CBC** decryption with 16, 24 or 32 octet keys, a 16 octet IV (the scheme parameter, `OCTET STRING (SIZE(16))`), and **PKCS padding removal** (`16 - (len mod 16)` octets of that value) | the usual `encryptionScheme` (`aes128-CBC-PAD` is `{ aes 2 }`) | B.2.5; the AES OID arc is in Appendix C, **not read** |
| **3DES (DES-EDE3-CBC)** decryption, 24 octet key, 8 octet IV, same padding idea | only legacy files (B.2 says DES-CBC-Pad, DES-EDE3-CBC-Pad and RC2-CBC-Pad "are now considered legacy and should only be used for backwards compatibility") | B.2.2 |
| single DES, RC2, RC5 | not proposed: B.2.1, B.2.3, B.2.4 call them legacy or niche | B.2.1, B.2.3, B.2.4 |

Also needed outside the primitives: a **constant-time or at least uniform failure** for a wrong password (padding check
failure and a malformed inner structure both end as one typed `WrongPassword`-like error; the roadmap row asks for one), a
bound on the iteration count (RFC 8018 A.2 leaves the maximum to the implementation) and on dkLen.

PBES1 (Appendix A.3, only its OID table read: MD2 or MD5 or SHA-1 with DES or RC2) is **not** proposed: it needs MD2/MD5, DES
and RC2, all legacy, and `openssl pkcs8` writes PBES2 by default.

What OpenSSL wrote for the fixture (`tests/data/p256.enc.pem`, `openssl asn1parse`, an observation, not a specification):
`id-PBES2`, PBKDF2 with a 16 octet salt, iteration count 2048, PRF `hmacWithSHA256` with NULL parameters, and `aes-128-cbc`
with a 16 octet IV. That is the shape the first implementation must open: **PBKDF2-HMAC-SHA256 plus AES-128-CBC**.

Updating RFCs: RFC 8018 is updated by RFC 9879 (which obsoletes RFC 9579); both are about PBMAC1 in PKCS #12 (`rfc_info`
abstracts only; their text is unread) and change nothing named here.

## 2. Legacy traditional encrypted PEM (`Proc-Type: 4,ENCRYPTED`, `DEK-Info`)

RFC 7468 section 2 (read) excludes the headers; the format is the one of RFC 1421, which is **HISTORIC**. Read:

- RFC 1421 section 4.6.1.1: `Proc-Type:` is the first encapsulated header; two subfields, the first the decimal `4`; the
  second `ENCRYPTED` (needs `DEK-Info:`), `MIC-ONLY` or `MIC-CLEAR`.
- RFC 1421 section 4.6.1.3: `DEK-Info:` carries one or two arguments separated by a comma: the algorithm and mode, then its
  parameters; the algorithms are defined by RFC 1423.
- RFC 1423 section 1.1 and section 5: the only data-encryption algorithm is `DES-CBC` with an IV of 16 hex characters; the
  input is padded with 1 to 8 octets, each holding the pad length. `DES-EDE` is a key-encryption identifier there.

**Not in any RFC read, and not an RFC at all:** RFC 1421 and RFC 1423 do not say how the DES key is obtained from a *password*
(their key management is certificate or symmetric-key based), and they know no `AES-128-CBC` or `DES-EDE3-CBC` `DEK-Info`
name. What the files OpenSSL writes use is **OpenSSL's own legacy format**:

- `DEK-Info: <cipher name>,<hex IV>` with names such as `AES-128-CBC` and `DES-EDE3-CBC` (OpenSSL's cipher names);
- the key is `EVP_BytesToKey` with MD5, **the first 8 octets of the IV as salt**, one iteration, over the password.

This was checked once against the oracle, not by a test of this repository: for `tests/data/p256.legacyenc.pem`
(`DEK-Info: AES-128-CBC,4B71466B979DC8E1AF4AEAD8394490B5`, password `pemkit`) `openssl enc -aes-128-cbc -md md5 -k pemkit
-S 4B71466B979DC8E1 -P` printed a key with which `openssl enc -d -aes-128-cbc -K <key> -iv <IV>` turned the base64 body into
an `ECPrivateKey` whose scalar equals `tests/support::P256_PRIV`. The derivation is therefore a fact about OpenSSL 3.5.6, and
a deliberately weak one (one MD5 round, no work factor).

| Primitive | Needed for |
|---|---|
| **MD5** (`EVP_BytesToKey`: `D_i = MD5(D_{i-1} \|\| password \|\| salt)`, concatenated until the key and IV lengths are covered; here the IV comes from the header and only the key is derived) | every legacy file |
| **AES-128/192/256-CBC** decryption and PKCS padding removal | files written with `-aes128`, `-aes192`, `-aes256` |
| **DES-EDE3-CBC** (3DES) decryption | files written with `-des3` |
| single DES-CBC | RFC 1423's only algorithm; not proposed |

The header grammar `pemkit` would add is also outside RFC 7468: a lenient reader of header lines before the base64 body (the
strict reader refuses them today with `PemError::EncapsulatedHeader`). RFC 5915 section 4 paragraph 6 and erratum 2698 (read)
describe the `DEK-Info` and blank-line placement for `EC PRIVATE KEY`.

## Summary of what a crypto sibling must offer

SHA-1, SHA-256 (and SHA-384, SHA-512 for the other PRFs), HMAC over them, PBKDF2, AES-CBC decrypt with padding removal, MD5,
3DES-CBC decrypt, and a password-error that does not distinguish bad padding from a bad inner structure. `tlskit` has some of
these primitives; `pemkit` must not depend on it, so the integration point is an adapter that decrypts and hands the octets
to `key::parse_pkcs8` (the second option in D1).
