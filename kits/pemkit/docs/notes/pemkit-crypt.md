# `extras/pemkit-crypt`: decryption of encrypted private keys

Built 2026-12-05 (ROADMAP M8, decision D1). Two things the core refuses with `KeyError::Encrypted` are opened here:

1. `ENCRYPTED PRIVATE KEY` / an `EncryptedPrivateKeyInfo` protected by **PBES2** (RFC 8018 section 6.2, RFC 7468 section 11);
2. OpenSSL's **legacy encrypted PEM** (`Proc-Type: 4,ENCRYPTED`, `DEK-Info`, RFC 1421 header syntax, both RFC 1421 and RFC 1423 HISTORIC).

## Why a separate package

The owner decided (2026-12-05): no new repository (not authorised) and no cryptography in the core. The package lives at
`extras/pemkit-crypt` with its own `Cargo.toml` and an empty `[workspace]` table, as `certpath` did for
`extras/certpath-tlskit`: cargo does not treat it as a member of anything, so the core's builds never resolve `tlskit`, and
`tests/nostd.rs`, which checks the core manifest, is unchanged. Dependencies, all first-party by relative path:
`pemkit` (`../..`), `tlskit` (`../../../tlskit`) and `berkit` (`../../../berkit/crates/berkit`, for the DER reader pemkit itself
uses; pemkit's own helpers are `pub(crate)`). `tlskit` is a **checkout beside this repository**; `tlskit`'s own manifest is
not edited (its `hmac`, `sha1`, `sha2`, `aes`, `cbc` and `ct` modules are all public). CI: the `extras` job checks out
pemkit, tlskit and berkit side by side, public repositories, no token, and runs fmt, clippy, test, doc in
`pemkit/extras/pemkit-crypt` and then the 1.85 build.

## What tlskit provides and what is written here

| Need | From |
|---|---|
| HMAC over SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 | `tlskit::hmac::Hmac<H>` with `tlskit::sha1::Sha1`, `tlskit::sha2::{Sha224, Sha256, Sha384, Sha512}` (the `Hash` trait) |
| AES-128/192/256 block cipher, CBC decryption | `tlskit::aes::Aes`, `tlskit::cbc::decrypt_in_place` (**no padding removal**: the public `cbc` module only has TLS 1.2 padding helpers, which are a different rule) |
| PKCS #7 unpadding | here, `src/pad.rs`: masks over the last 16 octets, no secret-dependent branch or early exit |
| PBKDF2 | here, `src/pbkdf2.rs` (RFC 8018 section 5.2) over `Hmac`; `tlskit::hkdf` is HKDF, not PBKDF2 |
| MD5 | here, `src/md5.rs`, from RFC 1321 (`T[i]` from the reference listing, test suite as vectors); not in tlskit |
| `EVP_BytesToKey` | here, `src/legacy.rs` |
| DES, 3DES, RC2, RC5 | not provided, **out of scope**: refused with `Unsupported::LegacyCipher` |

## PBES2

`decrypt_pkcs8` / `decrypt_pkcs8_pem` / `load_pkcs8`. The structure is read with berkit (DER by default, BER with
`Options::encoding = Encoding::Ber`), then bounded **before any derivation**:

- `id-PBES2` only; PBES1 (`pkcs-5 1, 3, 4, 6, 10, 11`) is `Unsupported::Pbes1`, any other scheme OID `Unsupported::Scheme`.
- KDF `id-PBKDF2` only (`Unsupported::Kdf`); salt an OCTET STRING (`otherSource` is `Unsupported::SaltSource`).
- `iterationCount` a positive INTEGER, **capped at `Options::max_iterations`, default `DEFAULT_MAX_ITERATIONS` = 2 000 000** (policy: RFC
  8018 A.2 says the maximum "depends on the implementation"). OpenSSL writes 2048 by default; at about 5 million
  iterations per second in a release build (16 777 216 iterations took 3.3 s, `docs/notes/oracles.md`) the default bounds a
  hostile file to well under a second in release and some seconds in debug. A larger count is `CryptError::IterationLimit
  { requested, limit }` (requested saturated at `u64::MAX`); zero and negative counts are `Malformed`. The caller lowers or
  raises the cap on purpose.
- `keyLength` optional; when present it must equal the cipher's key length, else `Malformed` (RFC 8018 A.2 calls it
  convenience only, so a mismatch cannot be honoured).
- `prf`: SHA-1 (default when absent), SHA-224, -256, -384, -512; parameters NULL or absent (policy: some encoders omit them), anything
  else `Malformed`; `hmacWithSHA512-224` and `-256` and unknown OIDs are `Unsupported::Prf` (tlskit has no SHA-512/t).
- scheme `aes128-CBC-PAD`, `aes192-CBC-PAD`, `aes256-CBC-PAD` with an `OCTET STRING (SIZE(16))` IV; `des-EDE3-CBC`, `desCBC`,
  `rc2CBC`, `rc5-CBC-PAD` are `Unsupported::LegacyCipher`, others `Unsupported::Cipher`.
- `encryptedData` a primitive OCTET STRING (a BER constructed one is `Malformed`: RFC 7468 section 11 allows BER, the extra
  reads the definite and indefinite framing berkit accepts but does not flatten a segmented string), at least 16 octets and a
  multiple of 16.

### The wrong-password rule

PBES2 has no integrity check. After CBC decryption the result is accepted only if **both** hold: the PKCS padding is valid
(last octet 1 to 16, that many octets all equal), **and** the plaintext without it is one well formed BER element of the
`PrivateKeyInfo` skeleton: `SEQUENCE { INTEGER 0 or 1, SEQUENCE { OID ... }, OCTET STRING ... }` (RFC 5958 section 2; the
algorithm and key are not interpreted here). Both checks always run and a failure of either is the one error
`CryptError::WrongPassword` ("wrong password or damaged data"); the message and `Debug` are identical. Timing: the padding check has no
secret-dependent branch (masks and `tlskit::ct`); the skeleton check is a parse whose time depends on the plaintext, so the
claim is "no early exit between the two checks", not constant time of the whole. A right password with a key pemkit then
refuses is a different error, `CryptError::Key(KeyError)`, because the skeleton check is deliberately shallower than the
loader. CBC without authentication is malleable: damage inside the key octets (not the framing) still opens, and garbled
key material is then the loader's to judge (`hostile::a_flipped_cheap_structure_with_the_right_password_is_typed`).

## Legacy encrypted PEM

`decrypt_legacy_pem` / `load_pem`. The headers are read by this package (the core reader refuses them: RFC 7468 section 2
paragraph 5). A block is legacy when its label ends in `PRIVATE KEY` and its first line is `Proc-Type:`; the value must be
`4,ENCRYPTED` (RFC 1421 section 4.6.1.1), the next line `DEK-Info: <name>,<32 hex digits>`, then a blank line, then base64
(decoded by pemkit's strict decoder). Any other header or a missing blank line is `Unsupported::LegacyHeader`. Names:
`AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC` (OpenSSL's names, not an RFC's); DES, RC2, RC4 and BF prefixes are
`LegacyCipher`, everything else `Cipher`. Key: `EVP_BytesToKey` with MD5, salt the first 8 octets of the IV, one iteration
(`bytes_to_key`); the IV is the header's. The same padding rule; the plaintext skeleton by label: `PRIVATE KEY` as above,
`RSA PRIVATE KEY` `SEQUENCE { INTEGER 0 or 1, INTEGER ... }` (RFC 8017 A.1.2), `EC PRIVATE KEY` `SEQUENCE { INTEGER 1, OCTET
STRING ... }` (RFC 5915 section 3), other labels a SEQUENCE starting with an INTEGER. `load_pem` hands the octets to pemkit's
PKCS 1, SEC1 or PKCS 8 loader by label (other labels: `Unsupported::Label`), and also takes `ENCRYPTED PRIVATE KEY` blocks and
plain key blocks (which need no password), the first key block of the text deciding.

The legacy format is weak by construction (one MD5 round, no work factor, no integrity check). It is supported because files
in that format exist; nothing here writes it.

## Secrets

`Password` and `DerivedKey` redact `Debug` and `{:#?}` completely (`Password(<redacted>)`, not even a length) and are wiped on
drop with pemkit's `zeroize_vec` (best effort, `docs/notes/secrets.md`). Decrypted octets are pemkit's `Secret` (Debug shows
the length). Intermediate buffers (the ciphertext copy, the PBKDF2 block accumulators, `EVP_BytesToKey` input) are
wiped on every exit path; tlskit's `Hmac`, `Aes` and `Digest` wipe themselves. Errors hold `&'static str`, public numbers and
wrapped pemkit and berkit errors. The caller's own copy of the password is not reached.

## Not done

DES, 3DES, RC2, RC5; PBES1; PBMAC1; scrypt; encrypting or writing either format; BER constructed `encryptedData`; the other
legacy `DEK-Info` names; a streaming API. No claim of interoperability with a third-party peer beyond OpenSSL 3.5.6's output
(`docs/notes/oracles.md`), no hardware measurement of the timing claims.
