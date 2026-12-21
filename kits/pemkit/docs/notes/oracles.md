# Oracles

Git for Windows' `C:\Program Files\Git\usr\bin\openssl.exe`, OpenSSL 3.5.6 (7 Apr 2026). An oracle for fixtures only: **no
test runs OpenSSL.** Generated once (2026-12-04) into a scratch directory outside the repository and copied to `tests/data`:

| File | Command (all `-noout` printing aside) |
|---|---|
| `rsa512.pk8.pem` | `openssl genrsa 512`, which writes PKCS 8 in 3.x |
| `rsa512.pk1.pem` | `openssl rsa -in rsa512.pk8.pem -traditional` |
| `p256.sec1.pem`, `p384.sec1.pem`, `p521.sec1.pem` | `openssl ecparam -name prime256v1 / secp384r1 / secp521r1 -genkey -noout` |
| `p256.pk8.pem`, `p384.pk8.pem`, `p521.pk8.pem` | `openssl pkcs8 -topk8 -nocrypt` of the SEC1 files |
| `p256.enc.pem` | `openssl pkcs8 -topk8 -v2 aes-128-cbc -passout pass:pemkit` |
| `p256.legacyenc.pem` | `openssl ec -aes128 -passout pass:pemkit` (traditional encrypted, `Proc-Type` header) |

| `ed25519.pk8.pem`, `x25519.pk8.pem`, `ed448.pk8.pem`, `x448.pk8.pem` | `openssl genpkey -algorithm ed25519` (and `x25519`, `ed448`, `x448`) |
| `ed25519.pub.pem`, `x25519.pub.pem`, `ed448.pub.pem`, `x448.pub.pem`, `p256.pub.pem`, `p384.pub.pem`, `p521.pub.pem`, `rsa512.pub.pem` | `openssl pkey -in <the matching .pk8.pem> -pubout` |
| `rsa512.pk1pub.pem` | `openssl rsa -in rsa512.pk8.pem -RSAPublicKey_out` (a bare `RSA PUBLIC KEY` block) |

The curve keys' numbers in `tests/support/mod.rs` (`ED25519_PRIV`, `ED25519_PUB`, and the X25519, Ed448 and X448 ones) are what
`openssl pkey -text -noout` printed for them (colons removed). The Ed25519 and X25519 private files are the two the owner's
brief names for the byte-for-byte comparison; Ed448 and X448 were captured and compared as well. OpenSSL writes these keys
as version 0 packages with no `publicKey`, so the version 1 writer path is checked against the RFC 8410 section 10.3
example and an independent builder, not against OpenSSL. The public files are compared byte for byte by `spki::*`.

The keys are throwaway, 512-bit RSA and fresh EC keys, never used for anything. The expected numbers in
`tests/support/mod.rs` (`RSA_N`, `RSA_D`, `RSA_P`, `RSA_Q`, `RSA_DP`, `RSA_DQ`, `RSA_QINV`, `P256_PRIV`, `P256_PUB` and the
384 and 521 ones) were produced from `openssl rsa -text -noout` and `openssl ec -text -noout` by a shell script with the
leading `00` sign octets of the printout removed, except `P521_PRIV`, whose leading `00` is part of the 66-octet scalar
as encoded (the test checks length 66). OpenSSL's `asn1parse` showed the PKCS 8 shape (version 0, `id-ecPublicKey`, the
curve OID, an OCTET STRING holding an `ECPrivateKey` without `[0]` and with `[1]`).

Also an oracle, with a caveat: the writers are compared **byte for byte** against OpenSSL's DER. That shows `pemkit` agrees
with OpenSSL, which is evidence for the PKCS 8 EC parameters choice (`docs/notes/encodings.md`), not for the RFC.

RFC 8410 section 10.3 gives two Ed25519 private keys and section 4 the public key; they are in `tests/support/mod.rs`
exactly as `rfc_read` returned them (the bytes of the second example carry an attribute with the unassigned OID of erratum
8297; the reader skips attributes and the writer cannot write one, `docs/notes/curve25519.md`). They are specification
text, as below.

RFC examples are not oracles but specification text: `tests/support/mod.rs` holds Figures 6 to 19 of RFC 7468 as
`rfc_read` returned them; the three figures the RFC prints twice with another label have identical bodies in the copy
(checked once with a script, and by `pem::rfc7468_figures_decode_and_re_encode_byte_for_byte`).

## The decryption extra (2026-12-05)

Fixtures of `extras/pemkit-crypt/tests/data`, generated in **one session** of the same `openssl.exe` into a scratch directory
outside the repository (password `pemkit` unless noted; the plaintext keys are the core's `tests/data/p256.pk8.pem`,
`rsa512.pk1.pem` and `p256.sec1.pem`, which is how the tests know the expected octets). No test runs OpenSSL.

| File | Command |
|---|---|
| `p256.enc-aes256-sha256.pem` | `openssl pkcs8 -topk8 -in p256.pk8.pem -v2 aes-256-cbc -v2prf hmacWithSHA256` |
| `p256.enc-aes192-sha1.pem` | `... -v2 aes-192-cbc -v2prf hmacWithSHA1` (OpenSSL omits the default `prf`, so this is the absent-`prf` case) |
| `p256.enc-aes128-sha224.pem` | `... -v2 aes-128-cbc -v2prf hmacWithSHA224` |
| `p256.enc-aes256-sha384.pem` | `... -v2 aes-256-cbc -v2prf hmacWithSHA384 -iter 5000` |
| `p256.enc-aes128-sha512.pem` | `... -v2 aes-128-cbc -v2prf hmacWithSHA512 -iter 3000` |
| `p256.enc-des3.pem`, `p256.enc-prf-sha512-256.pem` | `... -v2 des3`; `... -v2 aes-256-cbc -v2prf hmacWithSHA512-256` (both must be refused) |
| `p256.enc-utf8pw.pem` | `... -v2 aes-256-cbc -v2prf hmacWithSHA256 -passout env:PW` with `PW=pässwörd` (UTF-8) |
| `genpkey-ec-aes256.pem`, `genpkey-ed25519-aes128.pem` | `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -pass pass:pemkit`; `-algorithm ED25519 -aes128`; fresh keys |
| `genpkey-ec-aes256.plain.pem`, `genpkey-ed25519-aes128.plain.pem` | `openssl pkey -in <the matching file> -passin pass:pemkit`: the plaintext those two decrypt to |
| `rsa512.legacy-aes128.pem`, `-aes192.pem`, `-aes256.pem`, `-des3.pem` | `openssl rsa -in rsa512.pk1.pem -aes128` (and `-aes192`, `-aes256`, `-des3`) `-traditional` |
| `p256.legacy-aes256.pem` | `openssl ec -in p256.sec1.pem -aes256` |

Known answers printed by the same binary: `openssl kdf -keylen 70 -kdfopt digest:<SHA1|SHA224|SHA384|SHA512> -kdfopt pass:password
-kdfopt salt:salt -kdfopt iter:2 PBKDF2` (the SHA-1 line begins with RFC 6070's vector for 2 iterations, which checks the
oracle), `openssl enc -aes-128-cbc -md md5 -k pemkit -S 4B71466B979DC8E1 -P`, `-aes-256-cbc ... -S 0123456789ABCDEF` and
`-aes-192-cbc -k "" -S 0123456789ABCDEF` (the key lines: `EVP_BytesToKey`, **an OpenSSL behaviour, not a specification**), and
`openssl md5 -r` of 55, 56, 57, 63, 64, 65, 119, 120 and 128 `a`s (the MD5 padding boundaries). The `kdf` and `md5` values are
cross-checks beyond the RFC vectors, which are the primary evidence.

RFC 6070's 16 777 216 iteration vector (`vectors::pbkdf2_hmac_sha1_rfc_6070_sixteen_million_iterations`, `#[ignore]`d for the debug
test run) was run once with `cargo test --release -- --ignored`: passed, 3.3 s for the test body.

## Post-quantum fixtures (2026-12-06)

Git's OpenSSL 3.5.6 again; throwaway keys, generated once into a scratch directory and copied to `tests/data`. No test runs OpenSSL.

| File | Command |
|---|---|
| `mldsa{44,65,87}.both.pk8.pem` | `openssl genpkey -algorithm ML-DSA-<n> -provparam ml-dsa.output_formats=seed-priv` |
| `mldsa{44,65,87}.seed.pk8.pem`, `.expanded.pk8.pem` | `openssl pkey -in <the .both file> -provparam ml-dsa.output_formats=seed-only` and `priv-only`: the same key in the other two variants |
| `mlkem{512,768,1024}.{both,seed,expanded}.pk8.pem` | the same with `ML-KEM-<n>` and `ml-kem.output_formats` |
| `slhdsa-{sha2,shake}-{128,192,256}{s,f}.pk8.pem` | `openssl genpkey -algorithm SLH-DSA-<name>` |
| `mldsa*.pub.pem`, `mlkem*.pub.pem`, `slhdsa-*.pub.pem` | `openssl pkey -in <the private file> -pubout` |

OpenSSL writes version 0 packages with no `publicKey`; the version 1 path is tested with hand-built packages. The RFC 9881 C.1.1.1 key is
specification text (`tests/pq.rs`), not an oracle.
