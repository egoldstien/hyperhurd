# Project Wycheproof against the primitives

Read: the JSON files named in `tests/data/wycheproof/MANIFEST.tsv` (their `notes`/`flags` vocabulary only through the
`flags` and `comment` of each case; the schema files and `doc/` of the repository were NOT read). No RFC text is quoted
here; protocol claims in this note are limited to what each file's own `comment` says. Where a decision below rests on
a rule of an RFC, the module that implements it cites the RFC (`docs/notes/audit-ec.md`, `audit-rsa.md`).

## What was done

1. Fetched once, with git, into `D:\reference\c2sp\wycheproof` (outside the repository): commit
   `c0cfeee0654850a5f407628a00381e6e685227cd`, 2026-11-29, fetched 2026-12-04. Nothing of `tlskit` or the user was sent
   anywhere. SHA-256 of every file used: `tests/data/wycheproof/MANIFEST.tsv`. Each pin is the hash of the file as
   git stores it (LF line endings), which is what the weekly `wycheproof-drift` job sees. The first pins were taken
   from the Windows working copy (CRLF) and so matched nothing upstream: the job failed on every file until they were
   redone from the git blobs. When pinning again, hash `git show <commit>:testvectors_v1/<file>`, never the checked-out
   file.
2. `D:\reference\c2sp\tools\convert_wycheproof.py` (SHA-256 in `tests/data/wycheproof/README.md`; not in the repository)
   turns the JSON into tab-separated text under `tests/data/wycheproof/`:

       python -I D:\reference\c2sp\tools\convert_wycheproof.py D:\reference\c2sp\wycheproof tests\data\wycheproof

   (about 2.2 MB; format, subsetting and licence in `tests/data/wycheproof/README.md`).
3. `tests/wycheproof.rs` parses that text with `std` only (no serde, no JSON, no dependency; `tests/smoke.rs` would fail
   otherwise) and drives the public API. Each test asserts the exact count of valid, invalid and acceptable cases read, so
   a truncated data file fails. Debug-build runtime of the 25 tests: about 10 s.

## Result

No defect: every `valid` case passed and every `invalid` case was refused, on the first run, in all 25 tests (5,012 cases
in total). No panic. The only first-run failures were tally constants and one parser slip in the test itself.

## Coverage and what was left out

| Family | Files (source `testvectors_v1/`) | Test |
|---|---|---|
| AES-128/256-GCM | `aes_gcm_test` | `wycheproof::aes_gcm` |
| ChaCha20-Poly1305 | `chacha20_poly1305_test` | `wycheproof::chacha20_poly1305` |
| HMAC-SHA-1/256/384/512 | `hmac_sha{1,256,384,512}_test` | `wycheproof::hmac` |
| HKDF-SHA-1/256/384/512 | `hkdf_sha{1,256,384,512}_test` | `wycheproof::hkdf` |
| X25519 | `x25519_test` | `wycheproof::x25519_cases` |
| ECDH P-256, P-384 (raw point) | `ecdh_secp{256,384}r1_ecpoint_test` | `wycheproof::ecdh_p256`, `ecdh_p384` |
| ECDSA verify, DER and P1363 | `ecdsa_secp256r1_sha256` (both), `ecdsa_secp256r1_sha512` (DER), `ecdsa_secp384r1_sha256` (DER), `ecdsa_secp384r1_sha384` (both) | `wycheproof::ecdsa_*` (six) |
| RSASSA-PKCS1-v1_5 verify | `rsa_signature_2048_sha256`, `_3072_sha384`, `_4096_sha512` | `wycheproof::rsa_pkcs1_*` |
| RSASSA-PSS verify | `rsa_pss_2048_sha1_mgf1_20`, `_2048_sha256_mgf1_0`, `_2048_sha256_mgf1_32`, `_2048_sha256_mgf1sha1_20`, `_2048_sha384_mgf1_48`, `_3072_sha256_mgf1_32`, `_4096_sha512_mgf1_64`, `rsa_pss_misc` (96 of 150 groups) | `wycheproof::rsa_pss_*` |
| RSAES-PKCS1-v1_5 decrypt | `rsa_pkcs1_2048_test` | `wycheproof::rsaes_pkcs1_v1_5_decrypt` |

Not covered, and why (none is a defect):

- ASN.1/PEM/JWK/WebCrypto wrapped variants (ECDH `*_test`, `*_pem_test`, `*_webcrypto_test`, `x25519_asn/jwk/pem`): the crate
  parses no X.509; the converter uses the raw `wx`/`wy`, `modulus`/`publicExponent` and `ecpoint` fields. Out of scope.
- AES-192 groups of `aes_gcm_test` (the crate has no AES-192 GCM; the test asserts both GCM constructors refuse a
  24-octet key), non-96-bit IVs and non-128-bit tags (refused, see the table).
- SHA-224/SHA-512-224/-256/SHA-3/SHAKE RSA and ECDSA files, PSS with other hashes (54 cases of `rsa_pss_misc`), RSA keys of
  8192 bits, `ecdsa_*_p1363` of SHA-512 and of P-384/SHA-256 (not converted; the DER files of the SHA-512 and SHA-256 pairs are).
- HMAC-SHA-224: no `hmac_sha224_test` run (not requested; `Hmac<Sha224>` exists and is covered by RFC 4231).
- `rsa_pkcs1_3072_test` and `_4096_test` (decryption with larger keys), `rsa_signature_*` of the other key size and hash
  pairs and the other PSS files: left out to keep the data near 2 MB; they repeat the verdict classes of the files run
  (not verified file by file).
- Thinned near-duplicate runs: see `@thinned` in each file.

## Decisions on `acceptable` cases and on features the crate does not have

| Case | Decision (asserted) |
|---|---|
| X25519, flag `LowOrderPublic`/`ZeroSharedSecret` (shared secret all zero) | `diffie_hellman` refuses (all-zero abort); the raw `x25519` returns the reference value (zeros). |
| X25519, `NonCanonicalPublic`, `Twist`, `SmallPublicKey` with a non-zero shared secret | accepted; the value equals the file's `shared` (u masked to 255 bits and reduced, as the raw function does). |
| ECDH ecpoint `CompressedPublic` (the one `acceptable` case) and every `invalid` compressed point | refused: only the uncompressed SEC1 form (octet `04`) is parsed. No `valid` case is compressed. |
| RSASSA-PKCS1-v1_5 `MissingNull` (one `acceptable` case per file) | **default `RsaVerifyPolicy::Strict`: refused** (the whole encoded block is rebuilt with the explicit NULL parameters and compared, no DigestInfo parser, so a DigestInfo without the NULL cannot verify; a documented deviation from RFC 5246 section 4.7 under D23). **Opt-in `AcceptMissingNullParameters`: accepted**, and still nothing else: every `valid` case verifies and every `invalid` case is refused in both modes. Both modes run over all five RSASSA-PKCS1-v1_5 files (`wycheproof::rsa_pkcs1_*_accepting_missing_null`, `wycheproof_extra::rsa_pkcs1_v15_*_accepting_missing_null`): five `acceptable` cases, one per file, refused by `Strict` and accepted by the opt-in. |
| ECDSA DER: `BerEncodedSignature`, `InvalidEncoding`, `MissingZero`, integer overflow | refused (strict DER, `src/ecdsa.rs` `parse_der`); all are `invalid` in Wycheproof, no `acceptable` case occurs. |
| AES-GCM / ChaCha20-Poly1305 with a nonce that is not 12 octets (including `valid` cases with IV 8..2056 bits) | refused for both `seal` and `open`, buffer untouched. |
| AES-GCM `tagSize` other than 128 | none in the file; the API takes a 16-octet tag only. |
| HKDF `SizeTooLarge` | refused (more than 255 hash lengths). |

## Mutation check (break, watch Wycheproof fail, revert)

| Mutation (reverted with `git checkout`) | Killed by |
|---|---|
| `src/gcm.rs`: tag comparison skipped | `aes_gcm` |
| `src/chacha.rs`: AAD not padded to 16 in the Poly1305 input | `chacha20_poly1305` |
| `src/weier.rs`: on-curve check of `from_sec1_uncompressed` dropped | `ecdh_p256`, `ecdh_p384` |
| `src/ecdsa.rs`: `r`/`s` range check dropped | `ecdsa_p256_sha256_p1363` |
| `src/ecdsa.rs`: digest truncation takes the trailing octets | `ecdsa_p256_sha512_der` |
| `src/ecdsa.rs`: non-minimal INTEGER accepted | NOT killed by Wycheproof (no retained case has a redundant leading zero that stays within the width); `tests/audit_der.rs` is the test for that rule |
| `src/x25519.rs`: top bit of u not masked | `x25519_cases` |
| `src/x25519.rs`: all-zero shared secret accepted | `x25519_cases` |
| `src/hkdf.rs`: output limit 256 blocks instead of 255 | `hkdf` |
| `src/hmac.rs`: outer pad constant changed | `hmac` |
| `src/hmac.rs`: key of exactly one block hashed (`>` to `>=`) | NOT killed (no key of block length in the vectors); `hmac::hmac_key_length_boundaries_differ` covers it |
| `src/rsa.rs`: last octet of the encoded block not compared (PKCS#1) | all three `rsa_pkcs1_*` |
| `src/rsa.rs`: `0xbc` trailer check dropped (PSS) | `rsa_pss_2048_sha256_salt0` |
| `src/rsa.rs`: PSS separator index shifted for a zero salt | `rsa_pss_2048_sha256_salt0`, `rsa_pss_misc_parameters` |
| `src/rsa.rs`: decrypt minimum padding length 10 to 3 | `rsaes_pkcs1_v1_5_decrypt` |

## Unverified

- That the Wycheproof verdicts themselves are right: they are taken as published; the corpus' schema files and README
  were not read.
- RFC text behind the decisions was not re-read for this note.

## Delta added by `tests/wycheproof_extra.rs` (2026-12-04)

Five more files (RSA PKCS#1 v1.5 2048/SHA-384 and 4096/SHA-256, PSS 4096/SHA-256, RSAES 3072, ECDSA P-384/SHA-512 DER) in
`tests/data/wycheproof_extra/` (0.84 MB, provenance and hashes in its README), all passing, about 21 s in debug. Same decisions
as above (`MissingNull` refused; no `acceptable` ECDSA case). Mutations applied and reverted, each caught by the named delta
test: SHA-384 DigestInfo OID byte changed; last EM octet not compared; PSS separator and final hash comparison dropped;
RSAES block type and padding minimum dropped; ECDSA digest not truncated, `r`/`s` range check dropped, DER trailing octets accepted.
