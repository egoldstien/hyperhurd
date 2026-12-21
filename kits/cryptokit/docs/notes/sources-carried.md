# Entries of tlskit's `docs/sources.md` that belong to the moved modules

> Carried from `tlskit` `3e0632a` `docs/sources.md`. This is a list of what to move into `docs/sources.md`, not a second
> copy: take each entry's text from `git show 3e0632a:docs/sources.md` at the line given. No
> specification was read for this list, so it confirms no status or section number.

## Moves whole

| Lines | Entry | Modules |
|---|---|---|
| 40 | RFC 5116, AEAD interface | `aead` |
| 46 | RFC 6234 | `sha1`, `sha2`, `hmac` |
| 47 | RFC 4231 | `hmac` |
| 48 | RFC 2202 | `hmac` |
| 49 | RFC 5869 | `hkdf` |
| 50 | RFC 8439 | `chacha` |
| 51 | RFC 7748 | `x25519` |
| 52 | RFC 8017 | `rsa`, `bignum` |
| 53 | RFC 8032 | unbuilt `ed25519` |
| 54 | FIPS 180-4, 197, 186-5, SP 800-38A, 800-38D, 800-186 | `sha1`, `sha2`, `aes`, `cbc`, `gcm`, ECC |
| 55 | ITU-T X.690 | `ecdsa` DER |
| 74-83 | Symmetric-cipher sources | `aes`, `cbc`, `gcm`, `chacha` |
| 85-94 | RSA and bignum (line 89, RFC 10015, is protocol: leave it) | `rsa`, `bignum` |
| 96-104 | Elliptic curves | `x25519`, `ecc` |
| 124-129 | NIST FIPS 180-4 and FIPS 197 read as corpus text | `sha1`, `sha2`, `aes` |
| 130-136 | Published AES-GCM vectors | `gcm` |
| 144-153 | NIST re-read | `aes`, `cbc`, `gcm`, ECC |
| 373-375 | The RFC 7919 primes and their test data | `ffdhe` |
| 376-377 | Wycheproof files added with P-521 | `ecc` |
| 490-491 | FIPS 202 | `sha3` |
| 492-493 | FIPS 203 | `mlkem` |
| 519-520 | FIPS 204 | `mldsa` |
| 524-525 | RFC 8554, RFC 9858, SP 800-208 | `lms` |
| 526-527 | RFC 8391, RFC 9802, SP 800-208 section 5 | `xmss`, `lms` |
| 528 | RFC 10033 | `lms`, `xmss` state |

## Moves in part

| Lines | Entry | What belongs here | What stays |
|---|---|---|---|
| 17 | RFC 9846 | nothing by itself (it defines the groups and schemes) | all |
| 57-61 | Tool notes | the parallel-call note, if wanted | the RFC 10015 and 5289 detail |
| 63-72 | Status checks at merge | nothing | all |
| 138-142 | ECDSA-Sig-Value DER audit | X.690 and X.680 clauses, RFC 3279 2.2.2, RFC 5480 Appendix A | the RFC 9846 4.3.3 paragraphs |
| 235-240 | Project Wycheproof | the pinned commit and licence | `tlskit`'s own manifest path |
| 309-328 | `tlskit-pki` | nothing (key file formats, not the primitives) | all |
| 350-363 | Legacy TLS 1.0 and 1.1 | RFC 1321 and its errata (`md5`) | the protocol RFCs |
| 365-372, 378-379 | secp521r1 and the RFC 7919 groups | RFC 7919 2, 5.2, Appendix A; RFC 6979 A.2.7; SP 800-186 3.2.1.5 | RFC 9846 group code points |
| 467-478 | Private keys for P-521 and RSASSA-PSS | RFC 4055 and 5915 reading, if a key parser ever moves | all, for now |
| 521-522 | RFC 9881 and `draft-ietf-tls-mldsa-06` | nothing in `mldsa` itself | all |
| 523 | `draft-ietf-tls-mlkem-11` | nothing | all (`tls13_kem`) |

## Stays in tlskit

Every other entry: the protocol table (lines 15-31) and suites (35-39), the engine, record, DTLS, resumption, exporter,
`sigverify`, robustness, API, facade and matrix sections.

## Test vector and reading notes named by those entries

`docs/notes/{aead,ec,hash,rsa,sha3,mlkem,mldsa,lms-xmss,groups,oracles,nist-a,nist-b,wycheproof}.md` in `tlskit`. The
audit, secret-flow, constant-time, noleak and second-reader notes are carried in this directory.
