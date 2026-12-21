# Sources to add to primarysource

What the rows of `ROADMAP.md` would use that `primarysource` did not serve on 2026-12-12. Nothing in `primarysource`
was changed. The RFCs, FIPS and SP 800 texts of `sources.md` are already served (`rfc`, `nist`), and so are the vectors
printed inside them.

## Test vectors

The `cavp` collection exists but has no data on this machine, and its `vectors.toml` (at `primarysource` `123eee6`) pins
five sets, all ECDSA and RSA verification.

| Wanted | For | Addition |
|---|---|---|
| the five pinned sets | ECDSA and RSA verify | `primarysource cavp fetch`; nothing to write |
| CAVP or ACVP sets for SHA-1, SHA-2, SHA-3, SHAKE, HMAC, AES (CBC, CTR, GCM) | hashes and ciphers | new `vectors.toml` entries |
| ACVP sets for ECDSA sign, ECDH, RSA sign, ML-KEM, ML-DSA, LMS, EdDSA, PBKDF2 | public key and post-quantum | new entries; `tlskit/tests/data/acvp` already vendors the ML-KEM, ML-DSA and LMS ones |
| Wycheproof | every primitive, hostile inputs | a collection or `cavp` entries at a pinned commit (Apache-2.0). A local checkout exists beside the `c2sp` collection; whether any server tool serves it was not checked |

That ACVP publishes each of the listed algorithms was not checked.

## Documents

| Source | For | State |
|---|---|---|
| OpenSSH `bcrypt_pbkdf.c` and the Provos and Mazieres paper | `kdf.bcrypt_pbkdf` | listed with addresses and terms in `sshkit/docs/extras.md`; add once, there |
| Blowfish | the same | no source identified |
| Windows CNG (`bcrypt.h`, `ncrypt.h`) and DPAPI pages of Microsoft Learn | `docs/backends.md` | a search of `msdocs` for them on 2026-12-12 found none |
