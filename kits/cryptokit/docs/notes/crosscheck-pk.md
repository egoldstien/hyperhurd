# Public-key code against OpenSSL 3.5.6 (2026-12-19)

OpenSSL is used here **only as a test-data oracle**: it produces labelled vectors and checks cryptokit's output. Nothing of it is
linked, wrapped, copied or needed by the crate or by `cargo test`. The Rust tests read `.tsv` files that are checked in; the
generator scripts that made them are checked in beside them (`tests/data/ossl_*_oracle.py`, `ossl_common.py`). Third-party code is
not a source of constants: every parameter below comes from the specification text already cited in `docs/sources.md`, and the
tests compare cryptokit's result with OpenSSL's, they do not take values from it into `src/`.

Versions: `OpenSSL 3.5.6 7 Apr 2026` (command line `/mingw64/bin/openssl`, Git for Windows), and the Python `cryptography` 46.0.7
package, which links the same library (`openssl_version_text()` says `OpenSSL 3.5.6 7 Apr 2026`). Python 3.14.3. The default
provider only: `openssl list -providers` shows `default`; `openssl list -engines` shows `rdrand` and `dynamic`, no GOST engine.

## Result

**Every one of the cases below agrees. No disagreement was found, so no code in `src/` was changed.**

Direction "OpenSSL -> cryptokit" is a checked-in table read by a normal test (`cargo test`). Direction "cryptokit -> OpenSSL" is run
by hand (it needs OpenSSL): the ignored tests of `tests/crosscheck_emit.rs` write files, the `back` mode of the script checks them.

| Algorithm | OpenSSL -> cryptokit (test, cases) | cryptokit -> OpenSSL (script, cases) | Result |
|---|---|---|---|
| SLH-DSA, all 12 parameter sets | `tests/crosscheck_slhdsa.rs`: 48 signatures (deterministic, with a context, hedged with a given `opt_rand`, `M'` directly) reproduced bit for bit, 48 public keys from seeds; 12 whole signatures verified and one-bit-flipped refused | `ossl_slhdsa_oracle.py back`: 48 cryptokit signatures verified by OpenSSL | agree |
| ML-KEM-512/768/1024 | `tests/crosscheck_pq.rs`: 9 keys from `d \|\| z` (`ek` and the expanded `dk` byte for byte), encapsulation of a given `m` (ciphertext and secret), decapsulation, implicit rejection `J(z \|\| c)` of a bit-flipped ciphertext | `ossl_pq_oracle.py back`: 12 cryptokit ciphertexts decapsulated by OpenSSL, 12 `ek` equal | agree |
| ML-DSA-44/65/87 | `tests/crosscheck_pq.rs`: 6 keys from `xi` (`pk` and the expanded `sk` byte for byte), 24 signatures (deterministic, hedged with a given `rnd`, over a free-form `M'`, over an external `mu`) bit for bit, verification and a flipped bit | `ossl_pq_oracle.py back`: 36 cryptokit signatures verified by OpenSSL | agree |
| ECDSA and ECDH, 19 curves: P-192, P-224, P-256, P-384, P-521, secp256k1, brainpoolP224r1, P256r1, P320r1, P384r1, P512r1, K-233, B-233, K-283, B-283, K-409, B-409, K-571, B-571 | `tests/crosscheck_ec.rs`: per curve 8 keys (`d G` in both SEC1 forms, decompression, the negated point), 20 ECDSA signatures (SHA-1/224/256/384/512, 2 keys, 2 messages) verified and refused when altered, 3 ECDH pairs both ways: 152 keys, 380 signatures, 57 ECDH | `ossl_ec_oracle.py back`: per curve 9 cryptokit signatures (SHA-256/384/512, explicit nonce) and 2 ECDH pairs, with the keys and both point forms: 209 rows | agree |
| SEC1 compressed octet for the binary curves | the same: cryptokit's `to_sec1_compressed` equals OpenSSL's `-ec_conv_form compressed` for all 8 binary curves, 8 keys each, with both `02` and `03` present on every curve | | **`02`/`03` is `2 + t`, `t` = lowest coefficient of `y / x`, as implemented: confirmed** |
| DSA, (L, N) = (1024, 160), (2048, 224), (2048, 256), (3072, 256) | `tests/crosscheck_ff.rs`: OpenSSL-generated parameters accepted and `validate_strong`; 8 keys' `y`; 80 signatures over SHA-1/224/256/384/512 digests (longer and shorter than `q`) verified and refused when altered | `ossl_ff_oracle.py back`: 32 cryptokit signatures (SHA-224/256/384/512, explicit nonce) verified by OpenSSL | agree |
| Finite-field DH: `modp_1536` to `modp_8192`, `dh_1024_160`, `dh_2048_224`, `dh_2048_256`, `ffdhe2048` to `ffdhe8192` (14 groups) | `tests/crosscheck_ff.rs`: `p`, `g` and `q` equal cryptokit's constants (`modp::NamedGroup`, `ffdhe::Group`), public values and the shared secret from both sides through `dh` and, for the five RFC 7919 groups, through `ffdhe` | `ossl_ff_oracle.py back`: 14 groups, public values and secret | agree |
| RSA, keys of 3072 bits (`e` = 65537) and 2048 bits (`e` = 17) | `tests/crosscheck_rsa.rs`: 162 PSS signatures (all 11 hashes with their own MGF1, mixed MGF1 hashes, salts 0, `hLen`, near the maximum), 100 OAEP ciphertexts (5 hashes x 5 MGF1 hashes x empty and non-empty label), 22 PKCS#1 v1.5 signatures (bit for bit, SHA-512/224, SHA-512/256, SHA3-* included), 6 v1.5 encryptions; both keys loaded as CRT keys and as `(n, e, d)` with the factors recovered, `check_pair` holds | `ossl_rsa_oracle.py back`: 392 cryptokit PSS, OAEP, v1.5 signatures and v1.5 ciphertexts, verified or decrypted by OpenSSL | agree |
| Ed25519 (pure, ctx, ph), Ed448 (pure with context, ph) | `tests/crosscheck_ed.rs`: 48 signatures bit for bit, public keys, verification, separation of the instances | `ossl_ed_oracle.py back`: 48 cryptokit signatures verified by OpenSSL | agree |
| X25519, X448 | `tests/crosscheck_ed.rs`: 12 pairs, public keys and the secret both ways (scalars needing clamping, one of 0xff octets) | `ossl_ed_oracle.py back`: 8 pairs | agree |
| TLS 1.3 hybrid groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | not a table: see below | `ossl_hybrid_oracle.py`: 3 handshakes with cryptokit as the client against `openssl s_server`, 3 with cryptokit as the server against `openssl s_client`, plus one X25519 control | agree: the share layout and order, the secret layout |
| GOST (8) | | | skipped: no gost engine or provider in this OpenSSL |

Totals: 799 cryptokit outputs checked by OpenSSL (direction 2), and about 1,100 OpenSSL outputs reproduced or verified by cryptokit
in the checked-in tables (direction 1), plus the 6 hybrid handshakes.

## What the data does and does not show

* All eight groups of keys, secrets and signatures above are *fresh* data: the SLH-DSA, ML-KEM, ML-DSA, EC, DSA, DH, EdDSA and
  RSA seeds and scalars are chosen by the scripts (patterns and hashes of names), OpenSSL computes the public values itself
  (a SEC1 `ECPrivateKey` without the public key, PKCS #8 with the seed only, `DHPrivateNumbers` from `x`), so key derivation is
  checked too.
* This closes the gap `docs/notes/slhdsa.md` named ("for eleven of the twelve sets there is no vector from anyone else"): all
  twelve sets now agree with a second implementation by another author. It does not make a NIST ACVP comparison. Likewise ML-KEM
  and ML-DSA (which also have ACVP files vendored under `tests/data/acvp/`), the binary-field curves (whose own evidence was an
  own oracle and RFC 6979 vectors), secp256k1 and the Brainpool curves (own oracle) and the TLS hybrids (self-consistency only).
* OpenSSL 3.5.6 and cryptokit could still share a misreading of a standard (two implementations agree); that is much less likely
  than for the two earlier "own oracle" tables, which were written by the same author as the code.

## Things OpenSSL refuses or does not have

* Hybrid keys (`openssl genpkey -algorithm X25519MLKEM768`) cannot be written or used outside TLS (`No encoders were found`), so
  there is no `pkeyutl -encap`; the check is through TLS (below). `X448MLKEM1024` exists in OpenSSL but is not a group cryptokit
  builds (no IANA code point; the OpenPGP ML-KEM-1024+X448 of RFC 9980 is a different construction).
* HashSLH-DSA and HashML-DSA (pre-hash): not in OpenSSL 3.5, so cryptokit's `sign_prehash` for those is **not** cross-checked
  (pure signatures and the formatted `M'` path are). OpenSSL's own ML-DSA `mu:1` option is used for the external-mu path.
* The command line refuses an empty message for EdDSA with `-rawin` (`Could not allocate 0 bytes`): the EdDSA rows have none (RFC
  8032 has them). `-pkeyutl` refuses an ECDSA digest over 64 octets (`max supported hashed size is 64`), so the `bits2int`
  truncation of a digest as long as P-521's 66 octets is not exercised by OpenSSL data: replacing `drop_excess_bits` of
  `src/ecdsa.rs` by an unconditional return is **not** caught (an equivalent mutant for the data OpenSSL can make: the P-521
  excess is 7 bits and every 64-octet digest is shorter than the order). The same mutation in `src/ecdsa_binary.rs` is caught
  (B-233, B-283, K-283 have excess bits and digests longer than the order).
* OpenSSL 3.5 has no table entry for the Oakley groups 1 and 2 (768 and 1024 bits); `modp::NamedGroup::Oakley768` and `Oakley1024`
  are not cross-checked. `cryptography` offers RSA keys only with `e` of 3 or 65537; `e` = 17 came from `openssl genpkey`.
* RSA key generation (`RsaPrivateKey::generate`) could not be checked by OpenSSL: the crate has no accessor for the generated
  key's components (a deliberate absence for secret material), so a cryptokit-generated key cannot be handed to OpenSSL without
  a new API. OpenSSL-generated keys *are* loaded and checked (`check_pair`, factor recovery, CRT).
* SSH `mlkem768x25519-sha256` and the other RFC 10042 methods, and the OpenPGP composites: OpenSSL has neither.

## The TLS hybrid check (`ossl_hybrid_oracle.py`)

Run `OPENSSL=openssl python tests/data/ossl_hybrid_oracle.py <dir>` from the repository root; it calls `cargo test --all-features
--test crosscheck_emit -- --ignored` for the three `emit_hybrid_*` tests. For each group, twice:

* **cryptokit client, OpenSSL server.** The ignored test makes a client share with a deterministic random source
  (`hybrid::TlsClientKey::generate`); the script puts it in a hand-built ClientHello (`supported_versions`, `supported_groups`,
  `signature_algorithms`, `key_share`) to `openssl s_server -tls1_3 -groups G -www -keylogfile`, reads the ServerHello's key share,
  gives it to a second run of the test that regenerates the same key and calls `decapsulate`.
* **cryptokit server, OpenSSL client.** The script listens; `openssl s_client -tls1_3 -groups G -keylogfile` connects; the
  ClientHello's key share goes to `hybrid::tls_encapsulate`; the script answers with a hand-built ServerHello carrying
  cryptokit's share.

In both the hybrid secret cryptokit computed is run through the TLS 1.3 key schedule of RFC 8446 section 7.1 (HKDF-Extract and
Derive-Secret, SHA-256, `TLS_AES_128_GCM_SHA256`) over `ClientHello || ServerHello`, and the result must equal OpenSSL's
`CLIENT_HANDSHAKE_TRAFFIC_SECRET` and `SERVER_HANDSHAKE_TRAFFIC_SECRET` key-log lines (only the server's line exists when the
handshake is cut after the ServerHello on the client side: `s_client` logs the client's line after EncryptedExtensions). Equal
traffic secrets are possible only if both sides had the same (EC)DHE input, so this checks the layout of the shares
(ML-KEM first for X25519MLKEM768, the curve first for the other two, RFC 10024), the sizes (1216/1120, 1249/1153, 1665/1665
octets) and the layout of the secret (64, 64, 80 octets). The key schedule code of the script is first run on a plain X25519
handshake whose secret `cryptography` computes (control line below), so a bug in the script cannot pass silently.

```
OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026)
control (plain X25519, secret by `cryptography`): shares 32/32, secret 32, key log equal: True
X25519MLKEM768 cryptokit client / OpenSSL server  shares 1216/1120, secret 64 octets, handshake traffic secrets equal: True
X25519MLKEM768 cryptokit server / OpenSSL client  shares 1216/1120, secret 64 octets, handshake traffic secrets equal: True
SecP256r1MLKEM768 cryptokit client / OpenSSL server  shares 1249/1153, secret 64 octets, handshake traffic secrets equal: True
SecP256r1MLKEM768 cryptokit server / OpenSSL client  shares 1249/1153, secret 64 octets, handshake traffic secrets equal: True
SecP384r1MLKEM1024 cryptokit client / OpenSSL server  shares 1665/1665, secret 80 octets, handshake traffic secrets equal: True
SecP384r1MLKEM1024 cryptokit server / OpenSSL client  shares 1665/1665, secret 80 octets, handshake traffic secrets equal: True
```

Windows notes: `s_server` needs `-www` and a closed stdin to answer a hand-made socket; `s_client`'s output goes to a file (a pipe
fills at 4 KiB with `-msg`); the key log is read after the socket is closed.

## Commands

From the repository root, `OPENSSL` the path of an OpenSSL 3.5 `openssl` (Python 3.12 or newer; `cryptography` for the DSA, DH, RSA
and Ed/X scripts and the hybrid control):

```
# regenerate the tables (OpenSSL 3.5.6 -> tests/data/ossl_*.tsv); only needed to refresh them
python tests/data/ossl_slhdsa_oracle.py     # ossl_slhdsa.tsv (openssl genpkey -pkeyopt hexseed:, pkeyutl -sign -rawin
                                            #   -pkeyopt deterministic:1 | hextest-entropy: | hexcontext-string: | message-encoding:0)
python tests/data/ossl_pq_oracle.py         # ossl_mlkem.tsv, ossl_mldsa.tsv (pkeyutl -encap -pkeyopt hexikme:, -decap; provparam
                                            #   ml-kem.output_formats=priv-only for dk; ML-DSA mu:1)
python tests/data/ossl_ec_oracle.py         # ossl_ec.tsv (pkey -ec_conv_form compressed, dgst -sign, pkeyutl -derive)
python tests/data/ossl_ff_oracle.py         # ossl_dsa.tsv, ossl_dh.tsv (genpkey -genparam -algorithm DSA|DH -pkeyopt group:...)
python tests/data/ossl_rsa_oracle.py        # ossl_rsa.tsv
python tests/data/ossl_ed_oracle.py         # ossl_ed.tsv, ossl_x.tsv (pkeyutl -pkeyopt instance:Ed25519ph ...)

# the other direction: cryptokit writes, OpenSSL checks
CRYPTOKIT_XCHECK_DIR=<dir> cargo test --all-features --test crosscheck_emit -- --ignored --skip hybrid
python tests/data/ossl_slhdsa_oracle.py back <dir>   # and ossl_pq, ossl_ec, ossl_ff, ossl_ed, ossl_rsa the same way
python tests/data/ossl_hybrid_oracle.py <dir>
```

Timings (test profile, one core): `crosscheck_slhdsa` 28 s (it signs the six `s` sets), `crosscheck_ec` 9 s, the others under 1 s;
the emitters 25 s and the Python `back` checks 2 minutes (`ossl_ec_oracle.py back` starts about 600 `openssl` processes);
`ossl_hybrid_oracle.py` 13 s once built.

## Mutation sanity check (the tests can fail)

Mutations of `src/`, each run against the new test target alone, then reverted (`git status` clean for `src/`):

| Mutation | Caught by |
|---|---|
| `gf2m`: compressed octet `3 - t` instead of `2 + t` | `crosscheck_ec` sectb233, sectk233, sectk283 and the other binary curves |
| `ecdsa_binary`: `drop_excess_bits` returns at once | `crosscheck_ec` sectb233, sectb283, sectk283 |
| `ecdsa`: `drop_excess_bits` returns at once | **not caught** (equivalent for OpenSSL's data, see above) |
| `dsa`: no leftmost-bits truncation of the digest | `crosscheck_ff` `dsa_agrees_with_openssl_3_5_6` |
| `ed25519`: the `dom2` context length octet plus one | `crosscheck_ed` `ed25519_agrees_with_openssl_3_5_6` |
| `rsa`: MGF1 counter starts at 1 | `crosscheck_rsa` |
| `mlkem`: `J(z \|\| c)` hashed as `J(c \|\| z)` | `crosscheck_pq` `ml_kem_agrees_with_openssl_3_5_6` |
| `mldsa`: the context length octet of `M'` plus one | `crosscheck_pq` `ml_dsa_agrees_with_openssl_3_5_6` |
| `slhdsa`: the context length octet of `M'` plus one | `crosscheck_slhdsa` |
| `hybrid`: ML-KEM first for `SecP256r1MLKEM768` instead of `X25519MLKEM768` | `ossl_hybrid_oracle.py`: OpenSSL answers the ClientHello with an alert (a malformed share) |

## Not verified

* No NIST ACVP value was compared for SLH-DSA (none vendored).
* HashSLH-DSA, HashML-DSA, the SSH and OpenPGP hybrids, the Oakley groups, RSA key generation, GOST, X448MLKEM1024: see above.
* Constant-time behaviour is out of scope of a differential test.
* Python `cryptography` accepts what it accepts: for DSA and DH it builds keys from numbers and does not demand a validated group.
