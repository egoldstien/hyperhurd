# Vectors that are not published vectors

Checked at the end of wave 1 (2026-12-04) by `grep -rniE "python|openssl|hashlib|Command::new|std::process" src
tests Cargo.toml`: no source file, test or build script runs Python or OpenSSL; `Cargo.toml` has no `[dependencies]`,
`[dev-dependencies]` or `[build-dependencies]`. Every value below was produced once, outside the repository, and pasted
in as data. None is a specification vector.

| Where | What | How it was produced | Status |
|---|---|---|---|
| `tests/hash.rs` `oracle` tables | boundary-length digests, SHA-512/224 and SHA-512/256 | Python 3 `hashlib` | oracle; FIPS 180-4 read from the corpus file (see nist-a.md), operator glyphs unreadable |
| `tests/prf.rs` `PRF` table | TLS 1.2 PRF outputs (no RFC vector exists) | independent `P_hash` in Python `hmac` | oracle |
| `tests/aes.rs` appendix C test | FIPS 197 (2001) Appendix C | OpenSSL (Python `cryptography`) cross-check | unverified source; row says so |
| `tests/gcm.rs` `GCM_CASES` | McGrew-Viega cases 1 to 4 and 13 to 16 | inputs typed from memory, outputs by OpenSSL | unverified source; open row `gcm::gcm_published_vectors` replaces |
| `tests/bignum.rs` known answers | modexp, mul, div, inverse | Python integers | oracle; row says so |
| `tests/rsa.rs`, `tests/common/rfc8448.rs` | RFC 8448 signatures and certificate data | extracted by script from the RFC text | published (RFC 8448), checked against the text |
| `tests/ec_x25519.rs` `small_order_points_are_refused` | low-order point octets | from memory, checked by the in-test slow reference | unverified source; row says so |
| `tests/common/rfc8448_trace.rs` | the three RFC 8448 traces (sections 3, 5, 7) as named octet strings | parsed by a Python script from the RFC text, outside the repository; lengths asserted | published (RFC 8448), checked against the text; the script is not in the repository |
| `tests/audit_ec.rs` `SMALL_Y_256`, `SMALL_Y_384` | P-256 point with y = 5, P-384 point with y = 1 (x-coordinates) | one-off Python polynomial gcd for roots of `x^3 - 3x + b - y^2` | oracle; every test re-checks the curve equation with `ec_support` |
| `tests/ec_support` | affine reference for P-256, P-384, X25519 | written in the tests | cross-check, not a vector |
| `src/ec` formulas (`weier.rs`) | Renes-Costello-Batina complete formulas | from memory | validated only by agreement with the affine reference |
| `src/sha2.rs`, `src/aes.rs` constants | SHA constants and AES S-box | computed (roots of primes, GF(2^8)) | checked by the published digests and FIPS 197 Appendix B |

## Published vectors transcribed by script (not oracles)

`tests/data/rfc7714_gcm.txt` holds RFC 7714 §16.1.1, §16.1.3, §16.2.1, §16.2.3, §17.1 and §17.3 (key, IV, AAD, plaintext,
ciphertext, tag, H), parsed from `D:/reference/rfc/mirror/rfc/rfc7714.txt` (SHA-256 `342116b69f55f905522c358e3711cfc3d88a445f5361a8728bb49f72655b5350`;
section lines 1353-1462, 1575-1637, 1698-1811, 1911-1973, 2135-2246, 2359-2424) by a script kept outside the repository
(`extract7714.py`, SHA-256 `75bdab8e061e1c2ca5b2cf8812b9cde22ce82524a4538a7b501d45200ec287f4`; the output file has SHA-256
`024c6bf14c0e3a066da5d3bf00ee767a7234bdd07fd61f3d3065f64b59a037e3`). The script asserts ciphertext length equals plaintext length
and H is 16 octets. No Python output is used as a value. Mutations tried: AAD bit-length halved in GHASH (fails 16.1.1 tag),
one tag octet changed in the data file (fails 17.3). RFC 7714 errata 4938 and 7858 do not touch these vectors (7858 corrects
the packet in the §17 introduction; every §17 example already uses the corrected packet).
| `tests/exporter.rs` `ref_prf`, `ref_expand_label` | TLS 1.2 and 1.3 exporter outputs (no RFC publishes one; RFC 8448 has none) | reference computed in the test from the RFC formulas over `Hmac` only, independent of `exporter`, `prf` and `hkdf`; input secret from RFC 8448 §3 | self-computed oracle; row says so |

## Published vectors from a third-party corpus (not oracles)

`tests/data/wycheproof/` holds Project Wycheproof (C2SP, Apache-2.0) vectors for AES-GCM, ChaCha20-Poly1305, HMAC, HKDF, X25519,
ECDH (raw point), ECDSA verify, RSASSA-PKCS1-v1_5 and RSASSA-PSS verify and RSAES-PKCS1-v1_5 decrypt: published vectors from a
third-party corpus, transcribed by script, provenance recorded. Commit `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29), fetched
once on 2026-12-04 with git into `D:/reference/c2sp/wycheproof`; the SHA-256 of every source file used is in
`tests/data/wycheproof/MANIFEST.tsv`; the converter `D:/reference/c2sp/tools/convert_wycheproof.py` (SHA-256
`2dc8951440686fad3243286fb091dd68ae8d85ba7eb288dc9ef86b3f5e94d9d6`) is kept outside the repository. No value was produced by any
tool of ours; no Python or OpenSSL runs at test time. The corpus is third-party data: its verdicts are taken as published. How it was
run, what was left out and the decisions for `acceptable` cases: `docs/notes/wycheproof.md`. Its AES-GCM cases are an
independent published source for the UNVERIFIED SOURCE McGrew-Viega cases above.

## Real-implementation interop run (no vectors taken)

`docs/notes/interop.md`: OpenSSL 3.5.6, Python 3.14.3 ssl, Windows SChannel (.NET Framework 4.8 `SslStream`) and curl 8.19.0 were run against the
crate on loopback by a harness kept outside the repository. No captured flight, key or certificate was committed and no value from
those tools is used by any test: there was no defect to reproduce, so no replay vector exists. If one is ever added from a real-implementation
capture, it belongs in this file with its provenance.

## `tlskit-pki` fixtures (OpenSSL, oracle; `docs/notes/tlskit-pki.md`)

Produced once with Git's `C:\Program Files\Git\usr\bin\openssl.exe` (OpenSSL 3.5.6, 7 Apr 2026), outside the repository, and pasted in as
data under `tlskit-pki/tests/data/` and `tlskit-pki/tests/support/mod.rs`. Nothing runs OpenSSL at test time. The keys and
certificates are throwaway and exist only for these tests.

| File or constant | What | Command (abridged) |
|---|---|---|
| `rsa.pk8.pem`, `p256.pk8.pem`, `p384.pk8.pem` | PKCS #8 keys: RSA 2048, P-256, P-384 | `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`, `-algorithm EC -pkeyopt ec_paramgen_curve:P-256` and `P-384` |
| `rsa.pk1.pem`, `p256.sec1.pem`, `p384.sec1.pem` | the same keys as `RSA PRIVATE KEY` and `EC PRIVATE KEY` | `openssl rsa -traditional`, `openssl ec` |
| `p256.enc.pem` | the P-256 key as `ENCRYPTED PRIVATE KEY` (PBES2, AES-256-CBC, a throwaway password) | `openssl pkcs8 -topk8 -v2 aes-256-cbc` |
| `rsa.crt.pem` | self-signed CA certificate, subject `C=US, O=Acme\, Inc., OU=Test\+Dev, CN=rsa.example.test`, SAN DNS x2, IP v4 and v6, one e-mail, basicConstraints critical CA:TRUE pathlen:2 | `openssl req -x509 -addext ...` |
| `p256.crt.pem` | self-signed, a multi-valued RDN `OU=Unit+CN=p256.example.test`, SAN DNS | `openssl req -x509` |
| `p384.crt.pem` | self-signed, `C=DE, ST=Berlin, L=Mitte, CN=p384.example.test` | `openssl req -x509` |
| `leaf.crt.pem` | P-256 leaf signed by the RSA certificate (issuer differs from subject), CA:FALSE | `openssl x509 -req -CA rsa.crt.pem -CAkey rsa.pk8.pem` |
| `*_FP` | certificate SHA-256 fingerprints | `openssl x509 -noout -fingerprint -sha256` |
| `*_PIN` | base64 of SHA-256 over the SPKI DER | `openssl x509 -noout -pubkey`, then `openssl pkey -pubin -outform DER`, `openssl dgst -sha256 -binary`, `openssl base64` |
| `RSA_N`, `P256_PUB`, `P384_PUB`, `P256_PRIV`, `P384_PRIV` | modulus, public points, scalars | `openssl rsa -noout -modulus`, `openssl ec -noout -text` |
| serials, dates, RFC 2253 subject strings in `tests/summary.rs` | expected summary values | `openssl x509 -noout -serial -startdate -enddate -subject -issuer -nameopt RFC2253` |

Published vectors used in the same tests (not oracles): RFC 7468 Figures 12, 13, 15 and 16 (through the adapter). The RFC 4648 and RFC 7468 PEM
vectors, the OID arcs checked against berkit's encoder and the calendar values are tested in `pemkit` and `x509kit` since the rewrite as an adapter
(`docs/notes/tlskit-pki.md`); the OpenSSL values above are still pasted into `tlskit-pki/tests/`, and `pemkit`/`x509kit` list their own oracles.

## The command line (`tlskit-cli`, 2026-12-04)

`tlskit-cli/tests/data/*.pem` are copies of the `tlskit-pki` fixtures (self-signed P-256, P-384 and RSA-2048 leaves and
their PKCS#8, PKCS#1 and SEC1 keys, made with OpenSSL once, outside the repository; see the `tlskit-pki` notes). The
manual interop runs of `docs/notes/cli.md` (Git for Windows OpenSSL 3.5.6 `s_server`/`s_client`, Python 3.14 `ssl`) are one-off
checks of agreement with another implementation; none is run by `cargo test` and no value from them is a vector.


## Interop round two (2026-12-04)

| Test | What | Source |
|---|---|---|
| `tlskit-cli/tests/formats.rs::inspect_names_the_cbc_suites_and_session_ticket_of_an_openssl_hello` | the 191-octet `ClientHello` record of `openssl s_client -tls1_2 -connect 127.0.0.1:PORT` (OpenSSL 3.5.6, Git for Windows), copied from a TCP relay's log of the client-to-server direction; the random is OpenSSL's, nothing was edited | one-off capture, harness outside the repository (`D:/temp/claude/interop/r2`); the expectations (suite names, extension 35) are the crate's own `record_tls12`/`tls12_cbc` names, not OpenSSL's |

The round-two matrix of `docs/notes/interop.md` is a one-off run against OpenSSL 3.5.6, Python 3.14.3 `ssl`, SChannel through .NET Framework
`SslStream` and curl; none of it runs under `cargo test`. The exporter and key-log comparisons used an independent Python HKDF/PRF derivation
(`hmac`/`hashlib`), validated first against `openssl s_client -keymatexport`.


## Legacy TLS 1.0 and 1.1 (2026-12-05)

| Test | What | Source |
|---|---|---|
| `md5::md5_padding_edges_match_the_oracle` | MD5 of the pattern `byte i = (7i + 3) mod 256` for 55, 56, 63, 64, 65 and 128 octets | Python 3.14.3 `hashlib.md5`; RFC 1321 prints no such vector (its seven A.5 strings are the published ones) |
| `legacy_tls::prf_matches_the_independent_oracle`, `legacy_tls::master_secret_extended_master_secret_and_finished_match_the_oracle` | the TLS 1.0 PRF (even, odd and empty secret, 80 and 100 octets), the master secret, the extended master secret, a 136-octet key block and the two Finished values | a 12-line implementation of RFC 2246 section 5 and 7.4.9 in Python 3.14.3 (`hmac`, `hashlib`), written for this module and run outside the repository; RFC 2246 prints no vector for any of them |

The interop evidence of `docs/notes/interop.md` ("Legacy TLS") is OpenSSL 3.5.6 (Git for Windows); none of it runs under `cargo test`.
## Groups work (branch `groups`, 2026-12-05)

No value in a test is produced by an outside tool. Two data extractions used one: the RFC 7919 primes (and `q`) were cut out of the
primarysource mirror text of Appendix A by an `awk` script and checked in the tests (structure, `q = (p - 1) / 2` against the
RFC's own `q`, Fermat tests); the three P-521 Wycheproof files were converted by the Python script described in
`tests/data/wycheproof/README.md` (a reduced copy of the existing converter). Neither runs under `cargo test`.
## Client certificate fixtures and interop (OpenSSL, oracle; `docs/notes/clientauth.md`)

`tests/data/clientauth/client-ec.crt.pem`, `client-ec.pk8.pem`, `client-rsa.crt.pem` and `client-rsa.pk8.pem` were produced once on
2026-12-05 with Git's `C:\Program Files\Git\usr\bin\openssl.exe` (OpenSSL 3.5.6, 7 Apr 2026), outside the repository, and pasted in as
data. They are throwaway: self-signed, ten years, `keyUsage=digitalSignature`, `extendedKeyUsage=clientAuth`, subjects
`CN=tlskit-client-ec` (P-256) and `CN=tlskit-client-rsa` (RSA 2048). Commands (abridged): `openssl req -x509 -newkey ec -pkeyopt
ec_paramgen_curve:P-256 -nodes -keyout ec.key -out ec.crt -subj /CN=tlskit-client-ec -days 3650 -addext keyUsage=digitalSignature -addext
extendedKeyUsage=clientAuth` and the same with `-newkey rsa:2048`. SHA-256 of the files: `client-ec.crt.pem`
`9014e0badd6d503d8bc139889fd64858f495941d1004467e30e3983c416f906a`, `client-ec.pk8.pem`
`ec71f4b04fe8e2c3752b6d64f514d8f122254783347c115c72f7e090acff3327`, `client-rsa.crt.pem`
`c30830c78083bc8aa00f5c49d3d9632f12f38f6da9bf8df55cdf5a5b0592f9f7`, `client-rsa.pk8.pem`
`069eb96ed3357aff8b9e26be1ace57276106bed5ea5d1d5a6afee58b8061ffb3`. The only test that reads them is
`tlskit-cli/tests/commands::connect_with_a_client_certificate`, which pins the leaf and lets the `tlskit` binary talk to its own
listener; nothing runs OpenSSL at test time. The interop runs that used them (`s_server -Verify`, `s_client -cert`, post-handshake
authentication with the `c` console command) are tabulated in `docs/notes/clientauth.md`; no captured byte of any of them is a test vector.

## DTLS 1.3 record layer (`tests/dtls13.rs`, `ORACLES`)

RFC 9147 publishes no record vector. Six records were produced once, on 2026-12-05, outside the repository by `oracle.py` (kept in the
scratch directory of the work, not committed; its output is pasted into `tests/dtls13.rs` as data): HKDF-Expand-Label with the `dtls13` prefix over
Python 3.14 `hashlib` and `hmac` (key, IV, `sn_key`), AES-ECB, AES-CTR and the ChaCha20 keystream from Git's `openssl enc` (OpenSSL 3.5.6, 7 Apr 2026; for
ChaCha20 the 16-octet IV of `enc -chacha20` is the little-endian counter and the nonce, which is exactly the record number mask input), GHASH and Poly1305
written in the script, the unified header, the nonce (IV xor the 64-bit sequence number), the additional data and the encrypted sequence number assembled by
hand. Cases: A AES-128-GCM-SHA256, epoch 3, 16-bit number 258, length present, three octets of padding; B AES-256-GCM-SHA384, epoch 7, 8-bit number 5, no length field;
C ChaCha20-Poly1305, epoch 4, a two-octet connection ID, 16-bit number 4660; D, E, F AES-128-GCM records whose inner plaintext is all zero, has type 99, or is an empty handshake
(authentic records the receiver must discard). The test also compares the oracle's derived key, IV and `sn_key` with the crate's `hkdf` and the oracle's nonce, mask and
header with each other. The crate's record bytes equal the oracle's, octet for octet, for A to C. These are an independent second computation by the
same author, not an interoperating implementation (AGENTS.md invariant 10): they would not catch a misreading shared by both. The one reading the RFC leaves open
(the byte order of the ChaCha20 counter in section 4.2.3) is settled by RFC 9001 section 5.4.4 and by OpenSSL's own definition of the `enc -chacha20` IV.
## External PSKs and 0-RTT (2026-12-05)

No value in `tests/psk_early.rs` is an oracle: RFC 9257 and RFC 9258 publish no vector for an external PSK handshake, so the
external binder, the zero input of `psk_ke` and the early secrets are recomputed in the test from the RFC 9846 formulas with the
independent `Alg` of `tests/common/tls13_peer.rs` (HMAC and HKDF over the crate's own hashes, not `resume`), and the 0-RTT path is
checked byte for byte against RFC 8448 section 4 in `tests/traces.rs` (`tests/common/rfc8448_resumption.rs` gained the early
secrets and the records of that section, transcribed from the RFC text read through `rfc_read` on 2026-12-05). OpenSSL 3.5.6 was run
once as a peer (`docs/notes/interop.md`): no captured byte is stored anywhere.

## Interop round three (2026-12-05): peers as oracles, nothing taken as a value

`docs/notes/interop.md` ("Round three") drove the crate and its command lines against third-party peers on loopback. No captured flight, key, certificate, ticket or
transcript from those runs was committed, and no value from them is used by a test. Provenance of what was used as an oracle, for the record:

| What | Oracle | Command or source | Used for |
|---|---|---|---|
| TLS 1.2/1.3, DTLS 1.2, PSK, 0-RTT, client authentication, groups, legacy TLS peer | OpenSSL 3.5.6 (7 Apr 2026), `C:\Program Files\Git\usr\bin\openssl.exe` | `s_server` / `s_client` command lines in the round-three tables | verdicts only (handshake completed, alert received, printed `depth=0 CN=`, `Early data was accepted\|rejected`) |
| the same, second implementation | Python 3.14.3 `ssl` (OpenSSL 3.0.18, 30 Sep 2025) | `SSLContext` servers and clients | verdicts only |
| Windows SChannel (TLS 1.0, 1.1, 1.2, 1.3, client certificates) | .NET Framework 4.8 `SslStream`, Windows 10.0.26300 | scripts outside the repository, per-process `SslProtocols`, throwaway certificates in `CurrentUser\My` removed afterwards (count 0 checked) | verdicts only |
| public key hash and PEM of 81 store certificates | OpenSSL 3.5.6 | `openssl x509 -outform PEM`, `x509 -pubkey \| pkey -pubin -outform DER \| sha256` (re-encodes the key: differs from the SPKI octets only for a certificate whose modulus is not DER) | cross-check of `tlskit cert`, `pemkit`, `x509kit`; the 81 certificates are the `LocalMachine\Root` (74) and `CA` (7) stores, public data exported with `Export-Certificate`, kept outside the repositories, not committed |
| the names the fix uses | RFC 7507 section 2 (`TLS_FALLBACK_SCSV {0x56, 0x00}`), RFC 5746 section 6 (`0x00,0xFF`), both read through `rfc_*` | `docs/sources.md` | `tlskit-cli/src/names.rs`, test `formats::the_signalling_values_and_the_legacy_rsa_scheme_are_named` (asserts names for code points; no oracle value) |
| Wycheproof `MissingNull` cases | the vectors already under `tests/data/wycheproof/` (commit `c0cfeee`, see above) | `cargo test -p tlskit --test wycheproof --test wycheproof_extra` | the only evidence for the DigestInfo option: no third-party peer sends the absent form |

The fix of round three (`names.rs`) came from a capture read by eye: `tlskit inspect` over the crate's own `--fallback-scsv` hello printed `unknown_suite(0x5600)`. The test builds no capture.
## The combined server against OpenSSL (B9, 2026-12-05)

One-time interop, no value stored: OpenSSL 3.5.6 `s_client` (default, `-tls1_3`, `-tls1_2`) was run once against `tls::Server` over loopback TCP by a
scratch integration test that was deleted before the commit (it started `openssl`, so the suite never does). The certificate was made by
`openssl req -new -x509` from a P-256 key the scratch test wrote as SEC1 DER; the server signed with `tlskit::signer::EcdsaSigner`. Results are in
`docs/notes/tls13-ext.md` (B9): both versions, the two mismatched pairs refused with `protocol_version`; `-tls1_1` not runnable. The committed evidence is
the crate's own clients and the hand-built hellos of `compliance_rfc9846::combined_server_negotiation_not_implemented`, not OpenSSL.

## P-521 and RSASSA-PSS fixtures (branch `clikeys`, 2026-12-05; OpenSSL, oracle)

Produced once with Git's `C:\Program Files\Git\usr\bin\openssl.exe` (OpenSSL 3.5.6, 7 Apr 2026), outside the repository, pasted in as data under
`tlskit-pki/tests/data/` and `tlskit-cli/tests/data/` (`p521`, `pss`, `pss256`, `pss384`; the `bad-*` and `pss256-salt0` keys only in `tlskit-pki`). Throwaway, self-signed,
ten years. Commands (abridged): `genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521` (and `openssl ec` for the SEC1 form); `genpkey -algorithm RSA-PSS -pkeyopt
rsa_keygen_bits:2048` (no parameters: `pss`) and with `-pkeyopt rsa_pss_keygen_md:sha256|sha384 -pkeyopt rsa_pss_keygen_mgf1_md:<same> -pkeyopt rsa_pss_keygen_saltlen:32|48`
(`pss256`, `pss384`); the rejected ones `bad-sha1`, `bad-sha224` (hash with no `rsa_pss_pss_*` scheme), `bad-mgf` (MGF1 SHA-384 under SHA-256), `bad-salt` (saltLength 64 under SHA-256) and the
accepted `pss256-salt0` (saltLength 0); certificates with `req -x509 -new -key ... -sha256|-sha384|-sha512 [-sigopt rsa_padding_mode:pss]`; public keys with `pkey -pubout`.
The scalar, point, moduli, SHA-256 fingerprint and SPKI pin constants in `tlskit-pki/tests/support/mod.rs` are what `openssl ec -text`, `pkey -text`, `x509 -fingerprint -sha256` and
`pkey -pubin -outform DER | dgst -sha256 -binary | base64` printed. Nothing runs OpenSSL at test time.

## OCSP stapling and the PSS/DTLS case (branch `smallfixes`, 2026-12-06; OpenSSL, oracle)

Produced with Git's `openssl.exe` 3.5.6, outside the repository, nothing committed: a throwaway P-256 CA and server certificate (`ecparam`, `req -x509`, `x509 -req`), and one OCSP
response, `ocsp -index (empty) -CA ca -rsigner ca -issuer ca -cert srv -ndays 7 -respout resp.der` (703 octets; status `unknown` because the index was empty; the crate parses nothing,
so only its size and the transport matter). Used once, by hand, against the crate: `s_server -status_file resp.der` (TLS 1.2 and 1.3) with `tlskit connect --ocsp`, and `tlskit listen
--ocsp-file resp.der` with `s_client -status` (both versions: `OCSP Response Status: successful`; without `-status` no response), `tlskit probe` against both
(`docs/notes/interop.md` round five). The tests of the crate use their own scripted peers and a made-up byte string as the response; no vector from OpenSSL is in the suite.
## SHA-3 and SHAKE (`tests/data/sha3_oracle.txt`, branch `sha3`, 2026-12-06; Python hashlib, oracle)

Produced once with Python 3.14.3 `hashlib.sha3_224/256/384/512` and `shake_128/256` (OpenSSL-backed), by a generator script kept outside the repository (the file's header lines name the formats). Input of length n is byte i = (7i + 3) mod 256 (as for MD5), except the ASCII message "abc" and the empty message. Contents: digests of every SHA-3 hash at 0, 1, 2, 3, 7, 8, 9, rate-1, rate, rate+1, 2 rate-1, 2 rate, 2 rate+1, 3 rate, 300, 1000, 4096 and 100000 octets; for each of the six functions the SHA-256 of the concatenated outputs for every input length 0..=300 (SHAKE with 200 output octets, which crosses the SHAKE128 rate); SHA-256 of SHAKE outputs of 1, 32, rate-1, rate, rate+1, 2 rate and 10000 octets for inputs at the rate boundaries and 5000 octets; the 64-octet SHAKE output for the empty message and "abc" in full. The sweeps are checked with this crate's `sha2`. FIPS 202 prints no vectors and the NIST example files are not in the corpus; Wycheproof has no SHA-3 files.

## ML-KEM (`tests/data/acvp/`, `tests/data/wycheproof_mlkem/`, branch `mlkem`, 2026-12-06; published vectors, and one OpenSSL differential)

* **NIST ACVP.** `git clone --depth 1 --filter=blob:none --sparse https://github.com/usnistgov/ACVP-Server.git`, `git sparse-checkout set gen-val/json-files/ML-KEM-keyGen-FIPS203 gen-val/json-files/ML-KEM-encapDecap-FIPS203`, into `D:	emp\claude\wt13\mlkem_dlcvp` (an empty directory outside the repository). Commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01T14:56:53-05:00). Files `internalProjection.json`: key generation SHA-256 `8abb2353f697cb7bc587e6c67810ed6e6ed2338ec8b70a878b4a4598a6193d94`, encapsulation/decapsulation `1703c54ffdb4b69362b5f3bcebb07c74663d15acd26027dea62da49c6151e9cf`. Reduced by `D:eference
ist	ools	rim_acvp_mlkem.py` (SHA-256 `f6ca075b282429400c872ee5706f9610b802926aefb480f7fa1b09bd6efff99d`) into `tests/data/acvp/` (output hashes and the licence note in `tests/data/acvp/README.md`). The downloaded files were treated as untrusted data (read with `python -I`, parsed in the test by a std-only JSON reader).
* **Project Wycheproof**, commit `c0cfeee0654850a5f407628a00381e6e685227cd` from `D:eference\c2sp\wycheproof`, `testvectors_v1/mlkem_*`; reduced by `D:eference\c2sp	ools	rim_mlkem_wycheproof.py` (SHA-256 `a0f7d0182eaba7917f94fce5726a3066b12d5553c07a8dd9517a2e826c388f39`) into `tests/data/wycheproof_mlkem/` (README there).
* **OpenSSL 3.5.6 differential (one time, 2026-12-06, not run at test time).** Git for Windows' `C:/Program Files/Git/usr/bin/openssl.exe` (OpenSSL 3.5.6 7 Apr 2026). For each of ML-KEM-512, ML-KEM-768 and ML-KEM-1024, five keys: `genpkey -algorithm ML-KEM-<n> -out k.pem`; `pkey -in k.pem -text -noout` printed `seed:` (64 octets, `d || z`), `dk:` and `ek:`; `pkey -in k.pem -pubout`. A scratch binary outside the repository (`mlkem_diff`, a Cargo project with `tlskit` as a path dependency; `src/main.rs` SHA-256 `277685f8cec3aed68ad06e7faccc8bf9138d14355a6a7247022b5344df6f6cb7`) and a driver (`diff.py`, SHA-256 `1cb08bca937b0f2ba67470d9f7eb58286d89df3e38193d7b1a6995867adc3109`, run with `python -I`) checked: (1) our `generate_from_seed(seed)` gives OpenSSL's `ek` and `dk` byte for byte; (2) our `encapsulate_with_message(ek_openssl, m)` ciphertext decapsulated by `pkeyutl -decap -inkey k.pem -in ct.bin -secret ss.bin` gives our shared secret; (3) `pkeyutl -encap -pubin -inkey pub.pem -out ct.bin -secret ss.bin` decapsulated by `decapsulate` from the seed gives OpenSSL's secret; (4) OpenSSL's ciphertext with one bit flipped decapsulates, in OpenSSL and in this crate, to the same implicit-rejection value, different from the real secret. All 15 keys passed all four checks. The seeds and messages were random per run and are not recorded; the script is the record.
## ML-DSA (`tests/data/acvp/`, `tests/data/wycheproof_mldsa/`, a one-time OpenSSL differential; branch `mldsa`, 2026-12-06)

FIPS 204 prints no example, so the evidence is three outside sources. None of them is run at test time.

* **NIST ACVP**, `usnistgov/ACVP-Server`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, downloaded with `curl` from `raw.githubusercontent.com` on 2026-12-06 into the empty directory
  `D:\temp\claude\wt13\mldsa-acvp` (outside the repository). The URL pattern, the SHA-256 of each of the eight files downloaded and the licence notice are in `tests/data/acvp/README.md`
  and `tests/data/acvp/LICENSE-NIST-ACVP-Server.txt`. Sets: `ML-DSA-keyGen-FIPS204` (75 tests), `ML-DSA-sigGen-FIPS204` (360), `ML-DSA-sigGen-FIPS204-tr1` (720), `ML-DSA-sigVer-FIPS204` (180).
  Checked in: a subset of 312 tests (script `subset_acvp.py` outside the repository; the schema and every value are unchanged). **The whole set was run once** with
  `TLSKIT_ACVP_FULL=D:/temp/claude/wt13/mldsa-acvp cargo test --release --test mldsa acvp`: 4 tests, all 1335 vectors, 0 failures (0.6 s).
* **Project Wycheproof**, `C2SP/wycheproof` commit `c0cfeee0654850a5f407628a00381e6e685227cd` (the pinned checkout `D:\reference\c2sp\wycheproof`, which has the nine `mldsa_*` files; no newer commit was fetched):
  a subset in `tests/data/wycheproof_mldsa/` (script `subset_wycheproof_mldsa.py`, outside the repository). **The whole files were run once** with
  `TLSKIT_WYCHEPROOF_FULL=D:/reference/c2sp/wycheproof/testvectors_v1 cargo test --release --test mldsa wycheproof`: 2 tests, all 1138 cases of the nine files, 0 failures. (Case counts per file are in
  `tests/data/wycheproof_mldsa/README.md`; their total is 180 + 210 + 241 verification and 86 + 105 + 96 seed and 73 + 78 + 69 expanded-key signing cases.)
* **OpenSSL 3.5.6** (7 Apr 2026, Git's build, `openssl list -public-key-algorithms` shows ML-DSA-44, -65, -87), run once on 2026-12-06 in `D:\temp\claude\wt13\mldsa-interop` (outside the repository), in both directions:
  see `docs/notes/interop.md` (section "ML-DSA, one-time differential against OpenSSL"). Nothing from that run is checked in; the harness is the test
  `mldsa::openssl_agrees_on_keys_and_signatures_in_both_directions`, a no-op unless `TLSKIT_MLDSA_INTEROP_DIR` names the directory the script of `docs/notes/interop.md` fills.
* The two Python scripts that subset the vector files, and the shell script of the OpenSSL run, are tools, not oracles: no expected value was computed by Python.

## OpenSSL 3.5.6 as a TLS 1.3 peer for the ML-KEM groups (one time, 2026-12-06, branch `tlsmlkem`)

OpenSSL 3.5.6 (Git for Windows `usr/bin/openssl.exe`) `s_server` and `s_client` as the third-party peer of `tlskit listen` and `tlskit connect` for the six ML-KEM groups, loopback only, not run at test time: `docs/notes/tls-mlkem.md` and `docs/notes/interop.md`. Nothing from OpenSSL is used as an expected value in a test; the tests use the scripted peer of `tests/common/tls13_peer.rs` and the layout written there from RFC 10024 and the draft.
## LMS and HSS vectors (`tests/data/lms/`, branch `lmsxmss`, 2026-12-06; published vectors and one NIST oracle, no outside tool run)

Not produced by this repository's code or by an outside tool run here: copied from two published sources, with the extraction described in `tests/data/lms/README.md`. (1) NIST ACVP-Server `gen-val/json-files/LMS-sigVer-1.0`, `LMS-sigVer-SP800-208` and `LMS-keyGen-1.0`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, downloaded 2026-12-06 by a sparse clone into an empty directory outside the repository; files byte for byte, SHA-256 per file in the README; they carry verdicts (`testPassed`) and expected public keys. (2) The hex fields of RFC 8554 Appendix F and RFC 9858 Appendix A, taken from the local RFC mirror text by a script kept outside the repository (it concatenates the value column of each figure; the totals equal the sizes the formats imply) and, for the RFC 9802 certificates (`tests/data/xmss/rfc9802_certs.txt`), the tbsCertificate, the subjectPublicKey and the signature cut from the PEM certificates of Appendix A to C by a second script (DER walked by hand). ACVP has no XMSS algorithm and RFC 8391 prints no vectors. A one-time differential against Git's OpenSSL 3.5.6 (`openssl list -signature-algorithms`, `-public-key-algorithms`, `-key-managers`) found no LMS, HSS or XMSS algorithm: that build has no LMS verification, so there is no OpenSSL evidence.
