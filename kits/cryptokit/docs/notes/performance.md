# Performance: what the crate costs, where it is slow on purpose, and where it was slow by accident

Measured 2026-12-19 with `tests/bench_all.rs` (new). This is a measurement note, not a promise: the numbers move by
2x with what else the machine is doing (see "Noise"), and the ratios against OpenSSL are for orders of magnitude
only.

## Machine and build

- Windows 11 Pro, x86-64, 32 logical cores, shared with other jobs while the numbers were taken. Everything here is
  single-threaded.
- `rustc 1.100.0 (2026-11-09)`; MSRV 1.85 builds the same code (`cargo +1.85 test --all-features` is a gate).
- `cargo test --release --all-features --test bench_all -- --ignored --nocapture`: the release profile of the
  crate as it is (no `target-cpu=native`, no profile changes). `--all-features` turns on `sign-verify`, so an ECDSA,
  RSA or EdDSA "sign" below includes the verification of the signature it just made. `fips-mode` is compiled in but
  inactive (it is gated at runtime by `fips::enable`).
- The crate has no assembly and no SIMD, and its AES and DES are constant-time bitsliced, the S-box ciphers
  (Camellia, ARIA, SEED, Kuznyechik, CAST) scan whole tables, CRC-32 is bit by bit. "Slow" next to OpenSSL's AES-NI
  is therefore expected; the ratio is recorded, not judged.
- Reference: `openssl speed -seconds 1` of OpenSSL 3.5.6 (`-evp` for ciphers and hashes, `-mr` output parsed;
  rsa, dsa, ecdsa, ecdh, eddsa, ffdh, KEM and signature algorithms by name). Numbers in the "versus OpenSSL" tables
  are our 64 KiB cell against OpenSSL's 16 KiB cell, or our ops/s against theirs.

## Method

`tests/bench_all.rs` is `#[ignore]` (and `cfg_attr(miri, ignore)`), so `cargo test` never runs it. Three tests:
`bench_symmetric`, `bench_public_key`, `bench_scaling`. It is std-only and uses a SplitMix64 `Random` seeded per
row, so the key material (and the RSA primes) are the same on every run.

- Throughput rows (`tp`): the call is repeated on a 16 B, 1 KiB and 64 KiB buffer for `BENCH_SECS` (default 0.15 s)
  per cell, best of three batches. A "-" is a cell the primitive cannot produce (HKDF and `prf+` have an output
  limit).
- Operation rows (`ops`): ops/s and time per op, best of three batches, for the operations that take less than a
  few hundred milliseconds. Slow operations (RSA key generation, scrypt, Argon2, stateful-signature key
  generation) are timed call by call (`once`): the median is printed, with the sample count, minimum and maximum.
  RSA key generation is a random search, so its spread is the point (min 86 ms, max 392 ms for 2048 bits).
- Scaling (`scale`): one call at n, 2n, 4n, 8n, the ratios between neighbours, and the exponent
  `log2(t(8n) / t(n)) / 3` (1 linear, 2 quadratic, 3 cubic).
- Environment: `BENCH_FILTER=a,b` runs only rows whose names contain one of the substrings, `BENCH_SECS=x` sets the
  cell length, `BENCH_SAMPLES=n` the number of timed calls of the one-by-one rows. Each row also prints a
  `TSV\t...` line for parsing.
- Deterministic RFC 6979 is used for ECDSA, which is why "sign" repeats; the one-time keys of LMS and XMSS run out
  in a loop, so their sign rows are 16 calls from a fresh key.

### Noise

Other agents were running builds on this machine. The same row moved by up to 2x between runs (PBKDF2-SHA-256 with
600000 iterations: 725 ms in the first run, 370 ms in the second; RSA-1024 key generation 17 to 53 ms median in
five repeats of the same binary). A few rows in the full table are visibly disturbed (DH MODP-4096 keygen 66 ms
against agree 31 ms, the same exponentiation; FFDHE-8192 keygen 62 ms against agree 13 ms; B-233 ECDSA sign 51 ms
against 17.7 ms in a quiet re-run). Where two runs exist, the table of the second run is printed after the first
and the text says which one it relies on. Treat a ratio under 2x as noise.

## Results

All cells in MB/s (symmetric) or ops/s and time per op (public key). Raw output of one run each; the
`ECDSA sign` rows include the `sign-verify` check.

### Symmetric: hashes, XOFs, MACs, ciphers, modes, AEADs, KDFs

```
primitive                                16 B      1 KiB     64 KiB   (MB/s)

== hashes
MD2                                      4.37       13.3       13.6
MD4                                       115        543        587
MD5                                       126        539        622
SHA-1                                     147        783        775
SHA-224                                  68.0        260        318
SHA-256                                  61.2        265        263
SHA-384                                  56.2        409        464
SHA-512                                  56.0        379        411
SHA-512/224                              49.9        388        476
SHA-512/256                              51.8        376        439
SHA-512/t (t=200)                        24.1        349        475
SHA3-224                                 34.0        320        322
SHA3-256                                 33.4        295        377
SHA3-384                                 31.4        256        317
SHA3-512                                 31.6        163        183
SHAKE128 (32 B out)                      35.0        445        395
SHAKE256 (32 B out)                      31.5        303        324
SHAKE128 squeeze (out = size)            36.6        263        307
SHAKE256 squeeze (out = size)            48.5        320        287
cSHAKE128                                15.9        293        387
cSHAKE256                                17.0        274        341
TupleHash128 (1 element)                 17.3        293        409
BLAKE2b-512                              90.1        789        817
BLAKE2b-256                              85.4        688        849
BLAKE2s-256                               103        497        512
BLAKE2s-128                               105        478        516
BLAKE3                                    118        652        624
BLAKE3 keyed                              119        539        605
BLAKE3 XOF (out = size)                   109        640        675
Streebog-256                             0.20       1.33       1.53
Streebog-512                             0.20       1.21       1.10
GOST R 34.11-94 (CryptoPro)              1.73       11.7       12.0
Ascon-Hash256                            44.5        151        160
Ascon-XOF128 (32 B out)                  43.7        180        161
Ascon-CXOF128 (32 B out)                 32.9        150        159
CRC-32                                    287        277        260

== MACs
HMAC-MD5                                 32.5        455        474
HMAC-SHA-1                               39.1        598        806
HMAC-SHA-256                             17.7        233        302
HMAC-SHA-384                             13.2        293        455
HMAC-SHA-512                             13.6        291        479
HMAC-SHA3-256                            9.41        237        370
HMAC-BLAKE2b-512                         21.7        509        817
HMAC-Streebog-256                        0.07       1.06       0.90
KMAC128                                  7.30        277        389
KMAC256                                  7.63        241        413
AES-128-CMAC                             20.1       22.4       21.1
AES-256-CMAC                             16.0       16.3       15.1
AES-XCBC-MAC                             25.4       22.5       21.8
UMAC-64                                  18.0        905       5755
UMAC-128                                 14.8        784       3091
AES-128-GMAC                             20.4        379        567
Poly1305                                  480       1869       2121

== block ciphers and modes
AES-128-ECB enc                          18.9        186        192
AES-128-ECB dec                          15.9        177        177
AES-128-CBC enc                          22.9       23.1       23.0
AES-128-CBC dec                          17.2        153        144
AES-128-CTR                              20.0        102        104
AES-128-CFB128 enc                       22.2       22.8       22.7
AES-128-CFB128 dec                       22.9       23.4       24.9
AES-128-OFB                              24.9       23.3       23.9
AES-128-CBC-CS3 enc                      22.2       26.7       22.4
AES-192-ECB enc                          14.5        151        141
AES-192-ECB dec                          12.7        126        156
AES-192-CBC enc                          19.7       20.7       19.8
AES-192-CBC dec                          14.2        133        127
AES-192-CTR                              15.8       90.6       85.5
AES-192-CFB128 enc                       19.7       20.4       19.6
AES-192-CFB128 dec                       19.6       20.7       20.4
AES-192-OFB                              18.8       19.9       20.7
AES-192-CBC-CS3 enc                      19.7       20.5       21.4
AES-256-ECB enc                          15.2        125        144
AES-256-ECB dec                          10.4        122        111
AES-256-CBC enc                          17.3       16.3       16.4
AES-256-CBC dec                          12.6        122        111
AES-256-CTR                              14.0       88.3       85.3
AES-256-CFB128 enc                       16.0       17.1       17.1
AES-256-CFB128 dec                       16.2       15.6       16.5
AES-256-OFB                              16.0       17.5       17.3
AES-256-CBC-CS3 enc                      15.1       18.4       17.6
AES-128 key wrap (n x 8 B key)           1.70       1.95       0.70
DES-CBC enc                              0.70       0.78       0.54
DES-CBC dec                              1.62       21.1       21.1
DES-CTR                                  1.23       19.1       18.6
3DES-CBC enc                             0.25       0.29       0.16
3DES-CBC dec                             0.42       9.06       6.13
3DES-CTR                                 0.45       8.17       7.07
Camellia-128-CBC enc                     3.49       4.21       2.99
Camellia-128-CBC dec                     2.29       3.44       1.08
Camellia-128-CTR                         2.16       3.92       1.21
Camellia-256-CBC enc                     2.91       2.20       2.67
Camellia-256-CBC dec                     2.25       3.14       0.87
Camellia-256-CTR                         2.36       2.16       2.35
ARIA-128-CBC enc                         1.62       2.62       2.52
ARIA-128-CBC dec                         2.44       2.94       1.10
ARIA-128-CTR                             2.51       2.15       2.32
ARIA-256-CBC enc                         2.11       1.61       1.09
ARIA-256-CBC dec                         1.70       2.19       1.05
ARIA-256-CTR                             1.81       1.79       1.68
SEED-CBC enc                             2.84       3.08       2.77
SEED-CBC dec                             2.50       2.60       2.50
SEED-CTR                                 1.76       2.71       2.15
Kuznyechik-CBC enc                       2.80       2.83       3.63
Kuznyechik-CBC dec                       2.86       3.25       2.78
Kuznyechik-CTR                           2.59       2.90       3.05
Magma-CBC enc                            14.9       17.4       15.3
Magma-CBC dec                            14.1       16.8       16.8
Magma-CTR                                14.6       17.1       17.4
RC2-128-CBC enc                          41.2       46.0       46.0
RC2-128-CBC dec                          44.8       65.6       68.0
RC2-128-CTR                              32.2       44.9       45.7
CAST-128-CBC enc                         3.08       3.52       3.43
CAST-128-CBC dec                         3.04       3.48       3.68
CAST-128-CTR                             3.51       3.67       3.55
RC5-32/12/16-CBC enc                      382        366        411
RC5-32/12/16-CBC dec                      114        731        627
RC5-32/12/16-CTR                          105        372        399
GOST 28147-89 CNT (meshing)              10.4       17.4       16.0
GOST 28147-89 CFB enc                    15.8       16.4       15.7
GOST 28147-89 IMIT                       26.2       29.8       30.1
ChaCha20 (xor)                            166        475        492

== AEADs
AES-128-GCM seal                         19.2        104        116
AES-128-GCM open                         11.4        101        114
AES-192-GCM seal                         16.8        107        130
AES-192-GCM open                         9.03        100        108
AES-256-GCM seal                         17.0        104       94.9
AES-256-GCM open                         8.20       87.4       99.8
ChaCha20-Poly1305 seal                   37.1        299        460
ChaCha20-Poly1305 open                   49.0        346        363
AES-128-CCM seal                         5.18       18.7       18.6
AES-128-CCM open                         5.18       15.3       16.0
AES-128-CCM-8 seal                       3.72       20.3       18.8
AES-128-CCM-8 open                       5.36       18.4       18.3
AES-256-CCM seal                         4.09       14.8       14.7
AES-256-CCM open                         3.98       13.5       14.3
AES-128-OCB3 seal                        7.65        130        163
AES-128-OCB3 open                        6.66        109        139
AES-SIV-256 seal                         4.31       16.7       19.1
AES-SIV-256 open                         4.72       19.5       19.3
AES-SIV-512 seal                         3.40       14.3       14.8
AES-SIV-512 open                         3.08       14.0       14.4
AES-128-GCM-SIV seal                     2.92       75.3        113
AES-128-GCM-SIV open                     3.19       75.7        112
AES-256-GCM-SIV seal                     2.38       56.0       96.4
AES-256-GCM-SIV open                     2.51       69.1       92.2
XAES-256-GCM seal                        2.18       63.7       91.8
XAES-256-GCM open                        1.53       57.4        107
Ascon-AEAD128 seal                        110        446        515
Ascon-AEAD128 open                        111        442        461
MGM-Kuznyechik seal                      0.49       1.31       1.45
MGM-Magma seal                           2.91       7.45       7.21

== KDFs (the buffer is the output)
HKDF-SHA-256 expand                      12.7       69.2          -
HKDF-SHA-512 expand                      11.9       89.8          -
TLS 1.2 PRF SHA-256                      6.09       24.1       27.0
TLS 1.2 PRF SHA-384                      5.62       26.3       27.9
TLS 1.0 PRF MD5+SHA-1                    6.60       14.4       14.5
SSH KDF SHA-256                          22.2       15.1       0.23
Concat KDF SHA-256                       50.2        131        122
SP 800-56C one-step HMAC-SHA-256         12.0       43.8       45.4
IKEv2 prf+ HMAC-SHA-256                  15.6       54.8          -
```

### Public key, finite-field DH, DSA, post-quantum, hybrids, password hashing

```
operation                                           ops/s          time/op

== elliptic curves (keygen = public key from a scalar; sign = RFC 6979 + the sign-verify check when on)
P-192 keygen                                        15129 ops/s      66.1 us
P-192 ECDSA sign                                     4312 ops/s     231.9 us
P-192 ECDSA verify                                  13423 ops/s      74.5 us
P-192 ECDH                                          12484 ops/s      80.1 us
P-224 keygen                                         7740 ops/s     129.2 us
P-224 ECDSA sign                                     2284 ops/s     437.8 us
P-224 ECDSA verify                                   6988 ops/s     143.1 us
P-224 ECDH                                           7047 ops/s     141.9 us
P-256 keygen                                         7553 ops/s     132.4 us
P-256 ECDSA sign                                     2246 ops/s     445.3 us
P-256 ECDSA verify                                   6435 ops/s     155.4 us
P-256 ECDH                                           7452 ops/s     134.2 us
P-384 keygen                                         2234 ops/s     447.7 us
P-384 ECDSA sign                                    656.9 ops/s      1.52 ms
P-384 ECDSA verify                                   1854 ops/s     539.3 us
P-384 ECDH                                           2167 ops/s     461.4 us
P-521 keygen                                        831.2 ops/s      1.20 ms
P-521 ECDSA sign                                    253.8 ops/s      3.94 ms
P-521 ECDSA verify                                  755.8 ops/s      1.32 ms
P-521 ECDH                                          764.6 ops/s      1.31 ms
secp256k1 keygen                                     6720 ops/s     148.8 us
secp256k1 ECDSA sign                                 2224 ops/s     449.6 us
secp256k1 ECDSA verify                               5187 ops/s     192.8 us
secp256k1 ECDH                                       6601 ops/s     151.5 us
brainpoolP224r1 keygen                               5828 ops/s     171.6 us
brainpoolP224r1 ECDSA sign                           2120 ops/s     471.7 us
brainpoolP224r1 ECDSA verify                         6154 ops/s     162.5 us
brainpoolP224r1 ECDH                                 5986 ops/s     167.1 us
brainpoolP256r1 keygen                               5814 ops/s     172.0 us
brainpoolP256r1 ECDSA sign                           1980 ops/s     505.2 us
brainpoolP256r1 ECDSA verify                         5640 ops/s     177.3 us
brainpoolP256r1 ECDH                                 6527 ops/s     153.2 us
brainpoolP320r1 keygen                               3262 ops/s     306.6 us
brainpoolP320r1 ECDSA sign                          991.6 ops/s      1.01 ms
brainpoolP320r1 ECDSA verify                         2679 ops/s     373.3 us
brainpoolP320r1 ECDH                                 3239 ops/s     308.8 us
brainpoolP384r1 keygen                               1777 ops/s     562.8 us
brainpoolP384r1 ECDSA sign                          665.2 ops/s      1.50 ms
brainpoolP384r1 ECDSA verify                         1732 ops/s     577.3 us
brainpoolP384r1 ECDH                                 2012 ops/s     497.0 us
brainpoolP512r1 keygen                              987.4 ops/s      1.01 ms
brainpoolP512r1 ECDSA sign                          302.9 ops/s      3.30 ms
brainpoolP512r1 ECDSA verify                        824.2 ops/s      1.21 ms
brainpoolP512r1 ECDH                                986.7 ops/s      1.01 ms
K-233 keygen                                        196.0 ops/s      5.10 ms
K-233 ECDSA sign                                     58.9 ops/s     16.98 ms
K-233 ECDSA verify                                  154.5 ops/s      6.47 ms
K-233 ECDH                                          183.9 ops/s      5.44 ms
K-283 keygen                                        107.5 ops/s      9.30 ms
K-283 ECDSA sign                                     35.2 ops/s     28.42 ms
K-283 ECDSA verify                                   87.4 ops/s     11.44 ms
K-283 ECDH                                          119.7 ops/s      8.35 ms
K-409 keygen                                         37.7 ops/s     26.56 ms
K-409 ECDSA sign                                     11.3 ops/s     88.66 ms
K-409 ECDSA verify                                   30.7 ops/s     32.55 ms
K-409 ECDH                                           39.7 ops/s     25.20 ms
K-571 keygen                                        8.140 ops/s    122.85 ms
K-571 ECDSA sign                                    4.008 ops/s    249.47 ms
K-571 ECDSA verify                                   11.7 ops/s     85.31 ms
K-571 ECDH                                           15.8 ops/s     63.14 ms
B-233 keygen                                        187.8 ops/s      5.32 ms
B-233 ECDSA sign                                     19.6 ops/s     51.14 ms
B-233 ECDSA verify                                  171.9 ops/s      5.82 ms
B-233 ECDH                                          195.9 ops/s      5.10 ms
B-283 keygen                                        146.3 ops/s      6.84 ms
B-283 ECDSA sign                                     36.1 ops/s     27.68 ms
B-283 ECDSA verify                                   79.6 ops/s     12.56 ms
B-283 ECDH                                          117.2 ops/s      8.53 ms
B-409 keygen                                         40.8 ops/s     24.51 ms
B-409 ECDSA sign                                     12.5 ops/s     79.72 ms
B-409 ECDSA verify                                   29.5 ops/s     33.94 ms
B-409 ECDH                                           45.1 ops/s     22.15 ms
B-571 keygen                                         17.0 ops/s     58.96 ms
B-571 ECDSA sign                                    4.337 ops/s    230.58 ms
B-571 ECDSA verify                                   11.8 ops/s     84.89 ms
B-571 ECDH                                           16.0 ops/s     62.63 ms

== Edwards and Montgomery curves
X25519 keygen                                       14806 ops/s      67.5 us
X25519 DH                                           14728 ops/s      67.9 us
X448 keygen                                          2922 ops/s     342.2 us
X448 DH                                              3114 ops/s     321.1 us
Ed25519 keygen                                      13038 ops/s      76.7 us
Ed25519 sign (64 B)                                  4805 ops/s     208.1 us
Ed25519 verify                                       6039 ops/s     165.6 us
Ed448 keygen                                         2843 ops/s     351.8 us
Ed448 sign (64 B)                                   965.1 ops/s      1.04 ms
Ed448 verify                                         1458 ops/s     686.0 us

== GOST R 34.10
GOST 34.10-2012 256 (TC26 A) keygen                  6698 ops/s     149.3 us
GOST 34.10-2012 256 (TC26 A) sign                    6180 ops/s     161.8 us
GOST 34.10-2012 256 (TC26 A) verify                  5461 ops/s     183.1 us
GOST 34.10-2012 256 (TC26 A) VKO                     7582 ops/s     131.9 us
GOST 34.10-2012 512 (TC26 A) keygen                  1086 ops/s     920.4 us
GOST 34.10-2012 512 (TC26 A) sign                    1078 ops/s     927.4 us
GOST 34.10-2012 512 (TC26 A) verify                 596.9 ops/s      1.68 ms
GOST 34.10-2012 512 (TC26 A) VKO                     1159 ops/s     862.6 us

== RSA (e = 65537; sign = PKCS#1 v1.5 SHA-256 over the CRT path with the fault check; verify = public)
RSA-1024 keygen                                      21.2 ops/s     47.18 ms   (n=9, min 11.17 ms, max 92.40 ms)
RSA-1024 sign (private, CRT)                         4472 ops/s     223.6 us
RSA-1024 verify (public)                            56051 ops/s      17.8 us
RSA-2048 keygen                                     3.810 ops/s    262.50 ms   (n=5, min 85.58 ms, max 391.58 ms)
RSA-2048 sign (private, CRT)                        893.3 ops/s      1.12 ms
RSA-2048 verify (public)                            20877 ops/s      47.9 us
RSA-3072 keygen                                     1.505 ops/s    664.28 ms   (n=3, min 356.18 ms, max 1.45 s)
RSA-3072 sign (private, CRT)                        258.4 ops/s      3.87 ms
RSA-3072 verify (public)                            10172 ops/s      98.3 us
RSA-4096 keygen                                     0.205 ops/s       4.89 s   (n=3, min 1.65 s, max 6.68 s)
RSA-4096 sign (private, CRT)                        127.5 ops/s      7.84 ms
RSA-4096 verify (public)                             6169 ops/s     162.1 us

== finite-field Diffie-Hellman and DSA
DH Oakley768 (768 bit, q Some(767)) keygen           3596 ops/s     278.1 us
DH Oakley768 (768 bit, q Some(767)) agree            3704 ops/s     270.0 us
DH Oakley768 (768 bit, q Some(767)) peer check (PublicKey::from_bytes)      1014113 ops/s       1.0 us
DH Oakley768 (768 bit, q Some(767)) Group::validate (g^q)         4056 ops/s     246.6 us
DH Oakley1024 (1024 bit, q Some(1023)) keygen         1697 ops/s     589.3 us
DH Oakley1024 (1024 bit, q Some(1023)) agree         1662 ops/s     601.8 us
DH Oakley1024 (1024 bit, q Some(1023)) peer check (PublicKey::from_bytes)      1074504 ops/s       0.9 us
DH Oakley1024 (1024 bit, q Some(1023)) Group::validate (g^q)         1479 ops/s     676.1 us
DH Rfc5114_1024_160 (1024 bit, q Some(160)) keygen         9690 ops/s     103.2 us
DH Rfc5114_1024_160 (1024 bit, q Some(160)) agree         9843 ops/s     101.6 us
DH Rfc5114_1024_160 (1024 bit, q Some(160)) peer check (PublicKey::from_bytes)         9328 ops/s     107.2 us
DH Rfc5114_1024_160 (1024 bit, q Some(160)) Group::validate (g^q)        10799 ops/s      92.6 us
DH Modp1536 (1536 bit, q Some(1535)) keygen         600.4 ops/s      1.67 ms
DH Modp1536 (1536 bit, q Some(1535)) agree          602.0 ops/s      1.66 ms
DH Modp1536 (1536 bit, q Some(1535)) peer check (PublicKey::from_bytes)      1002104 ops/s       1.0 us
DH Modp1536 (1536 bit, q Some(1535)) Group::validate (g^q)        594.5 ops/s      1.68 ms
DH Modp2048 (2048 bit, q Some(2047)) keygen         250.4 ops/s      3.99 ms
DH Modp2048 (2048 bit, q Some(2047)) agree          253.6 ops/s      3.94 ms
DH Modp2048 (2048 bit, q Some(2047)) peer check (PublicKey::from_bytes)       999927 ops/s       1.0 us
DH Modp2048 (2048 bit, q Some(2047)) Group::validate (g^q)        253.1 ops/s      3.95 ms
DH Rfc5114_2048_224 (2048 bit, q Some(224)) keygen         2155 ops/s     464.1 us
DH Rfc5114_2048_224 (2048 bit, q Some(224)) agree         2218 ops/s     450.9 us
DH Rfc5114_2048_224 (2048 bit, q Some(224)) peer check (PublicKey::from_bytes)         2044 ops/s     489.2 us
DH Rfc5114_2048_224 (2048 bit, q Some(224)) Group::validate (g^q)         2017 ops/s     495.7 us
DH Rfc5114_2048_256 (2048 bit, q Some(256)) keygen         1685 ops/s     593.3 us
DH Rfc5114_2048_256 (2048 bit, q Some(256)) agree         1926 ops/s     519.1 us
DH Rfc5114_2048_256 (2048 bit, q Some(256)) peer check (PublicKey::from_bytes)         2050 ops/s     487.7 us
DH Rfc5114_2048_256 (2048 bit, q Some(256)) Group::validate (g^q)         1939 ops/s     515.8 us
DH Modp3072 (3072 bit, q Some(3071)) keygen          79.1 ops/s     12.64 ms
DH Modp3072 (3072 bit, q Some(3071)) agree           81.1 ops/s     12.33 ms
DH Modp3072 (3072 bit, q Some(3071)) peer check (PublicKey::from_bytes)       761269 ops/s       1.3 us
DH Modp3072 (3072 bit, q Some(3071)) Group::validate (g^q)         81.8 ops/s     12.22 ms
DH Modp4096 (4096 bit, q Some(4095)) keygen          15.0 ops/s     66.68 ms
DH Modp4096 (4096 bit, q Some(4095)) agree           31.5 ops/s     31.78 ms
DH Modp4096 (4096 bit, q Some(4095)) peer check (PublicKey::from_bytes)       715635 ops/s       1.4 us
DH Modp4096 (4096 bit, q Some(4095)) Group::validate (g^q)        9.367 ops/s    106.76 ms
DH Modp6144 (6144 bit, q Some(6143)) keygen         7.421 ops/s    134.75 ms
DH Modp6144 (6144 bit, q Some(6143)) agree          6.888 ops/s    145.17 ms
DH Modp6144 (6144 bit, q Some(6143)) peer check (PublicKey::from_bytes)       610967 ops/s       1.6 us
DH Modp6144 (6144 bit, q Some(6143)) Group::validate (g^q)        6.451 ops/s    155.02 ms
DH Modp8192 (8192 bit, q Some(8191)) keygen         3.185 ops/s    314.02 ms
DH Modp8192 (8192 bit, q Some(8191)) agree          3.581 ops/s    279.28 ms
DH Modp8192 (8192 bit, q Some(8191)) peer check (PublicKey::from_bytes)       409081 ops/s       2.4 us
DH Modp8192 (8192 bit, q Some(8191)) Group::validate (g^q)        2.752 ops/s    363.34 ms
FFDHE Ffdhe2048 keygen                               2011 ops/s     497.3 us
FFDHE Ffdhe2048 agree                                2063 ops/s     484.8 us
FFDHE Ffdhe3072 keygen                              840.3 ops/s      1.19 ms
FFDHE Ffdhe3072 agree                               786.8 ops/s      1.27 ms
FFDHE Ffdhe4096 keygen                              376.3 ops/s      2.66 ms
FFDHE Ffdhe4096 agree                               385.1 ops/s      2.60 ms
FFDHE Ffdhe6144 keygen                              153.7 ops/s      6.51 ms
FFDHE Ffdhe6144 agree                               160.7 ops/s      6.22 ms
FFDHE Ffdhe8192 keygen                               16.1 ops/s     62.29 ms
FFDHE Ffdhe8192 agree                                76.3 ops/s     13.11 ms
DH Oakley1024 validate_strong(4 rounds)             181.0 ops/s      5.52 ms   (n=1, min 5.52 ms, max 5.52 ms)
DH Modp2048 validate_strong(4 rounds)                26.9 ops/s     37.16 ms   (n=1, min 37.16 ms, max 37.16 ms)
DH Modp3072 validate_strong(4 rounds)               5.800 ops/s    172.42 ms   (n=1, min 172.42 ms, max 172.42 ms)
DH Modp4096 validate_strong(4 rounds)               3.396 ops/s    294.51 ms   (n=1, min 294.51 ms, max 294.51 ms)
DH Modp8192 validate_strong(4 rounds)               0.320 ops/s       3.12 s   (n=1, min 3.12 s, max 3.12 s)
DSA 1024/160 Parameters::new (g^q check)             9256 ops/s     108.0 us
DSA 1024/160 keygen                                 10126 ops/s      98.8 us
DSA 1024/160 sign                                    1913 ops/s     522.8 us
DSA 1024/160 verify                                  3231 ops/s     309.5 us
DSA 1024/160 validate_strong(4 rounds)              352.5 ops/s      2.84 ms   (n=1, min 2.84 ms, max 2.84 ms)
DSA 2048/224 Parameters::new (g^q check)             2042 ops/s     489.8 us
DSA 2048/224 keygen                                  2136 ops/s     468.1 us
DSA 2048/224 sign                                   466.5 ops/s      2.14 ms
DSA 2048/224 verify                                 865.0 ops/s      1.16 ms
DSA 2048/224 validate_strong(4 rounds)               61.3 ops/s     16.30 ms   (n=1, min 16.30 ms, max 16.30 ms)
DSA 2048/256 Parameters::new (g^q check)             1872 ops/s     534.3 us
DSA 2048/256 keygen                                  1879 ops/s     532.2 us
DSA 2048/256 sign                                   415.3 ops/s      2.41 ms
DSA 2048/256 verify                                 719.2 ops/s      1.39 ms
DSA 2048/256 validate_strong(4 rounds)               52.2 ops/s     19.14 ms   (n=1, min 19.14 ms, max 19.14 ms)

== post-quantum
ML-KEM-512 keygen                                   32247 ops/s      31.0 us
ML-KEM-512 encaps                                   30936 ops/s      32.3 us
ML-KEM-512 decaps                                   23668 ops/s      42.3 us
ML-KEM-768 keygen                                   21186 ops/s      47.2 us
ML-KEM-768 encaps                                   19304 ops/s      51.8 us
ML-KEM-768 decaps                                   10055 ops/s      99.5 us
ML-KEM-1024 keygen                                  12270 ops/s      81.5 us
ML-KEM-1024 encaps                                  13662 ops/s      73.2 us
ML-KEM-1024 decaps                                  10605 ops/s      94.3 us
ML-DSA-44 keygen                                    12044 ops/s      83.0 us
ML-DSA-44 sign (hedged, 64 B)                        6588 ops/s     151.8 us
ML-DSA-44 verify                                    12893 ops/s      77.6 us
ML-DSA-65 keygen                                     6365 ops/s     157.1 us
ML-DSA-65 sign (hedged, 64 B)                        1963 ops/s     509.5 us
ML-DSA-65 verify                                     7325 ops/s     136.5 us
ML-DSA-87 keygen                                     4359 ops/s     229.4 us
ML-DSA-87 sign (hedged, 64 B)                        2484 ops/s     402.6 us
ML-DSA-87 verify                                     4163 ops/s     240.2 us
SLH-DSA-SHA2-128s keygen                            9.867 ops/s    101.35 ms
SLH-DSA-SHA2-128s sign (deterministic)              1.572 ops/s    636.02 ms
SLH-DSA-SHA2-128s verify                             1876 ops/s     533.0 us
SLH-DSA-SHA2-128f keygen                            884.6 ops/s      1.13 ms
SLH-DSA-SHA2-128f sign (deterministic)               34.3 ops/s     29.15 ms
SLH-DSA-SHA2-128f verify                            642.6 ops/s      1.56 ms
SLH-DSA-SHA2-192s keygen                            7.140 ops/s    140.06 ms
SLH-DSA-SHA2-192s sign (deterministic)              0.722 ops/s       1.38 s
SLH-DSA-SHA2-192s verify                             1258 ops/s     794.6 us
SLH-DSA-SHA2-192f keygen                            487.6 ops/s      2.05 ms
SLH-DSA-SHA2-192f sign (deterministic)               10.9 ops/s     91.58 ms
SLH-DSA-SHA2-192f verify                            406.3 ops/s      2.46 ms
SLH-DSA-SHA2-256s keygen                             11.0 ops/s     90.65 ms
SLH-DSA-SHA2-256s sign (deterministic)              0.883 ops/s       1.13 s
SLH-DSA-SHA2-256s verify                            880.1 ops/s      1.14 ms
SLH-DSA-SHA2-256f keygen                            233.3 ops/s      4.29 ms
SLH-DSA-SHA2-256f sign (deterministic)               11.1 ops/s     90.14 ms
SLH-DSA-SHA2-256f verify                            408.9 ops/s      2.45 ms
SLH-DSA-SHAKE-128s keygen                           7.780 ops/s    128.53 ms
SLH-DSA-SHAKE-128s sign (deterministic)             0.846 ops/s       1.18 s
SLH-DSA-SHAKE-128s verify                            1150 ops/s     869.3 us
SLH-DSA-SHAKE-128f keygen                           540.2 ops/s      1.85 ms
SLH-DSA-SHAKE-128f sign (deterministic)              13.1 ops/s     76.29 ms
SLH-DSA-SHAKE-128f verify                           391.5 ops/s      2.55 ms
SLH-DSA-SHAKE-192s keygen                           5.597 ops/s    178.67 ms
SLH-DSA-SHAKE-192s sign (deterministic)             0.579 ops/s       1.73 s
SLH-DSA-SHAKE-192s verify                           800.7 ops/s      1.25 ms
SLH-DSA-SHAKE-192f keygen                           369.4 ops/s      2.71 ms
SLH-DSA-SHAKE-192f sign (deterministic)              11.1 ops/s     89.77 ms
SLH-DSA-SHAKE-192f verify                           242.0 ops/s      4.13 ms
SLH-DSA-SHAKE-256s keygen                           5.356 ops/s    186.72 ms
SLH-DSA-SHAKE-256s sign (deterministic)             0.547 ops/s       1.83 s
SLH-DSA-SHAKE-256s verify                           575.9 ops/s      1.74 ms
SLH-DSA-SHAKE-256f keygen                           137.8 ops/s      7.26 ms
SLH-DSA-SHAKE-256f sign (deterministic)             5.722 ops/s    174.77 ms
SLH-DSA-SHAKE-256f verify                           278.8 ops/s      3.59 ms

== hybrids and composites
TLS X25519MlKem768 client generate                   8084 ops/s     123.7 us
TLS X25519MlKem768 server encapsulate                5530 ops/s     180.8 us
TLS X25519MlKem768 client decapsulate                7576 ops/s     132.0 us
TLS SecP256r1MlKem768 client generate                5621 ops/s     177.9 us
TLS SecP256r1MlKem768 server encapsulate             3108 ops/s     321.8 us
TLS SecP256r1MlKem768 client decapsulate             5097 ops/s     196.2 us
TLS SecP384r1MlKem1024 client generate               1919 ops/s     521.0 us
TLS SecP384r1MlKem1024 server encapsulate            1051 ops/s     951.7 us
TLS SecP384r1MlKem1024 client decapsulate            2038 ops/s     490.7 us
SSH Mlkem768Nistp256Sha256 client generate           5086 ops/s     196.6 us
SSH Mlkem768Nistp256Sha256 server reply              3339 ops/s     299.5 us
SSH Mlkem768Nistp256Sha256 client finish             5447 ops/s     183.6 us
SSH Mlkem1024Nistp384Sha384 client generate          1813 ops/s     551.6 us
SSH Mlkem1024Nistp384Sha384 server reply             1178 ops/s     849.2 us
SSH Mlkem1024Nistp384Sha384 client finish            1812 ops/s     551.8 us
SSH Mlkem768X25519Sha256 client generate             8157 ops/s     122.6 us
SSH Mlkem768X25519Sha256 server reply                5280 ops/s     189.4 us
SSH Mlkem768X25519Sha256 client finish               8078 ops/s     123.8 us
OpenPGP MlKem768X25519 generate                      7905 ops/s     126.5 us
OpenPGP MlKem768X25519 encapsulate                   4850 ops/s     206.2 us
OpenPGP MlKem768X25519 decapsulate                   8058 ops/s     124.1 us
OpenPGP MlKem1024X448 generate                       2323 ops/s     430.5 us
OpenPGP MlKem1024X448 encapsulate                    1303 ops/s     767.5 us
OpenPGP MlKem1024X448 decapsulate                    2280 ops/s     438.6 us
OpenPGP composite MlDsa65Ed25519 generate            4141 ops/s     241.5 us
OpenPGP composite MlDsa65Ed25519 sign                1246 ops/s     802.7 us
OpenPGP composite MlDsa65Ed25519 verify              3225 ops/s     310.1 us
OpenPGP composite MlDsa87Ed448 generate              1775 ops/s     563.3 us
OpenPGP composite MlDsa87Ed448 sign                 567.6 ops/s      1.76 ms
OpenPGP composite MlDsa87Ed448 verify                1049 ops/s     953.0 us
```

Stateful hash-based signatures and the password hashes, second run (the first run stopped at the LMS sign row,
which had been written to reuse one-time keys; `bench_all` now signs 16 times from a fresh key):

```
operation                                           ops/s          time/op

== elliptic curves (keygen = public key from a scalar; sign = RFC 6979 + the sign-verify check when on)

== Edwards and Montgomery curves

== GOST R 34.10

== RSA (e = 65537; sign = PKCS#1 v1.5 SHA-256 over the CRT path with the fault check; verify = public)

== finite-field Diffie-Hellman and DSA

== post-quantum

== hybrids and composites
TLS X25519MlKem768 client generate                   8084 ops/s     123.7 us
TLS X25519MlKem768 server encapsulate                5252 ops/s     190.4 us
TLS X25519MlKem768 client decapsulate                6254 ops/s     159.9 us
TLS SecP256r1MlKem768 client generate                5184 ops/s     192.9 us
TLS SecP256r1MlKem768 server encapsulate             2935 ops/s     340.7 us
TLS SecP256r1MlKem768 client decapsulate             5359 ops/s     186.6 us
TLS SecP384r1MlKem1024 client generate               1853 ops/s     539.8 us
TLS SecP384r1MlKem1024 server encapsulate           998.0 ops/s      1.00 ms
TLS SecP384r1MlKem1024 client decapsulate            1607 ops/s     622.1 us
SSH Mlkem768Nistp256Sha256 client generate           4902 ops/s     204.0 us
SSH Mlkem768Nistp256Sha256 server reply              3141 ops/s     318.4 us
SSH Mlkem768Nistp256Sha256 client finish             4521 ops/s     221.2 us
SSH Mlkem1024Nistp384Sha384 client generate          2002 ops/s     499.6 us
SSH Mlkem1024Nistp384Sha384 server reply            946.6 ops/s      1.06 ms
SSH Mlkem1024Nistp384Sha384 client finish            1862 ops/s     537.0 us
SSH Mlkem768X25519Sha256 client generate             7962 ops/s     125.6 us
SSH Mlkem768X25519Sha256 server reply                4517 ops/s     221.4 us
SSH Mlkem768X25519Sha256 client finish               7072 ops/s     141.4 us
OpenPGP MlKem768X25519 generate                      7488 ops/s     133.5 us
OpenPGP MlKem768X25519 encapsulate                   4776 ops/s     209.4 us
OpenPGP MlKem768X25519 decapsulate                   7479 ops/s     133.7 us
OpenPGP MlKem1024X448 generate                       2235 ops/s     447.4 us
OpenPGP MlKem1024X448 encapsulate                    1242 ops/s     805.4 us
OpenPGP MlKem1024X448 decapsulate                    2289 ops/s     436.8 us
OpenPGP composite MlDsa65Ed25519 generate            3844 ops/s     260.1 us
OpenPGP composite MlDsa65Ed25519 sign                2275 ops/s     439.5 us
OpenPGP composite MlDsa65Ed25519 verify              2822 ops/s     354.3 us
OpenPGP composite MlDsa87Ed448 generate              1691 ops/s     591.3 us
OpenPGP composite MlDsa87Ed448 sign                 524.0 ops/s      1.91 ms
OpenPGP composite MlDsa87Ed448 verify                1065 ops/s     939.3 us

== stateful hash-based signatures
LMS H5 W8 keygen                                     10.5 ops/s     95.68 ms   (n=1, min 95.68 ms, max 95.68 ms)
LMS H5 W8 sign                                      788.3 ops/s      1.27 ms   (n=16, min 987.7 us, max 12.23 ms)
LMS H5 W8 verify                                    710.3 ops/s      1.41 ms
LMS H10 W4 keygen                                   2.711 ops/s    368.85 ms   (n=1, min 368.85 ms, max 368.85 ms)
LMS H10 W4 sign                                      6139 ops/s     162.9 us   (n=16, min 139.1 us, max 7.39 ms)
LMS H10 W4 verify                                    5800 ops/s     172.4 us
XMSS-SHA2_10_256 keygen                             0.505 ops/s       1.98 s   (n=1, min 1.98 s, max 1.98 s)
XMSS-SHA2_10_256 sign                                1238 ops/s     808.0 us   (n=16, min 681.9 us, max 6.92 ms)
XMSS-SHA2_10_256 verify                             941.5 ops/s      1.06 ms

== password hashing (documented parameters)
PBKDF2-HMAC-SHA-1 1000 iterations                    2146 ops/s     466.0 us
PBKDF2-HMAC-SHA-256 1000 iterations                  2060 ops/s     485.5 us
PBKDF2-HMAC-SHA-256 600000 iterations               2.706 ops/s    369.56 ms
PBKDF2-HMAC-SHA-512 1000 iterations                  1656 ops/s     603.8 us
scrypt N=2^10 r=8 p=1 (1 MiB)                       561.0 ops/s      1.78 ms   (n=3, min 1.77 ms, max 1.93 ms)
scrypt N=2^14 r=8 p=1 (16 MiB)                       22.8 ops/s     43.95 ms   (n=3, min 43.01 ms, max 50.35 ms)
scrypt N=2^15 r=8 p=1 (32 MiB)                       13.2 ops/s     75.56 ms   (n=3, min 67.07 ms, max 93.83 ms)
scrypt N=2^17 r=8 p=1 (128 MiB)                     4.028 ops/s    248.29 ms   (n=3, min 241.01 ms, max 270.77 ms)
Argon2id m=19 MiB t=2 p=1                            41.1 ops/s     24.31 ms   (n=3, min 24.21 ms, max 25.63 ms)
Argon2id m=64 MiB t=3 p=4                           7.094 ops/s    140.97 ms   (n=3, min 136.75 ms, max 144.63 ms)
Argon2id m=64 MiB t=1 p=1                            18.0 ops/s     55.58 ms   (n=3, min 55.35 ms, max 57.69 ms)
Argon2i m=19 MiB t=2 p=1                             36.8 ops/s     27.15 ms   (n=3, min 25.42 ms, max 27.71 ms)
Argon2d m=19 MiB t=2 p=1                             38.4 ops/s     26.07 ms   (n=3, min 25.57 ms, max 26.40 ms)
```

### Scaling (2x, 4x, 8x)

```
time of one call at n, 2n, 4n, 8n; exp = log2(t8n / tn) / 3 (1 linear, 2 quadratic, 3 cubic)

== linear in the input (n in octets)
SHA-256                                  n=65536     224.5 us   381.5 us   763.2 us    1.58 ms   x1.70 x2.00 x2.07   exp 0.94
SHA-512                                  n=65536     136.8 us   247.5 us   504.7 us    1.09 ms   x1.81 x2.04 x2.16   exp 1.00
SHA3-256                                 n=65536     165.3 us   328.6 us   651.3 us    1.30 ms   x1.99 x1.98 x1.99   exp 0.99
SHAKE256 squeeze                         n=65536     197.9 us   393.8 us   781.8 us    1.59 ms   x1.99 x1.99 x2.04   exp 1.00
BLAKE2b-512                              n=65536      79.8 us   137.3 us   264.1 us   568.0 us   x1.72 x1.92 x2.15   exp 0.94
BLAKE3                                   n=65536     113.5 us   177.2 us   356.2 us   716.9 us   x1.56 x2.01 x2.01   exp 0.89
HMAC-SHA-256 message                     n=65536     205.8 us   383.2 us   770.9 us    1.53 ms   x1.86 x2.01 x1.98   exp 0.96
HMAC-SHA-256 key                         n=65536     191.8 us   381.7 us   763.0 us    1.57 ms   x1.99 x2.00 x2.05   exp 1.01
AES-128-GCM seal                         n=65536     509.3 us   997.0 us    2.00 ms    4.00 ms   x1.96 x2.00 x2.00   exp 0.99
AES-128-GCM seal, aad only               n=65536     146.5 us   295.1 us   598.9 us    1.17 ms   x2.01 x2.03 x1.95   exp 1.00
ChaCha20-Poly1305 seal                   n=65536     142.9 us   276.8 us   561.2 us    1.13 ms   x1.94 x2.03 x2.02   exp 1.00
AES-CCM seal                             n=65536      2.90 ms    5.95 ms   11.91 ms   23.34 ms   x2.05 x2.00 x1.96   exp 1.00
AES-OCB3 seal                            n=65536     353.0 us   703.5 us    1.41 ms    2.81 ms   x1.99 x2.00 x2.00   exp 1.00
AES-SIV seal                             n=65536      3.26 ms    6.51 ms   12.97 ms   26.11 ms   x1.99 x1.99 x2.01   exp 1.00
AES-GCM-SIV seal                         n=65536     553.6 us    1.09 ms    2.30 ms    4.34 ms   x1.97 x2.10 x1.89   exp 0.99
AES-CBC enc                              n=65536      2.55 ms    5.10 ms   10.19 ms   20.86 ms   x2.00 x2.00 x2.05   exp 1.01
AES-CBC dec                              n=65536     393.9 us   769.5 us    1.55 ms    3.09 ms   x1.95 x2.01 x1.99   exp 0.99
AES-CTR                                  n=65536     356.6 us   710.8 us    1.44 ms    2.85 ms   x1.99 x2.03 x1.98   exp 1.00
AES key wrap                             n=8192       3.86 ms    7.79 ms   15.51 ms   30.85 ms   x2.02 x1.99 x1.99   exp 1.00
AES-CMAC                                 n=65536      2.55 ms    5.12 ms   10.39 ms   21.18 ms   x2.01 x2.03 x2.04   exp 1.02
UMAC-64                                  n=65536       9.5 us    17.9 us    35.0 us    75.5 us   x1.88 x1.95 x2.16   exp 1.00
Poly1305                                 n=65536      33.1 us    66.4 us   131.1 us   263.3 us   x2.01 x1.97 x2.01   exp 1.00
CRC-32                                   n=65536     232.5 us   469.3 us   928.6 us    1.92 ms   x2.02 x1.98 x2.07   exp 1.02
Ed25519 sign message                     n=16384     302.8 us   387.0 us   581.7 us   951.1 us   x1.28 x1.50 x1.64   exp 0.55
Ed25519 verify message                   n=16384     468.2 us   619.2 us   854.8 us    1.36 ms   x1.32 x1.38 x1.59   exp 0.51
ML-DSA-65 verify message                 n=16384     582.7 us   586.1 us    1.10 ms    1.08 ms   x1.01 x1.88 x0.98   exp 0.30

== key derivation: output length or cost parameter
SSH KDF SHA-256 (out octets)             n=1024       67.5 us   283.0 us   807.3 us    3.29 ms   x4.19 x2.85 x4.07   exp 1.87
TLS 1.2 PRF (out octets)                 n=1024       40.2 us    75.0 us   137.2 us   269.3 us   x1.87 x1.83 x1.96   exp 0.91
PBKDF2-SHA-256 (out octets)              n=32         46.1 us    84.6 us   168.9 us   373.3 us   x1.83 x2.00 x2.21   exp 1.01
PBKDF2-SHA-256 (iterations)              n=1000      480.1 us   874.7 us    1.69 ms    4.29 ms   x1.82 x1.93 x2.54   exp 1.05
PBKDF2-SHA-256 (password octets)         n=1024        8.4 us    11.0 us    23.3 us    29.0 us   x1.31 x2.12 x1.24   exp 0.60
PBKDF2-SHA-256 (salt octets)             n=1024        7.9 us    14.0 us    16.6 us    29.0 us   x1.77 x1.19 x1.75   exp 0.63
HKDF-SHA-256 expand (out octets)         n=128         2.2 us     4.0 us     7.3 us    14.8 us   x1.82 x1.83 x2.03   exp 0.92
Concat KDF (out octets)                  n=1024        8.0 us    14.7 us    27.9 us    57.8 us   x1.84 x1.90 x2.07   exp 0.95
PKCS#12 KDF SHA-256 (out octets)         n=256       183.0 us   371.3 us   676.5 us    1.36 ms   x2.03 x1.82 x2.02   exp 0.97
scrypt (N)                               n=4096       5.81 ms   11.46 ms   23.94 ms   64.86 ms   x1.97 x2.09 x2.71   exp 1.16
scrypt (p)                               n=1          1.71 ms    2.64 ms    5.39 ms   10.35 ms   x1.54 x2.04 x1.92   exp 0.86
Argon2id (m KiB)                         n=4096       4.80 ms    9.90 ms   19.70 ms   55.74 ms   x2.06 x1.99 x2.83   exp 1.18
Argon2id (t)                             n=1          2.95 ms    4.55 ms    8.16 ms   15.41 ms   x1.54 x1.79 x1.89   exp 0.79
Argon2id (p lanes, m fixed 32 MiB)       n=1         24.21 ms   23.33 ms   24.02 ms   23.56 ms   x0.96 x1.03 x0.98   exp -0.01

== big integers (n in bits)
Uint::mul (n x n)                        n=1024        0.6 us     1.3 us     3.8 us    13.5 us   x2.28 x2.89 x3.53   exp 1.51
Uint::mul (operands built before)        n=1024        0.2 us     0.8 us     3.1 us    11.5 us   x3.21 x3.97 x3.73   exp 1.86
Uint::rem (2n by n bits)                 n=1024       17.5 us    60.6 us   223.6 us   834.8 us   x3.46 x3.69 x3.73   exp 1.86
Uint::divrem (2n by n bits)              n=1024       17.3 us    60.4 us   226.6 us   909.1 us   x3.49 x3.75 x4.01   exp 1.91
Uint::mod_inverse                        n=1024       2.49 ms   14.65 ms  116.85 ms  794.12 ms   x5.89 x7.97 x6.80   exp 2.77
Uint::mod_exp (full-width exponent)      n=1024      511.7 us    3.68 ms   55.25 ms  268.69 ms   x7.18 x15.03 x4.86   exp 3.01
Uint::mod_exp_secret (full-width exponent) n=1024      545.0 us    3.78 ms   29.56 ms  238.29 ms   x6.94 x7.81 x8.06   exp 2.92
Uint::mod_exp (e = 65537)                n=1024       15.9 us    63.9 us   233.0 us   642.4 us   x4.02 x3.65 x2.76   exp 1.78
is_probable_prime(4 rounds), prime       n=1024       2.23 ms   15.15 ms  121.66 ms     1.08 s   x6.81 x8.03 x8.86   exp 2.97
RSA keygen (bits; median of 7)           n=512        3.17 ms    6.92 ms  157.84 ms  545.19 ms   x2.19 x22.81 x3.45   exp 2.48
RSA private op (bits 1024..8192 n/a: 1024 to 4096 x2) n=1024      227.5 us    1.39 ms    7.70 ms    8.31 ms   x6.12 x5.53 x1.08   exp 1.73
```

## Versus OpenSSL 3.5.6 (orders of magnitude only)

Ratio = OpenSSL / this crate; above 1 means this crate is slower. Both on the same machine, run once, so +/- 2x.

| primitive | this crate | OpenSSL | ratio |
|---|---|---|---|
| MD5, 64 KiB | 622 MB/s | 1254 | 2x |
| SHA-1 | 775 | 2325 | 3x |
| SHA-256 | 263 | 2348 | 9x (SHA-NI) |
| SHA-512 | 411 | 1229 | 3x |
| SHA3-256 | 377 | 601 | 1.6x |
| BLAKE2b-512 | 817 | 1610 | 2x |
| HMAC-SHA-256 | 302 | 2500 | 8x |
| ChaCha20-Poly1305 seal | 460 | 5170 | 11x |
| AES-128-ECB | 192 | 15219 | 79x (AES-NI against bitsliced) |
| AES-128-CBC encrypt | 23 | 1922 | 84x |
| AES-128-CTR | 104 | 12543 | 121x |
| AES-128-GCM seal | 116 | 17316 | 149x |
| AES-128-CCM | 18.6 | 2008 | 108x |
| AES-128-OCB3 | 163 | 12263 | 75x |
| AES-128-CMAC | 21 | 1667 | 79x |
| Camellia-128-CBC | 3.0 | 307 | 100x (table scan; OpenSSL has AES-NI-class code only for AES) |
| ARIA-128-CBC | 2.5 | 195 | 80x |
| 3DES-CBC | 0.16 | 45 | 280x (bitsliced DES) |
| P-256 ECDH | 7452/s | 23465 | 3x |
| P-256 ECDSA sign / verify | 2246 / 6435 | 58643 / 22603 | 26x / 3.5x (OpenSSL has a fixed-base table; ours also verifies) |
| P-384 ECDH, sign, verify | 2167, 657, 1854 | 1656, 1336, 2034 | 0.8x, 2x, 1.1x |
| P-521 ECDH, sign | 765, 254 | 693, 800 | 0.9x, 3x |
| X25519 / X448 | 14728 / 3114 | 41701 / 8691 | 2.8x / 2.8x |
| Ed25519 sign / verify | 4805 / 6039 | 48683 / 13818 | 10x / 2.3x |
| Ed448 sign / verify | 965 / 1458 | 5149 / 4514 | 5x / 3x |
| K-233, B-233 ECDH | 184, 196 | 7368, 4597 | 40x, 23x |
| K-571, B-571 ECDH | 15.8, 16.0 | 1003, 1082 | 63x, 68x |
| brainpoolP256r1 ECDH | 6527 | 3855 | 0.6x (faster than OpenSSL) |
| RSA-2048 sign / verify | 893 / 20.9k | 6440 / 128k | 7x / 6x |
| RSA-4096 sign / verify | 127 / 6169 | 1102 / 19.6k | 9x / 3x |
| RSA-2048 keygen (median) | 250 ms | about 34 ms | 7x |
| RSA-4096 keygen (median) | 4.9 s | about 310 ms | 16x |
| DSA 2048/256 sign / verify | 415 / 719 | 5504 / 7200 | 13x / 10x |
| FFDH 2048, 8192 (full-width exponent) | 253, 3.2 /s | 4525, 220 | 18x, 69x |
| ML-KEM-768 keygen, encaps, decaps | 21k, 19k, 10k | 52.6k, 60k, 51k | 2.5x, 3x, 5x |
| ML-DSA-65 keygen, sign, verify | 6.4k, 1.96k, 7.3k | 5.1k, 1.0k, 5.2k | 0.8x, 0.5x, 0.7x |
| SLH-DSA-SHA2-128s sign, verify | 1.6, 1887 | 3.6, 3366 | 2.3x, 1.8x |
| SLH-DSA-SHAKE-256s sign | 0.55 | 0.9 | 1.7x |

The rule "anything more than about 100x slower than the median ratio" does not fire. The median is about 8x for the
public-key operations and about 3x for the non-AES hashes. The outliers above it are the ones that are slow by
design (next section). Streebog (1.5 MB/s) and GOST R 34.11-94 (12 MB/s) have no reference here (OpenSSL's
`gost` engine is not installed); both are documented table-scan costs.

## Pathologies

Ordered by how surprising they are, not by size.

### 1. SSH key derivation was quadratic in the output length (fixed)

`sshkdf::derive` (RFC 4253 section 7.2: `K_n = HASH(K || H || K_1 || ... || K_(n-1))`) built a fresh hasher for
every block and re-hashed `K || H` and all the earlier blocks. Cost: 1 + 2 + ... + n block hashes. Measured
exponent 1.87 (`SSH KDF SHA-256 (out octets)`, 1024 to 8192 octets: 67.5 us, 283 us, 807 us, 3.29 ms); the 64 KiB
cell of the throughput table was 0.23 MB/s. Real SSH asks for under 200 octets, so nothing was ever hit, but the
function is public and takes any length. Fix in "Fixes made".

### 2. `Uint::divrem` is a bit-serial long division, so `rem`, `divrem` and `mod_inverse` are slow, and `mod_inverse` is cubic (not changed)

`bignum.rs` divides one bit at a time: `O(bits(dividend) x limbs(divisor))`, about 30 to 60 times slower than Knuth
algorithm D at these sizes. Measured: `rem` of a 2n-bit value by an n-bit one is 17.5 us at n = 1024; `mod_inverse`
(extended Euclid, one `divrem` and one `mod_mul` per step) has exponent 2.77 and costs 2.5 ms at 1024 bits and
794 ms at 8192 bits.

It is not changed because the fix (Knuth D, or a faster Euclid) branches on the data, and `divrem`, `rem` and
`mod_inverse` run on secret values in RSA key generation and key import (`p - 1`, `d = e^-1 mod lambda`, `q^-1 mod
p`), which the code already documents as variable-time on those paths. Making them faster is allowed by that
documentation but it is not "a small local change that stays constant-time in the value", which is the bar for this
pass. See "Ideas not done".

### 3. RSA key generation is dominated by Miller-Rabin and is a random search

2048 bits: median 250 ms (86 to 392 ms over five seeds); 3072: 600 ms; 4096: 4.9 s median (1.65 to 6.7 s over
three seeds). Cause: a candidate is sieved by 303 small primes (all below 2000), then each survivor costs
Miller-Rabin `mod_exp` of full width (cubic; `is_probable_prime` exponent 2.97). The expected number of
Miller-Rabin runs is about `ln(2^1024) / 2 / sieve survival` and each is a 1024-bit modexp of about 3 ms; the
spread is the geometric distribution of the search, not a defect. Fix of the sieve cost in "Fixes made". The
sieve limit is not raised: that would change which candidates reach Miller-Rabin, hence the RNG draws and the
keys a given seed produces (`random_prime` documents its bound).

### 4. Public `mod_exp` is no faster than `mod_exp_secret`

For a full-width exponent: 3.9 ms against 3.9 ms at 2048 bits. A sliding window would save 5 to 10% on the public
path only (verification with `e = 65537` is already about 17 squarings, 1.78 scaling exponent). Skipped.

### 5. ECDSA sign is about 3x ECDH, on every curve; on binary curves it is 3 to 3.6x

`sign` includes: the base-point multiplication (`k G`), the inversion and scalar arithmetic modulo n, then (with
`sign-verify`) `public_key_unchecked`, a second full constant-time base-point multiplication that derives the public key from the secret scalar, then the
verification (`u G + v Q`, the variable-time double multiplication, about 1.2-1.7x a multiplication). The probe
of this pass, binary curves, minimum of 25 calls:

| curve | public-key multiply | ECDH | sign (nonce given) | verify |
|---|---|---|---|---|
| K-233 | 3.98 ms | 4.04 | 18.0 | 6.7 |
| B-233 | 5.40 | 5.62 | 17.7 | 6.2 |
| K-283 | 9.84 | 9.51 | 29.9 | 10.6 |
| B-283 | 8.55 | 8.94 | 26.8 | 9.7 |
| K-409 | 25.6 | 22.5 | 86.8 | 28.7 |
| B-409 | 22.1 | 21.2 | 74.1 | 24.8 |
| K-571 | 57.4 | 54.3 | 205.6 | 71.6 |
| B-571 | 56.8 | 58.3 | 207.8 | 84.4 |

So sign = 3.3x to 3.7x one multiplication = multiply + self-check public key derivation (one more multiplication) +
verify + about 1 multiplication-equivalent for the inversion modulo n. The "B-233 sign 51 ms against ECDH 5 ms" in
the first full run was noise: the quiet run has 17.7 ms, like K-233. The files (`src/ecdsa*.rs`, `src/gf2m.rs`)
belong to other work, so this is report only: the `sign-verify` check could be given the public key instead of
recomputing it from the secret (one multiplication of three), and a verification that checks `R` against the
`k G` already computed would need no second multiplication at all. Neither changes an output.

#### 5a. The self-check can take the public key (2026-12-19)

`sign_deterministic_with_public` and `sign_with_nonce_with_public` (every ECDSA curve, prime and binary) run the same signing core and
the same `sign-verify` verification, but under a public key the caller holds, so the second base-point multiplication of item 5
is not done. The signature is byte for byte the plain one's; a public key that is not the signer's fails the check (an error, never
a skipped check). The plain signers keep deriving the key. `SecretKey` does not store its public key, so a saving needs a caller
that does (a signing key type that keeps `(SecretKey, PublicKey)`), which is why this is a new function and not a change of the
existing ones.

Measured with `tests/bench_all.rs` (two rows per curve, `sign` and `sign (public key in hand)`, in one process, release profile,
this machine shared with other jobs); `BENCH_FILTER="P-256,..."`, run 1 at the default 0.15 s cells, run 2 at `BENCH_SECS=0.5`:

| curve | sign, derived (ms) | sign, public key in hand (ms) | ratio | run |
|---|---|---|---|---|
| P-256 | 0.436 | 0.213 | 0.49 | 1 |
| P-256 | 0.450 | 0.314 | 0.70 | 2 |
| P-384 | 1.48 | 0.902 | 0.61 | 1 |
| P-521 | 3.73 | 2.84 | 0.76 | 1 |
| secp256k1 | 0.456 | 0.348 | 0.76 | 1 |
| K-233 | 15.8 | 10.9 | 0.69 | 1 |
| K-233 | 16.4 | 11.4 | 0.69 | 2 |
| B-233 | 17.0 | 10.8 | 0.63 | 1 |
| K-283 | 26.4 | 18.3 | 0.69 | 1 |
| B-283 | 27.3 | 16.4 | 0.60 | 1 |
| K-409 | 83.3 | 58.3 | 0.70 | 1 |
| K-409 | 85.2 | 54.7 | 0.64 | 2 |
| B-409 | 105.6 | 61.2 | 0.58 | 1 |
| B-409 | 71.9 | 53.8 | 0.75 | 2 |
| K-571 | 168 | 136 | 0.81 | 1 |
| B-571 | 150 | 118 | 0.79 | 1 |

The expected ratio is 2.3 / 3.3 = 0.7 (one multiplication of about 3.3 saved), and most rows are within the noise of that. The
P-256 pair is the example of the noise: 0.49 in one run, 0.70 in the other. The Montgomery prime curves show the saving least
reliably because their multiplication is only 0.13 ms and a scheduler tick is comparable. Not done: comparing against the `R = k G`
already computed, which would drop the verification's double multiplication as well; it is a different check from the one the
module documents (verify under the public key), so it would be a decision, not a speed fix.

The same round adds cofactor ECDH on the binary curves (`ecdh_cofactor`): `log2(h)` point doublings (2 for K, 1 for B) after the plain
multiplication, under 1 percent of it. The `ECDH (cofactor)` rows of `bench_public_key` were taken at a different load than the
`ECDH` rows (K-233 cofactor 3.19 ms against 5.06 ms in run 1), so they show only that nothing visible was added.

### 6. Serial modes run at a fixed 23 MB/s

AES-CBC encrypt, CMAC, CCM (its CBC-MAC half), SIV's S2V and key wrap encrypt one block at a time through a
bitsliced core that processes 8 blocks per pass, so 7 lanes are idle: ECB/CTR/GCM/OCB, which fill the lanes, run at
100 to 190 MB/s, the serial ones at 19 to 23 MB/s (key wrap at 0.7 to 1.95 MB/s because each of its 6n AES calls is
a separate pass with a fresh state). This is inherent to the design; the way out is a smaller bitsliced core for a
single block (fixslicing, 2 blocks per pass), recorded below.

### 7. By design, recorded

- CRC-32 is bit by bit and constant time: 260 MB/s.
- Camellia, ARIA, SEED, Kuznyechik, CAST-128 and Streebog scan the whole S-box table per lookup (`src/sbox.rs`):
  1 to 4 MB/s (Streebog 1.5, Kuznyechik about 1.4 including MGM).
- DES bitsliced: DES-CBC encrypt 0.54 MB/s, 3DES-CBC 0.16 MB/s (3DES decrypt and CTR 6 to 9 MB/s because they fill the lanes).
- MD2 13 MB/s and GOST R 34.11-94 12 MB/s are their own S-box walks.
- HKDF and `prf+` have an output limit, so the 64 KiB cell is "-".
- Diffie-Hellman over the MODP groups uses a full-width exponent, so a 2048-bit agree is 4 ms against 0.5 ms for
  the RFC 7919 and RFC 5114 groups with a short exponent; `Group::validate` (a `g^q` modexp) costs the same as an
  agree, and `validate_strong(4)` (two primality tests plus the safe-prime check) takes 5.5 ms at 1024 bits,
  37 ms at 2048, 172 ms at 3072, 295 ms at 4096 and 3.1 s at 8192. Nothing in the default path calls it.
- SLH-DSA small sets sign in 0.6 s to 1.8 s (128s, 256s with SHAKE); 128f in 29 ms. That is the parameter set,
  not the code: OpenSSL is 1.7x to 2.3x faster at it.
- scrypt: time scales with N (exponent 1.16, the memory traffic) and Argon2 with m (1.18), t and scrypt p linearly
  (0.8 to 0.9, with a fixed set-up cost); Argon2 lanes at a fixed total memory cost the same for p = 1 to 8
  (23.3 to 24.2 ms at 32 MiB), i.e. the lanes are run one after another in one thread (`no_std`), so p buys no
  speed here.
- PBKDF2-HMAC-SHA-256 at 600000 iterations (the OWASP figure): 0.37 s in the quiet run.

Linear as expected (exponent 0.9 to 1.1): every hash and XOF, HMAC (key and message), CMAC, Poly1305, CBC, CTR,
GCM, CCM, OCB3, SIV, key wrap, CRC-32, HKDF, concat KDF, TLS PRF, PBKDF2 (in iterations), PKCS#12 KDF. Quadratic
as expected: `mul` (1.86), `rem` and `divrem` (1.86 to 1.91). Cubic as expected: `mod_exp` (3.0),
`mod_exp_secret` (2.9), `is_probable_prime` (2.97). Not as expected: SSH KDF (fixed), `mod_inverse` (2.77 where
quadratic would be right).

## Fixes made

Both are outputs-identical, not on a path that is constant-time in a secret, small, and measured.

### A. `src/sshkdf.rs`: SSH KDF linear in the output length

One running hasher holds `K || H`; block 0 finishes a copy after adding the letter and the session id, block i > 0
finishes a copy of the running hasher, and each block is then absorbed into it (the hasher is `Clone` and wipes on
drop; the `Secret` guard on the key so far is kept, so `the_key_so_far_is_wiped` still counts what it counted).
Bit-identical by construction and by test: `the_running_hasher_is_the_rfc_construction` builds the RFC 4253
7.2 sequence the long way for ten blocks and compares 11 lengths from 0 to 320 octets, and the existing sshkdf
vectors in `tests/crosscheck_sym.rs` pass.

| row | before | after |
|---|---|---|
| `SSH KDF SHA-256 (out octets)` n = 1024, 2048, 4096, 8192 | 67.5 us, 283 us, 807 us, 3.29 ms (exp 1.87) | 10.0 us, 22.0 us, 53.4 us, 101.9 us (exp 1.11) |
| 64 KiB cell | 0.23 MB/s | 100 MB/s |
| 1 KiB cell | 15.1 MB/s | 100 MB/s |

Mutation check: with `running.update(d)` removed the new test fails (and `the_key_so_far_is_wiped` still passes
because it checks the guard, not the bytes); with the line restored it passes.

### B. `src/rsa/keygen.rs`: the small-prime sieve takes 32 bits at a time

`random_prime` computed `c mod sp` for each of the 303 small primes by folding the candidate one octet at a time
with a `u32` remainder. `rem_be` now folds 32-bit words into a `u64` remainder (the leading `len % 4` octets
first): same value, a quarter of the divisions, same early exit, same RNG draws, so the same keys come out for a
given seed. Probe, 20000 random 1024-bit candidates: 27.4 us per candidate by octets, 6.7 us by words, with the same
survivor count (2997). `rem_be_matches_the_octet_loop` compares the new function with the old loop for lengths 1 to
39 and every prime of the sieve; the existing RSA tests (deterministic seeds) pass. It was already documented as
variable-time on the secret candidate; the word loop has the same data dependence (the early exit) and no more.

| row (A/B of the two release binaries, same machine, back to back) | before | after |
|---|---|---|
| RSA-1024 keygen, median of 30 calls, 5 repeats (ms) | 53.2, 21.0, 18.6, 20.8, 25.5 (median 21.0) | 18.6, 17.2, 17.4, 18.6 (median 17.9) |
| RSA-2048 keygen, median of 5 calls, 5 repeats (ms) | 456, 180, 223, 207, 222 | 191, 218, 285, 179 |

About 15% at 1024 bits, which matches the model (the sieve is about 29% of a 1024-bit prime search and 11% at 2048
bits); the 2048-bit change is inside the noise and is not claimed. Mutation check: with the word loop changed to take
`head = 0` the new test fails.

## Ideas not done

- Knuth algorithm D `divrem` (and a Montgomery-based or binary-GCD `mod_inverse`): removes the cubic `mod_inverse`
  and the 30 to 60x `rem`. `bignum.rs` documents `divrem` and `mod_inverse` as branching on their operands, so
  the variable-time use on secret values in RSA key generation and import (`crt_key.rs`, `keygen.rs`) is already a
  known cost of those paths, and a faster one is a decision about it, not a speed fix.
- Public-path sliding-window `mod_exp`: 5 to 10%, public exponents only.
- `Mont::new` computes `R mod n` with k*64 masked doublings and a `Vec` allocation per doubling: minor, only
  visible in key import.
- CTR: `increment` per block and a byte-wise `xor_into` (BATCH = 32): CTR is 104 MB/s against ECB 190 MB/s, so up
  to about 1.8x is in the counter and the xor. Data-independent, but not done: the gain was not measured here.
- Fixslice or a 2-lane single-block AES for the serial modes (CBC, CMAC, CCM, SIV, key wrap): up to 4x on those.
- ECDSA (prime and binary) sign: the `sign-verify` check can be handed the public key (done, item 5a, as
  `*_with_public`); checking against the computed `R` would drop a second multiplication-equivalent and is not done.
- A fixed-base comb table for the generator (what OpenSSL has for P-256 sign, 26x): trades memory for time, and a
  table lookup indexed by secret bits is a constant-time design question for another pass.
- RSA keygen: a larger sieve changes the RNG consumption and the keys of a seed, so it is a compatibility decision.
- Argon2 `p` lanes on threads: `no_std`, so not in this crate.

## Miri

`bench_all` is ignored under Miri (`cfg_attr(miri, ignore)`) and by default. The new unit tests
(`rem_be_matches_the_octet_loop`, `the_running_hasher_is_the_rfc_construction`) are small. Nothing else was added
that is too slow for Miri.
