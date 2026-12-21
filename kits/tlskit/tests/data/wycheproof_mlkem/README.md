# Project Wycheproof ML-KEM vectors, reduced

Third-party test vectors from Project Wycheproof (C2SP), <https://github.com/C2SP/wycheproof>, licensed Apache-2.0
(`LICENSE-wycheproof-apache-2.0` is the licence text of that repository, copied unchanged, SHA-256
`49bbe9114e49214df2ccc324cb3ac8d1d1aa1c3a0947f94c286765e86647b32e`). They are DATA used by `tests/mlkem.rs` (`wycheproof_*`), not a
dependency. They were not produced by this crate. `tlskit` itself is Apache-2.0 as well.

## Provenance

- Source: the checkout at `D:\reference\c2sp\wycheproof` (outside this repository), commit
  `c0cfeee0654850a5f407628a00381e6e685227cd`, the same as `tests/data/wycheproof/README.md` records. Files read:
  `testvectors_v1/mlkem_{512,768,1024}_{test,encaps_test,keygen_seed_test,semi_expanded_decaps_test}.json`.
- Source SHA-256: `mlkem_512_test` `2ae3098c7391c28288b4e11bda979f98574654b3ecd7e21235bb5a7064fb84fb`, `mlkem_512_encaps_test`
  `05220fa0b60a45d3379c0fa306ba1cf6621cc7aa5efea9d1662fbc7b1669d65d`, `mlkem_512_keygen_seed_test`
  `f7770c2d16e07bbfaea6c14049b1281c84a83bb160a84e8a7a425bac1114e216`, `mlkem_512_semi_expanded_decaps_test`
  `784b9661232c286ed10061dc0a4251cb5b175af682069a225b5e0a37f111939f`, `mlkem_768_test`
  `2f2ad529335f152b05128713409ec95193213087f28216c8485b9d401d0628b6`, `mlkem_768_encaps_test`
  `5a2d835d4ad3451dd723ede9c940a8ce9f156d711f44ba464a2af39b32bec7db`, `mlkem_768_keygen_seed_test`
  `00d8aee5dae124693c9ccf377081fe9a9d29f706224bef1504e0af2f57c73ea4`, `mlkem_768_semi_expanded_decaps_test`
  `0ff4a98395f7ee7509d81c18d65617ea4f12864adeccfa1d5c492b56f4fa218b`, `mlkem_1024_test`
  `4855719af1780c20b5cc3627cb433890c51e4505a629deaa61b4ffd72572c1f7`, `mlkem_1024_encaps_test`
  `93829243f52a87f9b2cfd3f35a441c7f143e4126c2502310d6827ca5132e5179`, `mlkem_1024_keygen_seed_test`
  `6366653836bff35eb5cb56b96dcbb82b4024b217005a503ee96ff79fcb08de69`, `mlkem_1024_semi_expanded_decaps_test`
  `1444097a4e70daf999cf19efdcd96d23e717201da1ada05f2c9fc6134bc059e8`.
- Reducer: `trim_mlkem_wycheproof.py`, kept outside the repository at `D:\reference\c2sp\tools\` (SHA-256
  `a0f7d0182eaba7917f94fce5726a3066b12d5553c07a8dd9517a2e826c388f39`), run as
  `python -I trim_mlkem_wycheproof.py D:\reference\c2sp\wycheproof tests\data\wycheproof_mlkem`. Deterministic.
- Modification notice (Apache-2.0 section 4): the JSON was reduced. Per group, the first 4 cases of every comment (digits in the
  comment ignored) are kept and every case that carries a flag is kept; the keys `algorithm`, `notes` and `testGroups` are kept
  (with `source_file`, `numberOfTestsInSource`, `numberOfTestsKept` added) and the other top-level keys dropped. No value was changed.
  Kept: `mlkem_*_test` 50 to 52 of about 200 cases per set, `*_encaps_test` 39 to 47 of about 265, `*_keygen_seed_test` 4 of 100,
  `*_semi_expanded_decaps_test` all 9.
- Output SHA-256: `mlkem_512_test` `2e3812719ee8cdd3630b820407770ff198123ba675b0622283e431fa981c8ede`, `mlkem_512_encaps_test`
  `907364b6dd565baecc66940be2d3c8f970f36ae95be72151d4d27f048318bc9e`, `mlkem_512_keygen_seed_test`
  `a58bee176e51e360469969d8317a738b0378d206e30130962fe85d2bb175eab9`, `mlkem_512_semi_expanded_decaps_test`
  `41bedfda77ac9bed738b93fe1be9b843d387240bfb86783ed34d1cb9c89901f2`, `mlkem_768_test`
  `14e90fc0215c5349e8f886d0f26a204097b392f3438134e96316a3c70b8d4649`, `mlkem_768_encaps_test`
  `22d66a00aac2f43520f7a642b91ae7394ba7865177e49cc2abb11a36a1d58a4f`, `mlkem_768_keygen_seed_test`
  `dd5fd91610cae729d44b6ff063c8a7eb38afe57536144e2969231337ead289e0`, `mlkem_768_semi_expanded_decaps_test`
  `e41ee7c54f4154b4a8b9769d0fe66da5d47617563e1ef029017a0cd60db248c7`, `mlkem_1024_test`
  `23e8cfa1e2dedd927586dd2b1a7ac4c84d592589427b48d8d196d320a343fc7b`, `mlkem_1024_encaps_test`
  `1787d469680e33e2246689b529ee2aa903d7840cbd8a99568e56aad672abf8dd`, `mlkem_1024_keygen_seed_test`
  `5131d3380dcc3ae2a6357e866d93864a045e7a694f141543dc242e6d117e7b94`, `mlkem_1024_semi_expanded_decaps_test`
  `eb40b945b787f615985a468974d749c2037efb37e5548af3d6c796ff82bfbbc8`.

## What the files cover

`mlkem_N_test` (`MLKEMTest`): a 64-octet seed `d || z`, the encapsulation key, a ciphertext and the expected key, including random and
bit-flipped ciphertexts (implicit rejection), the `Strcmp` and `MalleableCiphertext` flags, seeds of the wrong length and
ciphertexts of the wrong length (`invalid`), and seeds that make `SampleNTT` reject often or produce zero or large matrix entries.
`*_encaps_test`: `(ek, m)` to `(c, K)`, and keys that are not reduced (`ModulusOverflow`), too short or too long (`invalid`).
`*_keygen_seed_test`: seed to `(ek, dk)`. `*_semi_expanded_decaps_test`: expanded decapsulation keys, valid and with the wrong length
or a corrupted hash or embedded key, ciphertexts of the wrong length.
