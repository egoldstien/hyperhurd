# Project Wycheproof vectors, delta (RSA, ECDSA P-384/SHA-512)

Derived from Project Wycheproof, <https://github.com/C2SP/wycheproof>, Apache-2.0 (licence text:
`../wycheproof/LICENSE-wycheproof-apache-2.0`, copied unchanged from the same repository; no NOTICE file exists). Commit
`c0cfeee0654850a5f407628a00381e6e685227cd`. These five files add key-size and hash combinations that `../wycheproof/` does
not carry. They use a simpler line format than that directory (read by `tests/wycheproof_extra.rs`):
`#` provenance, `G<TAB>key=value...` opens a group, `T<TAB>tcId=..<TAB>result=..<TAB>flags=..<TAB>comment=..<TAB>field=hex...`.
Modification (Apache-2.0 section 4b): converted from JSON by a one-off script kept outside the repository
(`D:\reference\c2sp\wycheproof\convert.py`, SHA-256 `12375f3384cf24da82cfe66ebe301bfae2b52b49a1fdacdafff29224885bc43b`); keys are
taken from the `publicKey`/`privateKey` hex fields (DER, PEM and JWK dropped), leading zero octets of integers stripped;
the ECDSA file keeps the first 2 cases per (result, flags, comment). The first line of each file names its source file
and that file's SHA-256; every case keeps its upstream `tcId`.

| Source (`testvectors_v1/`) | SHA-256 | cases | bytes |
|---|---|---|---|
| `ecdsa_secp384r1_sha512_test.json` | `f10d206fbf6fce76cac0b44df6f1fbcd2b1474caff1008e59dcb3d0a2404c744` | 364 of 542 | 138694 |
| `rsa_pkcs1_3072_test.json` | `787fc1718836e44e808b07d02a2c8fba85423f6ecc893a385f633fda61174b68` | 67 of 67 | 125997 |
| `rsa_pss_4096_sha256_mgf1_32_test.json` | `3b0b38d24a7cc319d2a0b5f94caadbec6ad6c4e6f31cd4c5957f1ec73a7c7d12` | 108 of 108 | 122133 |
| `rsa_signature_2048_sha384_test.json` | `eafea11cd1f890782b7dce936b41ec4072efd861f93aa13b8cbb4f2f9ec8a587` | 258 of 258 | 160824 |
| `rsa_signature_4096_sha256_test.json` | `2665216e24610c34475c1dd9162f030b89c9598eb023fb35040a9d328e20d82e` | 258 of 258 | 292451 |
