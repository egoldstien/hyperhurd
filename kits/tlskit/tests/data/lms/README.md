# LMS and HSS test data

Everything here is read by `tests/lms.rs`. Nothing is generated at test time and nothing runs an outside tool.

## `acvp/` (NIST ACVP, independent of this crate)

Copied byte for byte (CRLF line ends as served) from the public repository <https://github.com/usnistgov/ACVP-Server>,
commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01), directory `gen-val/json-files/`, downloaded on 2026-12-06 into
an empty directory outside this repository (a sparse clone):

| file here | source file | SHA-256 |
|---|---|---|
| `sigver_1.0_prompt.json` | `LMS-sigVer-1.0/prompt.json` | `e3e1d1f8eed6c98d06cb050b03a7c38ab5e925b32512c36080163ebb6d540840` |
| `sigver_1.0_expected.json` | `LMS-sigVer-1.0/expectedResults.json` | `a42abe48a44245c19611a2e322b175eb01f3ef66f36e788081b14e2fda90c0c9` |
| `sigver_sp800-208_prompt.json` | `LMS-sigVer-SP800-208/prompt.json` | `5af156f9f7ef3612ffcaedd19073c1e400ad73bad43e06a38089b764c0539b9c` |
| `sigver_sp800-208_expected.json` | `LMS-sigVer-SP800-208/expectedResults.json` | `79821ba33a70ce63599c85da7577671cd6d08d6afb1e54f950e1ee6e8528f703` |
| `keygen_1.0_prompt.json` | `LMS-keyGen-1.0/prompt.json` | `96dc8325e96dab6f4e7bfdca48773203bef66ba4f672a128714917564ed5f640` |
| `keygen_1.0_expected.json` | `LMS-keyGen-1.0/expectedResults.json` | `a2e316e3359b732b8a9db18edb421828ee66e64959ccb657b739474f3dcfac50` |

The sigVer files hold bare LMS public keys and bare LMS signatures (no HSS level count) with a verdict per test
(`testPassed`); the groups cover `LMS_SHA256_M24_H5` and `_H10` with `LMOTS_SHA256_N24_W1` and `_W2`. The keyGen file holds a
`seed` and an `i` per test and the expected LMS public key (the pseudorandom derivation of RFC 8554 Appendix A). The files were read
only for these fields; the sigGen files were not downloaded into the repository (a signer's randomizer is not reproducible).
ACVP has no XMSS or XMSS^MT algorithm: there is no ACVP evidence for `xmss`.

## `rfc_vectors.txt` (the published RFC test vectors)

Lines are `name<TAB>hex`. Extracted by a script kept outside the repository from the text of the local RFC mirror
(`D:/reference/rfc/mirror/rfc/rfc8554.txt`, sha256 `d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055`, and
`rfc9858.txt`, sha256 `87562eee1657467b218c448c608e4605aa1149583e4f2fbf6f3fedfbd000360d`) by taking the value column of the fields
of RFC 8554 Appendix F (test cases 1 and 2) and RFC 9858 Appendix A (A.1 to A.4) in order and concatenating them. The totals
agree with the sizes the formats imply (for example test case 1 of RFC 8554: `4 + (4 + 1292 + 56) + 1292 = 2644` octets).
`rfc9858_a3` is the vector the erratum 8749 calls SHAKE256/256, not SHA-256/256 as its heading says; the ASCII rendering of the
messages in the RFC has erratum 8896 (the hex is correct and is what is used).
