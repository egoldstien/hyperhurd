# The SSH ciphers (round 13, 2026-12-19)

Blowfish, IDEA, Twofish, Serpent, `bcrypt_pbkdf` and the OpenSSH ChaCha20-Poly1305 construction, built for `sshkit`. The standing rule
applies: cryptokit implements what protocols use; refusals belong in `Policy` and `fips-mode`, not in the primitives.

## What was built

| Feature | Module | Type | Keys | In `default` | Constant time |
|---|---|---|---|---|---|
| `blowfish` | `blowfish` | `Blowfish` (`BlockCipher`, 8-octet block) | 4 to 56 octets | no (`full`) | **no** |
| `bcrypt-pbkdf` (needs `blowfish`, `sha2`) | `bcrypt_pbkdf` | `bcrypt_pbkdf(password, salt, rounds, out)` | n/a | no (`full`) | **no** |
| `idea` | `idea` | `Idea` (8-octet block) | 16 octets | no (`full`) | yes |
| `twofish` | `twofish` | `Twofish` (16-octet block) | 16, 24, 32 octets | yes | yes |
| `serpent` | `serpent` | `Serpent` (16-octet block) | 16 to 32 octets (short keys padded) | yes | yes |
| `ssh-chacha` (needs `chacha`) | `sshchacha` | `SshChaCha20Poly1305` | 64 octets | yes | as `chacha` |

ECB, CBC and CTR (and CFB and OFB where `aes` is on) come from the existing mode modules; no mode was rewritten. The `cbc` module's
`cfg` list and the `sbox` list in `src/lib.rs` gained the new features.

## Evidence

No source served by `primarysource` defines any of these algorithms (`docs/sources.md`, "Round 13"). RFC 4253 section 6.3 and RFC 4344
section 4 give the SSH names and the counter rule, nothing else. So every claim here rests on **oracle data** (`docs/vectors.md`):

* **Blowfish**: two independent libraries (`cryptography`, pycryptodome) asserted equal by the generator, 102 rows, every key length
  from 4 to 56. The 1042 constants are **computed from pi** by `tests/data/blowfish_pi.py`, not copied.
* **IDEA**: OpenSSL 3.5.6 only.
* **Twofish and Serpent**: GNU Nettle only (one implementation; libgcrypt did not load under the native Python on this machine).
* **bcrypt_pbkdf**: Python `bcrypt.kdf` (23 rows) and four **real OpenSSH 10.3p1 `ssh-keygen` private-key files** that decrypt only if
  the KDF, Blowfish, the mode and (for `chacha`) the cipher are all right. This is the strongest evidence in the round.
* **chacha20-poly1305@openssh.com**: the key-file path (`aad_len` 0) decrypts a real `ssh-keygen` key. The **packet path** (header key
  = second 32 octets, length encrypted at counter 0, nonce = 4 zero octets then the 64-bit sequence number big-endian, tag over the
  ciphertext length and payload) is tested only against a composition of Python ChaCha20 and Poly1305 written from the same
  recollection, so it proves the code does what was intended and **nothing about OpenSSH**. The first captured OpenSSH packet should
  be added to `tests/ssh_ciphers.rs`.
* Serpent's byte order (octets read as little-endian words, the order Nettle uses) is a convention of the oracle. Whether other
  implementations, or SSH peers, use the same order was not checked and no served text says; it is documented in the module.

## Mutation checks

27 single-line mutations, each made in the worktree, run against `tests/ssh_ciphers.rs` and `tests/hash.rs`, then restored (the `src`
tree was compared with a backup afterwards: identical). All 27 were killed:

* Blowfish: round function (OR for XOR), key word offset, salt offset in the bcrypt expansion, decryption whitening, one pi word.
* Twofish: one `q0` and one `q1` 4-bit table entry, one MDS element, one RS element, the subkey rotation, the 192-bit key's
  extra layer.
* Serpent: one S-box entry, the linear-transform rotation, phi, the short-key padding bit.
* IDEA: the key-schedule rotation, the zero-means-65536 rule, the decryption key swap.
* bcrypt: 63 instead of 64 expansions, big-endian output words, the stride interleave, the round XOR accumulation.
* sshchacha: payload counter, header key used for the main key, little-endian nonce, tag check removed, tag not covering the length.

A mutation of a Blowfish key-schedule line was
killed by the key-file tests as well as by the KDF rows, so a Blowfish error cannot hide in the cipher alone.

## Not built, and limits

* Twofish keys other than 16, 24 and 32 octets (SSH names only these sizes; shorter keys were not attempted).
* 3IDEA, Serpent variants other than the AES-submission one, Blowfish-compat crypt(3) (`$2a$`): not asked for, no source.
* `bcrypt_pbkdf` output above 512 octets is accepted (to 1024, as OpenBSD) but not checked against any oracle.
* A second oracle for Twofish, Serpent and IDEA.
* Miri: see the shard list in `.github/workflows/assurance-miri.yml`; the oracle-row and bcrypt tests are slow under Miri.
