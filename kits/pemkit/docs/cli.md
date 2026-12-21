# The `pemkit` command line

`extras/pemkit-cli` builds the binary `pemkit` over the library (`pemkit`) and the decryption extra (`pemkit-crypt`). It is a
detached package (own `Cargo.toml`, empty `[workspace]` table) that needs `tlskit` and `berkit` checked out beside this
repository, like `pemkit-crypt` (`docs/notes/pemkit-crypt.md`). Build and run it from its directory:

```sh
cd extras/pemkit-cli
cargo build --release          # target/release/pemkit
cargo run -- inspect ../../tests/data/p256.pk8.pem
```

Nothing is installed or published (`publish = false`, `docs/notes/packaging.md`). Arguments are parsed by hand with `std`; the
package has no dependency beyond the three first-party crates.

## Commands

    pemkit inspect     [--max-input N] [FILE|-]
    pemkit check       [--max-input N] [FILE|-]
    pemkit fingerprint [--max-input N] [FILE|-]
    pemkit convert     --to der|pem|pkcs8 [--label LABEL] [--index N] [--output DEST] [--max-input N] [FILE|-]
    pemkit decrypt     (--password-env VAR | --password-file FILE | --password-stdin) --output DEST
                       [--max-iterations N] [--max-input N] [FILE|-]
    pemkit help | --help | --version

`FILE` is read as PEM text when it holds a `-----BEGIN ` line and as one DER structure otherwise; no `FILE`, or `-`, is standard
input. `--max-input` caps the octets read (default 16 777 216 = 16 MiB, at most 1 GiB); one octet over the cap is refused.

- **`inspect`** prints one line per block: `N: LABEL (L octets) - description`. A key block's description names the algorithm
  and the curve (`P-256 (secp256r1)`) or the modulus size, never any key octet. A certificate gets its label and length only
  (certificate parsing belongs to `x509kit`). An `ENCRYPTED PRIVATE KEY` and a legacy `Proc-Type: 4,ENCRYPTED` block are named
  and not opened. PEM text is read leniently (text between blocks is ignored); a DER file is described by trying the key
  readers.
- **`check`** validates and prints nothing on success. PEM text is read strictly (RFC 7468, only blank lines between blocks);
  each key or public key block must be a well formed instance of what its label says (an `ENCRYPTED PRIVATE KEY` must be an
  `EncryptedPrivateKeyInfo`, a `PRIVATE KEY` must not be one); other labels are opaque octets. A failure names the block and
  the typed error (which never carries input octets).
- **`fingerprint`** prints `sha256:<hex>  N: LABEL` for every key block: the SHA-256 of the DER `SubjectPublicKeyInfo`
  (`pemkit::spki::write_der`, canonical DER). A private key is hashed through its public half: always for RSA, for an EC or
  RFC 8410 key only when the file carries the optional public key (computing it needs curve arithmetic, which pemkit does not
  contain: exit 1 with a message). The SHA-256 is `tlskit`'s (the one reason for that dependency).
- **`convert --to der`** writes the DER of one block; **`--to pem`** writes PEM (DER input needs a label: the recognised key
  structures are labelled automatically, anything else needs `--label`; PEM input is re-wrapped block by block); **`--to pkcs8`**
  writes any private key (PKCS 8, PKCS 1, SEC1) as a `PRIVATE KEY` PEM in strict DER. A bundle needs `--index N` (1-based) unless
  the target is `--to pem`. An encrypted key is refused with a pointer to `decrypt`.
- **`decrypt`** reads a PBES2 `ENCRYPTED PRIVATE KEY` or an OpenSSL legacy AES-CBC PEM (through `pemkit-crypt`) and writes the
  key as a `PRIVATE KEY` PKCS 8 PEM (a legacy RSA or EC key is re-encoded as PKCS 8). A first key that is not encrypted is
  refused (exit 1), not copied. `--max-iterations` lowers or raises the PBKDF2 cap (default 2 000 000).

## Secrets

- **No password on the command line.** There is no `--password` option, and any option beginning `--pass` (or `-p`) is
  refused with a fixed message that does not repeat the argument. A password comes from exactly one of:
  `--password-env VAR` (the **name** of an environment variable), `--password-file FILE` or `--password-stdin` (one line; then
  the key must come from a `FILE`). One trailing `\n` or `\r\n` is dropped; an empty password, an unset variable, a missing
  file, a non-UTF-8 password and one over 4096 octets are refused (exit 2). The environment variable stays in the process
  environment for its lifetime (the standard library has no safe way to remove it): prefer a file or standard input where that
  matters. Keep a password file owner-only; the CLI does not check its permissions.
- **Key material is written only where `--output` says.** `decrypt` requires `--output DEST`; `convert` requires it when the
  result is a private key (also for DER of unknown content, which may be a key: a `--label` naming a non-private block type
  lifts that). `DEST` is a file, created new (an existing file is **never** overwritten) with mode 0600 on Unix, and removed
  again if the write fails, or `-` for standard output, refused when standard output is a terminal. On Windows the file gets the
  directory's inherited permissions (the standard library has no owner-only creation there): put it in a protected directory.
- Binary output (`--to der`) is never written to a terminal either.
- No message carries input octets, a password or a key: errors are fixed text, the typed errors of the libraries (which carry
  none) and labels or file names made printable (non-graphic characters become `?`, at most 64 characters). A panic prints
  one fixed line (`internal error`) and no payload, location or backtrace text, because the default message can carry data.
- Memory: the input buffer, the password and decrypted output are wiped when dropped (best effort, as everywhere in pemkit: a
  growing buffer can leave earlier copies behind, and the operating system can page memory out). Input is read once, capped,
  and output is bounded by the input.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success (`check`: the input is well formed) |
| 1 | the input was read and refused: malformed or unsupported, wrong password or damaged data, not encrypted, nothing to fingerprint, over the input cap, a failed check |
| 2 | a usage error, an I/O error (cannot open, create or write), a refused destination (a terminal, an existing file, no `--output`), a bad password source, or an internal error (a panic) |

## Tests and gates

`extras/pemkit-cli/tests`: `golden` (every subcommand on the repository's OpenSSL fixtures; the fingerprint values were computed
independently with Python's `hashlib`), `secrets` (password sources, argv refusal, output rules, no-leak scan), `hostile` (every
prefix and single-bit flip of every fixture, as PEM and as DER, depth bombs, 17 MiB file, escape sequences, run in process under
`catch_unwind` and through the binary). The mutation record is `docs/notes/mutations-cli.md`. Gates, from `extras/pemkit-cli`:
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`,
`cargo +1.85 build`; CI job `cli`.

## Not done

Reading a password from a terminal prompt (it needs raw terminal control, which `std` lacks); writing an encrypted key
(encryption is not built anywhere in this family); `--format json`; installing. The Unix mode 0600 path was written and read but
**not run** (the work was done on Windows); the Windows permission behaviour above is the documented one.
