# pekit

Read-only, sans-I/O PE/COFF reader: headers, the section table, the data directories, the certificate table and the
Authenticode image digest, for `.efi` applications and Windows binaries. `no_std` (with `alloc`), no dependencies, no
`unsafe`.

The caller supplies the whole image as a byte slice. Every offset, count and length read from the file is checked against
the slice and a cap in `Limits` before it sizes an allocation or a loop. pekit **extracts, never verifies**: it hands out
the `WIN_CERTIFICATE` blob and the byte ranges to hash, and it names no hash algorithm (you supply the digest function).
Parsing the PKCS #7 blob and checking the signature belong to other crates.

Status: initial MVP, version 0.1.0, `publish = false`. See `CHANGELOG.md`, `ROADMAP.md` (all 35 rows of M1 to M4 and the later additions `[ok]`) and
`docs/sources.md` (the specification spine and the measurements against 2,208 signed Windows files).

## Use

```rust
use pekit::digest::Trailing;
use pekit::{Image, Limits};

/// Describe an image, and feed its Authenticode digest input to a caller-supplied hash.
fn describe(bytes: &[u8], mut hash_update: impl FnMut(&[u8])) -> pekit::Result<String> {
    let image = Image::parse(bytes, &Limits::default())?;
    let h = image.headers();
    let signed = image.certificates().is_some_and(|t| !t.is_empty());
    image.digest_update(Trailing::Hash, &mut hash_update)?;
    Ok(format!(
        "machine {:?}, subsystem {:?}, {} sections, signed: {signed}",
        h.machine_name(),
        h.subsystem_name(),
        image.sections().len()
    ))
}

// Anything that is not a PE image is an error, not a panic.
assert!(describe(b"MZ not a pe file", |_| {}).is_err());
```

## The `pekit` command

`pekit-cli/` is a separate, std-only crate (no third-party dependency, hand-rolled arguments) that builds the `pekit`
binary on top of this library. It is read-only and caps the file it reads at 512 MiB.

```text
pekit inspect [--json] <file>
pekit digest  [--json] [--trailing hash|skip] <file>
pekit survey  [--json] <dir>
```

- `inspect` prints the format (PE32 or PE32+), machine, subsystem, sections, data directories and the certificate table
  (offset, size, each entry and its signature blob extent), as text or JSON.
- `digest` computes the Authenticode image digest and compares it with the digest recorded in each PKCS #7 entry. Exit
  code 0 is a match, 3 a mismatch, 4 a file that could not be compared as a whole, 1 an error, 2 a usage error. A match
  needs every PKCS #7 entry's primary signature to match; an entry that cannot be read is never made up for by another.
  Signatures nested in an entry (a second `SignedData` in an unsigned attribute of the first `SignerInfo`, commonly SHA-256
  inside SHA-1) are compared too and listed under the entry, at most 8 and two levels deep; a nested mismatch makes the file a
  mismatch, while a nested signature that cannot be read or uses another algorithm is reported and never changes a primary
  match. `--trailing skip`
  reports `partial-match` (exit 4) when it leaves bytes of the file out. Warnings name what a match does not cover.
- `survey` runs the same comparison on every regular file directly in a directory that starts `MZ` (no recursion, links
  are not followed) and reports machine, format, subsystem, signed or not, and the outcome or parse error for each, then
  totals. It reads one file at a time (512 MiB each at most), lists at most 10,000 files by name and says when it stops
  there. It verifies no signature either. Exit code 0 is no mismatch, 3 any mismatch, 1 an unreadable directory, 2 a
  usage error; a file that does not parse is reported and does not change the exit code.

**`digest` is a digest comparison only.** It does not verify the PKCS #7 signature, the signer or the certificate chain,
and its output says so every time (`"signature_verified": false`). A match means the bytes the digest covers are the ones
the signature blob names, not that anyone trustworthy signed it. The digest never covers the checksum, the certificate
directory entry or the certificate table, so those can differ between two files that both match.

The hash functions are original, dependency-free code in the CLI crate (SHA-256; SHA-1 and MD5 because older signatures name them;
SHA-384 and SHA-512), tested against the published FIPS 180 vectors (MD5: the RFC 1321 test suite and Python `hashlib`). SHA-384 and SHA-512 comparisons are tested against
those vectors and synthetic images only: no real SHA-384 or SHA-512 signed file has been measured. The library names no
algorithm.

```text
cd pekit-cli
cargo run -- digest C:\path\to\bootmgfw.efi
```

## Develop

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

Gated real-file tests run with `PEKIT_REAL_DIR=<dir of PE files>` and are skipped otherwise; real binaries are never copied
into the repository. The allocation proof lives in `pekit-allocprobe/` (it needs `unsafe`, which this crate forbids), and
`pekit-cli/` is the CLI; each is a separate non-published crate with its own `cargo test`.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Licence: Apache-2.0.
