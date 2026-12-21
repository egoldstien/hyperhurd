# The `x509kit` command line

`extras/x509kit-cli` is a separate package whose binary is `x509kit`. It turns the library into a tool: it reads PEM or
DER and prints what the reader and the profile lint say. It reads and displays; it never decides trust, checks a
signature or validates a path. Everything it prints is **display only**: not a comparison key, not a security input.

It is detached from the core crate (its own `[workspace]` table, as the `extras` of `certpath` and `pemkit` are), so the
core's builds, which are `no_std` and need no PEM reader, never resolve `pemkit`. Dependencies, all first-party and by
relative path: `x509kit` (`../..`), `pemkit` (`../../../pemkit`, the PEM reader) and `berkit` (`../../../berkit/crates/berkit`).
No third-party crate, dev-dependencies included.

    cd extras/x509kit-cli
    cargo build            # target/debug/x509kit
    cargo test

The package is not published and is not part of a release of the core crate (`docs/publishing.md`).

## Commands

    x509kit dump  [--pem|--der] [--policy strict|lenient] [--teletex hex|latin1] [FILE|-]
    x509kit lint  [--json] [--waive ID,...] [--pem|--der] [--policy strict|lenient] [FILE|-]
    x509kit crl   [--pem|--der] [--policy strict|lenient] [--teletex hex|latin1] [FILE|-]
    x509kit names [--pem|--der] [--policy strict|lenient] [--teletex hex|latin1] [FILE|-]
    x509kit --help | --version

`FILE` is a file; `-` or no `FILE` reads standard input. `--opt=value` works as `--opt value`; `--` ends the options.

- **`dump`**: version, serial number, signature algorithm, issuer and subject as RFC 4514, validity (ISO 8601, UTC), the
  key algorithm with the RSA modulus size and exponent or the EC curve and field size (raw keys, DSA and RSASSA-PSS are
  recognised), unique identifiers when present, and every extension: typed values for the extensions the library
  decodes (basic constraints, key usage, extended key usage, subject and issuer alternative names, key identifiers,
  name constraints, certificate policies with their qualifiers, CRL distribution points, authority and subject
  information access, policy mappings and constraints, inhibit any policy, private key usage period, subject directory
  attributes, no revocation available), each with its criticality. An extension the tool does not decode is its name
  (when the identifier table has one) and its length; an unknown extension is its identifier and length only. A value
  that does not decode is reported as `malformed value` with the library's error and the other extensions are still
  shown.
- **`lint`**: the profile lint of `x509kit::profile` (51 findings): one line per finding with its identifier, `MUST` or
  `SHOULD`, the RFC 5280 section and a sentence. `--json` prints an array with one object per certificate:
  `{"certificate":1,"must":N,"findings":[{"id","requirement","anchor","description"}],"waived":["id"]}`.
  `--waive` takes finding identifiers (comma separated, repeatable; an unknown one is a usage error): a waived finding
  is listed as waived and does not count toward the exit status.
- **`crl`**: version, signature algorithm, issuer, this and next update, the extensions (CRL number, delta CRL indicator,
  issuing distribution point, authority key identifier), and the revoked entries with serial number, revocation date,
  reason, invalidity date and certificate issuer. At most 1000 entries are written; the count of the rest is printed.
- **`names`**: the subject, the issuer and the subject alternative names.
- **`--teletex latin1`** reads a `TeletexString` name value as ISO 8859-1 (the library's opt-in
  `TeletexDisplay::Latin1`; `docs/notes/names.md`). The default, `hex`, prints the `#` form of RFC 4514 2.4.
- **`--policy`**: `strict` (the default) is strict DER; `lenient` accepts the three deviations real encoders make
  (`docs/notes/policy.md`). A display tool often wants `lenient`; the default is strict because a refusal is the
  safer answer to an input nobody has looked at (`ROADMAP.md` D1 asks the owner whether a display tool should default
  to lenient).

## Input

- PEM or DER, chosen by what the input holds: a `-----BEGIN ` boundary means PEM. `--pem` and `--der` force the choice
  and make a mismatch an error rather than a guess.
- PEM may hold several blocks. The blocks of the wanted kind (`CERTIFICATE`; `X509 CRL` for `crl`) are read, at most 64;
  other blocks are skipped with a note on standard error, and a count of unread blocks is printed.
- At most 16 MiB is read; more is refused. `pemkit` itself reads at most 4096 blocks.
- **Public data only.** An input with a `-----BEGIN ... PRIVATE KEY-----` boundary (any label containing `PRIVATE KEY`) is
  refused with exit 1 before any block is decoded; the message never contains the block.
- Not handled: PKCS #7 and #12 containers, certificate requests, attribute certificates.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Success. For `lint`, no MUST finding remains (SHOULD findings may). |
| 1 | `lint` found a MUST finding; or an input was refused (a private key, over 16 MiB, malformed PEM, no block of the wanted kind) or could not be read; or an object did not parse (the other objects are still shown). |
| 2 | A usage error: an unknown command, option or finding identifier, a missing value, two input files. |
| 70 | An internal error caught at the top of the binary. It is a bug; please report it. |

A message goes to standard error; standard output holds only the display.

## Bounds, and hostile input

- Output: at most 1 MiB, then `[output truncated at ... octets]`; a value at most 1024 characters, then
  `...(+N chars)`; a list at most 256 items, then `... N more not shown`; a hexadecimal dump at most 64 octets.
- A control character, a line or paragraph separator or a bidirectional override in any value (a name, a URI, a DNS name)
  is printed as `\u{XX}`, so a certificate cannot forge a line or move a terminal's cursor.
- The library bounds depth, length and the number of extensions (`Policy`); `docs/notes/robustness.md`.
- Tests (`extras/x509kit-cli/tests`): every truncation of every fixture and bit flips of every fixture run through the
  commands under `catch_unwind`; the binary runs on hostile files; the outcome must be exit 0 or 1, with no control
  character and within the bound.

## Not built

- `fingerprint --sha256`: the library has no hash, and the only first-party SHA-256 in the portfolio is `tlskit`'s.
  A dependency of this package on `tlskit` would be allowed (it is first-party) but would pull the whole TLS library
  into a certificate viewer, so it is skipped. A fingerprint is `openssl dgst -sha256` of the DER file; a small
  FIPS 180-4 implementation inside this package is the alternative if the owner wants the subcommand.
- Colour, paging, verification of signatures, chain building.

## Tests and evidence

`ROADMAP.md` M9 lists the rows. The golden files (`tests/golden/`) are the tool's own output, blessed with
`X509KIT_BLESS=1` and read; the independent evidence is `tests/oracle.rs`, which compares facts of every certificate
fixture and every CRL fixture with the recorded OpenSSL `-text` output (version, serial, validity, RSA size, curve, names,
the extension list with criticality; revoked counts, reasons, update times). Two differences are by design: for a binary
curve OpenSSL prints the bit length of the group order (232 for `sect233k1`) where this tool prints the field size in
the curve's name (233), and a non-ASCII `dNSName` that is not an IA5String is reported as a malformed value rather than
printed. The mutation record is `docs/notes/mutations-cli.md`.
