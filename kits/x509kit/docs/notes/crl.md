# The CRL reader

`src/crl.rs` reads one DER `CertificateList` (RFC 5280 5.1, A.1) with the certificate reader's conventions: borrowed slices of the
input, strict by default, the same `Policy`, no allocation. The reading, the extension decoders and the entry-extension decoders
are in the one module so the three obligations of ROADMAP M6 that share a type (`Time`, `Extensions`) stay together.

## What is checked at read time

- `version`, when present, is the plain `INTEGER` 1 (v2). Strict: any other value is `StructureKind::Version`. With
  `Policy::accept_any_version`: 0 reads as `Version::V1`, any other as `Version::Other(n)`. Absent is `Version::V1`.
- `crlExtensions` (`[0]`, explicit) and `crlEntryExtensions` need a version other than `V1`, else `NotAllowedInVersion`.
- The `signature` field and the outer `signatureAlgorithm` are the same encoding (`AlgorithmMismatch`).
- The issuer is a non-empty name; `thisUpdate` and `nextUpdate` use the certificate reader's `Time` (calendar day checked);
  `nextUpdate` is optional here because the ASN.1 says so (5.1.2.5 paragraph 2 makes it a profile requirement).
- `revokedCertificates` is non-empty when present (5.1.2.6); every entry is validated once; entries and the CRL list refuse a
  duplicate extension identifier and an empty list; an entry carries at most `MAX_ENTRY_EXTENSIONS` (32) extensions, or
  `Policy::max_extensions` if that is smaller.

## Bounded work

The entries are parsed once while reading and once more as the iterator reaches them (`RevokedIter`); neither pass allocates.
The only quadratic step is the duplicate-identifier check, which `MAX_ENTRY_EXTENSIONS` bounds per entry, so reading costs at most
about 32 squared comparisons per entry on top of one pass over the input. berkit's depth and content limits (`Policy::limits`)
apply to every element. `tests/crl.rs` reads a 200 000 entry list.

## Extension values

`CrlNumber` (also `BaseCRLNumber`), `IssuingDistributionPoint` (flags in the module's order; at most one of the user, CA and
attribute flags TRUE, `ConflictingScope`; an encoded `FALSE` is refused unless `Policy::accept_encoded_default_critical`),
`CrlReason` (the ten values of A.2; 7 and everything outside is `EnumerationValue`, whatever the policy), invalidity date
(`GeneralizedTime` only), certificate issuer (`GeneralNames`) and hold instruction (an object identifier). `authorityKeyIdentifier`,
`issuerAltName`, `freshestCRL` and `authorityInfoAccess` reuse the decoders of `extvals`. `CrlExtension::decode` and
`CrlEntryExtension::decode` dispatch by identifier like `ParsedExtension::decode`; the object identifiers are constants of `crl`
(the shared `oids` table is not edited).

The accessors (`crl_number`, `reason_code`, ...) fail closed: an extension with the identifier asked for that could not be
parsed at all (its octet string is not one DER value, or it has an encoded default `critical` under the strict policy) is an
error, not "absent". A CRL whose `issuingDistributionPoint` is garbage does not read as one that has none.

## Left to a validator

Criticality of each extension, the presence of cRLNumber, authorityKeyIdentifier and nextUpdate, the Time alternative
(`Time::uses_profile_alternative`), `removeFromCRL` only in delta CRLs, an empty `issuingDistributionPoint`
(`is_empty_scope`), `certificateIssuer` bookkeeping for indirect CRLs, signature verification, and everything of RFC 5280 section 6.
