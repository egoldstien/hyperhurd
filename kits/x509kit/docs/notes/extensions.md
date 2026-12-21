# Extension decoders

Each decoder takes the DER contents of `extnValue` and checks the structure of RFC 5280 Appendix A.2 (read): tags (implicit
tagging for the module, an explicit tag where the tagged type is a CHOICE: `directoryName` and the `DistributionPointName`
wrapper), DEFAULT components absent when equal to the default, non-empty `SIZE (1..MAX)` lists, non-negative
`INTEGER (0..MAX)`, string alphabets, field order. Offsets in errors count from the start of the value.

They do not decide: which extensions a certificate must carry, whether one may be critical, that `pathLenConstraint` needs
`cA` and `keyCertSign`, that a name satisfies a constraint, whether a SAN is empty-string. Those are a validator's or a lint's
(rows in M7). The decoders of M4 are in `src/extvals_more.rs` (policyMappings, policyConstraints, inhibitAnyPolicy, privateKeyUsagePeriod,
subjectDirectoryAttributes, noRevAvail; subjectInfoAccess and freshestCRL use the `extvals` types), and a policy qualifier is
decoded on demand by `PolicyQualifierInfo::typed`, as an attribute value is by `Attribute::typed_value`: a certificate whose
qualifier is malformed still reads. Choices where the text leaves room: an empty `policyConstraints` and a `privateKeyUsagePeriod`
with neither time are refused; a `DisplayText` over 200 characters is kept and `within_size_limit` says so (RFC 5280
4.2.1.4 paragraph 12), an empty one is refused; `notBefore` after `notAfter` is not refused. Defined extensions this crate does
not decode (the CRL extensions, until `crl` lands) stay `Decoded::Raw`.

The iterators (`Items`, `GeneralNameIter`) re-parse validated bytes with the most permissive policy; they cannot fail on bytes
the decode accepted.
