# Platform capabilities: a design sketch

2026-12-12, at the owner's request: optional use of what the operating system offers, on the same principle as
`cryptokit`'s backends (`cryptokit` `docs/backends.md`). **Nothing here is built.** The obligations are `ROADMAP.md`
M15; the open decisions are D24 to D26.

## Principle

The native, first-party implementation is the default and needs no platform library. A platform capability is a
separate crate that a consumer names, not a cargo feature: features unify across a build, so two dependents could
otherwise change each other's engine. A backend asked for something it lacks returns an error. The core `tlskit`
stays `no_std`, without `unsafe` and without platform code.

## Four different things

| Capability | Where it plugs in | Change to the core |
|---|---|---|
| System certificate authorities | the caller's `Authenticator`, through a path validator (`certpath`) | none |
| Keys the OS holds (CNG, smart card, TPM through a key storage provider) | the `Signer` trait | none |
| OS cryptography (CNG) | provider values threaded through the engines | large; needs `cryptokit`'s provider traits |
| The OS TLS engine (Schannel) | a second implementation of the sans-I/O front end | a common front-end trait, not yet designed |

The first two need no new abstraction and are the recommended start.

## System trust anchors

Loading a root is not the same as trusting what the platform trusts. Points to settle before code:

- **Store location (Windows).** `msdocs:nf-wincrypt-certopensystemstorew` says only current user certificates are
  accessible that way; `msdocs:local-machine-and-current-user-certificate-stores` says current user stores, except
  Personal, inherit the local machine's. Check what an enumeration returns before choosing the call.
- **Untrusted certificates (Windows).** The trusted and untrusted lists are separate certificate trust lists
  (`msdocs:certificate-trust`). Enumerating `ROOT` does not by itself apply the untrusted one.
- **Completeness (Windows).** The local store need not hold every root Windows would trust:
  `msdocs:automatic-root-certificates-update` says a root that is missing is looked for on Windows Update when a
  certificate that needs it is presented, and added. That page is historical (Windows Server 2008 R2) and no current
  page saying so was found. An enumeration is therefore best treated as a snapshot (an inference).
  `authroots` in this workspace is a related reading project.
- **A platform verifier as the alternative.** Instead of extracting anchors, an `Authenticator` could ask Windows to
  build and check the chain (`CertGetCertificateChain`, `CertVerifyCertificateChainPolicy`, both unread here), which
  applies the platform's own lists. It gives up one validator across platforms. Undecided.
- **Purpose restrictions.** A platform may restrict a root to some uses; an anchor loaded as bare DER loses that
  unless the loader applies it.
- **Unix.** No standard names the bundle locations; they are distribution conventions, unread here.
- **macOS.** `SecTrustCopyAnchorCertificates` returns the system's anchors; per-user and administrator trust settings
  are a separate interface, unread.

The loader returns DER and does not parse or judge certificates: `certpath` does that. Its
`anchor::TrustAnchor::from_certificate` uses a certificate's subject and key only.

## Engine backend (Schannel)

Microsoft's page for creating an Schannel security context has the client call `InitializeSecurityContext` and the
server `AcceptSecurityContext`, exchanging tokens until `SEC_E_OK`, with `SEC_E_INCOMPLETE_MESSAGE` asking for more
input. That is a token-passing, sans-I/O shape, close to the native engines'. A client keeps Schannel from validating the server's chain, so that the caller's
`Authenticator` decides, with `SCH_CRED_MANUAL_CRED_VALIDATION` (`msdocs:ns-schannel-sch_credentials`, client only).
Not read: how credentials select protocol versions and suites, the record functions, and the server side of the
validation question. DTLS is not planned here.

A platform engine on the development machine would also be the first peer in the dev set that is not this crate. It
would be evidence about interoperating with that Windows build only.

## What was read

See `docs/sources.md`, "Platform capabilities". The Microsoft pages are in `primarysource`'s `msdocs` collection.
The Apple and Unix documents are added by b1tninja-labs/primarysource pull request 6, not merged when this was written;
re-cite them through `primarysource` when a row is built.
