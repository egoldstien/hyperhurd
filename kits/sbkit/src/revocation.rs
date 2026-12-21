//! The `dbx` rules as pure functions over the [`model`](crate::model) types and the [`seam`](crate::seam) traits
//! (ROADMAP.md rows `sb.dbx.x509-sha`, `sb.dbx.x509-sha.time`, `sb.dbx.x509-cert`, `sb.dbx.other-hashes`,
//! `sb.dbt.timestamps`; UEFI 2.11 32.5.1 and 32.5.3.3).
//!
//! Nothing here reaches a verdict. Each function says what matched and what it could not ask; the caller turns that into
//! [`verdict::Step`](crate::verdict::Step)s. A [`Scan`] with any [`Problem`] must never end
//! in "allowed": the question `dbx` puts was not answered, so the answer is at best
//! [`Verdict::FirmwareDefined`](crate::verdict::Verdict::FirmwareDefined).

use crate::hash::{HashAlg, HashEntry};
use crate::model::{CertEntry, ImageDigest, RevocationEntry, Time};
use crate::seam::{
    CertificateParts, CertificateReader, HashError, Hasher, TimestampEvidence, tbs_hash,
};
use alloc::vec;
use alloc::vec::Vec;

/// The algorithm used to compare To-Be-Signed hashes for `EFI_CERT_X509` entries.
///
/// This is a reading: 32.5.3.3 C asks for the same To-Be-Signed hash and names no algorithm.
pub const CERTIFICATE_TBS_ALG: HashAlg = HashAlg::Sha256;

/// Which certificate a [`Problem`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertRef {
    /// Position in the signing chain (0 is the leaf).
    Chain(usize),
    /// Index of an `EFI_CERT_X509` entry in the slice the caller passed.
    Entry(usize),
}

/// Something a scan could not check. Reported, never silently dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// The signing chain holds no certificate, so no certificate entry could be compared.
    EmptyChain,
    /// The [`CertificateReader`] could not read a certificate.
    UnreadableCertificate(CertRef),
    /// A To-Be-Signed hash could not be computed.
    HashFailed {
        /// The certificate.
        certificate: CertRef,
        /// The algorithm asked for.
        alg: HashAlg,
        /// The hasher's answer.
        error: HashError,
    },
    /// The caller gave no image digest of the right length for an algorithm that a `dbx` hash entry uses.
    MissingDigest {
        /// The algorithm.
        alg: HashAlg,
    },
    /// An entry's hash is not the length its type requires. The entry is ignored.
    WrongHashLength {
        /// Index in the slice the caller passed.
        entry_index: usize,
        /// `SignatureOwner`.
        owner: [u8; 16],
        /// The algorithm of the entry type.
        alg: HashAlg,
        /// The length of the hash given.
        got: usize,
    },
}

/// What one rule found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan<H> {
    /// The matches. An entry appears at most once, so the list is never longer than the database.
    pub hits: Vec<H>,
    /// What could not be checked.
    pub problems: Vec<Problem>,
}

impl<H> Scan<H> {
    const fn new() -> Self {
        Self {
            hits: Vec::new(),
            problems: Vec::new(),
        }
    }
}

/// A chain certificate whose To-Be-Signed hash is in an `EFI_CERT_X509_SHA*` entry (32.5.3.3 B). Whether it forbids the
/// image is [`timestamp_rule`]'s answer for [`TbsHit::time_of_revocation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TbsHit {
    /// The first chain certificate the entry matched (0 is the leaf).
    pub chain_index: usize,
    /// Index of the entry in the slice the caller passed.
    pub entry_index: usize,
    /// The entry's `SignatureOwner`.
    pub owner: [u8; 16],
    /// The entry's hash algorithm.
    pub alg: HashAlg,
    /// The entry's `TimeOfRevocation`.
    pub time_of_revocation: Time,
}

/// A chain certificate with the issuer, serial number and To-Be-Signed hash of an `EFI_CERT_X509` entry (32.5.3.3 C).
/// The timestamp rule of 32.5.1 names only the `EFI_CERT_X509_SHA*` types, so no timestamp rescues this hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertHit {
    /// The first chain certificate the entry matched (0 is the leaf).
    pub chain_index: usize,
    /// Index of the entry in the slice the caller passed.
    pub entry_index: usize,
    /// The entry's `SignatureOwner`.
    pub owner: [u8; 16],
}

/// An image digest found in a `dbx` hash entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashHit {
    /// Index of the entry in the slice the caller passed.
    pub entry_index: usize,
    /// The entry's `SignatureOwner`.
    pub owner: [u8; 16],
    /// The entry's algorithm.
    pub alg: HashAlg,
    /// True when the match goes beyond the text: 32.5.3.3 A names SHA-256 only, so another algorithm is matched by
    /// policy ([`HashPolicy::other_hashes`]) and the reason is firmware-defined.
    pub firmware_defined: bool,
}

/// Which `dbx` hash entries are matched (owner decision D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashPolicy {
    /// Also match SHA-1, SHA-224, SHA-384 and SHA-512 entries. The default is true.
    pub other_hashes: bool,
}

impl Default for HashPolicy {
    fn default() -> Self {
        Self { other_hashes: true }
    }
}

/// Match the image digests against the `dbx` hash entries. SHA-256 entries are always matched; the others follow
/// `policy`. Hits on SHA-256 come first.
#[must_use]
pub fn image_hash_hits(
    dbx: &[HashEntry<'_>],
    digests: &[ImageDigest<'_>],
    policy: HashPolicy,
) -> Scan<HashHit> {
    let mut scan = Scan::new();
    for (entry_index, entry) in dbx.iter().enumerate() {
        let alg = entry.alg();
        let firmware_defined = alg != HashAlg::Sha256;
        if firmware_defined && !policy.other_hashes {
            continue;
        }
        let mut usable = digests
            .iter()
            .filter(|d| d.alg == alg && d.digest.len() == alg.len())
            .peekable();
        if usable.peek().is_none() {
            let problem = Problem::MissingDigest { alg };
            if !scan.problems.contains(&problem) {
                scan.problems.push(problem);
            }
        } else if usable.any(|d| d.digest == entry.digest()) {
            scan.hits.push(HashHit {
                entry_index,
                owner: entry.owner(),
                alg,
                firmware_defined,
            });
        }
    }
    scan.hits.sort_by_key(|h| h.firmware_defined);
    scan
}

/// Compare the To-Be-Signed hash of every chain certificate with every `EFI_CERT_X509_SHA*` entry of the same
/// algorithm (32.5.3.3 B).
///
/// `chain` is [`SignerResult::chain`](crate::seam::SignerResult::chain): DER, leaf first. With no entries nothing is
/// asked and the scan is empty.
#[must_use]
pub fn tbs_hash_hits<C: AsRef<[u8]>>(
    reader: &dyn CertificateReader,
    hasher: &dyn Hasher,
    chain: &[C],
    revocations: &[RevocationEntry<'_>],
) -> Scan<TbsHit> {
    let mut scan = Scan::new();
    let mut open = vec![true; revocations.len()];
    for (entry_index, entry) in revocations.iter().enumerate() {
        if entry.tbs_hash.len() != entry.alg.len() {
            open[entry_index] = false;
            scan.problems.push(Problem::WrongHashLength {
                entry_index,
                owner: entry.owner,
                alg: entry.alg,
                got: entry.tbs_hash.len(),
            });
        }
    }
    if !open.contains(&true) {
        return scan;
    }
    if chain.is_empty() {
        scan.problems.push(Problem::EmptyChain);
    }
    for (chain_index, der) in chain.iter().enumerate() {
        let certificate = CertRef::Chain(chain_index);
        let Some(parts) = reader.parts(der.as_ref()) else {
            scan.problems
                .push(Problem::UnreadableCertificate(certificate));
            continue;
        };
        // One hash per algorithm per certificate; `None` records a failure already reported.
        let mut by_alg: Vec<(HashAlg, Option<Vec<u8>>)> = Vec::new();
        for (entry_index, entry) in revocations.iter().enumerate() {
            if !open[entry_index] {
                continue;
            }
            let alg = entry.alg;
            let at = if let Some(at) = by_alg.iter().position(|(a, _)| *a == alg) {
                at
            } else {
                let digest = tbs_hash(hasher, alg, &parts.tbs)
                    .map_err(|error| {
                        scan.problems.push(Problem::HashFailed {
                            certificate,
                            alg,
                            error,
                        });
                    })
                    .ok();
                by_alg.push((alg, digest));
                by_alg.len() - 1
            };
            if by_alg[at].1.as_deref() == Some(entry.tbs_hash) {
                open[entry_index] = false;
                scan.hits.push(TbsHit {
                    chain_index,
                    entry_index,
                    owner: entry.owner,
                    alg,
                    time_of_revocation: entry.time_of_revocation,
                });
            }
        }
    }
    scan
}

/// The parts of one certificate and its To-Be-Signed hash, or the problem that stopped them being read.
fn identify(
    reader: &dyn CertificateReader,
    hasher: &dyn Hasher,
    certificate: CertRef,
    der: &[u8],
) -> Result<(CertificateParts, Vec<u8>), Problem> {
    let parts = reader
        .parts(der)
        .ok_or(Problem::UnreadableCertificate(certificate))?;
    let alg = CERTIFICATE_TBS_ALG;
    let digest = tbs_hash(hasher, alg, &parts.tbs).map_err(|error| Problem::HashFailed {
        certificate,
        alg,
        error,
    })?;
    Ok((parts, digest))
}

/// Find `EFI_CERT_X509` entries whose certificate has the same issuer, serial number and To-Be-Signed hash as a chain
/// certificate (32.5.3.3 C). All three must be equal.
///
/// Two readings: the hash is [`CERTIFICATE_TBS_ALG`], and issuer and serial are compared as the bytes the
/// [`CertificateReader`] returns, with no name normalisation. With no entries nothing is asked and the scan is empty.
#[must_use]
pub fn certificate_hits<C: AsRef<[u8]>>(
    reader: &dyn CertificateReader,
    hasher: &dyn Hasher,
    chain: &[C],
    entries: &[CertEntry<'_>],
) -> Scan<CertHit> {
    let mut scan = Scan::new();
    if entries.is_empty() {
        return scan;
    }
    if chain.is_empty() {
        scan.problems.push(Problem::EmptyChain);
    }
    let mut certificates = Vec::new();
    for (chain_index, der) in chain.iter().enumerate() {
        match identify(reader, hasher, CertRef::Chain(chain_index), der.as_ref()) {
            Ok(id) => certificates.push((chain_index, id)),
            Err(problem) => scan.problems.push(problem),
        }
    }
    for (entry_index, entry) in entries.iter().enumerate() {
        let (parts, digest) = match identify(reader, hasher, CertRef::Entry(entry_index), entry.der)
        {
            Ok(id) => id,
            Err(problem) => {
                scan.problems.push(problem);
                continue;
            }
        };
        let found = certificates.iter().find(|(_, (c, d))| {
            c.issuer == parts.issuer && c.serial == parts.serial && *d == digest
        });
        if let Some(&(chain_index, _)) = found {
            scan.hits.push(CertHit {
                chain_index,
                entry_index,
                owner: entry.owner,
            });
        }
    }
    scan
}

impl From<&TimestampEvidence> for Time {
    fn from(e: &TimestampEvidence) -> Self {
        Self {
            year: e.year,
            month: e.month,
            day: e.day,
            hour: e.hour,
            minute: e.minute,
            second: e.second,
        }
    }
}

/// What the caller knows about one signature's timestamp. sbkit verifies no token and reads no certificate of the
/// authority. The default is the least favourable: no support and no timestamp.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampFacts {
    /// The policy being evaluated supports timestamp verification.
    pub supported: bool,
    /// The time of a timestamp the verifier verified, in the zone of the revocation times (UTC). `None` when the
    /// signature has none or it did not verify.
    pub time: Option<Time>,
    /// The timestamp authority was authorised by `dbt`.
    pub authorized_by_dbt: bool,
    /// The timestamp authority is forbidden by `dbx`.
    pub forbidden_by_dbx: bool,
}

impl TimestampFacts {
    /// Build the facts from the verifier's [`TimestampEvidence`] and the caller's two database answers.
    #[must_use]
    pub fn from_evidence(
        supported: bool,
        evidence: Option<&TimestampEvidence>,
        authorized_by_dbt: bool,
        forbidden_by_dbx: bool,
    ) -> Self {
        Self {
            supported,
            time: evidence.map(Time::from),
            authorized_by_dbt,
            forbidden_by_dbx,
        }
    }
}

/// Which of the conditions of 32.5.1 keeps an entry forbidding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForbidReason {
    /// Timestamp verification is not supported.
    Unsupported,
    /// `TimeOfRevocation` is zero: always revoked.
    AlwaysRevoked,
    /// There is no verified timestamp.
    NoTimestamp,
    /// The timestamp authority is not authorised by `dbt`.
    NotAuthorizedByDbt,
    /// The timestamp authority is forbidden by `dbx`.
    ForbiddenByDbx,
    /// `TimeOfRevocation` is less than or equal to the timestamp's time.
    RevokedByThen,
}

/// The answer of 32.5.1 for one `EFI_CERT_X509_SHA*` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimestampOutcome {
    /// The entry forbids the image.
    Forbidden(ForbidReason),
    /// This entry does not forbid the image. Every other `dbx` entry still applies.
    Rescued {
        /// The timestamp's time, strictly before the revocation time.
        time: Time,
    },
}

/// Apply 32.5.1 to an `EFI_CERT_X509_SHA*` entry that matched, given its `TimeOfRevocation`.
///
/// The entry forbids if timestamps are unsupported, the revocation time is zero, the timestamp does not verify against
/// `dbt` and `dbx`, or the revocation time is not after the timestamp time. Two readings: a signature with no timestamp
/// fails the third condition (the text does not say so outright, D5), and an all-zero timestamp time is no timestamp.
#[must_use]
pub fn timestamp_rule(time_of_revocation: Time, facts: &TimestampFacts) -> TimestampOutcome {
    use TimestampOutcome::{Forbidden, Rescued};
    if !facts.supported {
        return Forbidden(ForbidReason::Unsupported);
    }
    if time_of_revocation.is_zero() {
        return Forbidden(ForbidReason::AlwaysRevoked);
    }
    let Some(time) = facts.time.filter(|t| !t.is_zero()) else {
        return Forbidden(ForbidReason::NoTimestamp);
    };
    if !facts.authorized_by_dbt {
        return Forbidden(ForbidReason::NotAuthorizedByDbt);
    }
    if facts.forbidden_by_dbx {
        return Forbidden(ForbidReason::ForbiddenByDbx);
    }
    if time_of_revocation <= time {
        return Forbidden(ForbidReason::RevokedByThen);
    }
    Rescued { time }
}
