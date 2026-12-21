//! A scenario for [`sbkit::evaluate`]: digests, signatures and databases held by value, borrowed into an `Input`.

use sbkit::evaluate::{Input, Report, SbatInput, Seam, evaluate};
use sbkit::hash::{HashAlg, HashEntry};
use sbkit::mode::Modes;
use sbkit::model::{CertEntry, Database, Image, ImageDigest, RevocationEntry, Signature};
use sbkit::seam::TimestampEvidence;

use super::verifier::LineVerifier;
use super::{FakeHasher, FakeReader};

pub const DIGEST: [u8; 32] = [7; 32];

pub fn user_mode() -> Modes {
    Modes {
        secure_boot: true,
        setup_mode: false,
        audit_mode: false,
        deployed_mode: false,
        pk_present: true,
    }
}

pub fn pkcs(blob: &[u8]) -> Signature<'_> {
    Signature {
        certificate_type: 2,
        cert_type: None,
        blob,
    }
}

#[derive(Default)]
pub struct Scenario<'a> {
    pub signatures: Vec<Signature<'a>>,
    pub db_hashes: Vec<HashEntry<'a>>,
    pub db_certs: Vec<CertEntry<'a>>,
    pub dbx_hashes: Vec<HashEntry<'a>>,
    pub dbx_certs: Vec<CertEntry<'a>>,
    pub dbx_revocations: Vec<RevocationEntry<'a>>,
    pub dbx_unhandled: usize,
    pub sbat: Option<SbatInput<'a>>,
    pub no_verifier: bool,
    pub dbt_certs: Vec<CertEntry<'a>>,
    pub timestamp: Option<TimestampEvidence>,
}

impl Scenario<'_> {
    pub fn run(&self) -> Report {
        let digests = [ImageDigest {
            alg: HashAlg::Sha256,
            digest: &DIGEST,
        }];
        let input = Input {
            image: Image {
                digests: &digests,
                signatures: &self.signatures,
            },
            db: Database {
                hashes: &self.db_hashes,
                certificates: &self.db_certs,
                revocations: &[],
                unhandled: 0,
            },
            dbx: Database {
                hashes: &self.dbx_hashes,
                certificates: &self.dbx_certs,
                revocations: &self.dbx_revocations,
                unhandled: self.dbx_unhandled,
            },
            dbt: Database {
                certificates: &self.dbt_certs,
                ..Database::default()
            },
            modes: user_mode(),
            timestamps_supported: self.timestamp.is_some(),
            sbat: self.sbat,
        };
        let verifier = LineVerifier {
            timestamp: self.timestamp.clone(),
        };
        let seam = Seam {
            verifier: (!self.no_verifier).then_some(&verifier),
            reader: Some(&FakeReader),
            hasher: Some(&FakeHasher),
        };
        evaluate(&input, &seam)
    }
}
