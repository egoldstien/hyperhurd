//! `pekit digest`: compute the Authenticode image digest and compare it with the digest recorded in the signature blob.
//! This is a digest comparison only. The PKCS #7 signature, the signer and the certificate chain are NOT verified.

use pekit::Image;
use pekit::digest::Trailing;

use crate::json::{J, hex};
use crate::{ber, md5::Md5, sha1::Sha1, sha256::Sha256, sha512::Sha512};

pub const NOTICE: &str = "digest comparison only: the PKCS #7 signature, the signer and the certificate chain are NOT verified";

/// MD5, 1.2.840.113549.2.5 (docs/sources.md A4).
const OID_MD5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// A signature nested inside an entry's first `SignerInfo` (an unsigned attribute), compared like the primary one.
pub struct Nested {
    pub level: u8,
    pub algorithm: Option<&'static str>,
    pub signed: Option<Vec<u8>>,
    pub computed: Option<Vec<u8>>,
    pub outcome: &'static str,
}

pub struct Entry {
    pub entry_offset: u64,
    pub algorithm: Option<&'static str>,
    pub signed: Option<Vec<u8>>,
    pub computed: Option<Vec<u8>>,
    pub outcome: &'static str,
    pub nested: Vec<Nested>,
    /// Informational only: never read by `result` or `exit_code`.
    pub times: Option<ber::SignerTimes>,
}

pub struct Report {
    pub entries: Vec<Entry>,
    pub trailing: Trailing,
    pub sha256: Vec<u8>,
    /// Bytes of the file that `--trailing skip` leaves out of the digest and the default does not.
    pub unhashed: u64,
    /// Things that a match does not cover.
    pub warnings: Vec<String>,
}

impl Report {
    /// One word for the whole file. A match needs every PKCS #7 entry's primary signature to match: an entry that
    /// cannot be compared is never made up for by another one. Nested signatures can only add a mismatch: one that
    /// cannot be read or uses another algorithm is reported but does not downgrade a primary match.
    pub fn result(&self) -> &'static str {
        let has = |o: &str| self.entries.iter().any(|e| e.outcome == o);
        let nested_mismatch = self
            .entries
            .iter()
            .any(|e| e.nested.iter().any(|n| n.outcome == "mismatch"));
        if has("mismatch") || nested_mismatch {
            "mismatch"
        } else if self.entries.is_empty() {
            "unsigned"
        } else if has("unsupported-algorithm") {
            "unsupported-algorithm"
        } else if has("no-digest-found") {
            "no-digest-found"
        } else if self.unhashed > 0 {
            "partial-match"
        } else {
            "match"
        }
    }

    /// 0 for a match, 3 for any mismatch, 4 when the file could not be compared as a whole.
    pub fn exit_code(&self) -> u8 {
        match self.result() {
            "match" => 0,
            "mismatch" => 3,
            _ => 4,
        }
    }
}

fn warnings(img: &Image<'_>) -> Vec<String> {
    let mut w = Vec::new();
    let Some(t) = img.certificates() else {
        return w;
    };
    if !t.is_at_end_of(img.bytes().len()) {
        w.push("the certificate table is not at the end of the file".to_string());
    }
    let pkcs = t.entries().iter().filter(|e| e.is_pkcs_signed_data());
    let signed = pkcs.clone().count();
    if signed > 1 {
        w.push(format!("{signed} PKCS #7 entries: all of them must match"));
    }
    if t.len() > signed {
        w.push(format!(
            "{} certificate table entries are not PKCS #7 and are neither hashed nor compared",
            t.len() - signed
        ));
    }
    if pkcs
        .filter_map(|e| e.blob().get(ber::element_len(e.blob())?..))
        .any(|rest| rest.iter().any(|&b| b != 0))
    {
        w.push("a signature blob has non-zero bytes after its DER element".to_string());
    }
    w
}

fn hashed_len(img: &Image<'_>, t: Trailing) -> Result<u64, String> {
    let ranges = img.hash_ranges(t).map_err(|e| format!("{e:?}"))?;
    Ok(ranges.iter().map(|r| r.range.end - r.range.start).sum())
}

fn sha256_of(img: &Image<'_>, t: Trailing) -> Result<Vec<u8>, String> {
    let mut h = Sha256::new();
    img.digest_update(t, |c| h.update(c))
        .map_err(|e| format!("{e:?}"))?;
    Ok(h.finish().to_vec())
}

fn sha1_of(img: &Image<'_>, t: Trailing) -> Result<Vec<u8>, String> {
    let mut h = Sha1::new();
    img.digest_update(t, |c| h.update(c))
        .map_err(|e| format!("{e:?}"))?;
    Ok(h.finish())
}

fn md5_of(img: &Image<'_>, t: Trailing) -> Result<Vec<u8>, String> {
    let mut h = Md5::new();
    img.digest_update(t, |c| h.update(c))
        .map_err(|e| format!("{e:?}"))?;
    Ok(h.finish())
}

fn sha512_of(img: &Image<'_>, t: Trailing, mut h: Sha512) -> Result<Vec<u8>, String> {
    img.digest_update(t, |c| h.update(c))
        .map_err(|e| format!("{e:?}"))?;
    Ok(h.finish())
}

/// The digests computed so far, each at most once and only when a signature names it.
struct Cache {
    sha256: Vec<u8>,
    sha1: Option<Vec<u8>>,
    sha384: Option<Vec<u8>>,
    sha512: Option<Vec<u8>>,
    md5: Option<Vec<u8>>,
}

/// What one signature's digest came to.
struct Compared {
    algorithm: Option<&'static str>,
    signed: Option<Vec<u8>>,
    computed: Option<Vec<u8>>,
    outcome: &'static str,
}

/// Compare the digest found in one `SignedData` (`found`, from `ber::signed_digest`) with the image digest.
fn compare(
    img: &Image<'_>,
    trailing: Trailing,
    cache: &mut Cache,
    found: Option<(Vec<u8>, Vec<u8>)>,
) -> Result<Compared, String> {
    let mut r = Compared {
        algorithm: None,
        signed: None,
        computed: None,
        outcome: "no-digest-found",
    };
    let Some((oid, signed)) = found else {
        return Ok(r);
    };
    // Only a digest of a possible size is kept, so a huge OCTET STRING is never echoed.
    let want = [
        (OID_MD5, 16),
        (OID_SHA1, 20),
        (OID_SHA256, 32),
        (OID_SHA384, 48),
        (OID_SHA512, 64),
    ]
    .iter()
    .find(|a| a.0 == oid)
    .map(|a| a.1);
    if want.map_or(signed.len() > 64, |n| signed.len() != n) {
        return Ok(r);
    }
    r.signed = Some(signed);
    if oid == OID_SHA256 {
        r.algorithm = Some("sha256");
        r.computed = Some(cache.sha256.clone());
    } else if oid == OID_SHA1 {
        r.algorithm = Some("sha1");
        if cache.sha1.is_none() {
            cache.sha1 = Some(sha1_of(img, trailing)?);
        }
        r.computed.clone_from(&cache.sha1);
    } else if oid == OID_MD5 {
        r.algorithm = Some("md5");
        if cache.md5.is_none() {
            cache.md5 = Some(md5_of(img, trailing)?);
        }
        r.computed.clone_from(&cache.md5);
    } else if oid == OID_SHA384 {
        r.algorithm = Some("sha384");
        if cache.sha384.is_none() {
            cache.sha384 = Some(sha512_of(img, trailing, Sha512::new_384())?);
        }
        r.computed.clone_from(&cache.sha384);
    } else if oid == OID_SHA512 {
        r.algorithm = Some("sha512");
        if cache.sha512.is_none() {
            cache.sha512 = Some(sha512_of(img, trailing, Sha512::new())?);
        }
        r.computed.clone_from(&cache.sha512);
    } else {
        r.outcome = "unsupported-algorithm";
    }
    if let Some(c) = &r.computed {
        r.outcome = if Some(c) == r.signed.as_ref() {
            "match"
        } else {
            "mismatch"
        };
    }
    Ok(r)
}

pub fn run(img: &Image<'_>, trailing: Trailing) -> Result<Report, String> {
    let mut cache = Cache {
        sha256: sha256_of(img, trailing)?,
        sha1: None,
        sha384: None,
        sha512: None,
        md5: None,
    };
    let mut entries = Vec::new();
    let mut warnings = warnings(img);
    if let Some(t) = img.certificates() {
        for e in t.entries().iter().filter(|e| e.is_pkcs_signed_data()) {
            let c = compare(img, trailing, &mut cache, ber::signed_digest(e.blob()))?;
            let mut r = Entry {
                entry_offset: e.entry_offset(),
                algorithm: c.algorithm,
                signed: c.signed,
                computed: c.computed,
                outcome: c.outcome,
                nested: Vec::new(),
                times: ber::signer_times(e.blob()),
            };
            let (found, cut) = ber::nested_signatures(e.blob());
            for (level, ci) in found {
                let c = compare(img, trailing, &mut cache, ber::signed_digest(ci))?;
                r.nested.push(Nested {
                    level,
                    algorithm: c.algorithm,
                    signed: c.signed,
                    computed: c.computed,
                    outcome: c.outcome,
                });
            }
            if cut {
                warnings.push(format!(
                    "entry at {:#x}: more than {} nested signatures, the rest were not compared",
                    r.entry_offset,
                    ber::MAX_NESTED
                ));
            }
            entries.push(r);
        }
    }
    let unhashed = hashed_len(img, Trailing::Hash)?.saturating_sub(hashed_len(img, trailing)?);
    Ok(Report {
        entries,
        trailing,
        sha256: cache.sha256,
        unhashed,
        warnings,
    })
}

/// The informational time fields of an entry. Claimed by the signer or a timestamp service, never verified, and never
/// part of the result.
fn times_json(t: Option<&ber::SignerTimes>) -> J {
    let Some(t) = t else {
        return J::Null;
    };
    J::Obj(vec![
        ("verified", J::Bool(false)),
        (
            "signing_time",
            t.signing_time.as_deref().map_or(J::Null, J::s),
        ),
        ("counter_signatures", J::Num(t.counter_signatures as u64)),
        (
            "counter_signature_time",
            t.counter_signing_time.as_deref().map_or(J::Null, J::s),
        ),
        ("ms_timestamp_attribute", J::Bool(t.ms_timestamp_attribute)),
    ])
}

/// One text line for the same fields, or `None` when the blob has no such shape or nothing to say.
fn times_line(t: Option<&ber::SignerTimes>) -> Option<String> {
    let t = t?;
    let mut parts = Vec::new();
    if let Some(s) = &t.signing_time {
        parts.push(format!("signing time {s}"));
    }
    if t.counter_signatures > 0 {
        parts.push(format!("{} counter-signature(s)", t.counter_signatures));
    }
    if let Some(s) = &t.counter_signing_time {
        parts.push(format!("counter-signature time {s}"));
    }
    if t.ms_timestamp_attribute {
        parts.push("Microsoft timestamp attribute present".to_string());
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "  informational, not verified: {}\n",
        parts.join(", ")
    ))
}

pub fn json(r: &Report) -> J {
    J::Obj(vec![
        ("notice", J::s(NOTICE)),
        ("signature_verified", J::Bool(false)),
        (
            "trailing",
            J::s(if r.trailing == Trailing::Hash {
                "hash"
            } else {
                "skip"
            }),
        ),
        ("computed_sha256", J::s(hex(&r.sha256))),
        (
            "signature_entries",
            J::Arr(
                r.entries
                    .iter()
                    .map(|e| {
                        J::Obj(vec![
                            ("entry_offset", J::Num(e.entry_offset)),
                            ("algorithm", J::opt_s(e.algorithm)),
                            (
                                "signed_digest",
                                e.signed.as_deref().map_or(J::Null, |d| J::s(hex(d))),
                            ),
                            (
                                "computed_digest",
                                e.computed.as_deref().map_or(J::Null, |d| J::s(hex(d))),
                            ),
                            ("outcome", J::s(e.outcome)),
                            ("signer_times", times_json(e.times.as_ref())),
                            (
                                "nested_signatures",
                                J::Arr(
                                    e.nested
                                        .iter()
                                        .map(|n| {
                                            J::Obj(vec![
                                                ("level", J::Num(u64::from(n.level))),
                                                ("algorithm", J::opt_s(n.algorithm)),
                                                (
                                                    "signed_digest",
                                                    n.signed
                                                        .as_deref()
                                                        .map_or(J::Null, |d| J::s(hex(d))),
                                                ),
                                                (
                                                    "computed_digest",
                                                    n.computed
                                                        .as_deref()
                                                        .map_or(J::Null, |d| J::s(hex(d))),
                                                ),
                                                ("outcome", J::s(n.outcome)),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("unhashed_bytes", J::Num(r.unhashed)),
        (
            "warnings",
            J::Arr(r.warnings.iter().map(|w| J::s(w.as_str())).collect()),
        ),
        ("result", J::s(r.result())),
        ("exit_code", J::Num(u64::from(r.exit_code()))),
    ])
}

pub fn text(r: &Report) -> String {
    let mut o = format!("computed sha256 {}\n", hex(&r.sha256));
    if r.entries.is_empty() {
        o.push_str("no PKCS #7 signature entry: nothing to compare against\n");
    }
    for e in &r.entries {
        o.push_str(&format!(
            "entry at {:#x}: {} signed {} computed {} -> {}\n",
            e.entry_offset,
            e.algorithm.unwrap_or("(algorithm unknown or unsupported)"),
            e.signed.as_deref().map_or("-".into(), hex),
            e.computed.as_deref().map_or("-".into(), hex),
            e.outcome.to_uppercase()
        ));
        if let Some(l) = times_line(e.times.as_ref()) {
            o.push_str(&l);
        }
        for n in &e.nested {
            o.push_str(&format!(
                "  nested signature, level {}: {} signed {} computed {} -> {}\n",
                n.level,
                n.algorithm.unwrap_or("(algorithm unknown or unsupported)"),
                n.signed.as_deref().map_or("-".into(), hex),
                n.computed.as_deref().map_or("-".into(), hex),
                n.outcome.to_uppercase()
            ));
        }
    }
    if r.unhashed > 0 {
        o.push_str(&format!(
            "{} bytes are left out of the digest by --trailing skip\n",
            r.unhashed
        ));
    }
    for w in &r.warnings {
        o.push_str(&format!("warning: {w}\n"));
    }
    o.push_str(&format!("result: {}\n", r.result().to_uppercase()));
    o.push_str(&format!("{NOTICE}\n"));
    o
}
