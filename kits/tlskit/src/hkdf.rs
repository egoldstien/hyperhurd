//! HKDF (RFC 5869) and the TLS 1.3 key-schedule helpers built on it.
//!
//! `HKDF-Expand-Label` and `Derive-Secret` are specified in RFC 9846, section 7.1 (which obsoletes
//! RFC 8446, where the same text is section 7.1). DTLS 1.3 uses the same construction with the label
//! prefix `dtls13` (RFC 9147, section 5.9); both prefixes are provided.

use crate::error::Error;
use crate::hash::{Digest, Hash};
use crate::hmac::Hmac;

pub use cryptokit::hkdf::{expand, extract};

/// The `HkdfLabel` prefix for TLS 1.3 (RFC 9846, section 7.1): `tls13` and a trailing space.
pub const TLS13_PREFIX: &[u8] = b"tls13 ";

/// The `HkdfLabel` prefix for DTLS 1.3 (RFC 9147, section 5.9): `dtls13`, with no trailing space.
pub const DTLS13_PREFIX: &[u8] = b"dtls13";

/// The largest encoded `HkdfLabel`: length (2), label length (1) and label (255), context length (1)
/// and context (255).
const MAX_INFO: usize = 2 + 1 + 255 + 1 + 255;

/// `HKDF-Expand-Label(Secret, Label, Context, Length)` with an explicit label prefix
/// (RFC 9846, section 7.1; [`TLS13_PREFIX`] or [`DTLS13_PREFIX`]). `out.len()` is `Length`.
///
/// # Errors
///
/// [`Error::Invalid`] when the prefixed label is shorter than 7 octets, [`Error::TooLong`] when the
/// prefixed label or the context exceeds 255 octets or `out` exceeds 65535, plus the errors of
/// [`expand`].
pub fn expand_label_with_prefix<H: Hash>(
    secret: &[u8],
    prefix: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut info = [0u8; MAX_INFO];
    let len = hkdf_label(prefix, label, context, out.len(), &mut info)?;
    expand::<H>(secret, &info[..len], out)?;
    Ok(())
}

/// Encodes the `HkdfLabel` of RFC 9846 section 7.1 into `info` and returns its length.
fn hkdf_label(
    prefix: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
    info: &mut [u8; MAX_INFO],
) -> Result<usize, Error> {
    let full = prefix.len() + label.len();
    if full < 7 {
        return Err(Error::Invalid("HkdfLabel label shorter than 7 octets"));
    }
    let (Ok(full_len), Ok(ctx_len), Ok(out_len)) = (
        u8::try_from(full),
        u8::try_from(context.len()),
        u16::try_from(length),
    ) else {
        return Err(Error::TooLong("HkdfLabel field"));
    };
    info[..2].copy_from_slice(&out_len.to_be_bytes());
    info[2] = full_len;
    let mut at = 3;
    info[at..at + prefix.len()].copy_from_slice(prefix);
    at += prefix.len();
    info[at..at + label.len()].copy_from_slice(label);
    at += label.len();
    info[at] = ctx_len;
    at += 1;
    info[at..at + context.len()].copy_from_slice(context);
    at += context.len();
    Ok(at)
}

/// `HKDF-Expand-Label` for TLS 1.3 (prefix `tls13 `).
///
/// # Errors
///
/// As [`expand_label_with_prefix`].
pub fn expand_label<H: Hash>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    expand_label_with_prefix::<H>(secret, TLS13_PREFIX, label, context, out)
}

/// `Derive-Secret(Secret, Label, Messages)` where the caller has already computed
/// `Transcript-Hash(Messages)`; the result is `Hash.length` octets (RFC 9846, section 7.1).
///
/// # Errors
///
/// As [`expand_label`].
pub fn derive_secret<H: Hash>(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Digest, Error> {
    if secret.len() < H::OUTPUT_LEN {
        return Err(Error::Invalid("HKDF PRK shorter than the hash output"));
    }
    let mut info = [0u8; MAX_INFO];
    let len = hkdf_label(
        TLS13_PREFIX,
        label,
        transcript_hash,
        H::OUTPUT_LEN,
        &mut info,
    )?;
    // The output is one hash block long, so it is HKDF-Expand's T(1) alone (RFC 5869 section 2.3), which the
    // HMAC hands back as a `Digest`.
    let mut t1 = Hmac::<H>::new(secret);
    t1.update(&info[..len]);
    t1.update(&[1]);
    Ok(t1.finalize())
}

/// `Derive-Secret` hashing the concatenated handshake `messages` itself (use an empty slice for the
/// `""` messages of the `derived` and binder labels).
///
/// # Errors
///
/// As [`expand_label`].
pub fn derive_secret_from_messages<H: Hash>(
    secret: &[u8],
    label: &[u8],
    messages: &[u8],
) -> Result<Digest, Error> {
    derive_secret::<H>(secret, label, H::digest(messages).as_bytes())
}
