//! Authenticated variable rows (`auth.*`). Inputs are hand-built from UEFI 2.11 8.2.3, 8.2.6 and 32.2.4.

use efikit::Error;
use efikit::auth::{AuthV2, EFI_CERT_TYPE_PKCS7_GUID, WIN_CERT_TYPE_EFI_GUID, WinCertificate};
use efikit::var::{EFI_GLOBAL_VARIABLE, VariableName};

fn win_cert(cert_type: u16, body: &[u8]) -> Vec<u8> {
    let mut v = u32::try_from(8 + body.len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    v.extend_from_slice(&0x0200u16.to_le_bytes());
    v.extend_from_slice(&cert_type.to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn descriptor(time: [u8; 16], cert_type: [u8; 16], pkcs7: &[u8]) -> Vec<u8> {
    let mut body = cert_type.to_vec();
    body.extend_from_slice(pkcs7);
    let mut v = time.to_vec();
    v.extend_from_slice(&win_cert(WIN_CERT_TYPE_EFI_GUID, &body));
    v
}

fn time(year: u16) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..2].copy_from_slice(&year.to_le_bytes());
    t[2] = 12;
    t[3] = 4;
    t
}

const PKCS7: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];

#[test]
fn auth_win_cert() {
    let buf = [win_cert(0x0EF1, &[1, 2, 3]), vec![0xee]].concat();
    let (c, rest) = WinCertificate::parse(&buf).unwrap();
    assert_eq!(
        (c.revision, c.cert_type, c.body),
        (0x0200, 0x0EF1, &[1, 2, 3][..])
    );
    assert_eq!(rest, &[0xee]);
    // dwLength under 8 or past the buffer.
    let mut short = buf.clone();
    short[..4].copy_from_slice(&7u32.to_le_bytes());
    assert!(matches!(
        WinCertificate::parse(&short),
        Err(Error::Invalid(_))
    ));
    let mut past = buf.clone();
    past[..4].copy_from_slice(&1000u32.to_le_bytes());
    assert_eq!(WinCertificate::parse(&past).unwrap_err(), Error::Truncated);
    // Only the EFI_GUID type has a CertType; the GUID must fit.
    assert!(c.uefi_guid().is_err());
    let buf1 = win_cert(0x0002, &[0; 20]);
    let (other, _) = WinCertificate::parse(&buf1).unwrap();
    assert!(other.uefi_guid().is_err());
    let buf2 = win_cert(0x0EF1, &[7; 16]);
    let (guid, _) = WinCertificate::parse(&buf2).unwrap();
    assert_eq!(guid.uefi_guid().unwrap().1, &[] as &[u8]);
    let buf3 = win_cert(0x0EF1, &[7; 15]);
    let (tiny, _) = WinCertificate::parse(&buf3).unwrap();
    assert!(tiny.uefi_guid().is_err());
    assert_eq!(
        WinCertificate::parse(&[0; 7]).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn auth_v2() {
    let mut buf = descriptor(time(2026), *EFI_CERT_TYPE_PKCS7_GUID.as_bytes(), PKCS7);
    buf.extend_from_slice(b"new value");
    let (a, value) = AuthV2::parse(&buf).unwrap();
    assert_eq!(a.pkcs7, PKCS7);
    assert_eq!(value, b"new value");
    assert_eq!(
        (a.timestamp.year, a.timestamp.month, a.timestamp.day),
        (2026, 12, 4)
    );
    assert_eq!(
        EFI_CERT_TYPE_PKCS7_GUID.to_string(),
        "4aafd29d-68df-49ee-8aa9-347d375665a7"
    );
    // The RSA2048/SHA256 cert type is not accepted for time-based writes.
    let rsa = efikit::Guid::from_fields(
        0xa771_7414,
        0xc616,
        0x4977,
        [0x94, 0x20, 0x84, 0x47, 0x12, 0xa7, 0x35, 0xbf],
    );
    let bad = descriptor(time(2026), *rsa.as_bytes(), PKCS7);
    assert!(matches!(AuthV2::parse(&bad), Err(Error::Invalid(_))));
    // A descriptor with nothing after it has an empty value (a delete is DataSize == descriptor size).
    let only = descriptor(time(1), *EFI_CERT_TYPE_PKCS7_GUID.as_bytes(), PKCS7);
    assert_eq!(AuthV2::parse(&only).unwrap().1, &[] as &[u8]);
    assert_eq!(AuthV2::parse(&only[..10]).unwrap_err(), Error::Truncated);
    assert!(AuthV2::parse(&only[..only.len() - 1]).is_err());
}

#[test]
fn auth_time() {
    // Offsets in EFI_TIME: Pad1 7, Nanosecond 8..12, TimeZone 12..14, Daylight 14, Pad2 15.
    for (at, v) in [
        (7usize, 1u8),
        (8, 1),
        (11, 1),
        (12, 1),
        (13, 1),
        (14, 1),
        (15, 1),
    ] {
        let mut t = time(2026);
        t[at] = v;
        let buf = descriptor(t, *EFI_CERT_TYPE_PKCS7_GUID.as_bytes(), PKCS7);
        assert!(
            matches!(AuthV2::parse(&buf), Err(Error::Invalid(_))),
            "byte {at}"
        );
    }
    // Year, month, day, hour, minute and second are free.
    let mut t = time(1999);
    t[4] = 23;
    t[5] = 59;
    t[6] = 58;
    let buf = descriptor(t, *EFI_CERT_TYPE_PKCS7_GUID.as_bytes(), PKCS7);
    assert!(AuthV2::parse(&buf).is_ok());
}

#[test]
fn auth_digest_input() {
    let buf = descriptor(time(2026), *EFI_CERT_TYPE_PKCS7_GUID.as_bytes(), PKCS7);
    let (a, _) = AuthV2::parse(&buf).unwrap();
    let name_bytes = [b'd', 0, b'b', 0, 0, 0];
    let (name, _) = VariableName::parse(&name_bytes).unwrap();
    let parts = a.digest_parts(&name, EFI_GLOBAL_VARIABLE, 0x27, b"value");
    let order = parts.in_order();
    assert_eq!(order[0], &[b'd', 0, b'b', 0]);
    assert_eq!(order[1], EFI_GLOBAL_VARIABLE.as_bytes());
    assert_eq!(order[2], &0x27u32.to_le_bytes());
    assert_eq!(order[3], &time(2026));
    assert_eq!(order[4], b"value");
}

#[test]
fn auth_v3() {
    // There is no EFI_VARIABLE_AUTHENTICATION_3 parser: its bytes (Version 1, Type 1, MetadataSize, Flags, then data) are
    // not accepted as the version 2 descriptor, and nothing else reads them.
    let mut v3 = vec![1u8, 1];
    v3.extend_from_slice(&64u32.to_le_bytes());
    v3.extend_from_slice(&0u32.to_le_bytes());
    v3.extend_from_slice(&[0; 64]);
    assert!(matches!(
        AuthV2::parse(&v3),
        Err(Error::Invalid(_) | Error::Truncated)
    ));
}
