//! The rows of `ROADMAP.md` that name `oracles_more`: the second set of OpenSSL fixtures and the differential test
//! against a second reader, with the stubs of the rows that are still open (fill a stub in when its row is built;
//! never delete it).

#![allow(clippy::too_many_lines)]

mod common;

use x509kit::display::Rfc4514;
use x509kit::profile::{Finding, lint};
use x509kit::{AttributeValue, GeneralNames, Policy, Version, oids, read};

fn text_of(name: &str) -> String {
    String::from_utf8(common::fixture(name)).unwrap()
}

/// The octets of a `Issuer Unique ID:` style line of OpenSSL's text: `a1:b2:c3`.
fn hex_after(text: &str, label: &str) -> Vec<u8> {
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with(label))
        .unwrap_or_else(|| panic!("no {label} line"));
    line.split_once(':')
        .unwrap()
        .1
        .split(':')
        .map(|h| u8::from_str_radix(h.trim(), 16).unwrap())
        .collect()
}

/// The text of the `Subject:` line of `openssl x509 -text`.
fn subject_line(text: &str) -> String {
    text.lines()
        .find_map(|l| l.trim_start().strip_prefix("Subject: "))
        .unwrap()
        .trim_end()
        .to_owned()
}

#[test]
fn more_openssl_fixtures() {
    // A version 2 certificate with both unique identifiers. OpenSSL has no option that writes them, so the TBS
    // was assembled by a script from an OpenSSL certificate's fields and signed by OpenSSL; OpenSSL 3.5.6 then
    // verified the signature and printed `Version: 2 (0x1)`, `Issuer Unique ID` and `Subject Unique ID`.
    let der = common::fixture("more_v2_uid.der");
    let cert = read(&der).unwrap();
    let text = text_of("more_v2_uid.txt");
    assert!(text.contains("Version: 2 (0x1)"));
    assert_eq!(cert.tbs.version, Version::V2);
    assert_eq!(cert.tbs.serial_number, [41]);
    assert!(cert.tbs.extensions.is_empty());
    // The field keeps its encoding: `[1]` or `[2]`, a length, the unused-bits octet, then the bits.
    let issuer_id = cert.tbs.issuer_unique_id.unwrap();
    let subject_id = cert.tbs.subject_unique_id.unwrap();
    assert_eq!((issuer_id[0], issuer_id[2]), (0x81, 0));
    assert_eq!((subject_id[0], subject_id[2]), (0x82, 4));
    assert_eq!(
        &issuer_id[3..],
        hex_after(&text, "Issuer Unique ID").as_slice()
    );
    assert_eq!(
        &subject_id[3..],
        hex_after(&text, "Subject Unique ID").as_slice()
    );
    assert_eq!(
        subject_line(&text),
        "C=US, O=V2 Oracle, CN=Unique Identifiers"
    );
    assert_eq!(
        Rfc4514(cert.tbs.subject).to_string(),
        "CN=Unique Identifiers,O=V2 Oracle,C=US"
    );
    // The lint names the unique identifiers and that a certificate without extensions has no key identifier.
    let found: Vec<_> = lint(&cert).iter().map(Finding::id).collect();
    assert_eq!(
        found,
        [
            "unique-identifiers-present",
            "end-entity-without-subject-key-identifier"
        ]
    );
    // Unique identifiers belong to versions 2 and 3: with the version octet changed to 0 (v1) the strict reader
    // refuses the certificate.
    let mut v1 = der.clone();
    let at = der
        .windows(3)
        .position(|w| w == [0xa0, 0x03, 0x02])
        .unwrap();
    assert_eq!(v1[at + 4], 1);
    v1[at + 4] = 0;
    assert!(read(&v1).is_err());

    // A subject written as TeletexString, BMPString and UTF8String (`string_mask = default`, `-utf8`). OpenSSL
    // chooses the narrowest type: T61String for Latin-1 text, BMPString for the rest of the BMP, UTF8String for
    // an emoji. Its `-text` prints a T61String as ISO 8859-1 characters.
    let der = common::fixture("more_legacy_names.der");
    let cert = read(&der).unwrap();
    let text = text_of("more_legacy_names.txt");
    let mut rendered = Vec::new();
    let mut kinds = Vec::new();
    for rdn in cert.tbs.subject.rdns() {
        for attr in rdn.attributes() {
            let (kind, value) = match attr.typed_value().unwrap() {
                // Latin-1: each octet is the code point of the same value, which is what OpenSSL prints.
                AttributeValue::Teletex(b) => {
                    ("teletex", b.iter().map(|&c| char::from(c)).collect())
                }
                AttributeValue::Bmp(b) => (
                    "bmp",
                    char::decode_utf16(b.chunks(2).map(|p| u16::from_be_bytes([p[0], p[1]])))
                        .map(Result::unwrap)
                        .collect::<String>(),
                ),
                AttributeValue::Utf8(s) => ("utf8", s.to_owned()),
                AttributeValue::Printable(s) => ("printable", s.to_owned()),
                other => panic!("{other:?}"),
            };
            kinds.push(kind);
            rendered.push(value);
        }
    }
    assert_eq!(kinds, ["printable", "teletex", "teletex", "utf8", "bmp"]);
    assert_eq!(
        subject_line(&text),
        format!(
            "C={}, O={}, OU={}, OU={}, CN={}",
            rendered[0], rendered[1], rendered[2], rendered[3], rendered[4]
        )
    );
    assert_eq!(
        subject_line(&text),
        "C=US, O=Caf\u{e9}, OU=Z\u{fc}rich \u{d1}and\u{fa} \u{a1}\u{bf}, OU=\u{1f600} x, CN=\u{4e2d}\u{6587}"
    );
    // The renderer: BMP and UTF-8 as characters, Teletex in the `#` form (no mapping is decided).
    assert_eq!(
        Rfc4514(cert.tbs.subject).to_string(),
        "CN=\u{4e2d}\u{6587},OU=\u{1f600} x,OU=#140F5AFC7269636820D1616E64FA20A1BF,O=#1404436166E9,C=US"
    );
    let found: Vec<_> = lint(&cert).iter().map(Finding::id).collect();
    assert_eq!(
        found,
        [
            "legacy-string-in-subject",
            "legacy-string-in-issuer",
            "ca-without-key-usage"
        ]
    );

    // A non-ASCII email address in the subjectAltName, three ways. OpenSSL 3.5.6 writes the UTF-8 octets into
    // the IA5String unchecked and prints them back. This crate checks the IA5 alphabet: the certificate reads,
    // the extension is returned with its value, and decoding it fails.
    for (file, octets) in [
        ("more_san_utf8_local", &[0xc3, 0xb6][..]),
        ("more_san_utf8_domain", &[0xc3, 0xbc][..]),
        ("more_san_utf8_dns", &[0xc3, 0xbc][..]),
    ] {
        let der = common::fixture(&format!("{file}.der"));
        let cert = read(&der).unwrap();
        let text = text_of(&format!("{file}.txt"));
        assert!(text.contains("X509v3 Subject Alternative Name"), "{file}");
        let san = cert.tbs.extensions.find(oids::SUBJECT_ALT_NAME).unwrap();
        assert!(
            san.value.windows(2).any(|w| w == octets),
            "{file}: the UTF-8 octets are in the value"
        );
        assert!(san.decode(&Policy::STRICT).is_err(), "{file}");
        assert!(
            GeneralNames::decode(san.value, &Policy::LENIENT).is_err(),
            "{file}"
        );
        assert!(lint(&cert).contains(Finding::MalformedExtension), "{file}");
    }
    // The right way to write one is the otherName of RFC 9598, in `ext_more.der` (`ext_more::internationalized...`).

    // DSA and RSA-PSS: OpenSSL fixtures made for the algorithm rows (`docs/notes/oracles.md`, algorithm fixtures),
    // each with its captured `-text`.
    for (file, label) in [
        ("alg_dsa_sha256", "Public Key Algorithm: dsaEncryption"),
        ("alg_pss_sha256", "Public Key Algorithm: rsassaPss"),
    ] {
        let der = common::fixture(&format!("{file}.der"));
        let cert = read(&der).unwrap();
        assert!(text_of(&format!("{file}.txt")).contains(label), "{file}");
        if file.contains("dsa") {
            assert!(cert.spki().dsa_public_key().is_ok());
        } else {
            assert!(cert.spki().rsa_pss_public_key().is_ok());
        }
    }
}

/// crc32 (IEEE, the zlib polynomial) of `data`, to compare with Python's `zlib.crc32` in the TSV.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn len_crc(data: &[u8]) -> String {
    format!("{}:{:08x}", data.len(), crc32(data))
}

fn hex_upper(data: &[u8]) -> String {
    use std::fmt::Write;
    data.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02X}").unwrap();
        s
    })
}

const COLUMNS: [&str; 14] = [
    "file",
    "verdict",
    "version",
    "serial_hex",
    "not_before",
    "not_after",
    "signature_oid",
    "issuer_crc",
    "subject_crc",
    "spki_crc",
    "extensions",
    "self_issued",
    "issuer_rfc4514",
    "subject_rfc4514",
];

/// This crate's values for the columns of `tests/data/second_reader.tsv`, in the same spelling.
fn first_reader(der: &[u8]) -> Vec<String> {
    let Ok(cert) = read(der) else {
        return vec!["err".to_owned()];
    };
    let tbs = &cert.tbs;
    let extensions: Vec<String> = tbs
        .extensions
        .iter()
        .map(|e| match e {
            x509kit::Extension::Parsed(p) => format!(
                "{}:{}",
                x509kit::display::Oid(p.oid),
                if p.critical { "C" } else { "N" }
            ),
            x509kit::Extension::Unparsed { .. } => "unparsed".to_owned(),
        })
        .collect();
    vec![
        "ok".to_owned(),
        tbs.version.number().unwrap().to_string(),
        hex_upper(tbs.serial_number),
        tbs.validity.not_before.unix.to_string(),
        tbs.validity.not_after.unix.to_string(),
        x509kit::display::Oid(cert.signature_algorithm.oid).to_string(),
        len_crc(tbs.issuer.content()),
        len_crc(tbs.subject.content()),
        len_crc(tbs.spki.encoding),
        if extensions.is_empty() {
            "-".to_owned()
        } else {
            extensions.join(",")
        },
        // The same octets is what this crate offers for "self-issued"; the other reader's rule is not read here.
        u8::from(tbs.issuer.content() == tbs.subject.content()).to_string(),
        Rfc4514(tbs.issuer).to_string(),
        Rfc4514(tbs.subject).to_string(),
    ]
}

/// Why two renderings differ. Both are about the display form, and neither reader is wrong on its own terms.
const TELETEX: &str = "TeletexString: x509kit prints the `#` hex form (RFC 4514 2.4: no mapping is defined, and the \
mapping to Unicode is a local matter, RFC 4518 2.1); pkix reads the octets as ISO 8859-1, as OpenSSL 3.5.6 does";
const DOTTED: &str = "an attribute type with no short name: RFC 4514 2.4 paragraph 1 gives a dotted-decimal type the `#` hex \
form, which x509kit follows; pkix prints the decoded string";

/// Disagreements between the two readers, each understood: (file, column, this crate's value, the other's value, why).
/// The test fails on a disagreement that is not listed here and on a listed one that no longer happens. All eight are
/// the RFC 4514 rendering of a name (issuer and subject are the same name in each of these certificates); the other
/// eleven columns of the 93 certificates agree.
const KNOWN: &[(&str, &str, &str, &str, &str)] = &[
    (
        "more_legacy_names.der",
        "issuer_rfc4514",
        "CN=中文,OU=😀 x,OU=#140F5AFC7269636820D1616E64FA20A1BF,O=#1404436166E9,C=US",
        "CN=中文,OU=😀 x,OU=Zürich Ñandú ¡¿,O=Café,C=US",
        TELETEX,
    ),
    (
        "more_legacy_names.der",
        "subject_rfc4514",
        "CN=中文,OU=😀 x,OU=#140F5AFC7269636820D1616E64FA20A1BF,O=#1404436166E9,C=US",
        "CN=中文,OU=😀 x,OU=Zürich Ñandú ¡¿,O=Café,C=US",
        TELETEX,
    ),
    (
        "real/03.der",
        "issuer_rfc4514",
        "CN=e-Szigno Root CA 2017,2.5.4.97=#0C0E56415448552D3233353834343937,O=Microsec Ltd.,L=Budapest,C=HU",
        "CN=e-Szigno Root CA 2017,2.5.4.97=VATHU-23584497,O=Microsec Ltd.,L=Budapest,C=HU",
        DOTTED,
    ),
    (
        "real/03.der",
        "subject_rfc4514",
        "CN=e-Szigno Root CA 2017,2.5.4.97=#0C0E56415448552D3233353834343937,O=Microsec Ltd.,L=Budapest,C=HU",
        "CN=e-Szigno Root CA 2017,2.5.4.97=VATHU-23584497,O=Microsec Ltd.,L=Budapest,C=HU",
        DOTTED,
    ),
    (
        "real/08.der",
        "issuer_rfc4514",
        "CN=e-Szigno TLS Root CA 2023,2.5.4.97=#0C0E56415448552D3233353834343937,O=Microsec Ltd.,L=Budapest,C=HU",
        "CN=e-Szigno TLS Root CA 2023,2.5.4.97=VATHU-23584497,O=Microsec Ltd.,L=Budapest,C=HU",
        DOTTED,
    ),
    (
        "real/08.der",
        "subject_rfc4514",
        "CN=e-Szigno TLS Root CA 2023,2.5.4.97=#0C0E56415448552D3233353834343937,O=Microsec Ltd.,L=Budapest,C=HU",
        "CN=e-Szigno TLS Root CA 2023,2.5.4.97=VATHU-23584497,O=Microsec Ltd.,L=Budapest,C=HU",
        DOTTED,
    ),
    (
        "real/11.der",
        "issuer_rfc4514",
        "1.2.840.113549.1.9.1=#16197072656D69756D2D736572766572407468617774652E636F6D,CN=Thawte Premium Server CA,OU=Certification Services Division,O=Thawte Consulting cc,L=Cape Town,ST=Western Cape,C=ZA",
        "1.2.840.113549.1.9.1=premium-server@thawte.com,CN=Thawte Premium Server CA,OU=Certification Services Division,O=Thawte Consulting cc,L=Cape Town,ST=Western Cape,C=ZA",
        DOTTED,
    ),
    (
        "real/11.der",
        "subject_rfc4514",
        "1.2.840.113549.1.9.1=#16197072656D69756D2D736572766572407468617774652E636F6D,CN=Thawte Premium Server CA,OU=Certification Services Division,O=Thawte Consulting cc,L=Cape Town,ST=Western Cape,C=ZA",
        "1.2.840.113549.1.9.1=premium-server@thawte.com,CN=Thawte Premium Server CA,OU=Certification Services Division,O=Thawte Consulting cc,L=Cape Town,ST=Western Cape,C=ZA",
        DOTTED,
    ),
];

#[test]
fn second_reader_differential() {
    // `tests/data/second_reader.tsv` is the output of the Python pkix project's reader (pkix._parse over asn1core),
    // run once outside this repository over every certificate fixture and the 40 real certificates; the repository
    // stays Rust. The same columns are computed here and compared; a disagreement is recorded in `KNOWN` with its
    // cause and in `docs/notes/oracles.md`.
    let table = text_of("second_reader.tsv");
    let mut compared = 0;
    let mut seen_known = Vec::new();
    let mut problems = Vec::new();
    for line in table
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        let file = cols[0];
        let der = common::fixture(file);
        let ours = first_reader(&der);
        assert_eq!(cols[1], "ok", "{file}: the second reader refused it");
        assert_eq!(ours.len(), COLUMNS.len() - 1, "{file}: {ours:?}");
        for (i, name) in COLUMNS.iter().enumerate().skip(1) {
            let (mine, theirs) = (ours[i - 1].as_str(), cols[i]);
            if mine == theirs {
                continue;
            }
            let Some(known) = KNOWN.iter().find(|k| k.0 == file && k.1 == *name) else {
                problems.push(format!("{file} {name}: x509kit {mine:?}, pkix {theirs:?}"));
                continue;
            };
            assert_eq!((known.2, known.3), (mine, theirs), "{file} {name}");
            assert!(known.4 == TELETEX || known.4 == DOTTED);
            seen_known.push((file.to_owned(), (*name).to_owned()));
        }
        compared += 1;
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert_eq!(compared, 93);
    assert_eq!(seen_known.len(), KNOWN.len(), "{seen_known:?}");
}

#[test]
fn msrv_and_no_std_runs_in_ci() {
    // The jobs the row names are in the workflow, and the note records a green run of them on a pushed `main`
    // (`docs/notes/ci.md`). This test cannot ask GitHub: it holds the workflow and the record to each other.
    let root = env!("CARGO_MANIFEST_DIR");
    let ci = std::fs::read_to_string(format!("{root}/.github/workflows/ci.yml"))
        .unwrap()
        .replace("\r\n", "\n");
    assert!(ci.contains("\n  msrv:\n"));
    assert!(ci.contains("dtolnay/rust-toolchain@1.85"));
    assert!(ci.contains("\n  no_std:\n"));
    for target in ["thumbv7em-none-eabi", "thumbv6m-none-eabi"] {
        assert!(ci.contains(target), "{target}");
    }
    assert!(ci.contains("cargo build --lib --target ${{ matrix.target }}"));
    let msrv = std::fs::read_to_string(format!("{root}/docs/msrv.md")).unwrap();
    assert!(msrv.contains("1.85"));

    let note = std::fs::read_to_string(format!("{root}/docs/notes/ci.md"))
        .unwrap()
        .replace("\r\n", "\n");
    let url = "https://github.com/b1tninja-labs/x509kit/actions/runs/47496721789";
    assert!(note.contains(url));
    let sha = "11ed1de67394c5b883c3ec2d6a251941b030a475";
    assert_eq!(sha.len(), 40);
    assert!(note.contains(sha));
    for job in [
        "`check` success",
        "`msrv` success",
        "`no_std (thumbv7em-none-eabi)` success",
        "`no_std (thumbv6m-none-eabi)` success",
    ] {
        assert!(note.contains(job), "{job}");
    }
    assert!(note.contains("| Conclusion | success |"));
}

#[test]
#[ignore = "not implemented: crate name and publication"]
fn crate_name_and_publication() {
    unimplemented!();
}
