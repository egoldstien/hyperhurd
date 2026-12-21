//! Crate-wide hostile-input rows (`hostile.*`). The sweeps run through every parser added so far; the signature
//! list parser has its own in `tests/sig.rs`.

use efikit::boot::{LoadOption, device_path};
use efikit::sig::Database;
use efikit::varstore::{self, Store};
use efikit::{auth, ffs, fv, var};

fn u16z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

/// Run every parser over `b`; none may panic, whatever the result.
fn all_parsers(b: &[u8]) {
    let _ = var::VariableName::parse(b);
    let _ = var::pk_entry(b);
    let _ = var::flag_byte(b);
    if let Ok(it) = var::signature_support(b) {
        it.for_each(drop);
    }
    let _ = auth::WinCertificate::parse(b).map(|(c, _)| c.uefi_guid());
    let _ = auth::AuthV2::parse(b);
    if let Ok(h) = fv::FvHeader::parse(b) {
        h.block_map().for_each(drop);
        if let Ok(Some(e)) = h.ext_header(b) {
            e.entries().for_each(drop);
        }
        let _ = ffs::files(
            &b[h.header_length.min(b.len())..],
            h.attributes.erase_polarity(),
        )
        .count();
    }
    let _ = ffs::files(b, true).count();
    let _ = ffs::files(b, false).count();
    if let Ok(o) = LoadOption::parse(b) {
        device_path(o.file_path_list).for_each(drop);
    }
    device_path(b).for_each(drop);
    Database::new(b).for_each(drop);
    if let Ok(st) = Store::parse(b) {
        st.variables().for_each(drop);
    }
    let _ = varstore::locate(b, 0);
}

fn corpus() -> Vec<Vec<u8>> {
    let mut v = vec![vec![0u8; 72]];
    v[0][40..44].copy_from_slice(b"_FVH");
    v[0][48] = 72;
    v[0][55] = 2;
    let mut name = u16z("Boot0001");
    name.extend_from_slice(&[1, 0, 0, 0, 4, 0]);
    name.extend_from_slice(&u16z("desc"));
    name.extend_from_slice(&[4, 1, 8, 0, 1, 2, 3, 4, 0x7f, 0xff, 4, 0]);
    v.push(name);
    let mut cert = vec![0u8; 16];
    cert.extend_from_slice(&[0x20, 0, 0, 0, 0, 2, 0xf1, 0x0e]);
    cert.extend_from_slice(&[
        0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65,
        0xa7,
    ]);
    v.push(cert);
    let mut file = vec![0u8; 24];
    file[20] = 24;
    v.push(file);
    let mut store = efikit::varstore::EFI_AUTHENTICATED_VARIABLE_GUID
        .as_bytes()
        .to_vec();
    store.extend_from_slice(&120u32.to_le_bytes());
    store.extend_from_slice(&[0x5a, 0xfe, 0, 0, 0, 0, 0, 0]);
    let mut var = vec![0xaa, 0x55, 0x3f, 0];
    var.extend_from_slice(&[0u8; 56]);
    var[36..40].copy_from_slice(&4u32.to_le_bytes());
    store.extend_from_slice(&var);
    store.extend_from_slice(&[0xff; 32]);
    v.push(store);
    v
}

#[test]
fn hostile_truncate() {
    for base in corpus() {
        for n in 0..=base.len() {
            all_parsers(&base[..n]);
        }
        for i in 0..base.len() {
            for flip in [0x00, 0xff, 0x01, 0x80] {
                let mut m = base.clone();
                m[i] ^= flip;
                all_parsers(&m);
                m[i] = flip;
                all_parsers(&m);
            }
        }
    }
    // Every two-byte field at its extremes inside a volume header.
    let base = &corpus()[0];
    for at in (0..72).step_by(2) {
        for v in [0u16, 1, 0x7fff, 0xffff] {
            let mut m = base.clone();
            m[at..at + 2].copy_from_slice(&v.to_le_bytes());
            all_parsers(&m);
        }
    }
}

#[test]
fn hostile_noio() {
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert!(manifest.contains("unsafe_code = \"forbid\""));
    let lib = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs")).unwrap();
    assert!(lib.contains("#![no_std]"));
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for word in [
            "std::",
            "extern crate",
            "unsafe",
            "SystemTime",
            "Instant",
            "rand",
            "alloc::",
            "Vec<",
            "String",
            "Box<",
        ] {
            assert!(!text.contains(word), "{} mentions {word}", path.display());
        }
    }
}
