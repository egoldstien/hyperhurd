//! Firmware volume and FFS rows (`fv.*`, `ffs.*`) plus the blocked `store.*` stubs. Every volume is
//! **hand-built** from PI 1.9 Vol 3 3.2.1.1 and 3.2.3.1 with derived offsets (`docs/sources.md`); no real volume was
//! available.

use efikit::Error;
use efikit::ffs::{self, ATTRIB_LARGE_FILE, state};
use efikit::fv::{FFS2_GUID, FFS3_GUID, FsKind, FvAttributes, FvHeader};

/// A volume header with one block-map entry: 56 + 8 + 8 = 72 bytes, followed by `tail` and padded to `fv_length`.
fn volume(fs: [u8; 16], attributes: u32, ext_offset: u16, fv_length: u64) -> Vec<u8> {
    let mut v = vec![0u8; 72];
    v[16..32].copy_from_slice(&fs);
    v[32..40].copy_from_slice(&fv_length.to_le_bytes());
    v[40..44].copy_from_slice(b"_FVH");
    v[44..48].copy_from_slice(&attributes.to_le_bytes());
    v[48..50].copy_from_slice(&72u16.to_le_bytes());
    v[52..54].copy_from_slice(&ext_offset.to_le_bytes());
    v[55] = 2;
    v[56..60].copy_from_slice(&4u32.to_le_bytes());
    v[60..64].copy_from_slice(&0x1000u32.to_le_bytes());
    let sum = v.chunks_exact(2).fold(0u16, |a, c| {
        a.wrapping_add(u16::from_le_bytes([c[0], c[1]]))
    });
    v[50..52].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
    v.resize(usize::try_from(fv_length).unwrap(), 0xff);
    v
}

fn ffs2() -> [u8; 16] {
    *FFS2_GUID.as_bytes()
}

fn fix_checksum(v: &mut [u8]) {
    let sum = v[..72].chunks_exact(2).fold(0u16, |a, c| {
        a.wrapping_add(u16::from_le_bytes([c[0], c[1]]))
    });
    let cur = u16::from_le_bytes([v[50], v[51]]);
    v[50..52].copy_from_slice(&cur.wrapping_sub(sum).to_le_bytes());
}

#[test]
fn fv_header() {
    let v = volume(ffs2(), 0x800, 0, 0x4000);
    let h = FvHeader::parse(&v).unwrap();
    assert_eq!(
        (h.fv_length, h.header_length, h.ext_header_offset),
        (0x4000, 72, 0)
    );
    let map: Vec<_> = h.block_map().collect();
    assert_eq!(map.len(), 2);
    assert_eq!(map[0].map(|e| (e.num_blocks, e.length)), Some((4, 0x1000)));
    assert_eq!(map[1], None);

    let mut bad = v.clone();
    bad[40] = b'X';
    assert!(matches!(FvHeader::parse(&bad), Err(Error::Invalid(_))));
    let mut bad = v.clone();
    bad[56] ^= 1; // checksum no longer sums to zero
    assert!(matches!(FvHeader::parse(&bad), Err(Error::Invalid(_))));
    let mut bad = v.clone();
    bad[55] = 3;
    fix_checksum(&mut bad);
    assert!(matches!(FvHeader::parse(&bad), Err(Error::Invalid(_))));
    let mut bad = v.clone();
    bad[54] = 1;
    fix_checksum(&mut bad);
    assert!(matches!(FvHeader::parse(&bad), Err(Error::Invalid(_))));
    // Odd or tiny HeaderLength.
    for len in [71u16, 73, 64, 0] {
        let mut bad = v.clone();
        bad[48..50].copy_from_slice(&len.to_le_bytes());
        fix_checksum(&mut bad);
        assert!(FvHeader::parse(&bad).is_err(), "{len}");
    }
    // FvLength past the buffer is a truncated file; below the header is invalid.
    assert_eq!(FvHeader::parse(&v[..0x3000]).unwrap_err(), Error::Truncated);
    let mut bad = v.clone();
    bad[32..40].copy_from_slice(&70u64.to_le_bytes());
    fix_checksum(&mut bad);
    assert!(matches!(FvHeader::parse(&bad), Err(Error::Invalid(_))));
    // No {0,0} terminator inside the header.
    let mut bad = v.clone();
    bad[64] = 1;
    fix_checksum(&mut bad);
    assert!(matches!(FvHeader::parse(&bad), Err(Error::Invalid(_))));
    assert_eq!(FvHeader::parse(&v[..30]).unwrap_err(), Error::Truncated);
}

#[test]
fn fv_attrs() {
    assert!(FvAttributes(0x800).erase_polarity());
    assert!(!FvAttributes(0x400).erase_polarity());
    assert_eq!(FvAttributes::ERASE_POLARITY, 0x800);
    assert_eq!(FvAttributes::ALIGNMENT, 0x001f_0000);
    assert_eq!(FvAttributes(0x0004_0800).alignment_exponent(), 4);
    assert_eq!(FvAttributes(0x001f_0000).alignment_exponent(), 31);
    let h = volume(ffs2(), 0x800, 0, 0x2000);
    assert!(FvHeader::parse(&h).unwrap().attributes.erase_polarity());
}

#[test]
fn fv_ext() {
    // Extension at 0x48: FvName (16), ExtHeaderSize (4), then a USED_SIZE entry {size 8, type 3, UsedSize u32}.
    let mut v = volume(ffs2(), 0x800, 0x48, 0x2000);
    let mut ext = vec![0x5a; 16];
    ext.extend_from_slice(&28u32.to_le_bytes());
    ext.extend_from_slice(&[8, 0, 3, 0]);
    ext.extend_from_slice(&0x1234u32.to_le_bytes());
    v[0x48..0x48 + ext.len()].copy_from_slice(&ext);
    let h = FvHeader::parse(&v).unwrap();
    let e = h.ext_header(&v).unwrap().unwrap();
    assert_eq!(e.fv_name.as_bytes(), &[0x5a; 16]);
    let entries: Vec<_> = e.entries().collect();
    assert_eq!(entries.len(), 1);
    let entry = entries[0].unwrap();
    assert_eq!(
        (entry.ext_type, entry.data),
        (3, &0x1234u32.to_le_bytes()[..])
    );
    // No extension when the offset is zero.
    let plain = volume(ffs2(), 0x800, 0, 0x2000);
    assert!(
        FvHeader::parse(&plain)
            .unwrap()
            .ext_header(&plain)
            .unwrap()
            .is_none()
    );
    // An entry that says it is 2 bytes, or overruns, is an error and ends the walk.
    for size in [2u8, 200] {
        let mut w = v.clone();
        w[0x48 + 20] = size;
        let h = FvHeader::parse(&w).unwrap();
        let items: Vec<_> = h.ext_header(&w).unwrap().unwrap().entries().collect();
        assert_eq!(items.len(), 1, "{size}");
        assert!(items[0].is_err(), "{size}");
    }
    // ExtHeaderSize below 20 and past the buffer.
    for size in [19u32, 0x10_0000] {
        let mut w = v.clone();
        w[0x48 + 16..0x48 + 20].copy_from_slice(&size.to_le_bytes());
        let h = FvHeader::parse(&w).unwrap();
        assert!(h.ext_header(&w).is_err(), "{size}");
    }
}

#[test]
fn fv_fs_guid() {
    assert_eq!(
        FFS2_GUID.to_string(),
        "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
    );
    assert_eq!(
        FFS3_GUID.to_string(),
        "5473c07a-3dcb-4dca-bd6f-1e9689e7349a"
    );
    let two = volume(*FFS2_GUID.as_bytes(), 0, 0, 0x1000);
    assert_eq!(FvHeader::parse(&two).unwrap().file_system, FsKind::Ffs2);
    let three = volume(*FFS3_GUID.as_bytes(), 0, 0, 0x1000);
    assert_eq!(FvHeader::parse(&three).unwrap().file_system, FsKind::Ffs3);
    let other = volume([9; 16], 0, 0, 0x1000);
    assert!(matches!(
        FvHeader::parse(&other).unwrap().file_system,
        FsKind::Other(_)
    ));
}

/// An FFS file: 24-byte header plus `data`, with the header checksum set. `polarity` stores the state inverted.
fn file(name: u8, data: &[u8], attributes: u8, logical_state: u8, polarity: bool) -> Vec<u8> {
    let size = 24 + data.len();
    let mut h = vec![0u8; 24];
    h[..16].fill(name);
    h[18] = 0x01; // RAW
    h[19] = attributes;
    h[20..23].copy_from_slice(&u32::try_from(size).unwrap().to_le_bytes()[..3]);
    h[17] = 0xaa;
    let sum = h.iter().enumerate().fold(0u8, |a, (i, b)| {
        if i == 17 || i == 23 {
            a
        } else {
            a.wrapping_add(*b)
        }
    });
    h[16] = 0u8.wrapping_sub(sum);
    h[23] = if polarity {
        !logical_state
    } else {
        logical_state
    };
    h.extend_from_slice(data);
    h
}

const LIVE: u8 = state::HEADER_CONSTRUCTION | state::HEADER_VALID | state::DATA_VALID;

#[test]
fn ffs_file() {
    let f = file(0x11, b"hello", 0, LIVE, true);
    let (parsed, next) = ffs::parse(&f, true).unwrap();
    assert_eq!(parsed.data, b"hello");
    assert_eq!(parsed.state, LIVE);
    assert_eq!(parsed.file_type, 1);
    assert_eq!(parsed.file_checksum, 0xaa);
    assert_eq!(next, 32); // 29 rounded up to 8
    assert!(parsed.is_usable());
    // Polarity decides what a stored byte means: the same bytes read with the other polarity are a different state.
    assert_ne!(ffs::parse(&f, false).unwrap().0.state, LIVE);
    // Header checksum.
    let mut bad = f.clone();
    bad[0] ^= 1;
    assert!(matches!(ffs::parse(&bad, true), Err(Error::Invalid(_))));
    // The state byte and the file checksum are excluded from the header sum.
    let mut changed = f.clone();
    changed[23] = !0x07 ^ 0x01;
    changed[17] = 0x00;
    assert!(ffs::parse(&changed, true).is_ok());
    // Size below the header, past the buffer, and large files.
    let mut small = f.clone();
    small[20] = 10;
    assert!(matches!(ffs::parse(&small, true), Err(Error::Invalid(_))));
    assert_eq!(ffs::parse(&f[..28], true).unwrap_err(), Error::Truncated);
    let large = file(0x11, b"", ATTRIB_LARGE_FILE, LIVE, true);
    assert!(matches!(
        ffs::parse(&large, true),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn ffs_file_states() {
    // Only the most significant true state bit counts (PI 2.2.8.1).
    assert_eq!(
        ffs::parse(&file(1, b"a", 0, 0x0f, true), true)
            .unwrap()
            .0
            .effective_state(),
        state::MARKED_FOR_UPDATE
    );
    assert_eq!(
        ffs::parse(&file(1, b"a", 0, 0x17, true), true)
            .unwrap()
            .0
            .effective_state(),
        state::DELETED
    );
    assert!(
        ffs::parse(&file(1, b"a", 0, 0x0f, true), true)
            .unwrap()
            .0
            .is_usable()
    );
    for unusable in [0x01u8, 0x03, 0x13, 0x27, 0x00] {
        assert!(
            !ffs::parse(&file(1, b"a", 0, unusable, true), true)
                .unwrap()
                .0
                .is_usable(),
            "{unusable:#x}"
        );
    }
    // A half-written header is skipped over, not an error, and its size and checksum are not trusted.
    let mut half = file(9, b"xyz", 0, state::HEADER_CONSTRUCTION, true);
    half[0] ^= 0xff; // checksum now wrong
    half[20] = 0xff; // size garbage
    half.resize(24, 0xff);
    let mut after = half.clone();
    after.extend_from_slice(&file(4, b"ok", 0, LIVE, true));
    after.resize(56, 0xff);
    let found: Vec<_> = ffs::files(&after, true).collect::<Result<_, _>>().unwrap();
    assert_eq!(
        found
            .iter()
            .map(|f| f.name.as_bytes()[0])
            .collect::<Vec<_>>(),
        [4]
    );
    // A header that is valid but whose data is not yet written is skipped by its size.
    let mut pending = file(
        7,
        b"data",
        0,
        state::HEADER_CONSTRUCTION | state::HEADER_VALID,
        true,
    );
    pending.resize(32, 0xff);
    pending.extend_from_slice(&file(8, b"ok", 0, LIVE, true));
    pending.resize(64, 0xff);
    let found: Vec<_> = ffs::files(&pending, true)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        found
            .iter()
            .map(|f| f.name.as_bytes()[0])
            .collect::<Vec<_>>(),
        [8]
    );
}

#[test]
fn ffs_file_walk() {
    // A walk over a data area: live, deleted (skipped), live, then erased free space.
    let mut area = file(1, b"abc", 0, LIVE, true);
    area.resize(32, 0xff);
    let mut dead = file(2, b"dead", 0, LIVE | state::DELETED, true);
    dead.resize(32, 0xff);
    area.extend_from_slice(&dead);
    let mut last = file(3, b"xyz12345", 0, LIVE, true);
    last.resize(32, 0xff);
    area.extend_from_slice(&last);
    area.extend_from_slice(&[0xff; 64]);
    let found: Vec<_> = ffs::files(&area, true).collect::<Result<_, _>>().unwrap();
    assert_eq!(
        found
            .iter()
            .map(|f| f.name.as_bytes()[0])
            .collect::<Vec<_>>(),
        [1, 3]
    );
    // Polarity 0: erased bytes are 0x00.
    let mut z = file(1, b"abc", 0, LIVE, false);
    z.resize(32, 0);
    z.extend_from_slice(&[0; 40]);
    assert_eq!(ffs::files(&z, false).count(), 1);
    // A corrupt header is one error, then the walk ends.
    let mut broken = area.clone();
    broken[0] ^= 1;
    let items: Vec<_> = ffs::files(&broken, true).collect();
    assert_eq!(items.len(), 1);
    assert!(items[0].is_err());
}

use efikit::varstore::{
    AUTH_VARIABLE_HEADER_LEN, EFI_AUTHENTICATED_VARIABLE_GUID, EFI_VARIABLE_GUID, Store, StoreKind,
    VAR_ADDED, VAR_DELETED, VAR_HEADER_VALID_ONLY, VARIABLE_HEADER_LEN, locate,
};

fn utf16z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

/// A store header (28 bytes) for `size` bytes in total.
fn store_header(sig: [u8; 16], size: u32, format: u8, state: u8) -> Vec<u8> {
    let mut v = sig.to_vec();
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&[format, state, 0, 0, 0, 0, 0, 0]);
    v
}

fn variable(
    authenticated: bool,
    state: u8,
    attrs: u32,
    vendor: [u8; 16],
    name: &str,
    data: &[u8],
) -> Vec<u8> {
    let name = utf16z(name);
    let mut v = vec![0xAA, 0x55, state, 0];
    v.extend_from_slice(&attrs.to_le_bytes());
    if authenticated {
        v.extend_from_slice(&7u64.to_le_bytes()); // MonotonicCount
        let mut t = [0u8; 16];
        t[..2].copy_from_slice(&2026u16.to_le_bytes());
        v.extend_from_slice(&t); // TimeStamp
        v.extend_from_slice(&3u32.to_le_bytes()); // PubKeyIndex
    }
    v.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&vendor);
    v.extend_from_slice(&name);
    v.extend_from_slice(data);
    while v.len() % 4 != 0 {
        v.push(0xff);
    }
    v
}

fn build(authenticated: bool, vars: &[Vec<u8>], free: usize) -> Vec<u8> {
    let sig = if authenticated {
        EFI_AUTHENTICATED_VARIABLE_GUID
    } else {
        EFI_VARIABLE_GUID
    };
    let body: Vec<u8> = vars.concat();
    let size = u32::try_from(28 + body.len() + free).unwrap();
    let mut v = store_header(*sig.as_bytes(), size, 0x5a, 0xfe);
    v.extend_from_slice(&body);
    v.resize(usize::try_from(size).unwrap(), 0xff);
    v
}

#[test]
fn store_layout() {
    assert_eq!(
        EFI_VARIABLE_GUID.to_string(),
        "ddcf3616-3275-4164-98b6-fe85707ffe7d"
    );
    assert_eq!(
        EFI_AUTHENTICATED_VARIABLE_GUID.to_string(),
        "aaf32c78-947b-439a-a180-2e144ec37792"
    );
    assert_eq!((VARIABLE_HEADER_LEN, AUTH_VARIABLE_HEADER_LEN), (32, 60));
    let plain = build(false, &[], 16);
    let s = Store::parse(&plain).unwrap();
    assert_eq!(s.kind, StoreKind::Plain);
    assert!(s.healthy);
    assert_eq!(
        Store::parse(&build(true, &[], 0)).unwrap().kind,
        StoreKind::Authenticated
    );
    // Unknown signature, unformatted, wrong state, size below the header or past the buffer.
    let mut bad = plain.clone();
    bad[0] ^= 1;
    assert!(matches!(Store::parse(&bad), Err(Error::Invalid(_))));
    let mut bad = plain.clone();
    bad[20] = 0xff;
    assert!(matches!(Store::parse(&bad), Err(Error::Invalid(_))));
    let mut sick = plain.clone();
    sick[21] = 0x00;
    assert!(!Store::parse(&sick).unwrap().healthy);
    let mut bad = plain.clone();
    bad[16..20].copy_from_slice(&27u32.to_le_bytes());
    assert!(matches!(Store::parse(&bad), Err(Error::Invalid(_))));
    let mut bad = plain.clone();
    bad[16..20].copy_from_slice(&10_000u32.to_le_bytes());
    assert_eq!(Store::parse(&bad).unwrap_err(), Error::Truncated);
    assert_eq!(Store::parse(&plain[..20]).unwrap_err(), Error::Truncated);
}

#[test]
fn store_walk() {
    let v1 = variable(false, VAR_ADDED, 7, [1; 16], "PK", &[1, 2, 3]);
    let v2 = variable(false, VAR_DELETED, 3, [2; 16], "Gone", &[]);
    let v3 = variable(false, VAR_ADDED, 7, [3; 16], "BootOrder", &[9, 9, 9, 9]);
    let buf = build(false, &[v1, v2, v3], 64);
    let vars: Vec<_> = Store::parse(&buf)
        .unwrap()
        .variables()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(vars.len(), 3);
    assert!(vars[0].name.equals("PK"));
    assert_eq!(
        (
            vars[0].data,
            vars[0].attributes.0,
            vars[0].vendor.as_bytes()
        ),
        (&[1, 2, 3][..], 7, &[1; 16])
    );
    assert!(vars[0].is_added() && !vars[1].is_added());
    assert!(vars[1].name.equals("Gone") && vars[1].data.is_empty());
    assert!(vars[2].name.equals("BootOrder"));
    assert_eq!(vars[2].data, &[9, 9, 9, 9]);
    assert!(vars.iter().all(|v| v.auth.is_none()));

    // Authenticated headers carry the replay fields.
    let a = variable(true, VAR_ADDED, 0x27, [4; 16], "db", &[5; 6]);
    let buf = build(true, &[a], 8);
    let vars: Vec<_> = Store::parse(&buf)
        .unwrap()
        .variables()
        .collect::<Result<_, _>>()
        .unwrap();
    let auth = vars[0].auth.unwrap();
    assert_eq!(
        (
            auth.monotonic_count,
            auth.pub_key_index,
            auth.timestamp.year
        ),
        (7, 3, 2026)
    );
    assert_eq!((vars[0].attributes.0, vars[0].data), (0x27, &[5; 6][..]));

    // Free space ends the walk; an empty store has no variables.
    assert_eq!(
        Store::parse(&build(false, &[], 100))
            .unwrap()
            .variables()
            .count(),
        0
    );
    // A size that overruns the area is one error, then the walk ends.
    let mut broken = build(
        false,
        &[variable(false, VAR_ADDED, 1, [0; 16], "x", &[1])],
        0,
    );
    broken[28 + 12..28 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    let items: Vec<_> = Store::parse(&broken).unwrap().variables().collect();
    assert_eq!(items.len(), 1);
    assert!(items[0].is_err());
    // A record with a sound size but an unreadable name costs only itself; the next one is still read.
    let mut unwritten = variable(false, VAR_HEADER_VALID_ONLY, 7, [5; 16], "zz", &[1]);
    unwritten[32..38].copy_from_slice(&[0xff; 6]);
    let buf = build(
        false,
        &[
            unwritten,
            variable(false, VAR_ADDED, 1, [0; 16], "after", &[2]),
        ],
        16,
    );
    let items: Vec<_> = Store::parse(&buf).unwrap().variables().collect();
    assert_eq!(items.len(), 2);
    assert!(items[0].is_err());
    assert!(items[1].as_ref().unwrap().name.equals("after"));
    // A name without a terminator inside NameSize.
    let mut noterm = build(
        false,
        &[variable(false, VAR_ADDED, 1, [0; 16], "xy", &[])],
        0,
    );
    noterm[28 + 8..28 + 12].copy_from_slice(&4u32.to_le_bytes());
    assert!(
        Store::parse(&noterm)
            .unwrap()
            .variables()
            .next()
            .unwrap()
            .is_err()
    );
}

#[test]
fn store_alignment_and_names() {
    // 32 + 4 + 3 = 39 bytes is padded to 40, not to 42.
    let v39 = variable(false, VAR_ADDED, 1, [0; 16], "a", &[1, 2, 3]);
    assert_eq!(v39.len(), 40);
    let buf = build(
        false,
        &[v39, variable(false, VAR_ADDED, 1, [0; 16], "b", &[7])],
        0,
    );
    let vars: Vec<_> = Store::parse(&buf)
        .unwrap()
        .variables()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(vars.len(), 2);
    assert_eq!(vars[1].data, &[7]);
    // Bytes inside NameSize after the terminator are refused.
    let mut tail = build(
        false,
        &[variable(
            false,
            VAR_ADDED,
            1,
            [0; 16],
            "a",
            &[1, 2, 3, 4, 5, 6],
        )],
        0,
    );
    tail[28 + 8..28 + 12].copy_from_slice(&6u32.to_le_bytes());
    assert!(
        Store::parse(&tail)
            .unwrap()
            .variables()
            .next()
            .unwrap()
            .is_err()
    );
    // The next header starts at the next 4-byte boundary: a name and data totalling an odd size are padded.
    let odd = variable(false, VAR_ADDED, 1, [0; 16], "a", &[1]); // 32 + 4 + 1 = 37 -> padded to 40
    assert_eq!(odd.len(), 40);
    let buf = build(
        false,
        &[odd, variable(false, VAR_ADDED, 1, [0; 16], "b", &[2])],
        0,
    );
    assert_eq!(
        Store::parse(&buf)
            .unwrap()
            .variables()
            .filter_map(Result::ok)
            .count(),
        2
    );
}

#[test]
fn store_locate() {
    let mut vol = vec![0xffu8; 0x40];
    let store = build(
        false,
        &[variable(false, VAR_ADDED, 1, [0; 16], "x", &[1])],
        8,
    );
    vol.extend_from_slice(&store);
    assert_eq!(locate(&vol, 0), Some(0x40));
    assert_eq!(locate(&vol, 0x41), None);
    // A starting point at the very end of the address space is no store, not a panic.
    assert_eq!(locate(&vol, usize::MAX - 3), None);
    assert_eq!(locate(&vol, usize::MAX), None);
    assert_eq!(locate(&vol[..0x30], 0), None);
    // A store at a 4-byte but not 8-byte aligned offset is still found.
    let mut shifted = vec![0xffu8; 0x44];
    shifted.extend_from_slice(&store);
    assert_eq!(locate(&shifted, 0), Some(0x44));
}

#[test]
#[ignore = "store.real: blocked on a supplied NVRAM image"]
fn store_real() {
    todo!("store.real");
}
