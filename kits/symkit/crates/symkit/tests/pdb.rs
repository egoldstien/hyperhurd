//! ROADMAP rows of the `pdb` area. Every PDB here is synthesised from the `msdocs:pdb-msf`,
//! `msdocs:pdb-pdbi_stream` and `msdocs:pdb-dbi_stream` layouts.

use std::cell::Cell;
use std::io;
use std::path::Path;
use std::sync::Arc;

use symkit::key::{FileName, SymbolId, SymbolKey};
use symkit::pdb::PdbKeyReader;
use symkit::pdb::{
    BIG_MAGIC, BindingKey, MAX_DIRECTORY_SIZE, PdbError, ReadAt, SMALL_MAGIC, read_binding_key,
};
use symkit::resolver::Index as _;
use symkit::store::{Config, LocalIndex, Reason, Store, StoreError, SystemClock};

const PAGE: usize = 512;
const GUID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn word(file: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(file[at..at + 4].try_into().unwrap())
}

fn pdbi(version: u32, age: u32) -> Vec<u8> {
    let mut out = words(&[version, 0x5566_7788, age]);
    out.extend(GUID);
    out
}

fn dbi(age: u32) -> Vec<u8> {
    let mut out = words(&[u32::MAX, 19_990_903, age]);
    out.resize(64, 0);
    out
}

/// Appends `data` as whole pages in reverse order, so that nothing works by reading contiguously.
fn place(file: &mut Vec<u8>, data: &[u8]) -> Vec<u32> {
    let chunks: Vec<&[u8]> = data.chunks(PAGE).collect();
    let mut pages = vec![0; chunks.len()];
    for (i, chunk) in chunks.iter().enumerate().rev() {
        pages[i] = u32::try_from(file.len() / PAGE).unwrap();
        file.extend_from_slice(chunk);
        file.resize(file.len().next_multiple_of(PAGE), 0);
    }
    pages
}

/// A Big MSF file holding `streams`; `None` is a nil stream.
fn msf(streams: &[Option<Vec<u8>>]) -> Vec<u8> {
    let mut file = vec![0; 3 * PAGE];
    let mut directory = words(&[u32::try_from(streams.len()).unwrap()]);
    let mut page_lists = Vec::new();
    for stream in streams {
        let size = stream
            .as_ref()
            .map_or(u32::MAX, |s| u32::try_from(s.len()).unwrap());
        directory.extend(size.to_le_bytes());
        if let Some(data) = stream {
            page_lists.extend(place(&mut file, data));
        }
    }
    directory.extend(words(&page_lists));
    let dir_pages = place(&mut file, &directory);
    let map_pages = place(&mut file, &words(&dir_pages));

    let mut head = BIG_MAGIC.to_vec();
    head.extend(words(&[
        u32::try_from(PAGE).unwrap(),
        1,
        u32::try_from(file.len() / PAGE).unwrap(),
        u32::try_from(directory.len()).unwrap(),
        0,
    ]));
    head.extend(words(&map_pages));
    file[..head.len()].copy_from_slice(&head);
    file
}

fn pdb(version: u32, age: u32, dbi_age: u32) -> Vec<u8> {
    msf(&[
        Some(vec![0xAA; 700]),
        Some(pdbi(version, age)),
        None,
        Some(dbi(dbi_age)),
    ])
}

fn key(file: &[u8]) -> Result<BindingKey, PdbError> {
    read_binding_key(&file)
}

fn patched(file: &[u8], at: usize, value: u32) -> Vec<u8> {
    let mut out = file.to_vec();
    out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    out
}

#[test]
fn row_pdb_msf_big() {
    // Enough streams that the directory spans several pages.
    let mut streams = vec![
        Some(vec![0xAA; 700]),
        Some(pdbi(20_000_404, 7)),
        None,
        Some(dbi(7)),
    ];
    streams.resize(400, Some(Vec::new()));
    let file = msf(&streams);
    assert_eq!(key(&file).unwrap().guid, Some(GUID));

    // Every header field and count out of range.
    let pages = word(&file, 40);
    let dir_size = word(&file, 44);
    let map_at = word(&file, 52) as usize * PAGE;
    let dir_at = word(&file, map_at) as usize * PAGE;
    for (at, value) in [
        (32, 0),
        (32, 256),
        (32, 513),
        (32, 0x0002_0000),
        (36, 0),
        (36, 3),
        (40, pages + 1),
        (40, 1),
        (44, 0),
        (44, dir_size + 1),
        (44, dir_size - 4),
        (44, dir_size + 4),
        (52, 0),
        (52, pages),
        (52, u32::MAX),
        (map_at, pages),
        // The stream count and a stream size.
        (dir_at, 0),
        (dir_at, 399),
        (dir_at, u32::MAX),
        (dir_at + 4, u32::MAX - 1),
    ] {
        let got = key(&patched(&file, at, value));
        assert!(
            matches!(got, Err(PdbError::Malformed(_))),
            "{at} {value}: {got:?}"
        );
    }
    assert!(matches!(
        key(&patched(&file, 44, MAX_DIRECTORY_SIZE + 4)),
        Err(PdbError::Limit(_))
    ));

    // Truncated or damaged anywhere: an answer or a refusal, never a panic.
    let small = pdb(20_000_404, 1, 1);
    for len in 0..small.len() {
        assert!(key(&small[..len]).is_err(), "{len}");
    }
    for at in 0..small.len() {
        for byte in [0x00, 0x01, 0xFF] {
            let mut damaged = small.clone();
            damaged[at] = byte;
            let _ = key(&damaged);
        }
    }
    assert_eq!(key(b"MZ, not a PDB"), Err(PdbError::NotMsf));
}

struct Counting<'a>(&'a [u8], Cell<usize>);

impl ReadAt for Counting<'_> {
    fn size(&self) -> io::Result<u64> {
        ReadAt::size(&self.0)
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.1.set(self.1.get() + buf.len());
        self.0.read_exact_at(offset, buf)
    }
}

#[test]
fn row_pdb_binding_key() {
    let got = key(&pdb(20_000_404, 3, 9)).unwrap();
    assert_eq!(got.version, 20_000_404);
    assert_eq!(got.signature, 0x5566_7788);
    assert_eq!(got.age, 3, "the PDBI age wins over the DBI age");
    assert_eq!(got.dbi_age, Some(9));
    assert_eq!(got.guid, Some(GUID));
    assert!(got.id().is_some());

    assert_eq!(key(&pdb(20_140_508, 3, 3)).unwrap().guid, Some(GUID));
    let old = key(&pdb(19_990_604, 3, 3)).unwrap();
    assert_eq!((old.guid, old.id()), (None, None));

    // No DBI stream, a nil one, or one too short gives no DBI age.
    for streams in [
        vec![Some(Vec::new()), Some(pdbi(20_000_404, 3))],
        vec![None, Some(pdbi(20_000_404, 3)), None, None],
        vec![None, Some(pdbi(20_000_404, 3)), None, Some(vec![0xFF; 8])],
    ] {
        assert_eq!(key(&msf(&streams)).unwrap().dbi_age, None);
    }
    // A PDBI stream that stops before what its version promises.
    for short in [8, 27] {
        let mut info = pdbi(20_000_404, 3);
        info.truncate(short);
        let got = key(&msf(&[None, Some(info)]));
        assert!(
            matches!(got, Err(PdbError::Malformed(_))),
            "{short}: {got:?}"
        );
    }

    // A large stream is not read.
    let large = msf(&[
        Some(vec![0; 4 << 20]),
        Some(pdbi(20_000_404, 3)),
        Some(vec![0; 4 << 20]),
    ]);
    let counting = Counting(&large, Cell::new(0));
    assert_eq!(read_binding_key(&counting).unwrap().age, 3);
    assert!(counting.1.get() < large.len() / 32, "{}", counting.1.get());

    // The same through a file.
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("binding-key.synthetic");
    std::fs::write(&path, pdb(20_000_404, 5, 5)).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(read_binding_key(&file).unwrap().age, 5);
    drop(file);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn row_pdb_msf_small() {
    let mut file = SMALL_MAGIC.to_vec();
    assert_eq!(key(&file), Err(PdbError::SmallMsf));
    file.resize(4096, 0);
    assert_eq!(key(&file), Err(PdbError::SmallMsf));
    assert!(PdbError::SmallMsf.to_string().contains("Small MSF"));
}

/// No file of the crate is a PDB or a PE image, and a buffer made here is enough for the reader.
#[test]
fn row_pdb_synthesised() {
    fn walk(dir: &Path, seen: &mut usize) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, seen);
                continue;
            }
            *seen += 1;
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                !bytes.starts_with(BIG_MAGIC)
                    && !bytes.starts_with(SMALL_MAGIC)
                    && !bytes.starts_with(b"MZ"),
                "vendored binary: {}",
                path.display()
            );
        }
    }
    let mut seen = 0;
    walk(Path::new(env!("CARGO_MANIFEST_DIR")), &mut seen);
    assert!(seen > 5);
    assert!(key(&pdb(20_000_404, 1, 1)).is_ok());
}

/// The store and the local index, reading keys with the real PDB reader.
#[test]
fn store_and_index_read_keys_with_the_pdb_reader() {
    let root = std::env::temp_dir().join(format!("symkit-wiring-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (cache, private) = (root.join("cache"), root.join("private"));
    std::fs::create_dir_all(&private).unwrap();
    let bytes = pdb(20_000_404, 2, 2);
    let id = read_binding_key(&bytes.as_slice()).unwrap().id().unwrap();
    let file = FileName::new("app.pdb").unwrap();
    let right = SymbolKey {
        file: file.clone(),
        id,
    };
    let wrong = SymbolKey {
        file,
        id: SymbolId::new("0123456789ABCDEF0123456789ABCDEF2").unwrap(),
    };

    let store = Store::open(
        &cache,
        Config::default(),
        Box::new(SystemClock),
        Arc::new(PdbKeyReader),
    )
    .unwrap();
    assert!(matches!(
        store.put(&wrong, &mut bytes.as_slice(), "test"),
        Err(StoreError::Rejected(Reason::KeyMismatch))
    ));
    store.put(&right, &mut bytes.as_slice(), "test").unwrap();
    assert!(store.get(&right).unwrap().is_some());

    std::fs::write(private.join("other-name.bin"), &bytes).unwrap();
    let index = LocalIndex::scan("private", &private, 1 << 20, Arc::new(PdbKeyReader)).unwrap();
    assert!(index.find(&right).is_some());
    assert!(index.find(&wrong).is_none());
    std::fs::remove_dir_all(&root).unwrap();
}
