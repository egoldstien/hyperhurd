//! ROADMAP rows `store.index` and `store.verify` with the real PDB reader: the store and the local index read keys
//! through `PdbKeyReader`. The PDB is synthesised by the same layout as the `pdbkit` tests; the reader itself is
//! tested there.

use std::sync::Arc;

use pdbkit::key::{FileName, SymbolId, SymbolKey};
use pdbkit::pdb::{BIG_MAGIC, read_binding_key};
use symsrvkit::binding::PdbKeyReader;
use symsrvkit::resolver::Index as _;
use symsrvkit::store::{Config, LocalIndex, Reason, Store, StoreError, SystemClock};

const PAGE: usize = 512;
const GUID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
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

#[test]
fn store_and_index_read_keys_with_the_pdb_reader() {
    let root = std::env::temp_dir().join(format!("symsrvkit-wiring-{}", std::process::id()));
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
