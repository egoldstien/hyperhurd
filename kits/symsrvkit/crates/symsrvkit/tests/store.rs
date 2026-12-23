//! Tests of the ROADMAP rows of the `store` area. The binding key comes from a fake reader: a synthesised "PDB" is the
//! MSF magic followed by the id text.

use std::fs::{self, File};
use std::io::{self, Read, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use pdbkit::key::{FileName, SymbolId, SymbolKey};
use symsrvkit::resolver::Index;
use symsrvkit::store::{
    BindingKeyReader, Clock, Config, EvictRequest, LocalIndex, ReadSeek, Reason, Store, StoreError,
    Unreadable,
};

const GUID: &str = "0123456789ABCDEF0123456789ABCDEF";
const HOUR: Duration = Duration::from_secs(3600);

struct Fake;

impl BindingKeyReader for Fake {
    fn binding_id(&self, file: &mut dyn ReadSeek) -> Result<SymbolId, Unreadable> {
        file.seek(SeekFrom::Start(32)).map_err(|_| Unreadable)?;
        let mut text = String::new();
        file.take(64)
            .read_to_string(&mut text)
            .map_err(|_| Unreadable)?;
        SymbolId::new(text.split('|').next().unwrap_or("")).map_err(|_| Unreadable)
    }
}

struct FakeClock(Mutex<SystemTime>);

impl FakeClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(SystemTime::now())))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "symsrvkit-store-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pdb(id: &str, extra: &str) -> Vec<u8> {
    let mut bytes = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0".to_vec();
    bytes.extend_from_slice(format!("{id}|{extra}").as_bytes());
    bytes
}

fn id(age: u32) -> String {
    format!("{GUID}{age:X}")
}

fn key(file: &str, id: &str) -> SymbolKey {
    SymbolKey {
        file: FileName::new(file).unwrap(),
        id: SymbolId::new(id).unwrap(),
    }
}

fn open_with(root: &Path, config: Config, clock: &Arc<FakeClock>) -> Store {
    Store::open(root, config, Box::new(Arc::clone(clock)), Arc::new(Fake)).unwrap()
}

fn open(root: &Path, clock: &Arc<FakeClock>) -> Store {
    open_with(root, Config::default(), clock)
}

fn put(store: &Store, key: &SymbolKey, bytes: &[u8]) -> Result<(), StoreError> {
    store.put(key, &mut &bytes[..], "test").map(|_| ())
}

fn read(store: &Store, key: &SymbolKey) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut found = store.get(key).unwrap()?;
    found
        .content
        .as_mut()
        .unwrap()
        .file
        .read_to_end(&mut bytes)
        .unwrap();
    Some(bytes)
}

fn files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .map(|entries| entries.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default()
}

/// A directory link that needs no privilege: a junction on Windows, a symlink elsewhere.
fn link_dir(target: &Path, link: &Path) {
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[test]
fn row_store_path_build() {
    for bad in [
        "a.pdb:s", "CON", "nul.pdb", "a.pdb.", "a.pdb ", "..", "a/b", "a\\b", "C:",
    ] {
        assert!(FileName::new(bad).is_err(), "{bad:?}");
    }
    let temp = Temp::new();
    let (root, outside) = (temp.0.join("cache"), temp.0.join("outside"));
    fs::create_dir_all(&outside).unwrap();
    let store = open(&root, &FakeClock::new());

    let good = key("Good.PDB", &id(1).to_lowercase());
    put(&store, &good, &pdb(&id(1), "x")).unwrap();
    assert!(root.join("good.pdb").join(id(1)).join("Good.PDB").is_file());

    let reserved = key("000Admin", &id(1));
    assert!(matches!(
        put(&store, &reserved, &pdb(&id(1), "")),
        Err(StoreError::Path)
    ));

    // A name directory, then an id directory, that is a link out of the root.
    link_dir(&outside, &root.join("evil.pdb"));
    fs::create_dir_all(root.join("deep.pdb")).unwrap();
    link_dir(&outside, &root.join("deep.pdb").join(id(1)));
    fs::write(outside.join("deep.pdb"), pdb(&id(1), "")).unwrap();
    for name in ["evil.pdb", "deep.pdb"] {
        let k = key(name, &id(1));
        assert!(matches!(store.get(&k), Err(StoreError::Path)), "{name}");
        assert!(matches!(
            put(&store, &k, &pdb(&id(1), "")),
            Err(StoreError::Path)
        ));
    }
    assert_eq!(files(&outside), [outside.join("deep.pdb")]);
}

#[test]
fn row_store_index() {
    let temp = Temp::new();
    let (root, outside) = (temp.0.join("index"), temp.0.join("outside"));
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(root.join("sub/renamed.bin"), pdb(&id(1), "a")).unwrap();
    fs::write(root.join("app.pdb"), b"not a pdb").unwrap();
    fs::write(outside.join("far.pdb"), pdb(&id(7), "")).unwrap();
    link_dir(&outside, &root.join("link"));
    let index = LocalIndex::scan("private", &root, 1 << 20, Arc::new(Fake)).unwrap();
    assert_eq!(index.len(), 1);

    let found = index.find(&key("app.pdb", &id(1))).unwrap();
    assert_eq!(found.relpath.as_deref(), Some("sub/renamed.bin"));
    assert!(index.find(&key("far.pdb", &id(7))).is_none());
    drop(found);

    // The same size and another key: read again, refused and dropped.
    fs::write(root.join("sub/renamed.bin"), pdb(&id(2), "a")).unwrap();
    assert!(index.find(&key("app.pdb", &id(1))).is_none());
    assert!(index.is_empty());
}

/// Looks the key up in the middle of being written.
struct Peek<'a> {
    store: &'a Store,
    key: &'a SymbolKey,
    chunks: Vec<Vec<u8>>,
    seen: Vec<bool>,
}

impl Read for Peek<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.seen.push(self.store.get(self.key).unwrap().is_some());
        if self.chunks.is_empty() {
            return Ok(0);
        }
        let chunk = self.chunks.remove(0);
        buffer[..chunk.len()].copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}

/// A download that breaks after its first piece.
struct Broken(bool);

impl Read for Broken {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if std::mem::replace(&mut self.0, true) {
            return Err(io::Error::from(io::ErrorKind::ConnectionReset));
        }
        let bytes = pdb(&id(1), "partial");
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}

#[test]
fn row_store_atomic() {
    let temp = Temp::new();
    let clock = FakeClock::new();
    let store = open(&temp.0, &clock);
    let k = key("a.pdb", &id(1));

    assert!(store.put(&k, &mut Broken(false), "test").is_err());
    assert!(read(&store, &k).is_none());

    let failing = open(&temp.0, &clock).with_sync(|_: &File| Err(io::Error::other("no sync")));
    assert!(put(&failing, &k, &pdb(&id(1), "unsynced")).is_err());
    assert!(read(&store, &k).is_none());

    let bytes = pdb(&id(1), "first");
    let mut peek = Peek {
        store: &store,
        key: &k,
        chunks: bytes.chunks(10).map(<[u8]>::to_vec).collect(),
        seen: Vec::new(),
    };
    store.put(&k, &mut peek, "test").unwrap();
    assert!(peek.seen.len() > 2 && !peek.seen.contains(&true));

    put(&store, &key("A.PDB", &id(1)), &pdb(&id(1), "second")).unwrap();
    assert_eq!(read(&store, &k).unwrap(), bytes);
    assert_eq!(files(&temp.0.join("a.pdb").join(id(1))).len(), 1);

    // An empty directory left behind does not block a write.
    let k2 = key("b.pdb", &id(1));
    fs::create_dir_all(temp.0.join("b.pdb").join(id(1))).unwrap();
    put(&store, &k2, &bytes).unwrap();
    assert!(read(&store, &k2).is_some());

    // Racing writers: every one succeeds and one whole file is left.
    let k3 = key("c.pdb", &id(1));
    std::thread::scope(|scope| {
        for n in 0..8 {
            let (store, k3) = (&store, &k3);
            scope.spawn(move || put(store, k3, &pdb(&id(1), &n.to_string())).unwrap());
        }
    });
    assert_eq!(files(&temp.0.join("c.pdb").join(id(1))).len(), 1);
    assert_eq!(files(&temp.0.join(".tmp")).len(), 0);
}

#[test]
fn row_store_verify() {
    let temp = Temp::new();
    let clock = FakeClock::new();
    let store = open(&temp.0, &clock);
    let k = key("a.pdb", &id(2));
    let cases = [
        (b"plain text".to_vec(), Reason::NotMsf),
        (pdb("zz", ""), Reason::Unreadable),
        (pdb(&id(1), ""), Reason::KeyMismatch),
        (pdb(&id(3), ""), Reason::AgeNewer),
    ];
    for (bytes, reason) in cases {
        let result = put(&store, &k, &bytes);
        assert!(
            matches!(result, Err(StoreError::Rejected(r)) if r == reason),
            "{reason:?}: {result:?}"
        );
        assert!(read(&store, &k).is_none());
    }
    let rejected = files(&temp.0.join(".rejected"));
    assert_eq!(rejected.len(), 4);
    assert!(
        rejected
            .iter()
            .any(|p| p.to_string_lossy().ends_with(".age-newer"))
    );

    clock.advance(HOUR * 24 * 6);
    store.evict(EvictRequest::default()).unwrap();
    assert_eq!(files(&temp.0.join(".rejected")).len(), 4);
    clock.advance(HOUR * 48);
    store.evict(EvictRequest::default()).unwrap();
    assert_eq!(files(&temp.0.join(".rejected")).len(), 0);

    let small = Config {
        max_file_bytes: 40,
        ..Config::default()
    };
    let store = open_with(&temp.0, small, &clock);
    assert!(matches!(
        put(&store, &k, &pdb(&id(2), "")),
        Err(StoreError::TooLarge)
    ));
}

#[test]
fn row_store_negative() {
    let temp = Temp::new();
    let clock = FakeClock::new();
    let store = open(&temp.0, &clock);
    let k = key("a.pdb", &id(1));
    assert!(store.negative_until(&k).is_none());

    for (miss, ttl) in [(1, 1), (2, 1), (3, 24), (4, 24)] {
        store.record_miss(&k).unwrap();
        clock.advance((HOUR * ttl).checked_sub(Duration::from_secs(2)).unwrap());
        assert!(store.negative_until(&k).is_some(), "miss {miss}");
        clock.advance(Duration::from_secs(3));
        assert!(store.negative_until(&k).is_none(), "miss {miss}");
    }

    // A stored file forgets the entry and its count.
    store.record_miss(&k).unwrap();
    put(&store, &k, &pdb(&id(1), "")).unwrap();
    assert!(store.negative_until(&k).is_none());
    store.record_miss(&k).unwrap();
    clock.advance(HOUR + Duration::from_secs(1));
    assert!(store.negative_until(&k).is_none());

    // A hostile record is ignored.
    let record = temp.0.join(".negative/a.pdb").join(id(1));
    fs::write(record, "999999999999999999999 x").unwrap();
    assert!(store.negative_until(&k).is_none());
}

#[test]
fn row_store_evict() {
    let temp = Temp::new();
    let (root, index_root) = (temp.0.join("cache"), temp.0.join("index"));
    fs::create_dir_all(&index_root).unwrap();
    fs::write(index_root.join("own.pdb"), pdb(&id(1), "own")).unwrap();
    let clock = FakeClock::new();
    let store = open(&root, &clock);
    let keys: Vec<_> = ["a.pdb", "b.pdb", "c.pdb", "d.pdb"]
        .iter()
        .map(|name| key(name, &id(1)))
        .collect();
    let size = pdb(&id(1), "x").len() as u64;
    for k in &keys {
        put(&store, k, &pdb(&id(1), "x")).unwrap();
        clock.advance(HOUR);
    }
    link_dir(&index_root, &root.join("linked.pdb"));
    // `a` is the oldest stored but the most recently used; `b` is held open.
    drop(store.get(&keys[0]).unwrap());
    clock.advance(HOUR);
    let held = store.get(&keys[1]).unwrap().unwrap();
    clock.advance(HOUR);
    drop(store.get(&keys[0]).unwrap());

    let request = EvictRequest {
        max_bytes: Some(size * 3),
        dry_run: true,
        ..EvictRequest::default()
    };
    assert_eq!(store.evict(request).unwrap().evicted.len(), 2);
    assert!(read(&store, &keys[2]).is_some());
    clock.advance(HOUR);
    drop(store.get(&keys[0]).unwrap());

    // Reading `c` above made `d` the least recently used; 90 percent of three entries is two.
    let done = store
        .evict(EvictRequest {
            dry_run: false,
            ..request
        })
        .unwrap();
    assert_eq!(
        done.evicted,
        [
            format!("d.pdb/{}/d.pdb", id(1)),
            format!("c.pdb/{}/c.pdb", id(1))
        ]
    );
    assert_eq!((done.bytes, done.busy), (size * 2, 1));
    assert!(read(&store, &keys[2]).is_none() && read(&store, &keys[0]).is_some());

    clock.advance(HOUR * 48);
    let aged = store
        .evict(EvictRequest {
            older_than: Some(HOUR * 24),
            ..EvictRequest::default()
        })
        .unwrap();
    assert_eq!((aged.evicted.len(), aged.busy), (1, 1));
    drop(held);
    let everything = EvictRequest {
        max_bytes: Some(0),
        ..EvictRequest::default()
    };
    assert_eq!(store.evict(everything).unwrap().evicted.len(), 1);
    assert!(index_root.join("own.pdb").is_file());
}

#[test]
fn row_store_fsck() {
    let temp = Temp::new();
    let clock = FakeClock::new();
    let store = open(&temp.0, &clock);
    let (a, b) = (key("a.pdb", &id(1)), key("b.pdb", &id(1)));
    put(&store, &a, &pdb(&id(1), "a")).unwrap();
    put(&store, &b, &pdb(&id(1), "b")).unwrap();
    let sha = store.get(&a).unwrap().unwrap().sha256.unwrap();

    fs::remove_dir_all(temp.0.join(".meta/a.pdb")).unwrap();
    fs::write(temp.0.join("b.pdb").join(id(1)).join("b.pdb"), b"rotten").unwrap();
    fs::create_dir_all(temp.0.join(".meta/gone.pdb")).unwrap();
    let orphan = temp
        .0
        .join(".meta/gone.pdb")
        .join(format!("{}.json", id(1)));
    fs::write(orphan, "{}").unwrap();
    fs::create_dir_all(temp.0.join(".tmp/dead")).unwrap();
    clock.advance(HOUR * 25);

    let report = store.fsck().unwrap();
    assert_eq!(
        (
            report.entries,
            report.rebuilt,
            report.rejected,
            report.orphans,
            report.temporaries
        ),
        (2, 1, 1, 2, 1)
    );
    let found = store.get(&a).unwrap().unwrap();
    assert_eq!(found.sha256.as_deref(), Some(sha.as_str()));
    assert_eq!(found.upstream.as_deref(), Some("fsck"));
    assert!(read(&store, &b).is_none());
    assert_eq!(files(&temp.0.join(".meta")).len(), 1);
    assert_eq!(store.fsck().unwrap().rebuilt, 0);
}

#[test]
#[ignore = "row `store.elf-macho` not built: see ROADMAP.md"]
fn row_store_elf_macho() {
    panic!("row not built: store.elf-macho; implement it and remove #[ignore]");
}

#[test]
fn a_cached_file_is_verified_before_it_is_served() {
    let temp = Temp::new();
    let clock = FakeClock::new();
    let store = open(&temp.0, &clock);
    let k = key("a.pdb", &id(2));
    put(&store, &k, &pdb(&id(2), "")).unwrap();
    let path = temp.0.join("a.pdb").join(id(2)).join("a.pdb");
    for planted in [b"plain text".to_vec(), pdb(&id(1), ""), pdb("zz", "")] {
        std::fs::write(&path, planted).unwrap();
        assert!(store.get(&k).unwrap().is_none());
        assert!(store.peek(&k).unwrap().is_none());
    }
    // A record of another size is not quoted for the file that is there.
    std::fs::write(&path, pdb(&id(2), "longer than before")).unwrap();
    let found = store.get(&k).unwrap().unwrap();
    assert_eq!((found.sha256, found.upstream), (None, None));
    // A new download replaces a planted file.
    std::fs::write(&path, b"plain text").unwrap();
    put(&store, &k, &pdb(&id(2), "")).unwrap();
    assert_eq!(read(&store, &k).unwrap(), pdb(&id(2), ""));
}

#[test]
fn a_refusal_is_remembered_for_a_bounded_time() {
    let temp = Temp::new();
    let clock = FakeClock::new();
    let store = open(&temp.0, &clock);
    let k = key("a.pdb", &id(2));
    assert!(!store.refused(&k));
    store.record_rejected(&k);
    assert!(store.refused(&k));
    clock.advance(HOUR + HOUR);
    assert!(!store.refused(&k));
    store.record_rejected(&k);
    store.clear_negative(&k).unwrap();
    assert!(!store.refused(&k));
}
