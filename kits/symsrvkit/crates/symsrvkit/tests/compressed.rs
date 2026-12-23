//! ROADMAP row `resolve.compressed`: the plain name, then the name with its last character replaced by `_`, expanded
//! with `cabkit` and stored under the requested name. The cabinets are synthesised in `common/cab.rs`; the upstream is
//! a fake, the cache a real [`Store`] under a temporary directory.

mod common;

use std::cell::RefCell;
use std::io::{self, Read};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use common::cab::{Kind, cabinet, pdb};
use pdbkit::key::{FileName, SymbolKey};
use pdbkit::pdb::pdb_id;
use symsrvkit::binding::PdbKeyReader;
use symsrvkit::expand::CompressedLimits;
use symsrvkit::resolver::{
    Answer, Budget, Cache, Fetch, FetchError, Found, Resolver, Source, Upstream,
};
use symsrvkit::store::{Config, Store, StoreError, SystemClock};

const GUID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

struct Temp(PathBuf, Arc<Store>);

struct Shared(Arc<Store>);

impl Cache for Shared {
    fn find(&self, key: &SymbolKey) -> Option<Found> {
        Cache::find(&*self.0, key)
    }

    fn store(
        &self,
        key: &SymbolKey,
        content: &mut dyn Read,
        upstream: &str,
    ) -> Result<Found, StoreError> {
        Cache::store(&*self.0, key, content, upstream)
    }

    fn negative_until(&self, key: &SymbolKey) -> Option<SystemTime> {
        Cache::negative_until(&*self.0, key)
    }

    fn record_miss(&self, key: &SymbolKey) -> Option<SystemTime> {
        Cache::record_miss(&*self.0, key)
    }

    fn clear_negative(&self, key: &SymbolKey) {
        Cache::clear_negative(&*self.0, key);
    }

    fn refused(&self, key: &SymbolKey) -> bool {
        Cache::refused(&*self.0, key)
    }

    fn record_rejected(&self, key: &SymbolKey) {
        Cache::record_rejected(&*self.0, key);
    }
}

impl Temp {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "symsrvkit-compressed-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        let store = Store::open(
            &path,
            Config::default(),
            Box::new(SystemClock),
            Arc::new(PdbKeyReader),
        )
        .unwrap();
        Self(path, Arc::new(store))
    }

    /// One store per directory: what it remembers in memory (a refusal) lives as long as the test.
    fn store(&self) -> Box<dyn Cache> {
        Box::new(Shared(Arc::clone(&self.1)))
    }

    fn entry(&self) -> PathBuf {
        self.0.join("a.pdb").join(id()).join("a.pdb")
    }

    fn count(&self, dir: &str) -> usize {
        std::fs::read_dir(self.0.join(dir)).map_or(0, Iterator::count)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn id() -> String {
    pdb_id(GUID, 1).unwrap().as_str().to_owned()
}

fn key() -> SymbolKey {
    SymbolKey {
        file: FileName::new("a.pdb").unwrap(),
        id: pdbkit::key::SymbolId::new(&id()).unwrap(),
    }
}

/// A body that fails after some bytes, as a connection cut mid-download does.
struct Cut(io::Cursor<Vec<u8>>);

impl Read for Cut {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 => Err(io::ErrorKind::ConnectionReset.into()),
            n => Ok(n),
        }
    }
}

/// What the fake upstream has: the plain file, the compressed one, and whether the compressed body is cut short.
#[derive(Default, Clone)]
struct Has {
    plain: Option<Vec<u8>>,
    compressed: Option<Vec<u8>>,
    cut: bool,
}

struct Fake(Rc<RefCell<Vec<&'static str>>>, Has);

impl Upstream for Fake {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn fetch(&self, _: &SymbolKey, _: &Budget) -> Fetch {
        self.0.borrow_mut().push("a.pdb");
        self.1.plain.clone().map_or(Fetch::NotFound, |bytes| {
            Fetch::Body(Box::new(io::Cursor::new(bytes)))
        })
    }

    fn fetch_compressed(&self, _: &SymbolKey, _: &Budget) -> Fetch {
        self.0.borrow_mut().push("a.pd_");
        match (self.1.compressed.clone(), self.1.cut) {
            (None, _) => Fetch::NotFound,
            (Some(bytes), false) => Fetch::Body(Box::new(io::Cursor::new(bytes))),
            (Some(bytes), true) => Fetch::Body(Box::new(Cut(io::Cursor::new(bytes)))),
        }
    }
}

fn resolve(
    temp: &Temp,
    has: &Has,
    limits: Option<CompressedLimits>,
) -> (Answer, Vec<&'static str>) {
    let log = Rc::default();
    let mut resolver = Resolver::new(
        Vec::new(),
        temp.store(),
        vec![Box::new(Fake(Rc::clone(&log), has.clone()))],
        Box::new(SystemClock),
    );
    if let Some(limits) = limits {
        resolver = resolver.with_compressed(limits);
    }
    let answer = resolver.resolve(&key(), false);
    let asked = log.borrow().clone();
    (answer, asked)
}

fn compressed(kind: Kind, data: &[u8]) -> Has {
    Has {
        compressed: Some(cabinet(kind, &[("renamed.pdb", data)], None)),
        ..Has::default()
    }
}

const ALL: Option<CompressedLimits> = Some(CompressedLimits {
    max_compressed: 1 << 20,
    max_expanded: 1 << 20,
});

#[test]
fn row_resolve_compressed() {
    let good = pdb(GUID);
    for kind in [Kind::Mszip, Kind::Stored] {
        let temp = Temp::new();
        let (answer, asked) = resolve(&temp, &compressed(kind, &good), ALL);
        assert_eq!(asked, ["a.pdb", "a.pd_"], "the name, then the `_` name");
        assert_eq!(answer.provenance.source, Source::Upstream);
        assert_eq!(answer.provenance.upstream.as_deref(), Some("fake"));
        assert!(answer.provenance.verified && answer.failure.is_none());
        // Expanded, verified by GUID and age, and stored under the requested name, not the member's.
        assert_eq!(std::fs::read(temp.entry()).unwrap(), good);
        assert_eq!(temp.count(".tmp"), 0);
        assert!(!temp.0.join("a.pd_").exists() && !temp.0.join("renamed.pdb").exists());
        // The next lookup is from the cache.
        let (again, asked) = resolve(&temp, &Has::default(), ALL);
        assert_eq!((again.provenance.source, asked.len()), (Source::Cache, 0));
    }

    // A plain file is preferred, and the `_` name is not asked for.
    let temp = Temp::new();
    let has = Has {
        plain: Some(good.clone()),
        ..compressed(Kind::Mszip, &good)
    };
    let (answer, asked) = resolve(&temp, &has, ALL);
    assert_eq!(
        (answer.provenance.source, asked),
        (Source::Upstream, vec!["a.pdb"])
    );

    // Without the feature on, nothing compressed is asked for.
    let temp = Temp::new();
    let (answer, asked) = resolve(&temp, &compressed(Kind::Mszip, &good), None);
    assert_eq!((answer.found.is_none(), asked), (true, vec!["a.pdb"]));

    // Neither name: a miss for both is a 404 that is remembered.
    let temp = Temp::new();
    let (answer, asked) = resolve(&temp, &Has::default(), ALL);
    assert_eq!(asked, ["a.pdb", "a.pd_"]);
    assert!(answer.found.is_none() && answer.failure.is_none());
    assert!(answer.provenance.negative_until.is_some());
}

fn refused(temp: &Temp, has: &Has, limits: CompressedLimits, why: FetchError) {
    let (answer, asked) = resolve(temp, has, Some(limits));
    assert!(answer.found.is_none(), "nothing is served");
    assert_eq!(answer.failure, Some(why));
    assert_eq!(asked, ["a.pdb", "a.pd_"]);
    assert!(!temp.entry().exists(), "nothing is stored under the key");
    assert_eq!(temp.count(".tmp"), 0);
    assert!(answer.provenance.negative_until.is_none());
}

#[test]
fn row_resolve_compressed_hostile_cabinets_are_refused() {
    let good = pdb(GUID);
    let all = ALL.unwrap();

    // A decompression bomb: 8 blocks of real deflate that each expand 210 bytes to 32 KiB, 256 KiB in all, against a
    // 64 KiB cap. Both an honest and a lying size are refused before the output grows.
    let zeros = vec![0; 256 * 1024];
    let limits = CompressedLimits {
        max_expanded: 64 * 1024,
        ..all
    };
    let honest = Has {
        compressed: Some(cabinet(Kind::Bomb, &[("a.pdb", &zeros)], None)),
        ..Has::default()
    };
    assert!(honest.compressed.as_ref().unwrap().len() < 4096);
    refused(&Temp::new(), &honest, limits, FetchError::TooLarge);
    let lying = Has {
        compressed: Some(cabinet(Kind::Bomb, &[("a.pdb", &zeros)], Some(100))),
        ..Has::default()
    };
    refused(&Temp::new(), &lying, limits, FetchError::TooLarge);
    // The same bomb under a cap that fits it expands to zeros, which is not a PDB.
    let temp = Temp::new();
    let (answer, _) = resolve(&temp, &honest, ALL);
    assert_eq!(answer.failure, Some(FetchError::Rejected));
    assert_eq!(temp.count(".rejected"), 1);

    // A size claimed beyond what the folder holds is a malformed cabinet.
    let claims = Has {
        compressed: Some(cabinet(Kind::Mszip, &[("a.pdb", &good)], Some(1 << 30))),
        ..Has::default()
    };
    refused(&Temp::new(), &claims, all, FetchError::Rejected);

    // The compressed size is capped as it is read.
    let big = compressed(Kind::Stored, &good);
    let small = CompressedLimits {
        max_compressed: 1000,
        ..all
    };
    refused(&Temp::new(), &big, small, FetchError::TooLarge);
    let exact = CompressedLimits {
        max_compressed: big.compressed.as_ref().unwrap().len() as u64,
        ..all
    };
    let (answer, _) = resolve(&Temp::new(), &big, Some(exact));
    assert!(
        answer.found.is_some(),
        "a cabinet exactly at the cap is read"
    );

    // A cabinet of someone else's PDB: quarantined, never served, and not fetched again at once.
    let temp = Temp::new();
    let other = compressed(Kind::Mszip, &pdb([9; 16]));
    refused(&temp, &other, all, FetchError::Rejected);
    assert_eq!(temp.count(".rejected"), 1);
    let (answer, asked) = resolve(&temp, &other, ALL);
    assert_eq!(
        (answer.failure, asked.len()),
        (Some(FetchError::Rejected), 0)
    );

    // More than one file.
    let two = Has {
        compressed: Some(cabinet(
            Kind::Mszip,
            &[("a.pdb", &good), ("b.pdb", &good)],
            None,
        )),
        ..Has::default()
    };
    refused(&Temp::new(), &two, all, FetchError::Rejected);

    // Not a cabinet, an empty body, and a cabinet cut short (its length field no longer matches).
    let cab = cabinet(Kind::Mszip, &[("a.pdb", &good)], None);
    for bytes in [
        b"not a cabinet at all".to_vec(),
        Vec::new(),
        cab[..cab.len() / 2].to_vec(),
        cab[..cab.len() - 1].to_vec(),
    ] {
        let has = Has {
            compressed: Some(bytes),
            ..Has::default()
        };
        refused(&Temp::new(), &has, all, FetchError::Rejected);
    }

    // A body that the connection cut short is a failure of the upstream, not a verdict on the file.
    let cut = Has {
        cut: true,
        ..compressed(Kind::Mszip, &good)
    };
    refused(&Temp::new(), &cut, all, FetchError::Failed);
}
