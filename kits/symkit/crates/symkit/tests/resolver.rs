//! Tests of the ROADMAP rows of the `resolver` area, over fakes that log the order they are asked in.

use std::cell::RefCell;
use std::io::{self, Read};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use symkit::key::{FileName, SymbolId, SymbolKey};
use symkit::resolver::{Answer, Cache, Check, Fetch, Found, Index, Resolver, Source, Upstream};
use symkit::store::{Clock, Reason, StoreError};

#[derive(Default)]
struct World {
    log: Vec<String>,
    negative: Option<SystemTime>,
    indexed: Option<&'static str>,
    cached: bool,
    /// What each upstream answers: `body`, `bad` (fails verification), `404` or `500`.
    upstreams: [&'static str; 2],
}

type Shared = Rc<RefCell<World>>;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

struct Now;

impl Clock for Now {
    fn now(&self) -> SystemTime {
        at(1000)
    }
}

fn found(check: Check, fetched: Option<u64>, upstream: Option<&str>) -> Found {
    Found {
        relpath: None,
        size: 1,
        sha256: None,
        checks: vec![check],
        fetched_at: fetched.map(at),
        upstream: upstream.map(str::to_owned),
        content: None,
    }
}

struct FakeIndex(Shared, &'static str);

impl Index for FakeIndex {
    fn name(&self) -> &str {
        self.1
    }

    fn find(&self, _: &SymbolKey) -> Option<Found> {
        let mut world = self.0.borrow_mut();
        world.log.push(self.1.to_owned());
        (world.indexed == Some(self.1)).then(|| found(Check::MsfMagic, None, None))
    }
}

struct FakeCache(Shared);

impl Cache for FakeCache {
    fn find(&self, _: &SymbolKey) -> Option<Found> {
        let mut world = self.0.borrow_mut();
        world.log.push("cache".to_owned());
        world
            .cached
            .then(|| found(Check::BindingKeyMatch, Some(5), Some("earlier")))
    }

    fn store(
        &self,
        _: &SymbolKey,
        content: &mut dyn Read,
        upstream: &str,
    ) -> Result<Found, StoreError> {
        let mut text = String::new();
        content.read_to_string(&mut text)?;
        self.0.borrow_mut().log.push(format!("store {text}"));
        if text == "bad" {
            return Err(StoreError::Rejected(Reason::KeyMismatch));
        }
        Ok(found(Check::SizeCap, Some(1000), Some(upstream)))
    }

    fn negative_until(&self, _: &SymbolKey) -> Option<SystemTime> {
        let mut world = self.0.borrow_mut();
        world.log.push("negative".to_owned());
        world.negative
    }

    fn record_miss(&self, _: &SymbolKey) -> Option<SystemTime> {
        self.0.borrow_mut().log.push("miss".to_owned());
        Some(at(4600))
    }

    fn clear_negative(&self, _: &SymbolKey) {
        let mut world = self.0.borrow_mut();
        world.log.push("clear".to_owned());
        world.negative = None;
    }
}

struct FakeUpstream(Shared, usize, &'static str);

impl Upstream for FakeUpstream {
    fn name(&self) -> &str {
        self.2
    }

    fn fetch(&self, _: &SymbolKey) -> Fetch {
        let mut world = self.0.borrow_mut();
        world.log.push(self.2.to_owned());
        match world.upstreams[self.1] {
            "404" => Fetch::NotFound,
            "500" => Fetch::Failed,
            body => Fetch::Body(Box::new(io::Cursor::new(body))),
        }
    }
}

fn run(world: World, upstreams: bool, refresh: bool) -> (Answer, String) {
    let shared = Rc::new(RefCell::new(world));
    let resolver = Resolver::new(
        vec![
            Box::new(FakeIndex(shared.clone(), "i1")),
            Box::new(FakeIndex(shared.clone(), "i2")),
        ],
        Box::new(FakeCache(shared.clone())),
        if upstreams {
            vec![
                Box::new(FakeUpstream(shared.clone(), 0, "u1")),
                Box::new(FakeUpstream(shared.clone(), 1, "u2")),
            ]
        } else {
            Vec::new()
        },
        Box::new(Now),
    );
    let key = SymbolKey {
        file: FileName::new("a.pdb").unwrap(),
        id: SymbolId::new("123456789").unwrap(),
    };
    let answer = resolver.resolve(&key, refresh);
    let log = shared.borrow().log.join(",");
    (answer, log)
}

fn world(upstreams: [&'static str; 2]) -> World {
    World {
        upstreams,
        ..World::default()
    }
}

#[test]
fn row_resolve_order() {
    let everything = || World {
        negative: Some(at(2000)),
        indexed: Some("i2"),
        cached: true,
        ..world(["body", "body"])
    };
    let (answer, log) = run(everything(), true, false);
    assert_eq!(
        (answer.provenance.source, log.as_str()),
        (Source::NegativeCache, "negative")
    );
    let (answer, log) = run(everything(), true, true);
    assert_eq!(
        (answer.provenance.source, log.as_str()),
        (Source::Local, "clear,i1,i2")
    );
    let cached = World {
        cached: true,
        ..world(["body", "body"])
    };
    let (answer, log) = run(cached, true, false);
    assert_eq!(
        (answer.provenance.source, log.as_str()),
        (Source::Cache, "negative,i1,i2,cache")
    );
    let (_, log) = run(world(["404", "body"]), true, false);
    assert_eq!(log, "negative,i1,i2,cache,u1,u2,store body");

    // A miss is recorded only when every upstream said 404.
    let (_, log) = run(world(["404", "404"]), true, false);
    assert!(log.ends_with("u1,u2,miss"), "{log}");
    for upstreams in [["500", "404"], ["404", "500"], ["bad", "404"]] {
        let (answer, log) = run(world(upstreams), true, false);
        assert!(!log.contains("miss"), "{log}");
        assert_eq!(answer.provenance.source, Source::None);
    }
    let (_, log) = run(world(["", ""]), false, false);
    assert_eq!(log, "negative,i1,i2,cache");
}

#[test]
fn row_resolve_provenance() {
    let check = |w: World| {
        let (answer, _) = run(w, true, false);
        assert_eq!(answer.provenance.resolved_at, at(1000));
        assert_eq!(answer.provenance.verified, answer.found.is_some());
        let p = answer.provenance;
        (
            p.source,
            p.index,
            p.upstream,
            p.checks,
            p.fetched_at,
            p.negative_until,
        )
    };
    let text = |s: &str| Some(s.to_owned());
    let negative = World {
        negative: Some(at(2000)),
        ..world(["", ""])
    };
    assert_eq!(
        check(negative),
        (
            Source::NegativeCache,
            None,
            None,
            vec![],
            None,
            Some(at(2000))
        )
    );
    let local = World {
        indexed: Some("i2"),
        ..world(["", ""])
    };
    assert_eq!(
        check(local),
        (
            Source::Local,
            text("i2"),
            None,
            vec![Check::MsfMagic],
            None,
            None
        )
    );
    let cached = World {
        cached: true,
        ..world(["", ""])
    };
    assert_eq!(
        check(cached),
        (
            Source::Cache,
            None,
            text("earlier"),
            vec![Check::BindingKeyMatch],
            Some(at(5)),
            None
        )
    );
    assert_eq!(
        check(world(["500", "body"])),
        (
            Source::Upstream,
            None,
            text("u2"),
            vec![Check::SizeCap],
            Some(at(1000)),
            None
        )
    );
    assert_eq!(
        check(world(["404", "404"])),
        (Source::None, None, None, vec![], None, Some(at(4600)))
    );
}

#[test]
#[ignore = "row `resolve.compressed` not built: see ROADMAP.md"]
fn row_resolve_compressed() {
    panic!("row not built: resolve.compressed; implement it and remove #[ignore]");
}
