//! The pure decisions of `symsrvkit::net` that are not yet a whole ROADMAP row.

use std::cell::Cell;
use std::time::Duration;

use symsrvkit::net::{
    Clock, HttpsUrl, LoopbackGuard, MAX_URL_LEN, RedirectPolicy, RequestError, TokenBucket,
    UrlError,
};

#[test]
fn host_must_name_the_loopback_server() {
    let guard = LoopbackGuard::new(8053, Vec::new());
    for good in [
        "127.0.0.1:8053",
        "localhost:8053",
        "LocalHost:8053",
        "[::1]:8053",
        " [0:0:0:0:0:0:0:1]:8053\t",
    ] {
        assert_eq!(guard.check(&[good], &[], false), Ok(()), "{good:?}");
    }
    for bad in [
        "",
        "evil.example:8053",
        "localhost",
        "localhost:80",
        "localhost.:8053",
        "localhost.evil.example:8053",
        "127.0.0.1.evil.example:8053",
        "127.1:8053",
        "127.0.0.2:8053",
        "0.0.0.0:8053",
        "user@localhost:8053",
        "localhost:8053/",
        "localhost:+8053",
        "[::1]8053",
        "::1:8053",
    ] {
        assert_eq!(
            guard.check(&[bad], &[], false),
            Err(RequestError::Host),
            "{bad:?}"
        );
    }
    assert_eq!(guard.check(&[], &[], false), Err(RequestError::Host));
    assert_eq!(
        guard.check(&["localhost:8053", "localhost:8053"], &[], false),
        Err(RequestError::Host)
    );
    assert_eq!(
        LoopbackGuard::new(80, Vec::new()).check(&["localhost"], &[], false),
        Ok(())
    );
}

#[test]
fn origin_must_be_the_server_or_configured() {
    let guard = LoopbackGuard::new(8053, vec!["https://ide.example".to_owned()]);
    let host = ["localhost:8053"];
    for good in [
        "http://localhost:8053",
        "http://127.0.0.1:8053",
        "http://[::1]:8053",
        "https://IDE.example",
    ] {
        assert_eq!(guard.check(&host, &[good], true), Ok(()), "{good}");
    }
    for bad in [
        "null",
        "",
        "http://evil.example",
        "http://localhost:3000",
        "https://localhost:8053",
        "http://localhost:8053/",
        "http://localhost:8053 http://evil.example",
        "https://ide.example.evil.example",
    ] {
        assert_eq!(
            guard.check(&host, &[bad], false),
            Err(RequestError::Origin),
            "{bad:?}"
        );
    }
    assert_eq!(guard.check(&host, &[], false), Ok(()));
    assert_eq!(guard.check(&host, &[], true), Err(RequestError::Origin));
    let twice = ["http://localhost:8053"; 2];
    assert_eq!(guard.check(&host, &twice, false), Err(RequestError::Origin));
}

#[test]
fn urls_are_parsed_strictly() {
    let url = HttpsUrl::parse("HTTPS://Example.COM/a%20b/c?sig=x%2F&y=/..").unwrap();
    assert_eq!(url.host.to_string(), "example.com");
    assert_eq!(url.port, 443);
    assert_eq!(url.path_and_query(), "/a%20b/c?sig=x%2F&y=/..");
    let bare = HttpsUrl::parse("https://[2606:4700::1]:8443?q").unwrap();
    assert_eq!((bare.port, bare.path_and_query()), (8443, "/?q"));

    for (bad, why) in [
        ("http://a.example/", UrlError::Scheme),
        ("file:///c:/x", UrlError::Scheme),
        ("//a.example/", UrlError::Scheme),
        ("a.example/", UrlError::Scheme),
        ("https://user@a.example/", UrlError::Userinfo),
        ("https://a.example:443@evil.example/", UrlError::Userinfo),
        ("https:///x", UrlError::Authority),
        ("https://a.example:/", UrlError::Authority),
        ("https://a.example:0/", UrlError::Authority),
        ("https://a.example:65536/", UrlError::Authority),
        ("https://a.example./", UrlError::Authority),
        ("https://a..example/", UrlError::Authority),
        ("https://%61.example/", UrlError::Authority),
        ("https://2130706433/", UrlError::Authority),
        ("https://0x7f000001/", UrlError::Authority),
        ("https://127.1/", UrlError::Authority),
        ("https://[::1%25eth0]/", UrlError::Authority),
        ("https://a.example\\@evil.example/", UrlError::Character),
        ("https://a.example/ x", UrlError::Character),
        ("https://a.example/\r\nX: y", UrlError::Character),
        ("https://é.example/", UrlError::Character),
        ("https://a.example/%", UrlError::Character),
        ("https://a.example/%zz", UrlError::Character),
        ("https://a.example/#f", UrlError::Fragment),
        ("https://a.example/a/../b", UrlError::DotSegment),
        ("https://a.example/%2E%2e/b", UrlError::DotSegment),
    ] {
        assert_eq!(HttpsUrl::parse(bad), Err(why), "{bad:?}");
    }
    let long = format!("https://a.example/{}", "a".repeat(MAX_URL_LEN));
    assert_eq!(HttpsUrl::parse(&long), Err(UrlError::TooLong));
}

#[test]
fn redirects_stay_https_allow_listed_and_bounded() {
    let policy = RedirectPolicy::new(["a.example", "cdn.example:8443"]).unwrap();
    let from = HttpsUrl::parse("https://a.example/s/x.pdb").unwrap();
    let go = |status, location: &str, hops| policy.follow(&from, status, location, hops);

    for status in [301, 302, 303, 307, 308] {
        assert!(go(status, "https://CDN.example:8443/y?sig=1", 2).is_ok());
    }
    let same = go(302, "/other?x", 0).unwrap();
    assert_eq!(same.host, from.host);
    assert_eq!(same.path_and_query(), "/other?x");

    assert_eq!(go(302, "/y", 3), Err(UrlError::TooManyHops));
    assert_eq!(go(302, "/y", u8::MAX), Err(UrlError::TooManyHops));
    assert_eq!(go(200, "/y", 0), Err(UrlError::Status));
    assert_eq!(go(304, "/y", 0), Err(UrlError::Status));
    for (location, why) in [
        ("http://a.example/y", UrlError::Scheme),
        ("https://u:p@a.example/y", UrlError::Userinfo),
        ("https://evil.example/y", UrlError::NotAllowed),
        ("https://sub.a.example/y", UrlError::NotAllowed),
        ("https://a.example.evil.example/y", UrlError::NotAllowed),
        ("https://a.example:444/y", UrlError::NotAllowed),
        ("https://cdn.example/y", UrlError::NotAllowed),
        ("//evil.example/y", UrlError::Scheme),
        ("y.pdb", UrlError::Scheme),
        ("/a/../y", UrlError::DotSegment),
        ("/\\evil.example", UrlError::Character),
    ] {
        assert_eq!(go(302, location, 0), Err(why), "{location:?}");
    }
    assert!(RedirectPolicy::new(["https://a.example"]).is_err());
}

struct Manual(Cell<Duration>);

impl Manual {
    fn set(&self, millis: u64) {
        self.0.set(Duration::from_millis(millis));
    }
}

impl Clock for &Manual {
    fn now(&self) -> Duration {
        self.0.get()
    }
}

#[test]
fn token_bucket_follows_the_injected_clock() {
    let clock = Manual(Cell::new(Duration::ZERO));
    let second = Duration::from_secs(1);
    let ms = Duration::from_millis;
    assert!(TokenBucket::new(&clock, 0, second).is_none());
    assert!(TokenBucket::new(&clock, 1, Duration::ZERO).is_none());

    let mut bucket = TokenBucket::new(&clock, 2, second).unwrap();
    assert_eq!(bucket.try_take(), Ok(()));
    assert_eq!(bucket.try_take(), Ok(()));
    assert_eq!(bucket.try_take(), Err(second));
    clock.set(600);
    assert_eq!(bucket.try_take(), Err(ms(400)));
    clock.set(1500);
    assert_eq!(bucket.try_take(), Ok(()));
    assert_eq!(bucket.try_take(), Err(ms(500)));
    // A long idle period fills only to capacity.
    clock.set(100_000);
    assert_eq!(bucket.try_take(), Ok(()));
    assert_eq!(bucket.try_take(), Ok(()));
    assert_eq!(bucket.try_take(), Err(second));
    // A clock that goes backwards earns nothing.
    clock.set(0);
    assert_eq!(bucket.try_take(), Err(second));
    clock.0.set(Duration::MAX);
    assert_eq!(bucket.try_take(), Ok(()));
}

#[test]
fn a_numbered_storage_host_matches_digits_only() {
    let policy =
        RedirectPolicy::new(["shard##.blob.example.net"]).expect("a numbered entry parses");
    let from = HttpsUrl::parse("https://front.example.net/a").expect("a URL");
    let follow = |host: &str| policy.follow(&from, 302, &format!("https://{host}/b"), 0);
    assert!(follow("shard21.blob.example.net").is_ok());
    assert!(follow("SHARD07.blob.example.net").is_ok());
    for refused in [
        "shard.blob.example.net",
        "shardx1.blob.example.net",
        "shard1.blob.example.net",
        "shard123.blob.example.net",
        "shard12x.blob.example.net",
        "shard12.evil.blob.example.net",
        "evilshard12.blob.example.net",
        "shard12.blob.example.net.evil.org",
    ] {
        assert!(follow(refused).is_err(), "{refused}");
    }
    assert!(follow("shard12.blob.example.net:8443").is_err());
    for bad in [
        "#.blob.example.net",
        "a#.net",
        "a.b#.example.net",
        "a#b#.blob.example.net",
    ] {
        assert!(RedirectPolicy::new([bad]).is_err(), "{bad}");
    }
}
