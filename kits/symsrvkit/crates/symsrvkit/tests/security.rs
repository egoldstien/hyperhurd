//! The ROADMAP rows of the `security` area. An ignored test is a row not built: see ROADMAP.md.

use std::net::IpAddr;

use pdbkit::key::{FileName, SymbolId};
use symsrvkit::net::{AddressClass, AddressError, Reach, check_resolved};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

const REFUSED_WHEN_PUBLIC: &[&str] = &[
    "0.0.0.0",
    "0.1.2.3",
    "10.0.0.1",
    "100.64.0.1",
    "100.127.255.255",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.8",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "239.255.255.255",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:8.8.8.8",
    "::127.0.0.1",
    "64:ff9b::7f00:1",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b:1::1",
    "100::1",
    "2001::1",
    "2001:2::1",
    "2001:db8::1",
    "2002:7f00:1::1",
    "3fff:fff::1",
    "5f00::1",
    "fc00::1",
    "fdff::1",
    "fe80::1",
    "febf::1",
    "fec0::1",
    "ff02::1",
];

/// The address decision and the refusal of host-bearing names. The row stays open until a client applies the decision
/// after resolving a name.
#[test]
fn row_sec_ssrf() {
    for refused in REFUSED_WHEN_PUBLIC {
        assert!(
            check_resolved(&[ip(refused)], Reach::Public).is_err(),
            "{refused}"
        );
    }
    let public = [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.1",
        "198.20.0.1",
        "223.255.255.255",
        "64:ff9b::808:808",
        "2001:200::1",
        "2606:4700::1111",
        "3fff:1000::1",
    ];
    for allowed in public {
        assert_eq!(
            check_resolved(&[ip(allowed)], Reach::Public),
            Ok(()),
            "{allowed}"
        );
    }
    for local in ["127.0.0.1", "::1", "10.1.2.3", "100.64.0.1", "fd00::1"] {
        assert_eq!(
            check_resolved(&[ip(local)], Reach::Local),
            Ok(()),
            "{local}"
        );
    }
    for never in [
        "0.0.0.0",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "::ffff:10.0.0.1",
        "64:ff9b::a00:1",
    ] {
        assert!(
            check_resolved(&[ip(never)], Reach::Local).is_err(),
            "{never}"
        );
    }
    // One bad address among good ones refuses the answer, and so does no address.
    assert_eq!(
        check_resolved(&[ip("8.8.8.8"), ip("10.0.0.1")], Reach::Public),
        Err(AddressError::Refused(ip("10.0.0.1"), AddressClass::Private))
    );
    assert_eq!(check_resolved(&[], Reach::Public), Err(AddressError::None));
    // No key a caller supplies can carry a host.
    for host in [
        "//evil.example/x.pdb",
        "\\\\evil\\x.pdb",
        "http://evil.example",
    ] {
        assert!(FileName::new(host).is_err(), "{host}");
        assert!(SymbolId::new(host).is_err(), "{host}");
    }
}

#[test]
#[ignore = "row `sec.loopback-rebind` not built: see ROADMAP.md"]
fn row_sec_loopback_rebind() {
    panic!("row not built: sec.loopback-rebind; implement it and remove #[ignore]");
}

#[test]
#[ignore = "row `sec.limits` not built: see ROADMAP.md"]
fn row_sec_limits() {
    panic!("row not built: sec.limits; implement it and remove #[ignore]");
}

#[test]
#[ignore = "row `sec.inject-creds-errors` not built: see ROADMAP.md"]
fn row_sec_inject_creds_errors() {
    panic!("row not built: sec.inject-creds-errors; implement it and remove #[ignore]");
}
