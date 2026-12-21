//! Built rows have tests; the others are stubs that stay `#[ignore]` with their row id until built, never deleted.

use bootkit::bls::{
    self, BlsError, Entry, ImageKind, SortEntry, compare_entries, parse_boot_count,
};
use bootkit::loader;
use bootkit::version::compare;
use std::cmp::Ordering::{Equal, Greater, Less};

#[test]
fn bls_type1_parse() {
    // The shape of the specification's example entry (comment, key, spaces, value; repeated keys).
    let text = b"# a comment\ntitle        Fedora 19 (Rawhide)\nsort-key     fedora\n\
        machine-id   6a9857a393724b7a981ebb5b8495b9ea\nversion      3.8.0-2.fc19.x86_64\n\
        options      root=UUID=x quiet\noptions      rw\narchitecture x64\n\
        linux        /a/linux\ninitrd       /a/initrd\ninitrd       /a/modules\nvendorkey  v\nflag\n";
    let e = Entry::parse(text).unwrap();
    assert_eq!(e.get("title"), Some("Fedora 19 (Rawhide)"));
    assert_eq!(e.get("version"), Some("3.8.0-2.fc19.x86_64"));
    assert_eq!(
        e.all("initrd").collect::<Vec<_>>(),
        ["/a/initrd", "/a/modules"]
    );
    assert_eq!(
        e.all("options").collect::<Vec<_>>(),
        ["root=UUID=x quiet", "rw"]
    );
    assert_eq!(e.get("# a comment"), None, "comments are not keys");
    let unknown: Vec<_> = e.unknown().collect();
    assert_eq!(unknown, [("vendorkey", "v"), ("flag", "")]);
    assert_eq!(Entry::parse(&[0xFF]), Err(BlsError::NotUtf8));
}

#[test]
fn bls_type1_lines() {
    let pairs = |text: &'static [u8]| Entry::parse(text).unwrap().pairs().to_vec();
    let want = [("title", "t"), ("linux", "/k")];
    // a carriage return ends a line, before a line feed or alone
    assert_eq!(pairs(b"title t\r\nlinux /k\r\n"), want, "CRLF");
    assert_eq!(pairs(b"title t\rlinux /k\r"), want, "bare CR");
    assert_eq!(pairs(b"\r\n\r\r\ntitle t\n\rlinux /k"), want, "empty lines");
    // tabs separate, alone or mixed with spaces
    assert_eq!(pairs(b"title\tt\nlinux \t \t/k\n"), want, "tabs");
    // spaces and tabs before the key are dropped, and a comment may be indented
    assert_eq!(pairs(b"  title t\n \t# linux /no\n\tlinux /k\n   \n"), want);
    // nothing after a NUL byte, which does not excuse the bytes there from being UTF-8
    assert_eq!(pairs(b"title t\nlinux /k\0 x\nefi /no\n"), want);
    assert_eq!(Entry::parse(b"title t\0\xFF"), Err(BlsError::NotUtf8));
    // other white space is part of a word
    assert_eq!(
        pairs("a\u{a0}b c\u{c}d\u{2028}e\n".as_bytes()),
        [("a\u{a0}b", "c\u{c}d\u{2028}e")]
    );
    // the value is literal: the end of the line and quotes stay, unlike in systemd-boot
    assert_eq!(
        pairs(b"title \"t\" \t\r\nlinux '/k'\nflag \t\n"),
        [("title", "\"t\" \t"), ("linux", "'/k'"), ("flag", "")]
    );
    // so the sort fields of a CRLF file are those of the LF file
    let crlf = Entry::parse(b"sort-key\tfedora\r\nversion 9\r\nmachine-id 6a\r\n").unwrap();
    assert_eq!(
        SortEntry::new("f.conf", &crlf),
        entry("f.conf", Some("fedora"), Some("6a"), Some("9"))
    );
    // a kept trailing space can reach the version order, as the module says
    assert_eq!(compare("1~ ", "1~"), Greater);
}

#[test]
fn loaderconf_lines() {
    let options = |text: &'static [u8]| -> Vec<(&str, &str)> {
        let v = loader::parse(text).unwrap();
        v.iter().map(|o| (o.name, o.value)).collect()
    };
    let want = [("timeout", "5"), ("editor", "no")];
    assert_eq!(options(b"timeout 5\r\neditor no\r\n"), want, "CRLF");
    assert_eq!(options(b"timeout 5\reditor no"), want, "bare CR");
    assert_eq!(
        options(b"  timeout\t \t5 \t\n \t# beep on\n\teditor no\t\0beep on\n"),
        want
    );
    assert_eq!(options(b"beep \t\n"), [("beep", "")]);
    // one pair of matching quotes around the whole value, after the line is trimmed
    for (written, value) in [
        ("\"a b\"", "a b"),
        ("'a'", "a"),
        ("\" a \"", " a "),
        ("\"a\"  ", "a"),
        ("\"\"a\"\"", "\"a\""),
        ("\"a\" \"b\"", "a\" \"b"),
        ("\"\"", ""),
        ("\"", ""),
        ("'", ""),
        ("\"a'", "\"a'"),
        ("\"a", "\"a"),
        ("a\"", "a\""),
        ("a \"b\"", "a \"b\""),
        ("\"\u{e9}\"", "\u{e9}"),
    ] {
        let text = format!("default {written}\r\n");
        let v = loader::parse(text.as_bytes()).unwrap();
        assert_eq!(v[0].value, value, "{written:?}");
    }
    let v = loader::parse(b"\"beep\" on\ntimeout '5'\r\n").unwrap();
    assert!(!v[0].known, "the name is not unquoted");
    assert_eq!(loader::interpret(&v[1]), loader::Interpreted::Number(5));
}

#[test]
fn bls_type1_names_image() {
    let e = Entry::parse(
        b"title t\nlinux /k\nefi /e.efi\nuki /u.efi\nuki-url http://h/x.efi\ninitrd /i\n",
    )
    .unwrap();
    let imgs = e.images();
    let got: Vec<_> = imgs.iter().map(|i| (i.kind, i.value)).collect();
    assert_eq!(
        got,
        [
            (ImageKind::Linux, "/k"),
            (ImageKind::Efi, "/e.efi"),
            (ImageKind::Uki, "/u.efi"),
            (ImageKind::UkiUrl, "http://h/x.efi"),
        ]
    );
    assert_eq!(Entry::parse(b"title only\n").unwrap().images(), []);
}

#[test]
fn bls_paths() {
    assert_eq!(bls::ENTRIES_DIR, "/loader/entries/");
    assert_eq!(bls::ENTRIES_SREL, "/loader/entries.srel");
    assert_eq!(bls::ENTRIES_SREL_CONTENT, "type1");
    assert_eq!(bls::TYPE2_DIR, "/EFI/Linux/");
    assert_eq!(bls::ESP_TYPE_GUID, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
    assert_eq!(
        bls::XBOOTLDR_TYPE_GUID,
        "bc13c2ff-59e6-4262-a352-b275fd6f7172"
    );
    assert_eq!(bls::MBR_BOOT_TYPE, 0xEA);
    assert!(bls::is_entry_file_name("6a98-3.8.0-2.fc19.x86_64.conf"));
    assert!(bls::is_entry_file_name("a+3-1.conf"));
    assert!(
        !bls::is_entry_file_name(".hidden.conf"),
        "names starting with a dot are skipped"
    );
    assert!(!bls::is_entry_file_name("a b.conf"));
    assert!(!bls::is_entry_file_name("caf\u{e9}.conf"));
    assert!(!bls::is_entry_file_name("a.efi"));
    assert!(!bls::is_entry_file_name(".conf"));
    assert!(bls::is_entry_file_name(&format!(
        "{}.conf",
        "a".repeat(250)
    )));
    assert!(
        !bls::is_entry_file_name(&format!("{}.conf", "a".repeat(251))),
        "at most 255 bytes"
    );
}

#[test]
fn bls_counting() {
    let c = parse_boot_count("fedora-6.1+3-1.conf").unwrap();
    assert_eq!((c.tries_left, c.tries_done, c.has_tries_done), (3, 1, true));
    assert!(!c.is_bad());
    let c = parse_boot_count("os+0.efi").unwrap();
    assert_eq!(
        (c.tries_left, c.tries_done, c.has_tries_done),
        (0, 0, false)
    );
    assert!(c.is_bad());
    // leading zeros are accepted: +09 is nine tries
    assert_eq!(parse_boot_count("a+09-0004.conf").unwrap().tries_left, 9);
    assert_eq!(parse_boot_count("a+09-0004.conf").unwrap().tries_done, 4);
    // no counter, wrong suffix, no digits, junk after the digits, suffix not immediate
    assert_eq!(parse_boot_count("plain.conf"), None);
    assert_eq!(parse_boot_count("a+3.txt"), None);
    assert_eq!(parse_boot_count("a+.conf"), None);
    assert_eq!(parse_boot_count("a+3x.conf"), None);
    assert_eq!(parse_boot_count("a+3-.conf"), None);
    assert_eq!(parse_boot_count("a+3.1.conf"), None);
    assert_eq!(parse_boot_count("a+99999999999.conf"), None);
    // systemd-boot's limit, for either counter
    assert_eq!(
        parse_boot_count("a+2147483647.conf").unwrap().tries_left,
        2_147_483_647
    );
    assert_eq!(parse_boot_count("a+2147483648.conf"), None);
    assert_eq!(parse_boot_count("a+1-2147483648.conf"), None);
}

#[test]
fn bls_sort_versions() {
    // Every example of UAPI.10 1.0, "Examples".
    let equal = [
        ("11", "11"),
        ("systemd-123", "systemd-123"),
        ("11\u{3b1}", "11\u{3b2}"),
        ("1_", "1"),
        ("_1", "1"),
        ("1+", "1"),
        ("+1", "1"),
    ];
    for (a, b) in equal {
        assert_eq!(compare(a, b), Equal, "{a:?} == {b:?}");
        assert_eq!(compare(b, a), Equal, "{b:?} == {a:?}");
    }
    let less = [
        ("bar-123", "foo-123"),
        ("123", "123a"),
        ("123", "123.a"),
        ("123.a", "123.b"),
        ("123.a", "123a"),
        ("B", "a"),
        ("", "0"),
        ("0", "0."),
        ("0", "0.0"),
        ("~", "0"),
        ("~", ""),
        ("1_", "1.2"),
        ("1.3.3", "1_2_3"),
        ("1+", "1.2"),
        ("1.3.3", "1+2+3"),
    ];
    for (a, b) in less {
        assert_eq!(compare(a, b), Less, "{a:?} < {b:?}");
        assert_eq!(compare(b, a), Greater, "{b:?} > {a:?}");
    }
    let chain = [
        "122.1",
        "123~rc1-1",
        "123",
        "123-a",
        "123-a.1",
        "123-1",
        "123-1.1",
        "123^post1",
        "123.a-1",
        "123.1-1",
        "123a-1",
        "124-1",
    ];
    for (i, a) in chain.iter().enumerate() {
        for (j, b) in chain.iter().enumerate() {
            assert_eq!(compare(a, b), i.cmp(&j), "{a:?} {b:?}");
        }
    }
    // Steps the examples leave open.
    assert_eq!(compare("007", "7"), Equal, "leading zeros are skipped");
    assert_eq!(compare("9", "10"), Less, "numbers, not text");
    assert_eq!(compare("a", "0"), Greater, "an empty number is 0");
    assert_eq!(compare("ab", "b"), Less, "letter by letter, not by length");
    assert_eq!(compare("1~~", "1~"), Greater, "step 3 follows step 2");
    assert_eq!(compare("1^", "1"), Greater);
    assert_eq!(compare("-_B", "-B"), Equal, "a separator behind a mark");
    assert_eq!(compare("^-", "^."), Greater, "steps 5 and 6 follow in turn");
    assert_eq!(
        compare("-_B", "-0B"),
        Equal,
        "what makes the line above equal"
    );
    // A separator behind a mark counts until step 8, as in systemd.
    assert_eq!(compare("1~_", "1~"), Greater, "step 3 sees the separator");
    assert_eq!(compare("1~é", "1~"), Greater, "and any non-ASCII byte");
    assert_eq!(
        compare("-_^", "-^"),
        Greater,
        "step 5 does not see the caret"
    );
    assert_eq!(compare("-_5", "-3"), Less, "an empty number against 3");
    assert_eq!(compare("-_C", "-B"), Greater, "an empty number, then C");
    assert_eq!(compare("-B", "-_C"), Less, "on either side");
    assert_eq!(compare("-_5", "-b"), Greater, "an empty number, then 5");
    assert_eq!(compare("~_1", "~B"), Greater, "as ~_1 against ~0B");
    // systemd puts digits above no digits; step 7 says an empty number is 0.
    assert_eq!(compare("1.", "1.0"), Equal);
    assert_eq!(compare("-B", "-0B"), Equal);
}

#[test]
fn bls_sort_versions_hostile() {
    let zeros = "0".repeat(100_000);
    let nines = "9".repeat(100_000);
    assert_eq!(compare(&format!("1{zeros}"), &nines), Greater);
    assert_eq!(compare(&format!("{zeros}2"), "1"), Greater);
    assert_eq!(compare(&"~".repeat(100_000), ""), Less);
    assert_eq!(
        compare(&"-.".repeat(100_000), &"_".repeat(100_000)),
        Greater
    );

    // An order on every string of up to three of these characters, so sorting cannot panic.
    let mut all = vec![String::new()];
    let mut start = 0;
    for _ in 0..3 {
        let end = all.len();
        for i in start..end {
            for c in ['0', '1', 'a', 'B', '-', '.', '~', '^', '_'] {
                let s = format!("{}{c}", all[i]);
                all.push(s);
            }
        }
        start = end;
    }
    let mut sorted: Vec<&str> = Vec::new();
    for s in &all {
        let at = sorted.partition_point(|x| compare(x, s) != Greater);
        sorted.insert(at, s);
    }
    let mut rank = vec![0];
    for pair in sorted.windows(2) {
        let step = usize::from(compare(pair[0], pair[1]) != Equal);
        rank.push(rank[rank.len() - 1] + step);
    }
    for (a, i) in sorted.iter().zip(&rank) {
        for (b, j) in sorted.iter().zip(&rank) {
            assert_eq!(compare(a, b), i.cmp(j), "{a:?} {b:?}");
        }
    }
}

fn entry<'a>(
    file_name: &'a str,
    sort_key: Option<&'a str>,
    machine_id: Option<&'a str>,
    version: Option<&'a str>,
) -> SortEntry<'a> {
    SortEntry {
        file_name,
        sort_key,
        machine_id,
        version,
    }
}

#[test]
fn bls_sort() {
    let plain = |name| entry(name, None, None, None);
    let keyed = |name, key, mid, ver| entry(name, Some(key), mid, ver);
    // In menu order; each neighbouring pair is decided by one rule.
    let menu = [
        // sort-key increasing, before machine-id, version and file name
        keyed("a.conf", "alpha", Some("2"), Some("1")),
        // machine-id increasing, absent lowest, before version
        keyed("b.conf", "beta", None, Some("1")),
        keyed("c.conf", "beta", Some("1"), Some("1")),
        // version decreasing, before the file name
        keyed("d.conf", "beta", Some("2"), Some("10")),
        keyed("z.conf", "beta", Some("2"), Some("9")),
        // an absent version is the empty one
        keyed("zz.conf", "beta", Some("2"), None),
        // no sort-key: later, by file name decreasing; the other keys are not looked at
        entry("n-10.conf", None, Some("9"), Some("1")),
        entry("n-9+3.conf", None, Some("1"), Some("2")),
        // the suffix is removed before comparing
        plain("m-1.conf"),
        plain("m.conf"),
        entry("l-1.efi", Some(""), None, Some("99")),
        plain("l.efi"),
        // bad entries last, under the same rules, however good their keys
        keyed("y+0.conf", "alpha", None, Some("99")),
        plain("x+0-2.conf"),
        plain("x+0-10.conf"),
    ];
    for (i, a) in menu.iter().enumerate() {
        for (j, b) in menu.iter().enumerate() {
            assert_eq!(compare_entries(a, b), i.cmp(&j), "{a:?} {b:?}");
        }
    }

    // One name, different counters: none, then more tries left, then fewer tries done. The
    // counter is not part of the name, so none of these moves past `k-1`.
    let counted = [
        "k-1.conf",
        "k.conf",
        "k+5.conf",
        "k+3.conf",
        "k+3-1.conf",
        "k+3-2.conf",
    ];
    for (i, a) in counted.iter().enumerate() {
        for (j, b) in counted.iter().enumerate() {
            assert_eq!(compare_entries(&plain(a), &plain(b)), i.cmp(&j), "{a} {b}");
        }
    }

    // What the rules do not tell apart is equal.
    assert_eq!(compare_entries(&plain("a_1.conf"), &plain("a1.efi")), Equal);
    assert_eq!(compare_entries(&plain("a.conf"), &plain("a.efi")), Equal);
    assert_eq!(
        compare_entries(&plain("a+3.conf"), &plain("a+03-0.efi")),
        Equal
    );
    // A counter above i32::MAX is not read, so the entry is not bad.
    assert_eq!(
        compare_entries(&plain("b+0-2147483648.conf"), &plain("a.conf")),
        Less
    );
    assert_eq!(
        compare_entries(&plain("b+0-2147483647.conf"), &plain("a.conf")),
        Greater
    );

    let parsed = Entry::parse(
        b"sort-key fedora\nmachine-id 6a98\nversion 3.8\nversion 9\nversion \nlinux /k\n",
    )
    .unwrap();
    assert_eq!(
        SortEntry::new("f.conf", &parsed),
        keyed("f.conf", "fedora", Some("6a98"), Some("9"))
    );
}

#[test]
fn bls_type2() {
    assert!(bls::is_type2_file_name("fedora-6.1.efi"));
    assert!(bls::is_type2_file_name("fedora-6.1+3.efi"));
    assert!(!bls::is_type2_file_name("fedora.conf"));
    assert!(!bls::is_type2_file_name("x y.efi"));
    assert_eq!(
        bls::parse_boot_count("fedora-6.1+3.efi")
            .unwrap()
            .tries_left,
        3
    );
}

#[test]
fn loaderconf_parse() {
    let text = b"# comment

default  auto-*
timeout	5
console-mode max
bogus x y
beep
";
    let v = loader::parse(text).unwrap();
    let got: Vec<_> = v.iter().map(|o| (o.name, o.value, o.known)).collect();
    assert_eq!(
        got,
        [
            ("default", "auto-*", true),
            ("timeout", "5", true),
            ("console-mode", "max", true),
            ("bogus", "x y", false),
            ("beep", "", true),
        ]
    );
    assert_eq!(loader::parse(&[0xC3]), Err(loader::LoaderError::NotUtf8));
}

#[test]
fn loader_vars_names() {
    let guid = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
    assert_eq!(loader::VENDOR_GUID, guid);
    // Every name the sources give (docs/sources.md), typed here independently of the table.
    let names = "BootCountPath BootSecret ConfigConsoleMode ConfigTimeout ConfigTimeoutOneShot \
        DevicePartUUID DeviceURL Entries EntryDefault EntryLastBooted EntryOneShot EntryPreferred \
        EntrySelected EntrySysFail FactoryResetVariables Features FirmwareInfo FirmwareType \
        ImageIdentifier Info KeyboardLayout PcrSMBIOS SysFailReason SystemToken TimeExecUSec \
        TimeInitUSec TimeMenuUSec Tpm2ActivePcrBanks";
    let stub = "DevicePartUUID DeviceURL Features ImageIdentifier Info PcrInitRDConfExts \
        PcrInitRDSysExts PcrKernelImage PcrKernelParameters Profile TofuAddons TofuState";
    let all: Vec<String> = names
        .split_whitespace()
        .map(|n| format!("Loader{n}"))
        .chain(stub.split_whitespace().map(|n| format!("Stub{n}")))
        .collect();
    let table: Vec<&str> = loader::VARIABLES.iter().map(|v| v.name).collect();
    assert_eq!(table, all);
    for name in &all {
        let v = loader::variable(guid, name).unwrap();
        assert_eq!(v.name, name);
        assert!(!v.label.is_empty(), "{name}");
    }
    assert_eq!(
        loader::variable(guid, "LoaderEntrySelected").unwrap().label,
        "boot entry being booted"
    );
    assert_eq!(
        loader::variable(&guid.to_uppercase(), "LoaderInfo").map(|v| v.name),
        Some("LoaderInfo")
    );
    // Another vendor's GUID, another case, a shortened or lengthened name.
    let other = "8cf2644b-4b0b-428f-9387-6d876050dc67";
    assert_eq!(loader::variable(other, "LoaderInfo"), None);
    assert_eq!(loader::variable("", "LoaderInfo"), None);
    for name in [
        "loaderinfo",
        "LoaderInf",
        "LoaderInfoX",
        "LoaderInfo\0",
        "LoaderTimeMenuUsec",
        "",
    ] {
        assert_eq!(loader::variable(guid, name), None, "{name:?}");
    }
    let tofu = loader::variable(guid, "StubTofuRecord-abc").unwrap();
    assert_eq!(tofu.name, loader::STUB_TOFU_RECORD_PREFIX);
    assert_eq!(loader::variable(guid, "StubTofuRecord-"), None);
    assert_eq!(loader::variable(guid, "StubTofuRecord"), None);
    assert_eq!(loader::variable(other, "StubTofuRecord-abc"), None);
}

#[test]
fn loaderconf_values() {
    use loader::Interpreted::{Bool, Invalid, Keyword, Number, Text};
    let one = |name: &'static str, value: &'static str| {
        let text = format!("{name} {value}\n");
        let text: &'static str = Box::leak(text.into_boxed_str());
        let v = loader::parse(text.as_bytes()).unwrap();
        loader::interpret(&v[0])
    };
    for t in ["yes", "y", "true", "t", "on", "1"] {
        assert_eq!(one("editor", t), Bool(true), "{t}");
    }
    for f in ["no", "n", "false", "f", "off", "0"] {
        assert_eq!(one("beep", f), Bool(false), "{f}");
    }
    assert_eq!(one("auto-reboot", "maybe"), Invalid);
    assert_eq!(one("timeout", "5"), Number(5));
    assert_eq!(one("timeout", "menu-force"), Keyword("menu-force"));
    assert_eq!(one("timeout", "soon"), Invalid);
    assert_eq!(one("console-mode", "2"), Number(2));
    assert_eq!(one("console-mode", "3"), Invalid);
    assert_eq!(one("console-mode", "max"), Keyword("max"));
    assert_eq!(one("secure-boot-enroll", "if-safe"), Keyword("if-safe"));
    assert_eq!(one("secure-boot-enroll", "always"), Invalid);
    assert_eq!(
        one("secure-boot-enroll-action", "shutdown"),
        Keyword("shutdown")
    );
    assert_eq!(
        one("secure-boot-enroll-timeout-sec", "hidden"),
        Keyword("hidden")
    );
    assert_eq!(one("secure-boot-enroll-timeout-sec", "15"), Number(15));
    assert_eq!(one("reboot-on-error", "auto"), Keyword("auto"));
    assert_eq!(one("log-level", "warning"), Keyword("warning"));
    assert_eq!(one("log-level", "loud"), Invalid);
    assert_eq!(one("default", "01234567-*"), Text("01234567-*"));
    assert_eq!(one("whatever", "x"), Text("x"));
    assert_eq!(
        one("editor", "YES"),
        Invalid,
        "case is significant: the manual does not say otherwise"
    );
}
