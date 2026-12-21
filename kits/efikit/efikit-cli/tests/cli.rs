//! End-to-end tests of the `efikit-cli` binary on hand-built files (written to the temp directory, never into the
//! repository). No real image or dump is used.

use std::path::PathBuf;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_efikit-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn temp(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("efikit-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn ok(args: &[&str]) -> String {
    let o = run(args);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    stdout(&o)
}

const SHA256_TYPE: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];
const X509_TYPE: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const GLOBAL: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];
const SECURITY: [u8; 16] = [
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
];

fn list(kind: [u8; 16], sig_size: u32, entries: &[Vec<u8>]) -> Vec<u8> {
    let total = 28 + entries.iter().map(Vec::len).sum::<usize>();
    let mut v = kind.to_vec();
    v.extend_from_slice(&u32::try_from(total).unwrap().to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&sig_size.to_le_bytes());
    for e in entries {
        v.extend_from_slice(e);
    }
    v
}

fn entry(owner: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![owner; 16];
    v.extend_from_slice(data);
    v
}

fn database() -> Vec<u8> {
    let mut db = list(
        SHA256_TYPE,
        48,
        &[entry(0xa1, &[0xab; 32]), entry(0xb2, &[0x01; 32])],
    );
    db.extend_from_slice(&list(X509_TYPE, 16 + 100, &[entry(0xc3, &[0x30; 100])]));
    db
}

#[test]
fn sigs_prints_every_list_and_entry_and_says_nothing_is_verified() {
    let p = temp("db.bin", &database());
    let out = ok(&["sigs", p.to_str().unwrap()]);
    assert!(
        out.starts_with("{\"verified\":false,\"note\":\"nothing is verified"),
        "{out}"
    );
    assert!(out.contains("\"truncated\":false"), "{out}");
    assert!(out.contains("\"authentication\":null"), "{out}");
    assert!(out.contains("\"type\":\"Sha256\""), "{out}");
    assert!(
        out.contains("\"type_guid\":\"c1c41626-504c-4092-aca9-41f936934328\""),
        "{out}"
    );
    assert!(
        out.contains(&format!("\"data\":\"{}\"", "ab".repeat(32))),
        "{out}"
    );
    assert!(
        out.contains("\"owner\":\"a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1\""),
        "{out}"
    );
    assert!(out.contains("\"type\":\"X509\""), "{out}");
    // A 100-byte certificate is a length only, never bytes.
    assert!(out.contains("\"data_len\":100,\"data\":null"), "{out}");
    assert!(!out.contains(&"30".repeat(100)), "{out}");
    assert_eq!(out.matches('\n').count(), 1);
}

#[test]
fn sigs_reads_an_authentication_descriptor() {
    let mut file = vec![0u8; 16];
    file[..2].copy_from_slice(&2010u16.to_le_bytes());
    file[2] = 3;
    file[3] = 6;
    let mut cert = vec![0u8; 8 + 16 + 3];
    cert[..4].copy_from_slice(&27u32.to_le_bytes());
    cert[4..6].copy_from_slice(&0x0200u16.to_le_bytes());
    cert[6..8].copy_from_slice(&0x0ef1u16.to_le_bytes());
    cert[8..24].copy_from_slice(&[
        0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65,
        0xa7,
    ]);
    file.extend_from_slice(&cert);
    file.extend_from_slice(&database());
    let p = temp("update.bin", &file);
    let out = ok(&["sigs", p.to_str().unwrap()]);
    assert!(
        out.contains("\"timestamp\":\"2010-03-06T00:00:00Z\",\"pkcs7_len\":3"),
        "{out}"
    );
    assert!(out.contains("\"type\":\"Sha256\""), "{out}");
}

fn utf16z(s: &str) -> Vec<u8> {
    let mut n: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    n.extend_from_slice(&[0, 0]);
    n
}

fn variable(vendor: [u8; 16], attrs: u32, state: u8, name: &str, data: &[u8]) -> Vec<u8> {
    let n = utf16z(name);
    let mut v = vec![0xAA, 0x55, state, 0];
    v.extend_from_slice(&attrs.to_le_bytes());
    v.extend_from_slice(&u32::try_from(n.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&vendor);
    v.extend_from_slice(&n);
    v.extend_from_slice(data);
    while v.len() % 4 != 0 {
        v.push(0xff);
    }
    v
}

fn load_option() -> Vec<u8> {
    let mut hd = Vec::new();
    hd.extend_from_slice(&1u32.to_le_bytes());
    hd.extend_from_slice(&0x800u64.to_le_bytes());
    hd.extend_from_slice(&0x1000u64.to_le_bytes());
    hd.extend_from_slice(&[0x77; 16]);
    hd.extend_from_slice(&[2, 2]);
    let node = |t: u8, s: u8, d: &[u8]| {
        let mut v = vec![t, s];
        v.extend_from_slice(&u16::try_from(4 + d.len()).unwrap().to_le_bytes());
        v.extend_from_slice(d);
        v
    };
    let path = [
        node(4, 1, &hd),
        node(4, 4, &utf16z("\\EFI\\BOOT\\BOOTX64.EFI")),
        node(0x7f, 0xff, &[]),
    ]
    .concat();
    let mut v = 1u32.to_le_bytes().to_vec();
    v.extend_from_slice(&u16::try_from(path.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&utf16z("Windows Boot Manager"));
    v.extend_from_slice(&path);
    v.extend_from_slice(b"opt");
    v
}

fn store_file(vars: &[Vec<u8>]) -> Vec<u8> {
    let body = vars.concat();
    let mut v = vec![0xffu8; 0x20]; // stands in for a volume header
    let mut header = vec![
        0x16, 0x36, 0xcf, 0xdd, 0x75, 0x32, 0x64, 0x41, 0x98, 0xb6, 0xfe, 0x85, 0x70, 0x7f, 0xfe,
        0x7d,
    ];
    header.extend_from_slice(&u32::try_from(28 + body.len() + 16).unwrap().to_le_bytes());
    header.extend_from_slice(&[0x5a, 0xfe, 0, 0, 0, 0, 0, 0]);
    v.extend_from_slice(&header);
    v.extend_from_slice(&body);
    v.extend_from_slice(&[0xff; 16]);
    v
}

fn full_store() -> Vec<u8> {
    store_file(&[
        variable(
            GLOBAL,
            0x27,
            0x3f,
            "PK",
            &list(X509_TYPE, 16 + 4, &[entry(0x01, &[9, 9, 9, 9])]),
        ),
        variable(
            SECURITY,
            0x27,
            0x3f,
            "db",
            &list(SHA256_TYPE, 48, &[entry(0x02, &[0xcd; 32])]),
        ),
        variable(
            SECURITY,
            0x27,
            0xfd,
            "dbx",
            &list(SHA256_TYPE, 48, &[entry(0x03, &[0xee; 32])]),
        ), // deleted
        variable(GLOBAL, 7, 0x3f, "BootOrder", &[1, 0, 0, 0]),
        variable(GLOBAL, 7, 0x3f, "Timeout", &[5, 0]),
        variable(GLOBAL, 7, 0x3f, "Boot0001", &load_option()),
        variable(GLOBAL, 7, 0x3f, "odd\"name\\", &[]),
    ])
}

#[test]
fn vars_lists_every_variable_with_attribute_names() {
    let p = temp("nvram.fd", &full_store());
    let out = ok(&["vars", p.to_str().unwrap()]);
    assert!(
        out.contains(
            "\"offset\":32,\"kind\":\"plain\",\"healthy\":true,\"store_error\":null,\"count\":7"
        ),
        "{out}"
    );
    assert!(out.contains("\"name\":\"PK\",\"vendor\":\"8be4df61-93ca-11d2-aa0d-00e098032b8c\",\"attributes\":\"NV|BS|RT|AT\""), "{out}");
    assert!(out.contains("\"name\":\"dbx\""), "{out}");
    assert!(out.contains("\"state\":253,\"added\":false"), "{out}");
    assert!(
        out.contains("\"attributes\":\"NV|BS|RT\",\"state\":63,\"added\":true,\"data_len\":4"),
        "{out}"
    );
    // Quote and backslash in a name are escaped.
    assert!(out.contains("\"name\":\"odd\\\"name\\\\\""), "{out}");
}

#[test]
fn dbs_dumps_the_secure_boot_databases_found_and_names_the_missing() {
    let p = temp("nvram-dbs.fd", &full_store());
    let out = ok(&["dbs", p.to_str().unwrap()]);
    assert!(out.contains("\"name\":\"PK\""), "{out}");
    assert!(out.contains("\"type\":\"X509\""), "{out}");
    assert!(out.contains("\"name\":\"db\""), "{out}");
    assert!(
        out.contains(&format!("\"data\":\"{}\"", "cd".repeat(32))),
        "{out}"
    );
    // The deleted dbx is not reported as present; KEK, dbt and dbr were never there.
    assert!(!out.contains(&"ee".repeat(32)), "{out}");
    assert!(
        out.contains("\"missing\":[\"KEK\",\"dbx\",\"dbt\",\"dbr\"]"),
        "{out}"
    );
    // A database of the wrong vendor GUID is not a Secure Boot database.
    let wrong = store_file(&[variable(
        GLOBAL,
        7,
        0x3f,
        "db",
        &list(SHA256_TYPE, 48, &[entry(1, &[1; 32])]),
    )]);
    let w = temp("wrong-vendor.fd", &wrong);
    assert!(
        ok(&["dbs", w.to_str().unwrap()])
            .contains("\"databases\":[],\"missing\":[\"PK\",\"KEK\",\"db\"")
    );
    // Garbage in a database is reported per variable and does not hide the others.
    let broken = store_file(&[
        variable(SECURITY, 7, 0x3f, "db", &[1, 2, 3]),
        variable(
            SECURITY,
            7,
            0x3f,
            "dbx",
            &list(SHA256_TYPE, 48, &[entry(1, &[1; 32])]),
        ),
    ]);
    let b = temp("broken-db.fd", &broken);
    let out = ok(&["dbs", b.to_str().unwrap()]);
    assert!(out.contains("\"name\":\"db\",\"vendor\":\"d719b2cb-3d3a-4596-a3bc-dad00e67656f\",\"data_len\":3,\"error\":\"buffer ends inside a structure\""), "{out}");
    assert!(
        out.contains("\"name\":\"dbx\"") && out.contains("\"type\":\"Sha256\""),
        "{out}"
    );
}

#[test]
fn boot_decodes_the_order_and_the_options() {
    let p = temp("nvram-boot.fd", &full_store());
    let out = ok(&["boot", p.to_str().unwrap()]);
    assert!(out.contains("\"boot_order\":[1,0]"), "{out}");
    assert!(
        out.contains("\"boot_next\":null,\"boot_current\":null,\"timeout\":5"),
        "{out}"
    );
    assert!(
        out.contains(
            "\"name\":\"Boot0001\",\"number\":1,\"active\":true,\"hidden\":false,\"category\":0"
        ),
        "{out}"
    );
    assert!(
        out.contains("\"description\":\"Windows Boot Manager\",\"optional_data_len\":3"),
        "{out}"
    );
    assert!(out.contains("\"kind\":\"hard_drive\",\"detail\":\"partition 1 start 2048 size 4096 signature=77777777-7777-7777-7777-777777777777\""), "{out}");
    assert!(
        out.contains("\"kind\":\"file_path\",\"detail\":\"\\\\EFI\\\\BOOT\\\\BOOTX64.EFI\""),
        "{out}"
    );
    assert!(out.contains("\"kind\":\"end\""), "{out}");
}

#[test]
fn table_output_is_human_text_with_the_same_facts() {
    let p = temp("nvram-table.fd", &full_store());
    let out = ok(&["vars", p.to_str().unwrap(), "--table"]);
    assert!(
        out.starts_with("verified: false\nnote: nothing is verified"),
        "{out}"
    );
    assert!(out.contains("variables: (7 shown)"), "{out}");
    assert!(
        out.lines()
            .any(|l| l.contains("PK") && l.contains("NV|BS|RT|AT")),
        "{out}"
    );
    assert!(!out.contains('{'), "{out}");
    let sigs = temp("db-table.bin", &database());
    let out = ok(&["sigs", sigs.to_str().unwrap(), "--table"]);
    assert!(out.contains("type: Sha256"), "{out}");
    assert!(out.contains(&"ab".repeat(32)), "{out}");
}

#[test]
fn limit_cuts_long_lists_and_says_so() {
    let many: Vec<Vec<u8>> = (0..10).map(|i| entry(i, &[i; 32])).collect();
    let p = temp("many.bin", &list(SHA256_TYPE, 48, &many));
    let out = ok(&["sigs", p.to_str().unwrap(), "--limit", "3"]);
    assert!(out.contains("\"truncated\":true"), "{out}");
    assert_eq!(out.matches("\"owner\"").count(), 3, "{out}");
    assert!(out.contains("\"count\":10"), "{out}");
    let all = ok(&["sigs", p.to_str().unwrap(), "--limit", "10"]);
    assert!(all.contains("\"truncated\":false"), "{all}");
    assert_eq!(all.matches("\"owner\"").count(), 10);
    let s = temp("nvram-limit.fd", &full_store());
    let out = ok(&["vars", s.to_str().unwrap(), "--limit", "2"]);
    assert!(
        out.contains("\"truncated\":true") && out.contains("\"count\":7"),
        "{out}"
    );
    assert_eq!(out.matches("\"vendor\"").count(), 2, "{out}");
}

#[test]
fn invalid_input_exits_2_and_usage_or_io_errors_exit_4() {
    let bad = temp("bad.bin", &(1..=30).collect::<Vec<u8>>());
    let b = bad.to_str().unwrap();
    for cmd in ["sigs", "dbs", "vars", "boot"] {
        assert_eq!(run(&[cmd, b]).status.code(), Some(2), "{cmd}");
    }
    assert_eq!(run(&["sigs", "does-not-exist.bin"]).status.code(), Some(4));
    assert_eq!(run(&[]).status.code(), Some(4));
    assert_eq!(run(&["frobnicate", b]).status.code(), Some(4));
    assert_eq!(run(&["sigs"]).status.code(), Some(4));
    assert_eq!(run(&["sigs", b, "--limit"]).status.code(), Some(4));
    assert_eq!(run(&["sigs", b, "--limit", "0"]).status.code(), Some(4));
    assert_eq!(run(&["sigs", b, "--limit", "x"]).status.code(), Some(4));
    assert_eq!(
        run(&["sigs", b, "--table", "--table"]).status.code(),
        Some(4)
    );
    assert_eq!(run(&["sigs", b, "--bogus"]).status.code(), Some(4));
}

#[test]
fn hostile_stores_and_lists_never_panic() {
    let store = full_store();
    for n in (0..=store.len()).step_by(29) {
        let p = temp("trunc.bin", &store[..n]);
        for cmd in ["dbs", "vars", "boot"] {
            let code = run(&[cmd, p.to_str().unwrap()]).status.code();
            assert!(matches!(code, Some(0 | 2)), "{cmd} at {n}: {code:?}");
        }
    }
    let db = database();
    for i in (0..db.len()).step_by(3) {
        let mut m = db.clone();
        m[i] ^= 0xff;
        let p = temp("flip.bin", &m);
        let code = run(&["sigs", p.to_str().unwrap()]).status.code();
        assert!(matches!(code, Some(0 | 2)), "flip {i}: {code:?}");
    }
}

#[test]
fn the_file_is_not_modified() {
    let bytes = database();
    let p = temp("unchanged.bin", &bytes);
    let before = std::fs::metadata(&p).unwrap().modified().unwrap();
    assert_eq!(run(&["sigs", p.to_str().unwrap()]).status.code(), Some(0));
    assert_eq!(std::fs::read(&p).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&p).unwrap().modified().unwrap(), before);
}

#[test]
fn a_file_over_the_size_cap_is_refused_before_it_is_read() {
    let p = temp("huge.bin", &vec![0u8; 64 * 1024 * 1024 + 1]);
    let o = run(&["sigs", p.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&o.stderr).contains("larger than"));
    std::fs::remove_file(p).unwrap();
}

#[test]
fn boot_options_are_sorted_by_number_and_only_global_ones_count() {
    let store = store_file(&[
        variable(GLOBAL, 7, 0x3f, "Boot0002", &load_option()),
        variable(GLOBAL, 7, 0x3f, "Boot0005", &load_option()),
        variable(GLOBAL, 7, 0x3f, "Boot0001", &load_option()),
        variable(SECURITY, 7, 0x3f, "Boot0003", &load_option()),
        variable(GLOBAL, 7, 0xfd, "Boot0004", &load_option()),
    ]);
    let p = temp("boot-sorted.fd", &store);
    let out = ok(&["boot", p.to_str().unwrap()]);
    let first = out.find("\"name\":\"Boot0001\"").unwrap();
    let second = out.find("\"name\":\"Boot0002\"").unwrap();
    let third = out.find("\"name\":\"Boot0005\"").unwrap();
    assert!(first < second && second < third, "{out}");
    assert!(
        !out.contains("Boot0003") && !out.contains("Boot0004"),
        "{out}"
    );
}

#[test]
fn pk_and_kek_must_use_the_global_vendor_guid() {
    let store = store_file(&[
        variable(
            SECURITY,
            7,
            0x3f,
            "PK",
            &list(SHA256_TYPE, 48, &[entry(1, &[1; 32])]),
        ),
        variable(
            GLOBAL,
            7,
            0x3f,
            "KEK",
            &list(SHA256_TYPE, 48, &[entry(1, &[2; 32])]),
        ),
    ]);
    let p = temp("pk-vendor.fd", &store);
    let out = ok(&["dbs", p.to_str().unwrap()]);
    assert!(
        out.contains("\"name\":\"KEK\"") && !out.contains("\"name\":\"PK\""),
        "{out}"
    );
    assert!(out.contains("\"missing\":[\"PK\",\"db\""), "{out}");
}

#[test]
fn a_corrupt_tail_is_reported_and_the_variables_before_it_are_kept() {
    let mut good = full_store();
    // Append a variable whose NameSize overruns the store, inside the store's size by growing it.
    let mut bad = variable(GLOBAL, 7, 0x3f, "Zed", &[1]);
    bad[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let at = good.len() - 16; // the trailing free space
    good.splice(at..at, bad.iter().copied());
    let size = u32::try_from(good.len() - 0x20).unwrap();
    good[0x20 + 16..0x20 + 20].copy_from_slice(&size.to_le_bytes());
    let p = temp("corrupt-tail.fd", &good);
    let out = ok(&["vars", p.to_str().unwrap()]);
    assert!(
        out.contains("\"store_error\":\"buffer ends inside a structure\",\"count\":7"),
        "{out}"
    );
    assert!(out.contains("\"name\":\"PK\""), "{out}");
}

#[test]
fn table_lines_have_no_trailing_spaces() {
    let p = temp("nvram-spaces.fd", &full_store());
    for cmd in ["vars", "dbs", "boot"] {
        let out = ok(&[cmd, p.to_str().unwrap(), "--table"]);
        assert!(out.lines().all(|l| l == l.trim_end()), "{cmd}: {out}");
    }
}

#[test]
fn a_very_long_name_is_cut_in_tables_and_does_not_panic_or_multiply() {
    let long = "A".repeat(70_000);
    let mut vars = vec![variable(GLOBAL, 7, 0x3f, &long, &[1])];
    vars.extend((0..50).map(|i| variable(GLOBAL, 7, 0x3f, &format!("v{i}"), &[1])));
    let p = temp("longname.fd", &store_file(&vars));
    let out = ok(&["vars", p.to_str().unwrap(), "--table"]);
    assert!(out.len() < 20_000, "{} bytes", out.len());
    assert!(out.contains(&format!("{}...", "A".repeat(128))), "{out}");
}

#[test]
fn hazardous_characters_from_the_input_never_reach_the_terminal() {
    let name = "x\u{1b}[2J\r\n\u{9b}\u{202e}y";
    let p = temp(
        "evil.fd",
        &store_file(&[variable(GLOBAL, 7, 0x3f, name, &[1])]),
    );
    for args in [
        vec!["vars", p.to_str().unwrap()],
        vec!["vars", p.to_str().unwrap(), "--table"],
    ] {
        let out = ok(&args);
        assert!(
            !out.chars()
                .any(|c| c != '\n' && (c.is_control() || c == '\u{202e}')),
            "{args:?}: {out:?}"
        );
    }
}

#[test]
fn a_reader_that_stops_early_is_not_a_crash() {
    use std::io::Read;
    let vars: Vec<_> = (0..3000)
        .map(|i| variable(GLOBAL, 7, 0x3f, &format!("variable{i}"), &[0; 16]))
        .collect();
    let p = temp("pipe.fd", &store_file(&vars));
    let mut child = Command::new(env!("CARGO_BIN_EXE_efikit-cli"))
        .args(["vars", p.to_str().unwrap(), "--limit", "3000"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = [0u8; 1];
    let mut pipe = child.stdout.take().unwrap();
    pipe.read_exact(&mut first).unwrap();
    drop(pipe);
    let done = child.wait_with_output().unwrap();
    assert_eq!(
        done.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
}

#[test]
fn the_database_array_is_cut_at_the_limit_too() {
    let db = list(SHA256_TYPE, 48, &[entry(1, &[1; 32])]);
    let vars: Vec<_> = (0..6)
        .map(|_| variable(SECURITY, 7, 0x3f, "db", &db))
        .collect();
    let p = temp("many-dbs.fd", &store_file(&vars));
    let out = ok(&["dbs", p.to_str().unwrap(), "--limit", "2"]);
    assert_eq!(out.matches("\"data_len\":76").count(), 2, "{out}");
    assert!(out.contains("\"truncated\":true"), "{out}");
}

#[test]
fn corrupt_boot_data_is_reported_not_dropped() {
    let mut option = 1u32.to_le_bytes().to_vec();
    option.extend_from_slice(&4u16.to_le_bytes());
    option.extend_from_slice(&utf16z("bad"));
    option.extend_from_slice(&[4, 1, 2, 0]); // a node that says it is 2 bytes
    let store = store_file(&[
        variable(GLOBAL, 7, 0x3f, "BootOrder", &[1, 0, 0]),
        variable(GLOBAL, 7, 0x3f, "Boot0001", &option),
    ]);
    let p = temp("corrupt-boot.fd", &store);
    let out = ok(&["boot", p.to_str().unwrap()]);
    assert!(
        out.contains(
            "\"boot_order\":null,\"boot_order_error\":\"an order variable is an array of UINT16\""
        ),
        "{out}"
    );
    assert!(
        out.contains("\"path_error\":\"device path node length is out of range\""),
        "{out}"
    );
}
