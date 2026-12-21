//! Stubs for ROADMAP.md rows. Each stays `#[ignore]` with its row id until the row is built; never delete one.

#[test]
fn hostile_noio() {
    // The library is `no_std`; its sources must not name std, I/O, clocks, randomness or unsafe.
    let forbidden = [
        "std::",
        "File",
        "TcpStream",
        "process::",
        "SystemTime",
        "Instant",
        "unsafe",
        "rand",
    ];
    for dir in ["src"] {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
                for word in forbidden {
                    assert!(
                        !line.contains(word),
                        "{}: `{word}` in `{line}`",
                        path.display()
                    );
                }
            }
        }
    }
    let lib = std::fs::read_to_string("src/lib.rs").unwrap();
    assert!(lib.contains("#![no_std]"));
}

#[test]
fn hostile_truncate() {
    let entry = b"title t\nlinux /k\ninitrd /i\n";
    let sbat_text = b"sbat,1,SBAT Version,sbat,1,u\ngrub,2,F,grub,2.04,u\n";
    let mut sector = [0u8; 512];
    sector[510] = 0x55;
    sector[511] = 0xAA;
    let name = "entry+3-1.conf";
    for n in 0..=entry.len() {
        let _ = bootkit::bls::Entry::parse(&entry[..n]).map(|e| e.images());
    }
    for n in 0..=sbat_text.len() {
        let _ = bootkit::sbat::parse(&sbat_text[..n]);
    }
    for n in 0..=sector.len() {
        let r = bootkit::mbr::boot_code(&sector[..n]);
        assert_eq!(r.is_ok(), n >= 512, "only a full sector is accepted");
    }
    let quoted = "\t\"a\u{e9}\" \r\n'\u{e9}\t'\u{e9}'\r\0".as_bytes();
    for n in 0..=quoted.len() {
        let _ = bootkit::loader::parse(&quoted[..n]);
        let _ = bootkit::bls::Entry::parse(&quoted[..n]);
    }
    for n in 0..=name.len() {
        let _ = bootkit::bls::parse_boot_count(&name[..n]);
    }
    let env = [
        bootkit::grub::ENV_SIGNATURE,
        b"# c\\\nx=1\na=b\\\\\\\nc\n###",
    ]
    .concat();
    for n in 0..=env.len() {
        let r = bootkit::grub::parse_env(&env[..n]);
        assert_eq!(r.is_ok(), n > bootkit::grub::ENV_SIGNATURE.len(), "{n}");
    }
}

/// A collection filled only by what the input holds: no more elements than the input has units for,
/// and no more room than growth by pushing leaves (at most twice the units, or the first step of 4;
/// that bound is how `std` grows a `Vec`, not a promise of the language).
fn sized<T>(what: &str, v: &Vec<T>, units: usize) {
    assert!(v.len() <= units, "{what}: {} of {units}", v.len());
    let room = (2 * units).max(4);
    assert!(
        v.capacity() <= room,
        "{what}: room {} > {room}",
        v.capacity()
    );
}

/// An El Torito catalog of a validation entry and `records`.
fn catalog(records: &[[u8; 32]]) -> Vec<u8> {
    let mut v = [0u8; 32];
    v[0] = 1;
    v[0x1E] = 0x55;
    v[0x1F] = 0xAA;
    let sum = v.chunks_exact(2).fold(0u16, |a, w| {
        a.wrapping_add(u16::from_le_bytes([w[0], w[1]]))
    });
    v[0x1C..0x1E].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
    let mut d = v.to_vec();
    d.extend(records.iter().flatten());
    d
}

/// The record that starts with `head`, zero after it.
fn record(head: &[u8]) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[..head.len()].copy_from_slice(head);
    r
}

fn hostile_eltorito() {
    use bootkit::eltorito::{self, End};
    let default = record(&[0x88]);
    // A header that declares 0xFFFF entries, with 0, 1, 3 and 100 of them present.
    for present in [0, 1, 3, 100] {
        let mut r = vec![default, record(&[0x91, 0, 0xFF, 0xFF])];
        r.extend(std::iter::repeat_n(record(&[0x88]), present));
        let d = catalog(&r);
        let c = eltorito::parse_catalog(&d).unwrap();
        assert_eq!(c.end, End::EndOfData);
        assert_eq!(c.entries.len(), 2 + present);
        sized("catalog", &c.entries, r.len());
    }
    // Extensions that always say another follows.
    let mut r = vec![
        default,
        record(&[0x91, 0, 0xFF, 0xFF]),
        record(&[0x88, 0x20]),
    ];
    r.extend(std::iter::repeat_n(record(&[0x44, 0x20]), 1000));
    let d = catalog(&r);
    let c = eltorito::parse_catalog(&d).unwrap();
    assert_eq!((c.entries.len(), c.end), (r.len(), End::EndOfData));
    sized("extensions", &c.entries, r.len());
}

fn hostile_text() {
    use bootkit::{bls, grub, loader, sbat};
    const N: usize = 100_000;
    // many lines, and one long line
    let many = "a,1\n".repeat(N);
    sized("sbat", &sbat::parse(many.as_bytes()).unwrap(), N);
    sized(
        "level",
        &sbat::parse_level(many.as_bytes()).unwrap().minimums,
        N,
    );
    let commas = format!("a,1{}", ",".repeat(N));
    let one = sbat::parse(commas.as_bytes()).unwrap();
    sized("sbat commas", &one, 1);
    assert_eq!(one[0].url.map(str::len), Some(N - 4));
    let huge = format!("a,{}", "9".repeat(N));
    assert_eq!(
        sbat::parse_level(huge.as_bytes()),
        Err(sbat::SbatError::BadGeneration(1))
    );
    let lines = "linux /k\n".repeat(N);
    let entry = bls::Entry::parse(lines.as_bytes()).unwrap();
    assert_eq!(entry.pairs().len(), N);
    sized("images", &entry.images(), N);
    let long = format!("title {}", "x ".repeat(N));
    let entry = bls::Entry::parse(long.as_bytes()).unwrap();
    assert_eq!(entry.pairs().len(), 1);
    assert_eq!(
        bls::parse_boot_count(&format!("e+{}.conf", "9".repeat(N))),
        None
    );
    let opts = "timeout 4294967295\n".repeat(N);
    sized("loader", &loader::parse(opts.as_bytes()).unwrap(), N);

    let quotes = format!("default {}", "\"".repeat(N));
    assert_eq!(
        loader::parse(quotes.as_bytes()).unwrap()[0].value.len(),
        N - 2
    );
    for part in ["\r", "\t", " ", "\r\n\t#\r"] {
        let text = part.repeat(N);
        assert_eq!(loader::parse(text.as_bytes()).unwrap().len(), 0);
        let entry = bls::Entry::parse(text.as_bytes()).unwrap();
        assert_eq!(entry.pairs().len(), 0);
    }
    let words = format!("menuentry t {{\nx{}\n}}\n", " a".repeat(N));
    let cfg = grub::scan(words.as_bytes()).unwrap();
    sized("grub entries", &cfg.entries, 1);
    sized("grub commands", &cfg.entries[0].commands, 1);
    sized("grub args", &cfg.entries[0].commands[0].args, N);
    sized(
        "grub settings",
        &grub::scan("set a=b\n".repeat(N).as_bytes())
            .unwrap()
            .settings,
        N,
    );
    sized(
        "grub closes",
        &grub::scan("}".repeat(N).as_bytes()).unwrap().entries,
        0,
    );
}

/// Nesting as deep as the input cares to make it. A walk of the whole block stack on every line is
/// quadratic and does not finish these in the time the caller allows.
fn hostile_nesting() {
    use bootkit::grub;
    const N: usize = 200_000;
    // the running submenu depth comes back down, with the brace on the line or after it
    let closed = b"submenu a {\n}\nsubmenu b\n{\nmenuentry m {\n}\n}\nmenuentry n {\n}\n";
    let depths: Vec<usize> = grub::scan(closed)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.submenu_depth)
        .collect();
    assert_eq!(depths, [0, 0, 1, 0]);
    // every line is a submenu inside the one before
    let nested = "submenu s {\n".repeat(N);
    let cfg = grub::scan(nested.as_bytes()).unwrap();
    sized("nested", &cfg.entries, N);
    assert_eq!(cfg.entries[N - 1].submenu_depth, N - 1);
    // many plain blocks, then many commands that have no entry to belong to
    let text = format!("{}{}", "{\n".repeat(N), "x\n".repeat(N));
    assert_eq!(grub::scan(text.as_bytes()).unwrap().entries.len(), 0);
    // references that never close, on one line: the look ahead must not run to the end each time
    for part in ["${", "$", "\\\n", "\"", "'"] {
        assert_eq!(
            grub::scan(part.repeat(N).as_bytes()).unwrap().entries.len(),
            0
        );
    }
}

/// Environment blocks that a rescan from every line or every byte would take quadratic time on.
fn hostile_env() {
    use bootkit::grub;
    const N: usize = 200_000;
    let block = |part: &str| [grub::ENV_SIGNATURE, part.repeat(N).as_bytes()].concat();
    for part in ["a=\n", "a=\\b\n"] {
        let data = block(part);
        sized("env", &grub::parse_env(&data).unwrap().variables, N);
    }
    // no record at all: comments, lines without `=`, continuations, backslashes and padding
    for part in ["#\n", "x\n", "#\\\n", "\\", "#", "=\\\n"] {
        let data = block(part);
        let env = grub::parse_env(&data).unwrap();
        sized("env junk", &env.variables, 0);
    }
}

#[test]
fn hostile_alloc() {
    // A lying count, long runs and deep nesting. This bounds what is returned and, for the nesting,
    // the wall-clock time. It does not see allocations the parsers free before returning (that needs
    // a counting allocator, which needs `unsafe`), and it is no proof over all inputs.
    hostile_eltorito();
    hostile_text();
    let (done, wait) = std::sync::mpsc::channel();
    let nesting = std::thread::spawn(move || {
        hostile_nesting();
        hostile_env();
        done.send(()).unwrap();
    });
    match wait.recv_timeout(std::time::Duration::from_secs(20)) {
        Ok(()) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("hostile input took more than 20 s: work grows faster than the input")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(nesting.join().unwrap_err())
        }
    }
}
