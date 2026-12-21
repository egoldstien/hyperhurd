//! Tests for the `meta` rows of `ROADMAP.md`; stubs for unbuilt rows are filled in when the row is built, never deleted.
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

use vmlinuxkit::{
    Agreement, Banner, Compression, DecompressError, Decompressor, Error, IkConfigError,
    MAX_BANNER, MAX_IKCONFIG, MAX_XZ_STREAM, Output, Preempt, UTS_FIELD, UTS_NAME_LEN, XzRange,
    config_heading, find_banner, find_banners, find_ikconfig, find_uts_name, find_uts_names,
    find_xz_streams, version_agreement,
};

/// Writes a banner from the description in `init/version-timestamp.c`: the pieces joined by the literal text
/// the kernel's string concatenation uses. Independent of the parser.
fn emit(release: &str, by: &str, host: &str, cc: &str, ld: &str, uts: &str) -> Vec<u8> {
    format!("Linux version {release} ({by}@{host}) ({cc}, {ld}) {uts}\n").into_bytes()
}

fn parse(d: &[u8]) -> Banner<'_> {
    Banner::parse(d).expect("banner")
}

#[test]
fn meta_banner_parse() {
    // The shape from facts-kallsyms section 3, with the build number, SMP, a preempt flag and a timestamp.
    let b = emit(
        "6.12.0-test",
        "builder",
        "build-host",
        "gcc (Debian 12.2.0-14) 12.2.0",
        "GNU ld (GNU Binutils for Debian) 2.40",
        "#7 SMP PREEMPT_DYNAMIC Thu Nov 21 10:00:00 UTC 2024",
    );
    let p = parse(&b);
    assert_eq!(p.release, b"6.12.0-test");
    assert_eq!(p.user, Some(&b"builder"[..]));
    assert_eq!(p.host, Some(&b"build-host"[..]));
    assert_eq!(p.compiler, Some(&b"gcc (Debian 12.2.0-14) 12.2.0"[..]));
    assert_eq!(
        p.linker,
        Some(&b"GNU ld (GNU Binutils for Debian) 2.40"[..])
    );
    assert_eq!(
        p.compiler_string,
        Some(&b"gcc (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40"[..])
    );
    assert_eq!(
        p.uts_version,
        Some(&b"#7 SMP PREEMPT_DYNAMIC Thu Nov 21 10:00:00 UTC 2024"[..])
    );
    assert_eq!(p.build_number, Some(7));
    assert!(p.smp);
    assert_eq!(p.preempt, Preempt::Dynamic);
    assert_eq!(p.timestamp, b"Thu Nov 21 10:00:00 UTC 2024");
    assert!(p.unparsed.is_empty() && p.is_complete() && p.is_fully_parsed());

    // Each flag of init/Makefile, alone and combined; a uniprocessor kernel has no SMP.
    for (uts, smp, pre) in [
        (
            "#1 SMP PREEMPT Mon Jan  1 00:00:00 UTC 2024",
            true,
            Preempt::Preempt,
        ),
        (
            "#1 SMP PREEMPT_RT Mon Jan  1 00:00:00 UTC 2024",
            true,
            Preempt::Rt,
        ),
        (
            "#1 PREEMPT Mon Jan  1 00:00:00 UTC 2024",
            false,
            Preempt::Preempt,
        ),
        ("#1 SMP Mon Jan  1 00:00:00 UTC 2024", true, Preempt::None),
        ("#1 Mon Jan  1 00:00:00 UTC 2024", false, Preempt::None),
    ] {
        let b = emit("5.10.1", "u", "h", "cc 1", "ld 2", uts);
        let p = parse(&b);
        assert_eq!((p.smp, p.preempt), (smp, pre), "{uts}");
        assert_eq!(p.build_number, Some(1));
        assert_eq!(p.timestamp, b"Mon Jan  1 00:00:00 UTC 2024", "{uts}");
    }

    // The placeholder a real kernel links first: no number and no timestamp.
    let b = emit(
        "6.6.87.2-x",
        "root",
        "h",
        "gcc (GCC) 11.2.0",
        "GNU ld 2.37",
        "# SMP PREEMPT_DYNAMIC ",
    );
    let p = parse(&b);
    assert_eq!(p.build_number, None);
    assert!(p.smp && p.preempt == Preempt::Dynamic);
    assert!(p.timestamp.is_empty());
    assert!(!p.is_complete() && p.is_fully_parsed());

    // A compiler string with no ", " keeps the whole string as the compiler; an '@' in the user stays in it.
    let b = b"Linux version 4.19.0 (a@b@host) (clang version 14) #3 SMP x\n".to_vec();
    let p = parse(&b);
    assert_eq!((p.user, p.host), (Some(&b"a@b"[..]), Some(&b"host"[..])));
    assert_eq!(
        (p.compiler, p.linker),
        (Some(&b"clang version 14"[..]), None)
    );

    // A number too large for u32 is not guessed at; a missing newline is accepted by parse.
    let b = b"Linux version 3.0 (u@h) (c, l) #99999999999 SMP t".to_vec();
    let p = parse(&b);
    assert_eq!(p.build_number, None);
    assert!(p.smp);

    // Parts that do not match stay raw, with what was read before them kept.
    let b = b"Linux version 6.1.0 (nobody here) (c) #1\n".to_vec();
    let p = parse(&b);
    assert_eq!(p.release, b"6.1.0");
    assert_eq!(p.user, None);
    assert_eq!(p.unparsed, b" (nobody here) (c) #1");
    assert!(!p.is_fully_parsed());
    let b2 = b"Linux version 6.1.0 (u@h) no compiler\n".to_vec();
    let p = parse(&b2);
    assert_eq!(p.user, None);
    assert_eq!(p.unparsed, b" (u@h) no compiler");
    assert_eq!(p.uts_version, None);
    // A compiler part that never reaches a `#`: user and host are kept, the rest stays raw.
    let b4 = b"Linux version 6.1.0 (u@h) (gcc 12, ld 2) no hash\n".to_vec();
    let p = parse(&b4);
    assert_eq!((p.user, p.host), (Some(&b"u"[..]), Some(&b"h"[..])));
    assert_eq!(p.unparsed, b"gcc 12, ld 2) no hash");
    assert_eq!(p.compiler_string, None);
    let b3 = b"Linux version 6.1.0\n".to_vec();
    assert_eq!(parse(&b3).unparsed, b"");

    // Hostile and wrong input: typed errors, never a panic.
    assert_eq!(Banner::parse(b"").err(), Some(Error::BadMagic));
    assert_eq!(Banner::parse(b"Linux version").err(), Some(Error::BadMagic));
    assert_eq!(
        Banner::parse(b"linux version 1.0 (a@b)").err(),
        Some(Error::BadMagic)
    );
    assert_eq!(
        Banner::parse(b"Linux version \n").err(),
        Some(Error::Malformed)
    );
    assert_eq!(
        Banner::parse(b"Linux version x.y (a@b)\n").err(),
        Some(Error::Malformed)
    );
    let mut long = b"Linux version 6.1.0 (".to_vec();
    long.resize(MAX_BANNER * 4, b'a');
    let p = parse(&long);
    assert!(p.text.len() <= MAX_BANNER);
    for n in 0..b.len() {
        let _ = Banner::parse(&b[..n]);
    }
}

/// Deterministic noise, never a banner by chance.
fn noise(n: usize, mut x: u32) -> Vec<u8> {
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn meta_banner_find() {
    let placeholder = emit(
        "6.6.1-t",
        "root",
        "h",
        "gcc 11",
        "ld 2",
        "# SMP PREEMPT_DYNAMIC ",
    );
    let finalb = emit(
        "6.6.1-t",
        "root",
        "h",
        "gcc 11",
        "ld 2",
        "#1 SMP PREEMPT_DYNAMIC Thu Jun  5 18:30:46 UTC 2025",
    );
    let proc_banner = b"%s version %s (root@h) (gcc 11, ld 2) %s\n\0".to_vec();
    let mut img = noise(3000, 1);
    let at_placeholder = img.len();
    img.extend_from_slice(&placeholder);
    img.push(0);
    img.extend_from_slice(&noise(500, 2));
    img.extend_from_slice(&proc_banner);
    let at_final = img.len();
    img.extend_from_slice(&finalb);
    img.push(0);
    img.extend_from_slice(&noise(700, 3));

    // Both copies are found in file order, at their offsets; the final one is preferred.
    let all: Vec<_> = find_banners(&img).collect();
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].offset, all[1].offset), (at_placeholder, at_final));
    assert!(!all[0].is_complete() && all[1].is_complete());
    let best = find_banner(&img).expect("banner");
    assert_eq!(best.offset, at_final);
    assert_eq!(best.build_number, Some(1));
    // Only the placeholder: it is returned, flagged incomplete.
    let only: Vec<u8> = [&noise(100, 4)[..], &placeholder[..]].concat();
    let b = find_banner(&only).expect("banner");
    assert_eq!(b.offset, 100);
    assert!(!b.is_complete());
    // At offset 0, with no NUL after it.
    assert_eq!(find_banner(&finalb).map(|b| b.offset), Some(0));

    // Negative controls: each returns None, none panics.
    assert!(find_banner(&[]).is_none());
    assert!(find_banner(&noise(1 << 16, 9)).is_none());
    assert!(find_banner(b"no banner here at all").is_none());
    let truncated = &finalb[..finalb.len() - 1]; // the newline is gone
    assert!(find_banner(truncated).is_none());
    assert!(find_banner(&finalb[..30]).is_none());
    let mut corrupted = finalb.clone();
    corrupted[7] = b'X'; // "Linux vXrsion"
    assert!(find_banner(&corrupted).is_none());
    let mut no_dot = finalb.clone();
    no_dot[14..21].copy_from_slice(b"6061tXY"); // a release with no dot
    assert!(find_banner(&no_dot).is_none());
    let mut ctrl = finalb.clone();
    ctrl[40] = 0x01; // a control byte inside the line
    assert!(find_banner(&ctrl).is_none());
    let mut shape = finalb.clone();
    shape[21] = b'['; // " (" no longer follows the release
    assert!(find_banner(&shape).is_none());
    let mut long = b"Linux version 6.1.0 (u@h) (c, l) #1 ".to_vec();
    long.resize(MAX_BANNER + 10, b'a');
    long.push(b'\n'); // a newline past the cap
    assert!(find_banner(&long).is_none());
    // The search is bounded by the image: many overlapping prefixes with no newline stay linear-ish.
    let many = b"Linux version 1.2 ".repeat(100_000);
    assert!(find_banner(&many).is_none());
}

fn real(var: &str) -> Vec<u8> {
    std::fs::read(std::env::var(var).unwrap_or_else(|_| panic!("{var}"))).unwrap()
}

#[test]
#[ignore = "meta.banner-find real input: set VMLINUXKIT_REAL_VMLINUX (the inflated vmlinux) and VMLINUXKIT_REAL_BZIMAGE (its bzImage)"]
fn meta_banner_real() {
    let vm = real("VMLINUXKIT_REAL_VMLINUX");
    let bz = real("VMLINUXKIT_REAL_BZIMAGE");
    let report = vmlinuxkit::identify(&bz);
    let header = report
        .x86
        .expect("setup header")
        .version_string
        .expect("version string");
    let b = find_banner(&vm).expect("banner in vmlinux");
    assert!(
        b.is_complete(),
        "the final banner is chosen: {:?}",
        String::from_utf8_lossy(b.text)
    );
    // The setup header string is `<release> (<user>@<host>) <uts_version>`.
    let mut want = Vec::new();
    want.extend_from_slice(b.release);
    want.extend_from_slice(b" (");
    want.extend_from_slice(b.user.unwrap());
    want.push(b'@');
    want.extend_from_slice(b.host.unwrap());
    want.extend_from_slice(b") ");
    want.extend_from_slice(b.uts_version.unwrap());
    assert_eq!(want, header, "banner against the bzImage header string");
}

/// Writes `struct new_utsname` from `include/uapi/linux/utsname.h`: six arrays of 65 bytes, zero-filled, in the
/// order sysname, nodename, release, version, machine, domainname.
fn emit_uts(fields: [&str; 6]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        let mut a = [0u8; 65];
        a[..f.len()].copy_from_slice(f.as_bytes());
        out.extend_from_slice(&a);
    }
    out
}

const FINAL_UTS: &str = "#1 SMP PREEMPT_DYNAMIC Thu Jun  5 18:30:46 UTC 2025";

fn uts(release: &str, version: &str) -> Vec<u8> {
    emit_uts(["Linux", "(none)", release, version, "x86_64", "(none)"])
}

#[test]
fn meta_uts_ns() {
    let placeholder = uts("6.6.1-t", "# SMP PREEMPT_DYNAMIC ");
    let real = uts("6.6.1-t", FINAL_UTS);
    assert_eq!((placeholder.len(), UTS_NAME_LEN, UTS_FIELD), (390, 390, 65));

    // The placeholder, noise, a lone "Linux" string and the final structure, then more noise.
    let mut img = noise(3000, 11);
    let at_placeholder = img.len();
    img.extend_from_slice(&placeholder);
    img.extend_from_slice(b"Linux\0Linux\0\0\0");
    img.extend_from_slice(&noise(500, 12));
    let at_real = img.len();
    img.extend_from_slice(&real);
    img.extend_from_slice(&noise(500, 13));
    let all: Vec<_> = find_uts_names(&img).collect();
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].offset, all[1].offset), (at_placeholder, at_real));
    assert!(!all[0].is_complete() && all[1].is_complete());
    let u = find_uts_name(&img).expect("uts");
    assert_eq!(u.offset, at_real);
    assert_eq!(
        (u.sysname, u.nodename, u.release),
        (&b"Linux"[..], &b"(none)"[..], &b"6.6.1-t"[..])
    );
    assert_eq!(u.version, FINAL_UTS.as_bytes());
    assert_eq!((u.machine, u.domainname), (&b"x86_64"[..], &b"(none)"[..]));

    // The later of two complete copies wins, wherever a placeholder sits; only a placeholder is still reported.
    let twice = [&real[..], &[0u8; 7], &real[..], &placeholder[..]].concat();
    assert_eq!(find_uts_name(&twice).map(|u| u.offset), Some(390 + 7));
    assert!(!find_uts_name(&placeholder).expect("uts").is_complete());
    // An empty nodename, a 64-byte field and a 32-bit machine are all real shapes.
    let long = "6.".to_string() + &"1".repeat(62);
    let b = emit_uts(["Linux", "", &long, "#1", "i386", "(none)"]);
    let u = find_uts_name(&b).expect("uts");
    assert_eq!((u.nodename.len(), u.release.len(), u.offset), (0, 64, 0));

    // Negative controls.
    assert!(find_uts_name(&[]).is_none());
    assert!(find_uts_name(&noise(1 << 16, 14)).is_none());
    assert!(find_uts_name(&b"Linux\0".repeat(20_000)).is_none());
    for n in 0..real.len() {
        assert!(find_uts_name(&real[..n]).is_none(), "truncated to {n}");
    }
    for (at, byte, why) in [
        (0, b'l', "sysname"),
        (6, 1, "bytes after the sysname NUL"),
        (70, 0x01, "a control byte in the nodename"),
        (130, b'v', "a release that starts with no digit"),
        (195, b'1', "a version with no #"),
        (260 + 3, b' ', "a blank in the machine"),
        (325 + 1, b'x', "a domainname that is not (none)"),
        (130 + 64, b'x', "no NUL in the field"),
    ] {
        let mut bad = real.clone();
        bad[at] = byte;
        if at == 130 + 64 {
            bad[130..195].fill(b'1');
            bad[131] = b'.';
        }
        assert!(find_uts_name(&bad).is_none(), "{why}");
    }

    assert!(
        find_uts_name(&uts("6", FINAL_UTS)).is_none(),
        "a release with no dot"
    );

    // The cross-check against the banner emitted for the same build.
    let banner = emit("6.6.1-t", "root", "h", "gcc 11", "ld 2", FINAL_UTS);
    let b = find_banner(&banner).expect("banner");
    let u = find_uts_name(&real).expect("uts");
    let got = version_agreement(None, Some(&b), Some(&u), None);
    assert_eq!(got.banner_uts, Agreement::Agree);
}

/// A gzip member (RFC 1952) holding `data` in stored DEFLATE blocks (RFC 1951 section 3.2.4).
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 3];
    let mut chunks = data.chunks(0x8000).peekable();
    while let Some(c) = chunks.next() {
        let len = u16::try_from(c.len()).unwrap();
        out.push(u8::from(chunks.peek().is_none()));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&crc(data).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    out
}

/// CRC-32 bit by bit (RFC 1952 section 8), not the crate's table.
fn crc(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |mut c, &b| {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg());
        }
        c
    })
}

/// Decodes the stored blocks [`gzip_stored`] writes, and nothing else.
struct Stored;

impl Decompressor for Stored {
    fn decompress(
        &mut self,
        format: Compression,
        input: &[u8],
        out: &mut Output<'_>,
    ) -> Result<(), DecompressError> {
        if format != Compression::Gzip {
            return Err(DecompressError::Unsupported);
        }
        let mut at = 10;
        loop {
            let head = input.get(at..at + 5).ok_or(DecompressError::Corrupt)?;
            let len = usize::from(u16::from_le_bytes([head[1], head[2]]));
            out.write(
                input
                    .get(at + 5..at + 5 + len)
                    .ok_or(DecompressError::Corrupt)?,
            )?;
            at += 5 + len;
            if head[0] & 1 != 0 {
                return Ok(());
            }
        }
    }
}

/// The block `kernel/configs.c` places in `.rodata`.
fn ikcfg(gz: &[u8]) -> Vec<u8> {
    [&b"IKCFG_ST"[..], gz, b"IKCFG_ED"].concat()
}

const CONFIG: &[u8] = b"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 6.6.1 Kernel Configuration\n#\nCONFIG_IKCONFIG=y\n";

#[test]
fn meta_ikconfig() {
    let gz = gzip_stored(CONFIG);
    let mut img = noise(2000, 21);
    img.extend_from_slice(b"IKCFG_ST but no gzip header IKCFG_ED");
    let at = img.len();
    img.extend_from_slice(&ikcfg(&gz));
    img.extend_from_slice(&noise(900, 22));

    let c = find_ikconfig(&img).expect("config");
    assert_eq!(c.offset, at + 8);
    assert_eq!(c.data, &gz[..]);
    assert_eq!(c.header.data_offset, 10);
    assert_eq!(c.trailer.isize as usize, CONFIG.len());
    let mut buf = vec![0; 4096];
    let text = c.text(&mut Stored, &mut buf, 4096).expect("text");
    assert_eq!(text, CONFIG);
    let h = config_heading(text).expect("heading");
    assert_eq!((h.arch, h.version), (&b"x86"[..], &b"6.6.1"[..]));

    // The cap, a damaged trailer and a text that is no configuration are each told apart.
    assert_eq!(
        c.text(&mut Stored, &mut buf, 10).err(),
        Some(IkConfigError::Decompress(DecompressError::Limit))
    );
    let mut bad = gz.clone();
    let n = bad.len();
    bad[n - 8] ^= 1; // the CRC-32
    let bad = ikcfg(&bad);
    let c = find_ikconfig(&bad).expect("range");
    assert_eq!(
        c.text(&mut Stored, &mut buf, 4096).err(),
        Some(IkConfigError::Trailer)
    );
    let other = ikcfg(&gzip_stored(b"not a configuration\n"));
    let c = find_ikconfig(&other).expect("range");
    assert_eq!(
        c.text(&mut Stored, &mut buf, 4096).err(),
        Some(IkConfigError::Heading)
    );
    for text in [
        &b""[..],
        b"#\n# Automatically generated file; DO NOT EDIT.\n",
        b"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 Kernel Configuration\n",
        b"CONFIG_A=y\n",
    ] {
        assert_eq!(config_heading(text), None);
    }

    // Negative controls: not found, truncated and too long are typed, never a wrong range.
    let block = ikcfg(&gz);
    for d in [
        &[][..],
        &noise(1 << 16, 23),
        b"IKCFG_ST",
        b"IKCFG_STIKCFG_ED",
    ] {
        assert_eq!(find_ikconfig(d).err(), Some(Error::Missing));
    }
    let mut corrupted = block.clone();
    corrupted[3] = b'X'; // the start marker
    assert_eq!(find_ikconfig(&corrupted).err(), Some(Error::Missing));
    for n in 11..block.len() {
        assert_eq!(
            find_ikconfig(&block[..n]).err(),
            Some(Error::Truncated),
            "truncated to {n}"
        );
    }
    let mut far = block[..block.len() - 8].to_vec();
    far.resize(MAX_IKCONFIG + 64, 0);
    far.extend_from_slice(b"IKCFG_ED");
    assert_eq!(find_ikconfig(&far).err(), Some(Error::Limit));
    // An end marker inside the header or trailer room is not the end.
    let early = [&b"IKCFG_ST"[..], &gz[..12], b"IKCFG_ED"].concat();
    assert!(find_ikconfig(&early).is_err());
    // Many starts with no end stay bounded.
    let many = [
        0x49, 0x4b, 0x43, 0x46, 0x47, 0x5f, 0x53, 0x54, 0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0,
    ]
    .repeat(10_000);
    assert_eq!(find_ikconfig(&many).err(), Some(Error::Truncated));
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `printf 'hello kheaders\n' | xz -9` (XZ Utils 5.8.3): CRC64 check, one block.
const XZ_ONE: &str = "fd377a585a000004e6d6b44604c0130f21011c000000000000000000a769ddfe01000e68656c6c6f206b686561646572730a0000a67d5f050de7e9dc00012f0fd79025a21fb6f37d010000000004595a";
/// The same with `--check=none`.
const XZ_NONE: &str = "fd377a585a000000ff12d94104c0130f21011c000000000000000000a769ddfe01000e68656c6c6f206b686561646572730a00000001270fdf1afc6a06729e7a010000000000595a";
/// `xz -9 -T1 --block-size=32` over 96 bytes: three blocks.
const XZ_BLOCKS: &str = "fd377a585a000004e6d6b446020021011c00000010cf58cc01001f74686520717569636b2062726f776e20666f78206a756d7073206f7665722074001b9d62cf3dadadf2020021011c00000010cf58cc01001f6865206c617a7920646f672c2074776963653a2074686520717569636b206272004c2fc90d85c63d7e020021011c00000010cf58cc01001f6f776e20666f78206a756d7073206f76657220746865206c617a7920646f670a006a55d3f7118f66df0003382038203820ad65015cb1c467fb020000000004595a";

#[test]
fn meta_ikheaders() {
    for stream in [XZ_ONE, XZ_NONE, XZ_BLOCKS].map(unhex) {
        let mut img = noise(1001, 31);
        // The magic alone, as the kernel's own xz decompressor holds it, is not a stream.
        img.extend_from_slice(b"\xfd7zXZ\0YZ");
        let at = img.len();
        img.extend_from_slice(&stream);
        img.extend_from_slice(&noise(300, 32));
        let got: Vec<_> = find_xz_streams(&img).collect();
        assert_eq!(
            got,
            [XzRange {
                offset: at,
                length: stream.len()
            }]
        );

        // Truncation, and a flipped byte in the header flags, index or footer: nothing is reported.
        for n in 0..stream.len() {
            assert_eq!(find_xz_streams(&stream[..n]).count(), 0, "truncated to {n}");
        }
        let n = stream.len();
        for flip in [0, 7, 8, n - 16, n - 12, n - 8, n - 4, n - 1] {
            let mut bad = stream.clone();
            bad[flip] ^= 0x40;
            assert_eq!(find_xz_streams(&bad).count(), 0, "flipped {flip}");
        }
    }
    // A footer whose flags differ from the header's is refused even when its own CRC-32 is right.
    let mut other = unhex(XZ_ONE);
    let n = other.len();
    other[n - 3] = 0x01;
    let sum = crc(&other[n - 8..n - 2]);
    other[n - 12..n - 8].copy_from_slice(&sum.to_le_bytes());
    assert_eq!(find_xz_streams(&other).count(), 0, "footer flags");

    // Two streams back to back are two ranges. A header whose own footer is gone does not borrow the next one's.
    let one = unhex(XZ_ONE);
    let two = [&one[..], &one[..]].concat();
    let got: Vec<_> = find_xz_streams(&two)
        .map(|s| (s.offset, s.length))
        .collect();
    assert_eq!(got, [(0, one.len()), (one.len(), one.len())]);
    let torn = [&one[..40], &one[..]].concat();
    let got: Vec<_> = find_xz_streams(&torn)
        .map(|s| (s.offset, s.length))
        .collect();
    assert_eq!(got, [(40, one.len())]);
    assert_eq!(find_xz_streams(&[]).count(), 0);
    assert_eq!(find_xz_streams(&noise(1 << 16, 33)).count(), 0);
    // Many good headers with no footer are cut off, not followed for ever.
    assert_eq!(find_xz_streams(&one[..12].repeat(5_000)).count(), 0);
}

/// A stream header, `blocks` (a multiple of four bytes, not decoded by the search), an index with one record that
/// covers them, and the footer (xz file format 1.2.1, sections 2.1 and 4).
fn xz_around(blocks: &[u8]) -> Vec<u8> {
    let flags = [0, 1];
    let mut s = b"\xfd7zXZ\0".to_vec();
    s.extend_from_slice(&flags);
    s.extend_from_slice(&crc(&flags).to_le_bytes());
    s.extend_from_slice(blocks);
    let mut index = vec![0, 1];
    let mut v = blocks.len();
    while v >= 0x80 {
        index.push(u8::try_from(v & 0x7f).unwrap() | 0x80);
        v >>= 7;
    }
    index.push(u8::try_from(v).unwrap());
    index.push(1);
    index.resize(index.len().next_multiple_of(4), 0);
    let sum = crc(&index);
    index.extend_from_slice(&sum.to_le_bytes());
    let backward = u32::try_from(index.len() / 4 - 1).unwrap();
    s.extend_from_slice(&index);
    s.extend_from_slice(&xz_footer(backward));
    s
}

fn xz_footer(backward: u32) -> Vec<u8> {
    let mut tail = backward.to_le_bytes().to_vec();
    tail.extend_from_slice(&[0, 1]);
    [&crc(&tail).to_le_bytes()[..], &tail, b"YZ"].concat()
}

#[test]
fn meta_ikheaders_footer_cap() {
    // Footers with a good CRC-32 and no index behind them, ahead of the real one: sixteen footers are tried.
    for (fakes, found) in [(15, 1), (16, 0)] {
        let s = xz_around(&xz_footer(0).repeat(fakes));
        assert_eq!(find_xz_streams(&s).count(), found, "{fakes} false footers");
    }
}

#[test]
fn meta_ikheaders_index_padding() {
    // Index Padding is zero bytes up to a multiple of four (xz 1.2.1, section 4.4): the CRC-32 is right in every
    // case here, so only the padding says which index is well formed. The record covers 200 bytes of blocks.
    let flags = [0, 1];
    for (pad, found) in [(&[0u8, 0, 0][..], 1), (&[0, 0, 1], 0), (&[0; 7], 0)] {
        let mut s = b"\xfd7zXZ\0".to_vec();
        s.extend_from_slice(&flags);
        s.extend_from_slice(&crc(&flags).to_le_bytes());
        s.extend_from_slice(&[0; 200]);
        let mut index = vec![0, 1, 200, 1, 1];
        index.extend_from_slice(pad);
        let sum = crc(&index);
        index.extend_from_slice(&sum.to_le_bytes());
        s.extend_from_slice(&index);
        s.extend_from_slice(&xz_footer(u32::try_from(index.len() / 4 - 1).unwrap()));
        assert_eq!(find_xz_streams(&s).count(), found, "{pad:?}");
    }
}

#[test]
fn meta_ikheaders_start_cap() {
    let one = unhex(XZ_ONE);
    for (bare, found) in [(31, 1), (32, 0)] {
        let d = [one[..12].repeat(bare), one.clone()].concat();
        assert_eq!(find_xz_streams(&d).count(), found, "{bare} bare headers");
    }
}

#[test]
fn meta_ikheaders_stream_cap() {
    // The header, the index and the footer of these streams take 36 bytes.
    for (length, found) in [(MAX_XZ_STREAM, 1), (MAX_XZ_STREAM + 4, 0)] {
        let s = xz_around(&vec![0; length - 36]);
        assert_eq!(s.len(), length);
        assert_eq!(find_xz_streams(&s).count(), found, "{length}");
    }
}

#[test]
fn meta_ikheaders_budget() {
    // 32 headers, and at the end 16 footers that each claim an index reaching back to offset 1024. Unbounded,
    // that is 512 CRC-32 passes over the whole input.
    let one = unhex(XZ_ONE);
    // The header carries the flags of `xz_footer`.
    let mut d = xz_around(&[])[..12].repeat(32);
    d.resize(1 << 20, 0);
    for _ in 0..16 {
        let at = d.len();
        d.extend_from_slice(&xz_footer(u32::try_from((at - 1024) / 4 - 1).unwrap()));
    }
    let mut search = find_xz_streams(&d);
    assert_eq!(search.next(), None);
    assert!(search.budget_exhausted());

    // An ordinary image does not come near the budget.
    let d = [noise(100, 41), one.clone(), one].concat();
    let mut search = find_xz_streams(&d);
    assert_eq!(search.by_ref().count(), 2);
    assert!(!search.budget_exhausted());
}

#[test]
fn meta_ikconfig_start_cap() {
    // A gzip header with a reserved flag bit does not parse; sixteen such starts are tried.
    let bad = b"IKCFG_ST\x1f\x8b\x08\xe0";
    let good = ikcfg(&gzip_stored(CONFIG));
    let d = [bad.repeat(15), good.clone()].concat();
    assert_eq!(
        find_ikconfig(&d).expect("16th start").offset,
        d.len() - good.len() + 8
    );
    let d = [bad.repeat(16), good].concat();
    assert_eq!(find_ikconfig(&d).err(), Some(Error::Truncated));
}

#[test]
fn meta_version_agree() {
    // The header string is `<release> (<user>@<host>) <uts_version>` (arch/x86/boot/version.c).
    let header = format!("6.6.1-t (root@h) {FINAL_UTS}").into_bytes();
    let line = emit("6.6.1-t", "root", "h", "gcc 11", "ld 2", FINAL_UTS);
    let banner = find_banner(&line).expect("banner");
    let bytes = uts("6.6.1-t", FINAL_UTS);
    let u = find_uts_name(&bytes).expect("uts");
    let all = version_agreement(Some(&header), Some(&banner), Some(&u), Some(b"6.6.1-t\0"));
    for a in [
        all.header_banner,
        all.header_uts,
        all.header_uname,
        all.banner_uts,
        all.banner_uname,
        all.uts_uname,
    ] {
        assert_eq!(a, Agreement::Agree);
    }
    assert!(all.no_disagreement());

    // Each part of the header string that differs is a disagreement with every source that carries that part.
    let other = |h: &str| {
        version_agreement(
            Some(h.as_bytes()),
            Some(&banner),
            Some(&u),
            Some(b"6.6.1-t"),
        )
    };
    let r = other(&format!("6.6.2 (root@h) {FINAL_UTS}"));
    assert_eq!(
        (r.header_banner, r.header_uts, r.header_uname),
        (
            Agreement::Disagree,
            Agreement::Disagree,
            Agreement::Disagree
        )
    );
    assert_eq!(r.banner_uts, Agreement::Agree);
    assert!(!r.no_disagreement());
    for h in [
        format!("6.6.1-t (other@h) {FINAL_UTS}"),
        format!("6.6.1-t (root@other) {FINAL_UTS}"),
    ] {
        let r = other(&h);
        assert_eq!(
            (r.header_banner, r.header_uts, r.header_uname),
            (Agreement::Disagree, Agreement::Agree, Agreement::Agree),
            "{h}"
        );
    }
    let r = other("6.6.1-t (root@h) #2 SMP");
    assert_eq!(
        (r.header_banner, r.header_uts, r.header_uname),
        (Agreement::Disagree, Agreement::Disagree, Agreement::Agree)
    );
    // `.uname` carries the release only, and a release that is a prefix of another is not the same one.
    let r = version_agreement(Some(&header), Some(&banner), None, Some(b"6.6.1"));
    assert_eq!(
        (r.header_uname, r.banner_uname, r.header_banner),
        (Agreement::Disagree, Agreement::Disagree, Agreement::Agree)
    );
    assert_eq!(
        (r.header_uts, r.uts_uname),
        (Agreement::Absent, Agreement::Absent)
    );
    // A header string with no parenthesised part still gives its release.
    let r = version_agreement(Some(b"6.6.1-t"), Some(&banner), None, None);
    assert_eq!(r.header_banner, Agreement::Agree);
    let none = version_agreement(None, None, None, None);
    assert_eq!(none.header_banner, Agreement::Absent);
    assert!(none.no_disagreement());
}

/// Inflates with a `gzip` program on the path, for the ignored real-input tests only.
fn gunzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut child = std::process::Command::new("gzip")
        .arg("-dc")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("gzip");
    let mut stdin = child.stdin.take().unwrap();
    let owned = data.to_vec();
    let feed = std::thread::spawn(move || stdin.write_all(&owned));
    let out = child.wait_with_output().unwrap();
    feed.join().unwrap().unwrap();
    assert!(out.status.success());
    out.stdout
}

struct Program;

impl Decompressor for Program {
    fn decompress(
        &mut self,
        _: Compression,
        input: &[u8],
        out: &mut Output<'_>,
    ) -> Result<(), DecompressError> {
        out.write(&gunzip(input))
    }
}

/// The virtual address of file offset `at`, from the ELF program headers.
fn vaddr(vm: &[u8], at: usize) -> u64 {
    let at = at as u64;
    vmlinuxkit::Vmlinux::parse(vm)
        .expect("ELF")
        .load_segments()
        .find(|s| at >= s.offset && at - s.offset < s.filesz)
        .map(|s| s.vaddr + (at - s.offset))
        .expect("in a load segment")
}

#[test]
#[ignore = "meta.uts-ns and meta.version-agree real input: VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_BZIMAGE (its bzImage); VMLINUXKIT_REAL_SYSTEM_MAP adds the address check"]
fn meta_uts_ns_real() {
    let vm = real("VMLINUXKIT_REAL_VMLINUX");
    let bz = real("VMLINUXKIT_REAL_BZIMAGE");
    let header = vmlinuxkit::identify(&bz)
        .x86
        .expect("setup header")
        .version_string
        .expect("version string");
    let u = find_uts_name(&vm).expect("init_uts_ns");
    assert!(u.is_complete());
    let banner = find_banner(&vm).expect("banner");
    let got = version_agreement(Some(header), Some(&banner), Some(&u), None);
    assert_eq!(
        (got.header_banner, got.header_uts, got.banner_uts),
        (Agreement::Agree, Agreement::Agree, Agreement::Agree)
    );
    if std::env::var_os("VMLINUXKIT_REAL_SYSTEM_MAP").is_some() {
        let map = String::from_utf8(real("VMLINUXKIT_REAL_SYSTEM_MAP")).unwrap();
        let want = map
            .lines()
            .find_map(|l| {
                let mut w = l.split(' ');
                let a = w.next()?;
                (w.nth(1)? == "init_uts_ns").then(|| u64::from_str_radix(a, 16).unwrap())
            })
            .expect("init_uts_ns in System.map");
        // `struct uts_namespace` starts with the name, so the two addresses are the same.
        assert_eq!(vaddr(&vm, u.offset), want);
    }
}

#[test]
#[ignore = "meta.ikconfig real input: VMLINUXKIT_REAL_IKCONFIG_VMLINUX (built with CONFIG_IKCONFIG=y) and VMLINUXKIT_REAL_CONFIG (its distribution .config); needs gzip on the path"]
fn meta_ikconfig_real() {
    let vm = real("VMLINUXKIT_REAL_IKCONFIG_VMLINUX");
    let shipped = String::from_utf8(real("VMLINUXKIT_REAL_CONFIG")).unwrap();
    let c = find_ikconfig(&vm).expect("IKCONFIG");
    let mut buf = vec![0; 16 << 20];
    let cap = buf.len();
    let text = c.text(&mut Program, &mut buf, cap).expect("text");
    let text = std::str::from_utf8(text).unwrap();
    let settings = |t: &str| {
        t.lines()
            .filter(|l| l.starts_with("CONFIG_") || l.starts_with("# CONFIG_"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert!(settings(text).len() > 100);
    assert_eq!(settings(text), settings(&shipped));
}

#[test]
#[ignore = "meta.ikconfig and meta.ikheaders negative real input: VMLINUXKIT_REAL_NO_IK_VMLINUX (built without CONFIG_IKCONFIG=y and CONFIG_IKHEADERS=y)"]
fn meta_ik_absent_real() {
    let vm = real("VMLINUXKIT_REAL_NO_IK_VMLINUX");
    assert_eq!(find_ikconfig(&vm).err(), Some(Error::Missing));
    assert_eq!(find_xz_streams(&vm).count(), 0);
}

#[test]
#[ignore = "meta.ikheaders real input: VMLINUXKIT_REAL_IKHEADERS (an image or kheaders.ko with CONFIG_IKHEADERS); needs xz on the path"]
fn meta_ikheaders_real() {
    use std::io::Write;
    let d = real("VMLINUXKIT_REAL_IKHEADERS");
    let all: Vec<_> = find_xz_streams(&d).collect();
    eprintln!("xz candidates: {all:?}");
    let tars = all.into_iter().filter(|s| {
        let mut child = std::process::Command::new("xz")
            .arg("-dc")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("xz");
        let mut stdin = child.stdin.take().unwrap();
        let owned = d[s.offset..s.offset + s.length].to_vec();
        let feed = std::thread::spawn(move || stdin.write_all(&owned));
        let out = child.wait_with_output().unwrap();
        feed.join().unwrap().unwrap();
        // A tar holding the headers the build packs.
        out.status.success()
            && out.stdout.get(257..262) == Some(b"ustar")
            && out.stdout.windows(14).any(|w| w == b"include/linux/")
    });
    assert_eq!(tars.count(), 1);
}

/// `#` is followed by `KBUILD_BUILD_VERSION`, which `init/Makefile` takes as it is: distributions put text there
/// (`#2-Alpine`, seen on a real Alpine kernel). The flags and the timestamp follow the whole word.
#[test]
fn meta_banner_build_version_suffix() {
    for (uts_line, number, stamp) in [
        (
            "#2-Alpine SMP PREEMPT_DYNAMIC 2026-12-02 11:22:33",
            Some(2),
            "2026-12-02 11:22:33",
        ),
        (
            "#mybuild SMP PREEMPT_DYNAMIC Mon Jan  1",
            None,
            "Mon Jan  1",
        ),
    ] {
        let b = emit("6.12.0-t", "u", "h", "gcc", "ld", uts_line);
        let p = parse(&b);
        assert_eq!(p.build_number, number, "{uts_line}");
        assert!(p.smp, "{uts_line}");
        assert_eq!(p.preempt, Preempt::Dynamic, "{uts_line}");
        assert_eq!(p.timestamp, stamp.as_bytes(), "{uts_line}");
        assert!(p.is_complete(), "{uts_line}");
        // The final banner wins over the placeholder, numbered or not.
        let mut img = emit("6.12.0-t", "u", "h", "gcc", "ld", "# SMP PREEMPT_DYNAMIC ");
        img.push(0);
        let at = img.len();
        img.extend_from_slice(&b);
        assert_eq!(find_banner(&img).map(|x| x.offset), Some(at), "{uts_line}");

        let image = [uts("6.12.0-t", uts_line), uts("6.12.0-t", "# SMP ")].concat();
        let u = find_uts_name(&image).expect("uts");
        assert_eq!(u.offset, 0, "{uts_line}");
        assert!(u.is_complete(), "{uts_line}");
    }
}
