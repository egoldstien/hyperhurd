//! The `uki` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]` stubs and are never deleted. Images come from
//! the independent emitter in `tests/common/uki.rs`.

mod common;
#[path = "common/uki.rs"]
mod ukigen;

use common::{Bz, arm64};
use ukigen::{Sec, build, sec};
use vmlinuxkit::{
    Addon, Error, Kind, OsRelease, SectionKind, Uki, UnameCheck, identify, is_addon_file_name,
    is_uki, profile_selector,
};

const X64: u16 = 0x8664;

fn bz() -> Vec<u8> {
    Bz::default().build()
}

fn simple() -> ukigen::Built {
    build(
        X64,
        &[
            sec(".text", b"stub code"),
            sec(".linux", &bz()),
            sec(".osrel", b"PRETTY_NAME=\"Test OS\"\nVERSION_ID=1\n"),
            sec(".cmdline", b"quiet splash"),
            sec(".uname", b"6.1.0-test"),
        ],
    )
}

#[test]
fn uki_detect() {
    let b = simple();
    assert!(is_uki(&b.bytes));
    assert_eq!(identify(&b.bytes).kind, Kind::Uki);
    assert_eq!(identify(&b.bytes).issue, None);

    // A PE without `.linux` is not a UKI, and the name must match exactly.
    let no = build(X64, &[sec(".text", b"x"), sec(".cmdline", b"a")]);
    assert_eq!(Uki::parse(&no.bytes).unwrap_err(), Error::Missing);
    assert_eq!(identify(&no.bytes).kind, Kind::Pe);
    let near = build(X64, &[sec(".linuxx", b"x")]);
    assert_eq!(Uki::parse(&near.bytes).unwrap_err(), Error::Missing);
    let near = build(X64, &[sec(".linu", b"x")]);
    assert_eq!(Uki::parse(&near.bytes).unwrap_err(), Error::Missing);
    let near = build(X64, &[sec(".Linux", b"x")]);
    assert_eq!(Uki::parse(&near.bytes).unwrap_err(), Error::Missing);

    // Not a PE at all.
    assert_eq!(Uki::parse(b"hello").unwrap_err(), Error::BadMagic);
    assert_eq!(Uki::parse(&[0u8; 0x100]).unwrap_err(), Error::BadMagic);
    assert!(!is_uki(&bz()));

    // `.linux` whose bytes are not inside the file: a detected UKI that is damaged.
    let cut = &b.bytes[..b.offsets[1] + 4];
    assert_eq!(Uki::parse(cut).unwrap_err(), Error::OutOfRange);
    let r = identify(cut);
    assert_eq!(r.kind, Kind::Uki);
    assert_eq!(r.issue, Some(Error::OutOfRange));
}

#[test]
fn uki_sections() {
    let kernel = bz();
    let b = build(
        X64,
        &[
            sec(".text", b"stub"),
            sec(".linux", &kernel),
            sec(".osrel", b"ID=t\n"),
            sec(".cmdline", b"a b"),
            sec(".initrd", b"INITRD"),
            sec(".ucode", b"UCODE"),
            sec(".splash", b"BM.."),
            sec(".dtb", b"DTB0"),
            sec(".dtbauto", b"AUTO1"),
            sec(".dtbauto", b"AUTO2"),
            sec(".efifw", b"FW"),
            sec(".hwids", b"HW"),
            sec(".uname", b"6.1.0"),
            sec(".sbat", b"sbat,1\n"),
            sec(".pcrsig", b"{}"),
            sec(".pcrpkey", b"PEM"),
            sec(".vendor", b"mine"),
        ],
    );
    let u = Uki::parse(&b.bytes).unwrap();
    let all: Vec<_> = u.sections().collect();
    assert_eq!(all.len(), 17);
    let kinds = [
        SectionKind::Unknown,
        SectionKind::Linux,
        SectionKind::Osrel,
        SectionKind::Cmdline,
        SectionKind::Initrd,
        SectionKind::Ucode,
        SectionKind::Splash,
        SectionKind::Dtb,
        SectionKind::Dtbauto,
        SectionKind::Dtbauto,
        SectionKind::Efifw,
        SectionKind::Hwids,
        SectionKind::Uname,
        SectionKind::Sbat,
        SectionKind::Pcrsig,
        SectionKind::Pcrpkey,
        SectionKind::Unknown,
    ];
    for (i, s) in all.iter().enumerate() {
        assert_eq!(s.kind, kinds[i], "section {i}");
        assert_eq!(usize::from(s.index), i);
        assert_eq!(s.file_offset, b.offsets[i], "offset of section {i}");
    }
    // Byte ranges: the data is exactly what the emitter wrote.
    assert_eq!(u.section(SectionKind::Linux).unwrap().data, &kernel[..]);
    assert_eq!(u.section(SectionKind::Initrd).unwrap().data, b"INITRD");
    assert_eq!(u.section(SectionKind::Pcrpkey).unwrap().data, b"PEM");
    // The first of a repeated name is the one `section` returns; all are counted.
    assert_eq!(u.section(SectionKind::Dtbauto).unwrap().data, b"AUTO1");
    assert_eq!(u.count(SectionKind::Dtbauto), 2);
    assert_eq!(u.count(SectionKind::Linux), 1);
    assert_eq!(u.count(SectionKind::Profile), 0);
    // Unknown names are kept with their bytes.
    assert_eq!(all[16].name(), b".vendor");
    assert_eq!(all[16].data, b"mine");
    assert_eq!(all[0].name(), b".text");
    // Names and repeatability.
    assert_eq!(SectionKind::Hwids.name(), Some(".hwids"));
    assert_eq!(SectionKind::Unknown.name(), None);
    assert_eq!(SectionKind::from_name(b".pcrsig"), SectionKind::Pcrsig);
    assert!(SectionKind::Dtbauto.repeatable() && !SectionKind::Cmdline.repeatable());

    // VirtualSize smaller than the raw size trims the data; larger keeps the raw size.
    let mut a = sec(".cmdline", b"abcdefgh");
    a.virt = Some(3);
    let mut c = sec(".uname", b"xy");
    c.virt = Some(0x10_0000);
    let b = build(X64, &[sec(".linux", b"k"), a, c]);
    let u = Uki::parse(&b.bytes).unwrap();
    assert_eq!(u.section(SectionKind::Cmdline).unwrap().data, b"abc");
    assert_eq!(u.section(SectionKind::Uname).unwrap().data.len(), 0x200);
}

#[test]
fn uki_text_sections() {
    let b = simple();
    let p = Uki::parse(&b.bytes).unwrap().profile(0).unwrap();
    assert_eq!(p.cmdline().unwrap().raw(), b"quiet splash");
    assert_eq!(p.cmdline().unwrap().as_str(), Some("quiet splash"));
    assert_eq!(p.uname().unwrap().as_str(), Some("6.1.0-test"));
    let o = p.os_release().unwrap();
    assert!(o.get(b"PRETTY_NAME").unwrap().eq_bytes(b"Test OS"));
    assert!(o.get(b"VERSION_ID").unwrap().eq_bytes(b"1"));
    assert!(o.get(b"NOPE").is_none());

    // Trailing NULs are trimmed from the decoded view only.
    let b = build(
        X64,
        &[
            sec(".linux", b"k"),
            sec(".cmdline", b"root=/dev/x\0\0"),
            sec(
                ".sbat",
                b"sbat,1,SBAT Version,sbat,1\r\nlinux,1\n\nuki,2,x\0",
            ),
        ],
    );
    let p = Uki::parse(&b.bytes).unwrap().profile(0).unwrap();
    assert_eq!(p.cmdline().unwrap().raw(), b"root=/dev/x\0\0");
    assert_eq!(p.cmdline().unwrap().trimmed(), b"root=/dev/x");
    let lines: Vec<&[u8]> = p.sbat().unwrap().lines().collect();
    assert_eq!(
        lines,
        [&b"sbat,1,SBAT Version,sbat,1"[..], b"linux,1", b"uki,2,x"]
    );
    let f: Vec<&[u8]> = vmlinuxkit::Sbat::fields(lines[0]).collect();
    assert_eq!(f, [&b"sbat"[..], b"1", b"SBAT Version", b"sbat", b"1"]);
    assert!(p.uname().is_none() && p.os_release().is_none());

    // os-release syntax: comments, blanks, quotes, escapes, a later assignment winning, bad lines skipped.
    let text = b"# comment\n\nNAME=Plain\nPRETTY_NAME=\"A \\\"quoted\\\" \\$HOME \\x\"\nSQ='a\\b $c'\nUNQ=a\\ b\nNAME=Later\nbad line\n=novalue\nK-Y=x\n  INDENT=ok  \nEMPTY=\nUNTERM=\"abc\n";
    let o = OsRelease::new(text);
    assert!(o.get(b"NAME").unwrap().eq_bytes(b"Later"));
    assert!(
        o.get(b"PRETTY_NAME")
            .unwrap()
            .eq_bytes(b"A \"quoted\" $HOME \\x")
    );
    assert!(o.get(b"SQ").unwrap().eq_bytes(b"a\\b $c"));
    assert!(o.get(b"UNQ").unwrap().eq_bytes(b"a b"));
    assert!(o.get(b"INDENT").unwrap().eq_bytes(b"ok"));
    assert!(o.get(b"EMPTY").unwrap().eq_bytes(b""));
    assert!(o.get(b"UNTERM").unwrap().eq_bytes(b"abc"));
    assert!(o.get(b"K-Y").is_none());
    assert_eq!(o.entries().count(), 8);
    assert_eq!(o.get(b"SQ").unwrap().raw(), b"a\\b $c");
}

#[test]
fn uki_recurse() {
    let b = simple();
    let p = Uki::parse(&b.bytes).unwrap().profile(0).unwrap();
    let inner = p.inner().unwrap();
    assert_eq!(inner.kind, Kind::X86Boot);
    assert_eq!(p.kernel().unwrap().data, &bz()[..]);
    assert_eq!(p.uname_check(), UnameCheck::Match);

    // The release is a prefix of the string, so a different or longer release does not match.
    for (uname, want) in [
        (&b"6.1.0"[..], UnameCheck::Mismatch),
        (b"6.2.0-test", UnameCheck::Mismatch),
        (b"6.1.0-test (builder@host) #1 SMP", UnameCheck::Match),
        (b"", UnameCheck::Mismatch),
    ] {
        let b = build(X64, &[sec(".linux", &bz()), sec(".uname", uname)]);
        let p = Uki::parse(&b.bytes).unwrap().profile(0).unwrap();
        assert_eq!(p.uname_check(), want, "{uname:?}");
    }

    // No .uname; an inner image with no readable version string.
    let b = build(X64, &[sec(".linux", &bz())]);
    let p = Uki::parse(&b.bytes).unwrap().profile(0).unwrap();
    assert_eq!(p.uname_check(), UnameCheck::NoUname);
    let b = build(
        0xaa64,
        &[
            sec(".linux", &arm64(0, 0x1000, 0, 0)),
            sec(".uname", b"6.1.0"),
        ],
    );
    let p = Uki::parse(&b.bytes).unwrap().profile(0).unwrap();
    assert_eq!(p.inner().unwrap().kind, Kind::Arm64Image);
    assert_eq!(p.uname_check(), UnameCheck::NoKernelVersion);
}

fn multi() -> ukigen::Built {
    // The structure of the example in UAPI.5 and systemd-stub(7).
    build(
        X64,
        &[
            sec(".linux", b"KERNEL"),
            sec(".osrel", b"ID=t\n"),
            sec(".cmdline", b"quiet"),
            sec(".profile", b"ID=regular\nTITLE=\"Regular boot\"\n"),
            sec(".profile", b"ID=factory-reset\nTITLE=\"Reset Device\"\n"),
            sec(".cmdline", b"quiet systemd.unit=factory-reset.target"),
            sec(".profile", b"ID=storagetm\n"),
            sec(
                ".cmdline",
                b"quiet rd.systemd.unit=storage-target-mode.target",
            ),
            sec(".dtbauto", b"D1"),
            sec(".dtbauto", b"D2"),
        ],
    )
}

#[test]
#[allow(clippy::many_single_char_names)] // a short test body with short names reads better
fn uki_profiles() {
    let b = multi();
    let u = Uki::parse(&b.bytes).unwrap();
    assert_eq!(u.profile_count(), 3);
    assert_eq!(u.count(SectionKind::Profile), 3);

    let cmd = |n: usize| u.profile(n).unwrap().cmdline().unwrap().raw().to_vec();
    assert_eq!(cmd(0), b"quiet");
    assert_eq!(cmd(1), b"quiet systemd.unit=factory-reset.target");
    assert_eq!(cmd(2), b"quiet rd.systemd.unit=storage-target-mode.target");
    assert_eq!(u.profile(3).unwrap_err(), Error::OutOfRange);

    // Base sections not redefined carry over; `.profile` is the profile's own.
    let p1 = u.profile(1).unwrap();
    assert_eq!(p1.number, 1);
    assert_eq!(p1.kernel().unwrap().data, b"KERNEL");
    assert!(p1.os_release().unwrap().get(b"ID").unwrap().eq_bytes(b"t"));
    let m = p1.profile_meta().unwrap();
    assert!(m.id().unwrap().eq_bytes(b"factory-reset"));
    assert!(m.title().unwrap().eq_bytes(b"Reset Device"));
    assert!(
        u.profile(2)
            .unwrap()
            .profile_meta()
            .unwrap()
            .title()
            .is_none()
    );
    // The effective list of @1: .linux, .osrel (base), then .profile and .cmdline of the profile.
    let names: Vec<Vec<u8>> = p1.sections().map(|s| s.name().to_vec()).collect();
    assert_eq!(names, [&b".linux"[..], b".osrel", b".profile", b".cmdline"]);
    // The profile's `.cmdline` replaced the base one; profile 2 also owns the trailing `.dtbauto` pair.
    assert_eq!(p1.count(SectionKind::Cmdline), 1);
    assert_eq!(u.profile(2).unwrap().count(SectionKind::Dtbauto), 2);
    assert_eq!(p1.count(SectionKind::Dtbauto), 0);

    // A profile that defines nothing (@0 here has only `.profile`) inherits the base; base-only has no meta.
    let base_only = Uki::parse(&simple().bytes)
        .map(|u| u.profile_count())
        .unwrap();
    assert_eq!(base_only, 1);
    let s = simple();
    let u1 = Uki::parse(&s.bytes).unwrap();
    assert!(u1.profile(0).unwrap().profile_meta().is_none());
    assert_eq!(u1.profile(1).unwrap_err(), Error::OutOfRange);

    // Base sections apply whichever profile is chosen, even when a profile redefines a repeatable name.
    let b = build(
        X64,
        &[
            sec(".linux", b"K"),
            sec(".dtbauto", b"B1"),
            sec(".dtbauto", b"B2"),
            sec(".profile", b"ID=a\n"),
            sec(".profile", b"ID=b\n"),
            sec(".dtbauto", b"P1"),
        ],
    );
    let u = Uki::parse(&b.bytes).unwrap();
    assert_eq!(u.profile(0).unwrap().count(SectionKind::Dtbauto), 2);
    let p = u.profile(1).unwrap();
    assert_eq!(p.count(SectionKind::Dtbauto), 1);
    assert_eq!(p.get(SectionKind::Dtbauto).unwrap().data, b"P1");

    // `@N` selection on the command line (stub.c: digits, then one space or the end).
    assert_eq!(profile_selector(b"@1 quiet"), Some((1, &b"quiet"[..])));
    assert_eq!(profile_selector(b"@12"), Some((12, &b""[..])));
    assert_eq!(profile_selector(b"@0  two"), Some((0, &b" two"[..])));
    assert_eq!(profile_selector(b"@ x"), None);
    assert_eq!(profile_selector(b"@1x"), None);
    assert_eq!(profile_selector(b"@-1"), None);
    assert_eq!(profile_selector(b"quiet @1"), None);
    assert_eq!(profile_selector(b""), None);
    assert_eq!(
        profile_selector(b"@4294967295 a"),
        Some((u32::MAX, &b"a"[..]))
    );
    assert_eq!(profile_selector(b"@4294967296 a"), None);
    assert_eq!(profile_selector(b"@99999999999999999999999 a"), None);
}

fn addon_bytes(secs: &[Sec]) -> Vec<u8> {
    build(X64, secs).bytes
}

#[test]
fn uki_addons() {
    let a = addon_bytes(&[
        sec(".text", b"print error"),
        sec(".cmdline", b"extra=1"),
        sec(".dtb", b"DT"),
        sec(".uname", b"6.1.0-test"),
        sec(".sbat", b"x,1"),
    ]);
    let ad = Addon::parse(&a).unwrap();
    assert_eq!(ad.machine(), X64);
    assert_eq!(ad.get(SectionKind::Cmdline).unwrap().data, b"extra=1");
    assert_eq!(ad.get(SectionKind::Dtb).unwrap().data, b"DT");
    assert_eq!(ad.sections().count(), 5);
    assert!(!is_uki(&a));
    assert_eq!(identify(&a).kind, Kind::Pe);

    // Each of the five content sections alone makes an addon.
    for name in [".cmdline", ".dtb", ".dtbauto", ".ucode", ".initrd"] {
        assert!(
            Addon::parse(&addon_bytes(&[sec(name, b"x")])).is_ok(),
            "{name}"
        );
    }
    // None of them, or only other sections: not an addon.
    for name in [".osrel", ".uname", ".sbat", ".splash", ".text"] {
        assert_eq!(
            Addon::parse(&addon_bytes(&[sec(name, b"x")])).unwrap_err(),
            Error::Missing,
            "{name}"
        );
    }
    // `.linux` makes it a UKI, not an addon.
    let both = addon_bytes(&[sec(".linux", b"k"), sec(".cmdline", b"x")]);
    assert_eq!(Addon::parse(&both).unwrap_err(), Error::Malformed);
    assert_eq!(Addon::parse(b"MZ").unwrap_err(), Error::Truncated);

    // `.uname` must match exactly when both sides have one.
    let ukib = simple();
    let p = Uki::parse(&ukib.bytes).unwrap().profile(0).unwrap();
    assert!(ad.uname_compatible(&p));
    let bad = addon_bytes(&[sec(".cmdline", b"x"), sec(".uname", b"6.1.0-other")]);
    assert!(!Addon::parse(&bad).unwrap().uname_compatible(&p));
    let none = addon_bytes(&[sec(".cmdline", b"x")]);
    assert!(Addon::parse(&none).unwrap().uname_compatible(&p));
    let plain = build(X64, &[sec(".linux", b"k")]);
    let p = Uki::parse(&plain.bytes).unwrap().profile(0).unwrap();
    assert!(Addon::parse(&bad).unwrap().uname_compatible(&p));

    // File names: `.addon.efi`, any case.
    assert!(is_addon_file_name(b"foo.addon.efi"));
    assert!(is_addon_file_name(b"FOO.ADDON.EFI"));
    assert!(is_addon_file_name(b".addon.efi"));
    assert!(!is_addon_file_name(b"foo.efi"));
    assert!(!is_addon_file_name(b"addon.efi"));
    assert!(!is_addon_file_name(b"foo.addon.efi.bak"));
    assert!(!is_addon_file_name(b""));
}

#[test]
fn uki_bls() {
    let b = simple();
    let p = Uki::parse(&b.bytes).unwrap().profile(0).unwrap();
    let e = p.bls();
    assert!(e.title.unwrap().eq_bytes(b"Test OS"));
    assert!(e.version.unwrap().eq_bytes(b"1"));
    assert_eq!(e.options, Some(&b"quiet splash"[..]));

    let b = build(X64, &[sec(".linux", b"k")]);
    let e = Uki::parse(&b.bytes).unwrap().profile(0).unwrap().bls();
    assert!(e.title.is_none() && e.version.is_none() && e.options.is_none());

    // The selected profile's `.cmdline` is the options.
    let m = multi();
    let e = Uki::parse(&m.bytes).unwrap().profile(1).unwrap().bls();
    assert_eq!(
        e.options,
        Some(&b"quiet systemd.unit=factory-reset.target"[..])
    );
}

#[test]
fn uki_hostile() {
    // Every prefix of a valid image and every single-byte corruption of its headers is handled without a panic.
    let b = multi();
    for n in 0..b.bytes.len().min(0x600) {
        let _ = Uki::parse(&b.bytes[..n]).map(|u| u.sections().count());
        let _ = identify(&b.bytes[..n]);
    }
    for at in 0..0x300usize {
        for v in [0u8, 0xff, 0x80] {
            let mut c = b.bytes.clone();
            c[at] = v;
            if let Ok(u) = Uki::parse(&c) {
                for n in 0..u.profile_count() {
                    if let Ok(p) = u.profile(n) {
                        let _ = p.sections().count();
                        let _ = p.bls();
                        let _ = p.uname_check();
                    }
                }
            }
            let _ = Addon::parse(&c);
        }
    }
    // A section count past the 96 the PE reader admits is refused.
    let mut c = b.bytes.clone();
    c[0x84 + 2..0x84 + 4].copy_from_slice(&0xffffu16.to_le_bytes());
    assert_eq!(Uki::parse(&c).unwrap_err(), Error::OutOfRange);
    // A section whose offset and size wrap the address space is not read.
    let mut c = b.bytes.clone();
    let h = 0x80 + 4 + 20 + 0xf0; // first section header
    c[h + 16..h + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    c[h + 8..h + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    c[h + 20..h + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Uki::parse(&c).unwrap_err(), Error::OutOfRange);
}

/// The sections of `objdump -h` output: (name, size, file offset) for each section line.
fn objdump_sections(text: &str) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        // "  9 .linux        0119f968  000000014dfb1000  000000014dfb1000  0001a600  2**2"
        if f.len() == 7 && f[0].parse::<usize>().is_ok() && f[6].starts_with("2**") {
            let size = usize::from_str_radix(f[2], 16).unwrap();
            let off = usize::from_str_radix(f[5], 16).unwrap();
            out.push((f[1].to_string(), size, off));
        }
    }
    out
}

/// `VMLINUXKIT_REAL_UKI` is a real UKI; `VMLINUXKIT_REAL_UKI_OBJDUMP` (optional) is the text of `objdump -h` on it, made
/// outside this crate; `VMLINUXKIT_REAL_UKI_DIR` (optional) is a directory holding the files the UKI was built from
/// (`uname` `osrel` `cmdline`, each the section's bytes, made outside this crate with `objcopy -O binary --only-section`).
#[test]
#[ignore = "uki.real: set VMLINUXKIT_REAL_UKI to a real UKI, VMLINUXKIT_REAL_UKI_OBJDUMP to its `objdump -h` text"]
fn uki_real() {
    let path = std::env::var("VMLINUXKIT_REAL_UKI").expect("VMLINUXKIT_REAL_UKI");
    let d = std::fs::read(path).unwrap();
    assert!(is_uki(&d));
    let r = identify(&d);
    assert_eq!(r.kind, Kind::Uki);
    assert_eq!(r.issue, None);
    let u = Uki::parse(&d).unwrap();
    assert_eq!(u.profile_count(), 1);
    let p = u.profile(0).unwrap();
    for s in u.sections() {
        eprintln!(
            "{:2} {:10} kind {:?} off {:#x} len {:#x} (raw {:#x} virt {:#x})",
            s.index,
            String::from_utf8_lossy(s.name()),
            s.kind,
            s.file_offset,
            s.data.len(),
            s.header.size_of_raw_data,
            s.header.virtual_size
        );
    }
    if let Ok(text) = std::env::var("VMLINUXKIT_REAL_UKI_OBJDUMP") {
        let want = objdump_sections(&std::fs::read_to_string(text).unwrap());
        assert!(want.len() >= 5, "objdump text parsed");
        let got: Vec<_> = u
            .sections()
            .map(|s| {
                (
                    String::from_utf8_lossy(s.name()).into_owned(),
                    s.data.len(),
                    s.file_offset,
                )
            })
            .collect();
        assert_eq!(got, want);
    }
    // The text sections and the inner kernel.
    let uname = p.uname().expect(".uname");
    let osrel = p.os_release().expect(".osrel");
    assert!(osrel.get(b"PRETTY_NAME").is_some());
    eprintln!(
        "uname {:?} cmdline {:?} sbat lines {}",
        uname.as_str(),
        p.cmdline().and_then(vmlinuxkit::Text::as_str),
        p.sbat().map_or(0, |s| s.lines().count())
    );
    let inner = p.inner().expect(".linux");
    eprintln!(
        "inner kind {:?} efi_stub {} x86 version {:?}",
        inner.kind,
        inner.efi_stub.is_some(),
        inner
            .x86
            .and_then(|x| x.version_string)
            .map(String::from_utf8_lossy)
    );
    assert_eq!(inner.kind, Kind::X86Boot);
    assert_eq!(p.uname_check(), UnameCheck::Match);
    if let Ok(dir) = std::env::var("VMLINUXKIT_REAL_UKI_DIR") {
        let dir = std::path::Path::new(&dir);
        for (name, kind) in [
            ("uname", SectionKind::Uname),
            ("osrel", SectionKind::Osrel),
            ("cmdline", SectionKind::Cmdline),
            ("sbat", SectionKind::Sbat),
        ] {
            let want = std::fs::read(dir.join(name)).unwrap();
            assert_eq!(p.bytes(kind).unwrap(), &want[..], "{name}");
        }
    }
}
