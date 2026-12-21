//! Stubs for ROADMAP.md rows. Each stays `#[ignore]` with its row id until the row is built; never delete one.

use bootkit::win::{self, Artifact, Volume};

mod common;
use common::{AMD64, Sec, build, name};

#[test]
fn win_paths() {
    use Volume::{SystemPartition as Esp, WindowsPartition as Os};
    let expected = [
        (
            Artifact::BootManager,
            Esp,
            r"\EFI\Microsoft\Boot\bootmgfw.efi",
        ),
        (Artifact::BcdStore, Esp, r"\EFI\Microsoft\Boot\BCD"),
        (
            Artifact::MemoryTester,
            Esp,
            r"\EFI\Microsoft\Boot\memtest.efi",
        ),
        (Artifact::OsLoader, Os, r"\Windows\System32\winload.efi"),
    ];
    assert_eq!(win::ARTIFACTS, expected.map(|e| e.0));
    for (artifact, volume, path) in expected {
        assert_eq!((artifact.volume(), artifact.path()), (volume, path));
        for spelled in [
            path.to_owned(),
            path.to_ascii_lowercase(),
            path.to_ascii_uppercase(),
        ] {
            assert_eq!(win::lookup(volume, &spelled), Some(artifact), "{spelled}");
        }
        let elsewhere = if volume == Esp { Os } else { Esp };
        assert_eq!(win::lookup(elsewhere, path), None, "{path}");
    }
    for path in [
        "",
        r"\",
        r"EFI\Microsoft\Boot\BCD",
        "/EFI/Microsoft/Boot/BCD",
        r"S:\EFI\Microsoft\Boot\BCD",
        r"\EFI\Microsoft\Boot\BCD.LOG",
        "\\EFI\\Microsoft\\Boot\\BCD\0",
        r"\EFI\Microsoft\Boot",
        r"\EFI\Boot\BOOTX64.EFI",
        "bootmgfw.efi",
        // not ASCII: U+017F is the long s
        "\\Windows\\\u{17f}ystem32\\winload.efi",
    ] {
        assert_eq!(win::lookup(Esp, path), None, "{path:?}");
        assert_eq!(win::lookup(Os, path), None, "{path:?}");
    }
}

#[test]
fn win_bootmgr_identify() {
    use win::Class;
    // Subsystem 16 is the Windows boot application of `winload.efi`; 10 is the EFI application of
    // `bootmgfw.efi` on the real image (pekit `efi.real-image`).
    let cases = [
        (
            16,
            Class::WindowsBootApplication,
            Some("WINDOWS_BOOT_APPLICATION"),
        ),
        (10, Class::Efi, Some("EFI_APPLICATION")),
        (13, Class::Efi, Some("EFI_ROM")),
        (14, Class::Other, Some("XBOX")),
        (15, Class::Other, None),
        (9, Class::Other, Some("WINDOWS_CE_GUI")),
    ];
    for (sub, class, sub_name) in cases {
        let d = win::identify(&build(AMD64, sub, &[])).unwrap();
        assert_eq!(
            (d.subsystem, d.class, d.subsystem_name),
            (sub, class, sub_name)
        );
        assert_eq!((d.machine, d.machine_name), (AMD64, Some("AMD64")));
    }
    let d = win::identify(&build(0xAA64, 10, &[])).unwrap();
    assert_eq!((d.machine, d.machine_name), (0xAA64, Some("ARM64")));
    let d = win::identify(&build(0x1234, 10, &[])).unwrap();
    assert_eq!((d.machine, d.machine_name), (0x1234, None));
    // Headers only: a section whose data is missing does not hide the fields.
    let img = build(
        AMD64,
        16,
        &[Sec {
            name: name(".text"),
            data: b"x",
        }],
    );
    assert!(win::identify(&img[..0x200]).is_ok());
    // Hostile input is an error, never a panic.
    for n in 0..0x100 {
        assert!(win::identify(&img[..n]).is_err(), "prefix {n}");
    }
    assert!(win::identify(&[0xFF; 512]).is_err());
}

#[test]
#[ignore = "win.bcd.hive: not built; see ROADMAP.md"]
fn win_bcd_hive() {}

#[test]
#[ignore = "win.bcd.objects: not built; see ROADMAP.md"]
fn win_bcd_objects() {}

#[test]
#[ignore = "win.bcd.elements: not built; see ROADMAP.md"]
fn win_bcd_elements() {}

#[test]
#[ignore = "win.bcd.devices: not built; see ROADMAP.md"]
fn win_bcd_devices() {}

#[test]
#[ignore = "win.bcd.real: not built; see ROADMAP.md"]
fn win_bcd_real() {}

/// A certificate table entry that is garbage (past the end, overlapping a section, inside the headers) does not
/// hide the Machine and Subsystem fields.
#[test]
fn win_identify_survives_bad_certificate_table() {
    use common::build_cert;
    use pekit::header::{DataDirectory, Headers};

    let secs = [Sec {
        name: name(".text"),
        data: b"code",
    }];
    for (offset, size) in [
        (0xFFFF_FFF0, 0x100),
        (0x200, 0xFFFF_FFFF),
        (0xFFFF_FFFF, 0xFFFF_FFFF),
        (0x200, 0x200),
        (0x10, 0x10),
    ] {
        let img = build_cert(AMD64, 16, &secs, Some((offset, size)));
        let h = Headers::parse(&img, &pekit::Limits::default()).unwrap();
        assert_eq!(
            h.certificate_directory(),
            Some(DataDirectory {
                virtual_address: offset,
                size
            })
        );
        let d = win::identify(&img).unwrap_or_else(|e| panic!("{offset:#x},{size:#x}: {e:?}"));
        assert_eq!((d.machine, d.subsystem), (AMD64, 16));
        assert_eq!(d.class, win::Class::WindowsBootApplication);
    }
}
