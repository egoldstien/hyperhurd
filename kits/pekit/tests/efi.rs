//! Tests for the EFI rows of `ROADMAP.md`. Images are hand-built from `docs/sources.md`
//! (P5, P11); none is from a real file.

use pekit::Limits;
use pekit::header::Headers;

/// A minimal PE32+ image with the given Machine and Subsystem (P3, P9 offsets).
fn image(machine: u16, subsystem: u16) -> Vec<u8> {
    let lfanew = 0x40usize;
    let opt_at = lfanew + 24;
    let mut v = vec![0u8; opt_at + 112];
    v[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    v[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
    v[lfanew + 4..lfanew + 6].copy_from_slice(&machine.to_le_bytes());
    v[lfanew + 20..lfanew + 22].copy_from_slice(&112u16.to_le_bytes());
    v[opt_at..opt_at + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[opt_at + 32..opt_at + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    v[opt_at + 36..opt_at + 40].copy_from_slice(&0x200u32.to_le_bytes());
    v[opt_at + 68..opt_at + 70].copy_from_slice(&subsystem.to_le_bytes());
    v
}

#[test]
fn subsystems_10_to_13_are_efi() {
    for sub in 0..=20u16 {
        let h = Headers::parse(&image(0x8664, sub), &Limits::default()).unwrap();
        assert_eq!(h.is_efi(), (10..=13).contains(&sub), "subsystem {sub}");
    }
    let h = Headers::parse(&image(0x8664, 0xFFFF), &Limits::default()).unwrap();
    assert!(!h.is_efi());
}

#[test]
fn machine_names_for_efi_values() {
    let efi = [
        (0x14c, "I386"),
        (0x8664, "AMD64"),
        (0x1c0, "ARM"),
        (0x1c4, "ARMNT"),
        (0xaa64, "ARM64"),
        (0xebc, "EBC"),
        (0x5032, "RISCV32"),
        (0x5064, "RISCV64"),
        (0x5128, "RISCV128"),
        (0x6232, "LOONGARCH32"),
        (0x6264, "LOONGARCH64"),
    ];
    for (m, n) in efi {
        let h = Headers::parse(&image(m, 10), &Limits::default()).unwrap();
        assert!(h.is_efi());
        assert_eq!(h.machine(), m);
        assert_eq!(h.machine_name(), Some(n));
    }
}

#[test]
fn a_real_efi_application_reads() {
    // Gated like `digest::real_signed_binaries_match_their_signed_digest`: PEKIT_REAL_DIR names a
    // directory (for example C:\Windows\Boot\EFI); every `*.efi` in it is read, nothing is copied.
    let Some(dir) = std::env::var_os("PEKIT_REAL_DIR") else {
        eprintln!("PEKIT_REAL_DIR not set: skipped");
        return;
    };
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path
            .extension()
            .is_none_or(|e| !e.eq_ignore_ascii_case("efi"))
        {
            continue;
        }
        let buf = std::fs::read(&path).unwrap();
        let img = pekit::Image::parse(&buf, &pekit::Limits::default())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let h = img.headers();
        // A `.efi` file name does not imply an EFI subsystem: Windows boot applications such as
        // bootmgr.efi carry subsystem 16 (P11), measured on real files.
        assert!(
            h.is_efi() || h.subsystem() == 16,
            "{}: subsystem {}",
            path.display(),
            h.subsystem()
        );
        assert_eq!(h.is_efi(), h.subsystem_name().unwrap().starts_with("EFI"));
        assert!(
            h.machine_name().is_some(),
            "{}: machine {:#x}",
            path.display(),
            h.machine()
        );
        assert!(!img.sections().is_empty());
        eprintln!(
            "{}: {} {} sections {} signed {}",
            path.file_name().unwrap().to_string_lossy(),
            h.machine_name().unwrap(),
            h.subsystem_name().unwrap(),
            img.sections().len(),
            img.certificates().is_some_and(|t| t
                .entries()
                .iter()
                .any(pekit::cert::CertificateEntry::is_pkcs_signed_data)),
        );
        seen += 1;
    }
    assert!(seen > 0, "no .efi file in PEKIT_REAL_DIR");
}
