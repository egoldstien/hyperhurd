//! The human-readable view of a report.

use crate::extra::{Extra, hex, salt_shown};
use std::fmt::Write;
use vmlinuxkit::{Arch, ArmEra, Endian, Kind, KnownNote, PayloadFormat, Preempt, Report};

/// A bidirectional embedding, override or isolate character (U+202A to U+202E, U+2066 to U+2069). These are not
/// control characters to [`char::is_control`], but they reorder the text around them.
pub fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `s` with every control character written as `\x1b` or `\u{9b}`, and every bidirectional control as `\u{202e}`,
/// so that a name from an image, a file system or the command line cannot move the cursor, change colours, add
/// lines or reorder them.
pub fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if !c.is_control() && !is_bidi_control(c) {
            o.push(c);
        } else if c.is_ascii() {
            let _ = write!(o, "\\x{:02x}", u32::from(c));
        } else {
            let _ = write!(o, "\\u{{{:x}}}", u32::from(c));
        }
    }
    o
}

/// Bytes of an image as printable ASCII: every other byte, and the backslash, is written as an escape, so that a
/// recovered name is unambiguous and cannot reorder or restyle the line.
pub fn escape_bytes(b: &[u8]) -> String {
    let mut o = String::with_capacity(b.len());
    for &c in b {
        match c {
            b'\\' => o.push_str("\\\\"),
            0x20..0x7f => o.push(char::from(c)),
            _ => {
                let _ = write!(o, "\\x{c:02x}");
            }
        }
    }
    o
}

/// Bytes of an image as printable text.
fn clean(b: &[u8]) -> String {
    escape(&String::from_utf8_lossy(b))
}

fn describe(r: &Report<'_>) -> String {
    match r.kind {
        Kind::X86Boot => "x86 Linux kernel boot image (bzImage)".to_string(),
        Kind::Arm64Image => "arm64 Linux kernel Image".to_string(),
        Kind::RiscvImage => "RISC-V Linux kernel Image".to_string(),
        Kind::ArmZImage => "ARM Linux kernel boot image (zImage)".to_string(),
        Kind::Zboot => "EFI zboot compressed Linux kernel".to_string(),
        Kind::Fdt => "flattened devicetree blob".to_string(),
        Kind::Fit => "flattened image tree (FIT)".to_string(),
        Kind::UImage => "U-Boot legacy uImage".to_string(),
        Kind::Uki => "unified kernel image (UKI)".to_string(),
        Kind::Elf => "ELF executable (vmlinux)".to_string(),
        Kind::Pe => "PE/COFF image (EFI)".to_string(),
        Kind::Compressed(c) => format!("compressed file ({c:?})"),
        Kind::Unknown => "not a recognised kernel image".to_string(),
        _ => "other".to_string(),
    }
}

#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn more(o: &mut String, r: &Report<'_>, data: &[u8], extra: &Extra<'_>) {
    if let Some(x) = &r.x86 {
        let l = x.boot_loader();
        if l.is_unset() {
            o.push_str("  boot loader: not set (type_of_loader 0)\n");
        } else if l.undefined {
            o.push_str("  boot loader: undefined (0xff)\n");
        } else {
            let name = l.name.unwrap_or("unassigned");
            let id = l.id.map_or_else(|| "?".to_string(), |i| format!("{i:#x}"));
            let ver = l
                .version
                .map_or_else(|| "?".to_string(), |v| format!("{v:#x}"));
            let _ = writeln!(o, "  boot loader: {name} (id {id}, version {ver})");
        }
        if let Some(h) = x.efi_handover() {
            if let Some(a) = h.entry_32 {
                let _ = writeln!(o, "  EFI handover 32-bit entry: +{a:#x}");
            }
            if let Some(a) = h.entry_64 {
                let _ = writeln!(o, "  EFI handover 64-bit entry: +{a:#x}");
            }
        }
    }
    if let Some(k) = &extra.kernel_info {
        let _ = writeln!(
            o,
            "  kernel_info: at {:#x}, size {}, total {}",
            k.offset, k.size, k.size_total
        );
    }
    if let Some(e) = extra.kernel_info_issue {
        let _ = writeln!(o, "  warning: kernel_info: {e}");
    }
    if let Some(pe) = &extra.pe {
        let names: Vec<String> = pe.sections().map(|s| clean(s.name())).collect();
        let _ = writeln!(
            o,
            "  EFI sections: {} (entry RVA {:#x})",
            names.join(" "),
            pe.entry_rva
        );
    }
    if let Some(h) = &r.riscv {
        let _ = writeln!(
            o,
            "  RISC-V header: version {}.{}, text offset {:#x}, image size {}",
            h.version_major(),
            h.version_minor(),
            h.text_offset,
            h.image_size
        );
    }
    if let Some(h) = &r.arm_zimage {
        let era = match h.era() {
            ArmEra::Before3_17 => "before 3.17",
            ArmEra::From3_17 => "3.17 to 4.14",
            ArmEra::From4_15 => "4.15 or later",
            _ => "other",
        };
        let _ = writeln!(
            o,
            "  zImage header: kernel {era}, {:#x} to {:#x}{}",
            h.start,
            h.end,
            if h.be8 { ", BE8" } else { "" }
        );
        if let Ok(Some(t)) = h.appended_dtb(data) {
            let _ = writeln!(
                o,
                "  appended devicetree: at {:#x}, {} bytes",
                t.offset, t.length
            );
        }
    }
    if let Some(h) = &r.zboot {
        let _ = writeln!(
            o,
            "  zboot: {} kernel, {} bytes at {:#x}",
            clean(h.compression_name),
            h.payload_size,
            h.payload_offset
        );
    }
    if let Some(h) = &r.fdt {
        let _ = writeln!(
            o,
            "  devicetree: version {} (compatible down to {}), {} bytes",
            h.version, h.last_comp_version, h.totalsize
        );
    }
    if let Some(u) = &r.uimage {
        let _ = writeln!(
            o,
            "  uImage: {} {} {} {}, name \"{}\", load {:#x}, entry {:#x}, {} bytes, header CRC {}, data CRC {}",
            u.os_name().unwrap_or("os?"),
            u.arch_name().unwrap_or("arch?"),
            u.type_name().unwrap_or("type?"),
            u.comp_name().unwrap_or("comp?"),
            clean(u.name()),
            u.load,
            u.entry,
            u.size,
            if u.header_crc_valid(data) {
                "ok"
            } else {
                "bad"
            },
            if u.data_crc_valid(data) { "ok" } else { "bad" },
        );
    }
    if let Some(v) = &extra.vmlinux {
        if let Some(b) = v.link_base() {
            let _ = writeln!(
                o,
                "  link base: virtual {:#x}, physical {:#x}",
                b.vaddr, b.paddr
            );
        }
        let _ = writeln!(o, "  load segments: {}", v.load_segments().count());
        let mut notes = v.notes();
        for n in notes.by_ref() {
            match n {
                Ok(n) => {
                    let k = n.known();
                    let detail = match &k {
                        KnownNote::GnuBuildId(b) => format!("build id {}", hex(b, 64)),
                        KnownNote::LinuxBuildSalt(s) => {
                            format!("build salt \"{}\"", clean(salt_shown(s)))
                        }
                        KnownNote::XenPhys32Entry(a) => format!("PVH entry {a:#x}"),
                        KnownNote::XenPhys32Reloc { .. } => "PVH relocation".to_string(),
                        _ => format!("{} bytes", n.desc.len()),
                    };
                    let _ = writeln!(o, "  note: {} type {:#x}: {detail}", clean(n.name), n.kind);
                }
                Err(e) => {
                    let _ = writeln!(o, "  warning: note: {e}");
                }
            }
        }
        if notes.truncated() {
            o.push_str("  warning: notes truncated: not every PT_NOTE segment was read\n");
        }
    }
    if let Some(b) = &extra.banner {
        let _ = writeln!(o, "  banner (found by search): {}", clean(b.text));
        let _ = writeln!(o, "  release: {}", clean(b.release));
        if let Some(n) = b.build_number {
            let _ = writeln!(o, "  build number: {n}");
        }
        let flags = format!(
            "{}{}",
            if b.smp { "SMP " } else { "" },
            match b.preempt {
                Preempt::Preempt => "PREEMPT",
                Preempt::Dynamic => "PREEMPT_DYNAMIC",
                Preempt::Rt => "PREEMPT_RT",
                _ => "",
            }
        );
        if !flags.trim().is_empty() {
            let _ = writeln!(o, "  build flags: {}", flags.trim());
        }
    }
}

/// Renders a report with no image bytes to read further facts from.
#[cfg(test)]
#[must_use]
pub fn render(file: &str, r: &Report<'_>) -> String {
    render_full(file, r, &[])
}

/// Renders a report as lines of `name: value`, omitting what the image does not say.
#[must_use]
pub fn render_full(file: &str, r: &Report<'_>, data: &[u8]) -> String {
    let extra = Extra::gather(r, data);
    let mut o = format!("{}: {}\n", escape(file), describe(r));
    if let Some(a) = r.arch {
        let name = match a {
            Arch::X86 => "x86".to_string(),
            Arch::Arm => "arm".to_string(),
            Arch::Arm64 => "arm64".to_string(),
            Arch::RiscV => "riscv".to_string(),
            Arch::LoongArch => "loongarch".to_string(),
            Arch::Other(m) => format!("machine {m:#x}"),
            _ => "other".to_string(),
        };
        let _ = writeln!(o, "  architecture: {name}");
    }
    if let Some(b) = r.bits {
        let _ = writeln!(o, "  bits: {b}");
    }
    match r.endian {
        Some(Endian::Little) => o.push_str("  byte order: little-endian\n"),
        Some(Endian::Big) => o.push_str("  byte order: big-endian\n"),
        _ => {}
    }
    if let Some(x) = &r.x86 {
        let _ = writeln!(
            o,
            "  boot protocol: {}.{:02}",
            x.protocol >> 8,
            x.protocol & 0xff
        );
        let _ = writeln!(o, "  setup sectors: {}", x.setup_sects());
        if let Some(v) = x.version_string {
            let _ = writeln!(o, "  version: {}", clean(v));
        }
        if let Some(a) = x.pref_address {
            let _ = writeln!(o, "  preferred load address: {a:#x}");
        }
    }
    if let Some(a) = &r.arm64 {
        let _ = writeln!(o, "  load offset: {:#x}", a.effective_text_offset());
        let _ = writeln!(o, "  image size: {}", a.image_size);
    }
    if let Some(e) = &r.elf {
        let _ = writeln!(o, "  entry point: {:#x}", e.entry);
    }
    if let Some(p) = &r.efi_stub {
        let _ = writeln!(
            o,
            "  EFI stub: PE header at {:#x}, machine {:#06x}",
            p.pe_offset, p.machine
        );
    }
    if let Some(p) = &r.payload {
        let fmt = match p.format {
            PayloadFormat::Compressed(c) => format!("{c:?}"),
            PayloadFormat::Elf => "uncompressed ELF".to_string(),
            _ => "unknown".to_string(),
        };
        let _ = writeln!(
            o,
            "  payload: {fmt}, bytes {}..{}",
            p.offset,
            p.offset + p.length
        );
        if let Some(n) = p.size_trailer(data) {
            let _ = writeln!(o, "  uncompressed size the build appended: {n}");
        }
    }
    more(&mut o, r, data, &extra);
    if let Some(e) = r.issue {
        let _ = writeln!(o, "  warning: {e}");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_bytes_are_printable_ascii() {
        assert_eq!(
            escape_bytes(b"a\x1b\n\\\x7f\xc2\x9b z\x80"),
            r"a\x1b\x0a\\\x7f\xc2\x9b z\x80"
        );
    }

    #[test]
    fn bidirectional_controls_are_escaped() {
        for c in ('\u{202a}'..='\u{202e}').chain('\u{2066}'..='\u{2069}') {
            let want = format!("a\\u{{{:x}}}b", u32::from(c));
            assert_eq!(escape(&format!("a{c}b")), want);
        }
        // Their neighbours are ordinary text.
        let near = "\u{2029}\u{202f}\u{2065}\u{206a}";
        assert_eq!(escape(near), near);
    }

    #[test]
    fn unknown_has_one_line() {
        assert_eq!(
            render("f", &vmlinuxkit::identify(b"zz")),
            "f: not a recognised kernel image\n"
        );
    }
}
