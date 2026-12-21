//! A small JSON writer for [`vmlinuxkit::Report`]; no dependency.

use crate::extra::{Extra, hex, known_name, salt_shown};
use crate::text::is_bidi_control;
use std::fmt::Write;
use vmlinuxkit::{
    Arch, ArmEra, Compression, ElfType, Endian, Kind, KnownNote, PageSize, PayloadFormat, Preempt,
    Report, X86Setup,
};

pub fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_bidi_control(c) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn compression(c: Compression) -> &'static str {
    match c {
        Compression::Gzip => "gzip",
        Compression::Bzip2 => "bzip2",
        Compression::Lzma => "lzma",
        Compression::Xz => "xz",
        Compression::Lzo => "lzo",
        Compression::Lz4 => "lz4",
        Compression::Zstd => "zstd",
        _ => "other",
    }
}

fn kind(k: Kind) -> String {
    match k {
        Kind::X86Boot => "x86-boot".into(),
        Kind::Arm64Image => "arm64-image".into(),
        Kind::RiscvImage => "riscv-image".into(),
        Kind::ArmZImage => "arm-zimage".into(),
        Kind::Zboot => "efi-zboot".into(),
        Kind::Fdt => "fdt".into(),
        Kind::Fit => "fit".into(),
        Kind::UImage => "uimage".into(),
        Kind::Uki => "uki".into(),
        Kind::Elf => "elf".into(),
        Kind::Pe => "pe".into(),
        Kind::Compressed(c) => format!("compressed-{}", compression(c)),
        Kind::Unknown => "unknown".into(),
        _ => "other".into(),
    }
}

fn arch(a: Arch) -> String {
    match a {
        Arch::X86 => "x86".into(),
        Arch::Arm => "arm".into(),
        Arch::Arm64 => "arm64".into(),
        Arch::RiscV => "riscv".into(),
        Arch::LoongArch => "loongarch".into(),
        Arch::Other(m) => format!("machine-{m:#06x}"),
        _ => "other".into(),
    }
}

fn opt_hex(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_string(), |v| format!("\"{v:#x}\""))
}

fn bytes(o: &mut String, b: &[u8]) {
    string(o, &String::from_utf8_lossy(b));
}

fn opt_bytes(o: &mut String, b: Option<&[u8]>) {
    match b {
        Some(b) => bytes(o, b),
        None => o.push_str("null"),
    }
}

/// The x86 keys added after the first slice: loader, handover and `kernel_info`.
fn x86_extra(o: &mut String, x: &X86Setup<'_>, extra: &Extra<'_>) {
    let l = x.boot_loader();
    let _ = write!(
        o,
        ",\"loader\":{{\"type_of_loader\":{},\"undefined\":{},\"id\":",
        l.raw, l.undefined
    );
    match l.id {
        Some(id) => {
            let _ = write!(o, "{id}");
        }
        None => o.push_str("null"),
    }
    o.push_str(",\"name\":");
    match l.name {
        Some(n) => string(o, n),
        None => o.push_str("null"),
    }
    match l.version {
        Some(v) => {
            let _ = write!(o, ",\"version\":{v}}}");
        }
        None => o.push_str(",\"version\":null}"),
    }
    match x.efi_handover() {
        Some(h) => {
            let _ = write!(
                o,
                ",\"efi_handover\":{{\"entry_32\":{},\"entry_64\":{}}}",
                opt_hex(h.entry_32),
                opt_hex(h.entry_64)
            );
        }
        None => o.push_str(",\"efi_handover\":null"),
    }
    match &extra.kernel_info {
        Some(k) => {
            let _ = write!(
                o,
                ",\"kernel_info\":{{\"offset\":{},\"size\":{},\"size_total\":{},\"setup_type_max\":{}}}",
                k.offset,
                k.size,
                k.size_total,
                k.setup_type_max
                    .map_or_else(|| "null".to_string(), |v| v.to_string())
            );
        }
        None => o.push_str(",\"kernel_info\":null"),
    }
    if let Some(e) = extra.kernel_info_issue {
        o.push_str(",\"kernel_info_issue\":");
        string(o, &e.to_string());
    }
}

fn era(e: ArmEra) -> &'static str {
    match e {
        ArmEra::Before3_17 => "before-3.17",
        ArmEra::From3_17 => "3.17-to-4.14",
        ArmEra::From4_15 => "4.15-or-later",
        _ => "other",
    }
}

fn preempt(p: Preempt) -> &'static str {
    match p {
        Preempt::None => "none",
        Preempt::Preempt => "preempt",
        Preempt::Dynamic => "dynamic",
        Preempt::Rt => "rt",
        _ => "other",
    }
}

fn known_note(o: &mut String, k: &KnownNote<'_>) {
    match k {
        KnownNote::XenPhys32Entry(v) => {
            let _ = write!(o, ",\"entry\":\"{v:#x}\"");
        }
        KnownNote::XenPhys32Reloc {
            align,
            min_addr,
            max_addr,
        } => {
            let f = |v: &Option<u32>| opt_hex(v.map(u64::from));
            let _ = write!(
                o,
                ",\"align\":{},\"min_addr\":{},\"max_addr\":{}",
                f(align),
                f(min_addr),
                f(max_addr)
            );
        }
        KnownNote::LinuxBuildSalt(s) => {
            o.push_str(",\"salt\":");
            bytes(o, salt_shown(s));
        }
        KnownNote::GnuBuildId(b) => {
            let _ = write!(o, ",\"build_id\":\"{}\"", hex(b, 64));
        }
        _ => {}
    }
}

fn vmlinux_block(o: &mut String, v: &vmlinuxkit::Vmlinux<'_>) {
    match v.link_base() {
        Some(b) => {
            let _ = write!(
                o,
                ",\"vmlinux\":{{\"link_base\":{{\"vaddr\":\"{:#x}\",\"paddr\":\"{:#x}\"}},\"segments\":[",
                b.vaddr, b.paddr
            );
        }
        None => o.push_str(",\"vmlinux\":{\"link_base\":null,\"segments\":["),
    }
    for (i, s) in v.load_segments().enumerate() {
        if i > 0 {
            o.push(',');
        }
        let _ = write!(
            o,
            "{{\"vaddr\":\"{:#x}\",\"paddr\":\"{:#x}\",\"filesz\":{},\"memsz\":{},\"flags\":{}}}",
            s.vaddr, s.paddr, s.filesz, s.memsz, s.flags
        );
    }
    o.push_str("],\"notes\":[");
    let mut notes = v.notes();
    for (i, n) in notes.by_ref().enumerate() {
        if i > 0 {
            o.push(',');
        }
        match n {
            Ok(n) => {
                o.push_str("{\"name\":");
                bytes(o, n.name);
                let k = n.known();
                let _ = write!(
                    o,
                    ",\"type\":{},\"known\":\"{}\",\"desc_len\":{},\"desc\":\"{}\"",
                    n.kind,
                    known_name(&k),
                    n.desc.len(),
                    hex(n.desc, 64)
                );
                known_note(o, &k);
                o.push('}');
            }
            Err(e) => {
                o.push_str("{\"issue\":");
                string(o, &e.to_string());
                o.push('}');
            }
        }
    }
    let _ = write!(o, "],\"notes_truncated\":{}}}", notes.truncated());
}

pub fn banner_block(o: &mut String, b: &vmlinuxkit::Banner<'_>) {
    let _ = write!(
        o,
        ",\"banner\":{{\"method\":\"heuristic\",\"offset\":{},\"release\":",
        b.offset
    );
    bytes(o, b.release);
    o.push_str(",\"user\":");
    opt_bytes(o, b.user);
    o.push_str(",\"host\":");
    opt_bytes(o, b.host);
    o.push_str(",\"compiler\":");
    opt_bytes(o, b.compiler);
    o.push_str(",\"linker\":");
    opt_bytes(o, b.linker);
    o.push_str(",\"build_number\":");
    match b.build_number {
        Some(n) => {
            let _ = write!(o, "{n}");
        }
        None => o.push_str("null"),
    }
    let _ = write!(
        o,
        ",\"smp\":{},\"preempt\":\"{}\",\"complete\":{},\"timestamp\":",
        b.smp,
        preempt(b.preempt),
        b.is_complete()
    );
    bytes(o, b.timestamp);
    o.push('}');
}

/// The blocks that appear only when the image has them: riscv, `arm_zimage`, zboot, fdt, uimage, vmlinux and banner.
fn optional(o: &mut String, r: &Report<'_>, data: &[u8], extra: &Extra<'_>) {
    if let Some(h) = &r.riscv {
        let _ = write!(
            o,
            ",\"riscv\":{{\"version\":\"{}.{}\",\"text_offset\":\"{:#x}\",\"image_size\":{},\"big_endian\":{},\"pe_offset\":{}}}",
            h.version_major(),
            h.version_minor(),
            h.text_offset,
            h.image_size,
            h.big_endian,
            h.pe_offset
        );
    }
    if let Some(h) = &r.arm_zimage {
        let _ = write!(
            o,
            ",\"arm_zimage\":{{\"era\":\"{}\",\"be8\":{},\"start\":\"{:#x}\",\"end\":\"{:#x}\",\"table_offset\":",
            era(h.era()),
            h.be8,
            h.start,
            h.end
        );
        if h.marker_ok {
            let _ = write!(o, "{}", h.table_offset);
        } else {
            o.push_str("null");
        }
        match h.appended_dtb(data) {
            Ok(Some(t)) => {
                let _ = write!(
                    o,
                    ",\"appended_dtb\":{{\"offset\":{},\"length\":{}}}}}",
                    t.offset, t.length
                );
            }
            Ok(None) => o.push_str(",\"appended_dtb\":null}"),
            Err(e) => {
                o.push_str(",\"appended_dtb\":null,\"appended_dtb_issue\":");
                string(o, &e.to_string());
                o.push('}');
            }
        }
    }
    if let Some(h) = &r.zboot {
        o.push_str(",\"zboot\":{\"compression\":");
        bytes(o, h.compression_name);
        let size = h
            .uncompressed_size(data)
            .map_or_else(|_| "null".to_string(), |v| v.to_string());
        let _ = write!(
            o,
            ",\"payload_offset\":{},\"payload_size\":{},\"uncompressed_size\":{size}}}",
            h.payload_offset, h.payload_size
        );
    }
    if let Some(h) = &r.fdt {
        let _ = write!(
            o,
            ",\"fdt\":{{\"version\":{},\"last_comp_version\":{},\"totalsize\":{}}}",
            h.version, h.last_comp_version, h.totalsize
        );
    }
    if let Some(u) = &r.uimage {
        o.push_str(",\"uimage\":{\"name\":");
        bytes(o, u.name());
        for (key, v) in [
            ("os", u.os_name()),
            ("arch", u.arch_name()),
            ("type", u.type_name()),
            ("compression", u.comp_name()),
        ] {
            let _ = write!(o, ",\"{key}\":");
            match v {
                Some(v) => string(o, v),
                None => o.push_str("null"),
            }
        }
        let _ = write!(
            o,
            ",\"load\":\"{:#x}\",\"entry\":\"{:#x}\",\"size\":{},\"header_crc_ok\":{},\"data_crc_ok\":{}}}",
            u.load,
            u.entry,
            u.size,
            u.header_crc_valid(data),
            u.data_crc_valid(data)
        );
    }
    if let Some(v) = &extra.vmlinux {
        vmlinux_block(o, v);
    }
    if let Some(b) = &extra.banner {
        banner_block(o, b);
    }
}

/// Renders one report as a single-line JSON object with no image bytes to read further facts from.
#[cfg(test)]
pub fn render(file: &str, r: &Report<'_>) -> String {
    render_full(file, r, &[])
}

/// Renders one report as a single-line JSON object. Absent facts are `null`, except the blocks added after the
/// first slice (`riscv`, `arm_zimage`, `zboot`, `fdt`, `uimage`, `vmlinux`, `banner`) and the `..._issue` keys,
/// which appear only when the image has them.
#[allow(clippy::too_many_lines)] // one flat field-by-field writer reads better than nine helpers
pub fn render_full(file: &str, r: &Report<'_>, data: &[u8]) -> String {
    let extra = Extra::gather(r, data);
    let mut o = String::from("{\"file\":");
    string(&mut o, file);
    let _ = write!(o, ",\"kind\":\"{}\"", kind(r.kind));
    match r.arch {
        Some(a) => {
            let _ = write!(o, ",\"arch\":\"{}\"", arch(a));
        }
        None => o.push_str(",\"arch\":null"),
    }
    match r.bits {
        Some(b) => {
            let _ = write!(o, ",\"bits\":{b}");
        }
        None => o.push_str(",\"bits\":null"),
    }
    o.push_str(match r.endian {
        Some(Endian::Little) => ",\"endian\":\"little\"",
        Some(Endian::Big) => ",\"endian\":\"big\"",
        Some(_) | None => ",\"endian\":null",
    });
    match &r.x86 {
        Some(x) => {
            let _ = write!(
                o,
                ",\"x86\":{{\"boot_protocol\":\"{}.{:02}\",\"setup_sects\":{},\"loaded_high\":{},\"relocatable\":{}",
                x.protocol >> 8,
                x.protocol & 0xff,
                x.setup_sects(),
                x.loadflags.loaded_high,
                x.relocatable.map_or("null".to_string(), |b| b.to_string()),
            );
            o.push_str(",\"version\":");
            opt_bytes(&mut o, x.version_string);
            let _ = write!(o, ",\"pref_address\":{}", opt_hex(x.pref_address));
            let flag = |v: Option<bool>| v.map_or("null".to_string(), |b| b.to_string());
            let _ = write!(
                o,
                ",\"kernel_64\":{},\"efi_handover_64\":{}",
                flag(x.xloadflags.map(|f| f.kernel_64)),
                flag(x.xloadflags.map(|f| f.efi_handover_64))
            );
            x86_extra(&mut o, x, &extra);
            o.push('}');
        }
        None => o.push_str(",\"x86\":null"),
    }
    match &r.arm64 {
        Some(a) => {
            let page = match a.page_size {
                PageSize::Unspecified => "unspecified",
                PageSize::K4 => "4k",
                PageSize::K16 => "16k",
                PageSize::K64 => "64k",
                _ => "other",
            };
            let _ = write!(
                o,
                ",\"arm64\":{{\"text_offset\":\"{:#x}\",\"image_size\":{},\"page_size\":\"{page}\"}}",
                a.effective_text_offset(),
                a.image_size
            );
        }
        None => o.push_str(",\"arm64\":null"),
    }
    match &r.elf {
        Some(e) => {
            let ty = match e.file_type {
                ElfType::Executable => "exec".to_string(),
                ElfType::Dynamic => "dyn".to_string(),
                ElfType::Relocatable => "rel".to_string(),
                ElfType::Other(n) => format!("{n:#x}"),
                _ => "other".to_string(),
            };
            let _ = write!(
                o,
                ",\"elf\":{{\"type\":\"{ty}\",\"machine\":{},\"entry\":\"{:#x}\"}}",
                e.machine, e.entry
            );
        }
        None => o.push_str(",\"elf\":null"),
    }
    match &r.efi_stub {
        Some(p) => {
            let _ = write!(
                o,
                ",\"efi_stub\":{{\"pe_offset\":{},\"machine\":\"{:#06x}\"",
                p.pe_offset, p.machine
            );
            if let Some(pe) = &extra.pe {
                let _ = write!(o, ",\"entry_rva\":{},\"sections\":[", pe.entry_rva);
                for (i, s) in pe.sections().enumerate() {
                    if i > 0 {
                        o.push(',');
                    }
                    bytes(&mut o, s.name());
                }
                o.push(']');
            } else {
                o.push_str(",\"entry_rva\":null,\"sections\":null");
            }
            o.push('}');
        }
        None => o.push_str(",\"efi_stub\":null"),
    }
    match &r.payload {
        Some(p) => {
            let fmt = match p.format {
                PayloadFormat::Compressed(c) => compression(c),
                PayloadFormat::Elf => "elf",
                PayloadFormat::Unknown | _ => "unknown",
            };
            let trailer = p
                .size_trailer(data)
                .map_or_else(|| "null".to_string(), |v| v.to_string());
            let _ = write!(
                o,
                ",\"payload\":{{\"offset\":{},\"length\":{},\"format\":\"{fmt}\",\"size_trailer\":{trailer}}}",
                p.offset, p.length
            );
        }
        None => o.push_str(",\"payload\":null"),
    }
    optional(&mut o, r, data, &extra);
    match r.issue {
        Some(e) => {
            o.push_str(",\"issue\":");
            string(&mut o, &e.to_string());
        }
        None => o.push_str(",\"issue\":null"),
    }
    o.push('}');
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_is_valid_json_with_nulls() {
        let r = vmlinuxkit::identify(b"x");
        assert_eq!(
            render("a\"b\\c", &r),
            r#"{"file":"a\"b\\c","kind":"unknown","arch":null,"bits":null,"endian":null,"x86":null,"arm64":null,"elf":null,"efi_stub":null,"payload":null,"issue":null}"#
        );
    }

    #[test]
    fn elf_fields_are_rendered() {
        let mut d = vec![0u8; 64];
        d[..4].copy_from_slice(b"\x7fELF");
        d[4] = 2;
        d[5] = 1;
        d[16] = 2;
        d[18] = 62;
        d[24..32].copy_from_slice(&0xffff_ffff_8100_0000u64.to_le_bytes());
        let s = render("v", &vmlinuxkit::identify(&d));
        assert!(
            s.contains(r#""kind":"elf","arch":"x86","bits":64,"endian":"little""#),
            "{s}"
        );
        assert!(
            s.contains(r#""elf":{"type":"exec","machine":62,"entry":"0xffffffff81000000"}"#),
            "{s}"
        );
    }

    #[test]
    fn control_characters_are_escaped() {
        let mut o = String::new();
        string(&mut o, "a\u{1}b\n");
        assert_eq!(o, "\"a\\u0001b\\n\"");
        let mut o = String::new();
        string(&mut o, "a\u{202e}b\u{2066}c\u{2069}");
        assert_eq!(o, r#""a\u202eb\u2066c\u2069""#);
    }
}
