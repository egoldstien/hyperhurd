//! `pekit inspect`: headers, sections, data directories and the certificate table, as JSON or text.

use std::fmt::Write;

use pekit::Image;

use crate::json::J;

/// The sixteen data directory names in the order the PE page lists them (docs/sources.md P13).
const DIR_NAMES: [&str; 16] = [
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Certificate Table",
    "Base Relocation",
    "Debug",
    "Architecture",
    "Global Ptr",
    "TLS",
    "Load Config",
    "Bound Import",
    "IAT",
    "Delay Import",
    "CLR Runtime Header",
    "Reserved",
];

fn section_name(s: &pekit::section::Section) -> String {
    // Printable ASCII as it is, every other byte as \xNN, so a name cannot steer a terminal or hide bytes.
    let mut o = String::new();
    for &b in s.name_bytes() {
        if b == b' ' || b.is_ascii_graphic() {
            o.push(char::from(b));
        } else {
            write!(o, "\\x{b:02x}").unwrap();
        }
    }
    o
}

pub fn json(img: &Image<'_>, file_len: usize) -> J {
    let h = img.headers();
    let dirs: Vec<J> = (0..h.directory_count())
        .filter_map(|i| h.directory(i).map(|d| (i, d)))
        .map(|(i, d)| {
            J::Obj(vec![
                ("index", J::Num(i as u64)),
                ("name", J::opt_s(DIR_NAMES.get(i).copied())),
                ("address", J::Num(u64::from(d.virtual_address))),
                ("size", J::Num(u64::from(d.size))),
                ("address_is_file_offset", J::Bool(i == 4)),
            ])
        })
        .collect();
    let sections: Vec<J> = img
        .sections()
        .sections()
        .iter()
        .map(|s| {
            J::Obj(vec![
                ("name", J::s(section_name(s))),
                ("virtual_size", J::Num(u64::from(s.virtual_size))),
                ("virtual_address", J::Num(u64::from(s.virtual_address))),
                ("size_of_raw_data", J::Num(u64::from(s.size_of_raw_data))),
                (
                    "pointer_to_raw_data",
                    J::Num(u64::from(s.pointer_to_raw_data)),
                ),
                ("characteristics", J::Num(u64::from(s.characteristics))),
                ("executable", J::Bool(s.is_executable())),
            ])
        })
        .collect();
    let certs = img.certificates().map(|t| {
        J::Obj(vec![
            ("file_offset", J::Num(t.start())),
            ("size", J::Num(u64::from(t.size()))),
            ("end", J::Num(t.end())),
            ("at_end_of_file", J::Bool(t.is_at_end_of(file_len))),
            (
                "entries",
                J::Arr(
                    t.entries()
                        .iter()
                        .map(|e| {
                            J::Obj(vec![
                                ("entry_offset", J::Num(e.entry_offset())),
                                ("length", J::Num(u64::from(e.length()))),
                                ("revision", J::Num(u64::from(e.revision()))),
                                ("type", J::Num(u64::from(e.certificate_type()))),
                                ("pkcs_signed_data", J::Bool(e.is_pkcs_signed_data())),
                                ("blob_bytes", J::Num(e.blob().len() as u64)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    });
    J::Obj(vec![
        ("file_size", J::Num(file_len as u64)),
        ("machine", J::Num(u64::from(h.machine()))),
        ("machine_name", J::opt_s(h.machine_name())),
        ("pe32_plus", J::Bool(h.is_pe32_plus())),
        ("image_base", J::Num(h.image_base())),
        ("subsystem", J::Num(u64::from(h.subsystem()))),
        ("subsystem_name", J::opt_s(h.subsystem_name())),
        ("is_efi", J::Bool(h.is_efi())),
        ("characteristics", J::Num(u64::from(h.characteristics()))),
        (
            "dll_characteristics",
            J::Num(u64::from(h.dll_characteristics())),
        ),
        (
            "section_alignment",
            J::Num(u64::from(h.section_alignment())),
        ),
        ("file_alignment", J::Num(u64::from(h.file_alignment()))),
        ("size_of_image", J::Num(u64::from(h.size_of_image()))),
        ("size_of_headers", J::Num(u64::from(h.size_of_headers()))),
        ("checksum", J::Num(u64::from(h.checksum()))),
        (
            "violations",
            J::Arr(
                h.violations()
                    .iter()
                    .map(|v| J::s(format!("{v:?}")))
                    .collect(),
            ),
        ),
        ("sections", J::Arr(sections)),
        ("data_directories", J::Arr(dirs)),
        ("certificate_table", certs.unwrap_or(J::Null)),
        (
            "note",
            J::s(
                "Structure only: the signature, if any, is neither parsed nor verified by this command.",
            ),
        ),
    ])
}

pub fn text(img: &Image<'_>, file_len: usize) -> String {
    let h = img.headers();
    let mut o = String::new();
    let w = |o: &mut String, s: String| {
        o.push_str(&s);
        o.push('\n');
    };
    w(
        &mut o,
        format!(
            "format       {}",
            if h.is_pe32_plus() { "PE32+" } else { "PE32" }
        ),
    );
    w(
        &mut o,
        format!(
            "machine      {:#06x} {}",
            h.machine(),
            h.machine_name().unwrap_or("(unnamed)")
        ),
    );
    w(
        &mut o,
        format!(
            "subsystem    {} {}{}",
            h.subsystem(),
            h.subsystem_name().unwrap_or("(unnamed)"),
            if h.is_efi() { " (EFI)" } else { "" }
        ),
    );
    w(&mut o, format!("image base   {:#x}", h.image_base()));
    w(
        &mut o,
        format!(
            "alignment    section {:#x}, file {:#x}",
            h.section_alignment(),
            h.file_alignment()
        ),
    );
    w(
        &mut o,
        format!(
            "sizes        image {:#x}, headers {:#x}, file {file_len:#x}",
            h.size_of_image(),
            h.size_of_headers()
        ),
    );
    for v in h.violations() {
        w(&mut o, format!("violation    {v:?}"));
    }
    w(&mut o, format!("\nsections ({})", img.sections().len()));
    for s in img.sections().sections() {
        w(
            &mut o,
            format!(
                "  {:<8} va {:#010x} vsize {:#010x} raw {:#010x}+{:#x} flags {:#010x}",
                section_name(s),
                s.virtual_address,
                s.virtual_size,
                s.pointer_to_raw_data,
                s.size_of_raw_data,
                s.characteristics
            ),
        );
    }
    w(&mut o, "\ndata directories (non-empty)".into());
    for i in 0..h.directory_count() {
        if let Some(d) = h
            .directory(i)
            .filter(|d| d.virtual_address != 0 || d.size != 0)
        {
            w(
                &mut o,
                format!(
                    "  {i:>2} {:<20} {:#010x} size {:#x}",
                    DIR_NAMES.get(i).copied().unwrap_or("?"),
                    d.virtual_address,
                    d.size
                ),
            );
        }
    }
    match img.certificates() {
        None => w(&mut o, "\ncertificate table: none".into()),
        Some(t) => {
            w(
                &mut o,
                format!(
                    "\ncertificate table: offset {:#x}, size {:#x}, {} entries",
                    t.start(),
                    t.size(),
                    t.len()
                ),
            );
            for e in t.entries() {
                write!(
                    o,
                    "  entry at {:#x}: length {}, revision {:#06x}, type {}",
                    e.entry_offset(),
                    e.length(),
                    e.revision(),
                    e.certificate_type()
                )
                .unwrap();
                w(
                    &mut o,
                    format!(
                        "{}",
                        if e.is_pkcs_signed_data() {
                            " (PKCS #7 SignedData), blob bytes ".to_string()
                                + &e.blob().len().to_string()
                        } else {
                            String::new()
                        }
                    ),
                );
            }
        }
    }
    w(
        &mut o,
        "\nnote: structure only; the signature is neither parsed nor verified.".into(),
    );
    o
}
