//! An independent emitter of `kallsyms` tables. It is written from the description of `scripts/kallsyms.c`
//! in `docs/facts-kallsyms.md` section 1 and `docs/sources.md` ("kallsyms layouts re-verified at pinned
//! tags"), never from the search code, and it builds every layout the description gives.
//! It proves that the search agrees with the description, not with a real kernel.

/// One symbol as `nm` would list it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sym {
    pub addr: u64,
    pub kind: u8,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Up to v6.3.
    AddressesFirst,
    /// v6.4 on.
    CountFirst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Absolute,
    BaseRelative,
    Percpu,
    PlaceRelative,
    Absolute32,
}

#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub order: Order,
    pub encoding: Encoding,
    pub seqs: bool,
    pub big_endian: bool,
    /// Pointer width in bytes.
    pub pointer: usize,
    /// Width of `num_syms` and `markers`.
    pub count: usize,
    /// Alignment of every table.
    pub align: usize,
    /// Wrap the tables in an ELF file with one `PT_LOAD`.
    pub elf: bool,
    /// The address of file offset 0 of a raw image, or of the segment of an ELF image.
    pub base: u64,
}

impl Spec {
    /// The v7.0 layout of a little-endian 64-bit kernel.
    pub fn v7() -> Self {
        Spec {
            order: Order::CountFirst,
            encoding: Encoding::PlaceRelative,
            seqs: true,
            big_endian: false,
            pointer: 8,
            count: 4,
            align: 4,
            elf: true,
            base: 0xffff_ffff_8100_0000,
        }
    }
}

/// The built image and where each table starts in it.
pub struct Built {
    pub image: Vec<u8>,
    pub syms: Vec<Sym>,
    pub num_syms: usize,
    pub names: usize,
    pub markers: usize,
    pub token_table: usize,
    pub token_index: usize,
    pub addresses: usize,
    pub relative_base: Option<usize>,
    pub seqs: Option<usize>,
    /// The offset of each names record.
    pub records: Vec<usize>,
}

/// The offset in the file where the tables' segment starts (after the ELF and program headers).
const HEAD: usize = 0x200;

struct Out {
    b: Vec<u8>,
    big: bool,
}

impl Out {
    fn label(&mut self, align: usize) -> usize {
        while self.b.len() % align != 0 {
            self.b.push(0);
        }
        self.b.len()
    }

    fn uint(&mut self, v: u64, width: usize) {
        if self.big {
            self.b.extend_from_slice(&v.to_be_bytes()[8 - width..]);
        } else {
            self.b.extend_from_slice(&v.to_le_bytes()[..width]);
        }
    }

    fn set(&mut self, at: usize, v: u64, width: usize) {
        let mut tmp = Out {
            b: Vec::new(),
            big: self.big,
        };
        tmp.uint(v, width);
        self.b[at..at + width].copy_from_slice(&tmp.b);
    }
}

/// The token table: every byte value in use stands for itself; free codes, taken from 255 downwards, are
/// the most frequent adjacent pair, which is then substituted everywhere.
fn compress(words: &mut [Vec<u8>]) -> Vec<Vec<u8>> {
    let mut expansion: Vec<Vec<u8>> = vec![Vec::new(); 256];
    for w in words.iter() {
        for &c in w {
            expansion[usize::from(c)] = vec![c];
        }
    }
    for code in (0..256).rev() {
        if !expansion[code].is_empty() {
            continue;
        }
        let mut freq = std::collections::BTreeMap::new();
        for w in words.iter() {
            for p in w.windows(2) {
                *freq.entry((p[0], p[1])).or_insert(0u32) += 1;
            }
        }
        let Some((&(a, b), _)) = freq
            .iter()
            .max_by_key(|(_, n)| **n)
            .filter(|(_, n)| **n > 3)
        else {
            continue;
        };
        let mut both = expansion[usize::from(a)].clone();
        both.extend_from_slice(&expansion[usize::from(b)]);
        expansion[code] = both;
        for w in words.iter_mut() {
            let mut out = Vec::with_capacity(w.len());
            let mut i = 0;
            while i < w.len() {
                if i + 1 < w.len() && w[i] == a && w[i + 1] == b {
                    out.push(u8::try_from(code).unwrap());
                    i += 2;
                } else {
                    out.push(w[i]);
                    i += 1;
                }
            }
            *w = out;
        }
    }
    expansion
}

/// `count` symbols in address order: text from `text`, aliases, long names, and data far above.
/// With `percpu`, the first are zero-based per-CPU symbols.
pub fn symbols(count: usize, text: u64, percpu: bool) -> Vec<Sym> {
    let mut out = Vec::new();
    if percpu {
        for (i, name) in [
            "fixed_percpu_data",
            "cpu_number",
            "current_task",
            "this_cpu_off",
        ]
        .iter()
        .enumerate()
        {
            out.push(Sym {
                addr: 0x40 * i as u64,
                kind: b'A',
                name: (*name).to_string(),
            });
        }
    }
    let verbs = [
        "init", "read", "write", "alloc", "free", "probe", "show", "store",
    ];
    let nouns = ["page", "inode", "device", "queue", "timer", "irq", "sock"];
    let mut addr = text;
    out.push(Sym {
        addr,
        kind: b'T',
        name: "_text".into(),
    });
    out.push(Sym {
        addr,
        kind: b'T',
        name: "_stext".into(),
    });
    let mut i = 0;
    while out.len() < count {
        // An alias shares its predecessor's address.
        if i % 17 != 0 {
            addr += 0x10 + (i as u64 % 7) * 0x20;
        }
        let kind = b"tTtW"[i % 4];
        let mut name = format!("{}_{}_{i}", verbs[i % 8], nouns[i % 7]);
        if i % 97 == 5 {
            // Long enough that the compressed length needs two bytes.
            let mut x = 0x9e37_79b9_u32 ^ u32::try_from(i).unwrap();
            for _ in 0..400 {
                // Text with no repeats to speak of, so compression cannot shorten it much.
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                name.push(char::from(
                    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                        [(x % 62) as usize],
                ));
            }
        }
        if i % 41 == 3 {
            name = format!("dup_name_{}", i % 2);
        }
        out.push(Sym { addr, kind, name });
        i += 1;
    }
    // Data, above where a raw image keeps its tables.
    let mut data = text + 0x80_0000;
    for k in 0..20 {
        data += 0x40;
        out.push(Sym {
            addr: data,
            kind: if k % 2 == 0 { b'D' } else { b'r' },
            name: format!("some_data_{k}"),
        });
    }
    out
}

/// The default symbol list for a spec: 700 symbols, so three markers.
pub fn symbols_for(spec: &Spec) -> Vec<Sym> {
    let text = if spec.pointer == 8 {
        0xffff_ffff_8100_0000
    } else {
        0xc100_0000
    };
    let mut syms = symbols(700, text, spec.encoding == Encoding::Percpu);
    // Before v6.1 a length was one byte and a name under 128 characters.
    if !spec.seqs {
        for s in &mut syms {
            s.name.truncate(100);
        }
    }
    syms
}

#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
pub fn build(spec: &Spec, syms: &[Sym]) -> Built {
    let p = spec.pointer;
    let a = spec.align;
    let n = syms.len();
    let mask = if p == 8 { u64::MAX } else { 0xffff_ffff };
    let mut words: Vec<Vec<u8>> = syms
        .iter()
        .map(|s| {
            let mut w = vec![s.kind];
            w.extend_from_slice(s.name.as_bytes());
            w
        })
        .collect();
    let expansion = compress(&mut words);

    // Lay the raw part out; `origin` is the address of file offset 0 once the header is in front.
    let head = if spec.elf { HEAD } else { 0 };
    let origin = if spec.elf {
        spec.base.wrapping_sub(HEAD as u64) & mask
    } else {
        spec.base
    };
    let mut o = Out {
        b: Vec::new(),
        big: spec.big_endian,
    };
    o.b.resize(head, 0);
    // Some code-like bytes before the tables.
    o.b.extend((0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes()[0]));

    let relative_base = syms
        .iter()
        .filter(|s| !(spec.encoding == Encoding::Percpu && s.kind == b'A'))
        .map(|s| s.addr)
        .min()
        .unwrap();
    let mut addresses = 0;
    let mut base_at = None;
    // The address table; place-relative values need their own position.
    let table = |o: &mut Out, addresses: &mut usize, base_at: &mut Option<usize>| {
        *addresses = o.label(a);
        for (i, s) in syms.iter().enumerate() {
            match spec.encoding {
                Encoding::Absolute => o.uint(s.addr, p),
                Encoding::BaseRelative => o.uint(s.addr - relative_base, 4),
                Encoding::Percpu => {
                    let v = if s.kind == b'A' {
                        s.addr
                    } else {
                        relative_base.wrapping_sub(s.addr).wrapping_sub(1)
                    };
                    o.uint(v & 0xffff_ffff, 4);
                }
                Encoding::PlaceRelative => {
                    let entry = origin.wrapping_add((*addresses + 4 * i) as u64);
                    o.uint(s.addr.wrapping_sub(entry) & 0xffff_ffff, 4);
                }
                Encoding::Absolute32 => o.uint(s.addr, 4),
            }
        }
        if matches!(spec.encoding, Encoding::BaseRelative | Encoding::Percpu) {
            *base_at = Some(o.label(a));
            o.uint(relative_base, p);
        }
    };

    let mut by_name: Vec<usize> = (0..n).collect();
    by_name.sort_by(|&x, &y| {
        (syms[x].name.as_bytes(), syms[x].addr, x).cmp(&(syms[y].name.as_bytes(), syms[y].addr, y))
    });
    let emit_seqs = |o: &mut Out| {
        let at = o.label(a);
        for &i in &by_name {
            o.b.extend_from_slice(&u32::try_from(i).unwrap().to_be_bytes()[1..]);
        }
        at
    };

    if spec.order == Order::AddressesFirst {
        table(&mut o, &mut addresses, &mut base_at);
    }
    let num_syms = o.label(a);
    o.uint(n as u64, spec.count);
    let names = o.label(a);
    let mut records = Vec::new();
    let mut markers = Vec::new();
    for (i, w) in words.iter().enumerate() {
        if i % 256 == 0 {
            markers.push((o.b.len() - names) as u64);
        }
        records.push(o.b.len());
        if w.len() <= 0x7f {
            o.b.push(u8::try_from(w.len()).unwrap());
        } else {
            o.b.push(u8::try_from((w.len() & 0x7f) | 0x80).unwrap());
            o.b.push(u8::try_from(w.len() >> 7).unwrap());
        }
        o.b.extend_from_slice(w);
    }
    let markers_at = o.label(a);
    for &m in &markers {
        o.uint(m, spec.count);
    }
    let mut seqs = None;
    if spec.order == Order::AddressesFirst && spec.seqs {
        seqs = Some(emit_seqs(&mut o));
    }
    let token_table = o.label(a);
    let mut starts = Vec::new();
    for e in &expansion {
        starts.push(o.b.len() - token_table);
        o.b.extend_from_slice(e);
        o.b.push(0);
    }
    let token_index = o.label(a);
    for s in starts {
        o.uint(s as u64, 2);
    }
    if spec.order == Order::CountFirst {
        table(&mut o, &mut addresses, &mut base_at);
        if spec.seqs {
            seqs = Some(emit_seqs(&mut o));
        }
    }
    o.label(8);
    o.b.extend_from_slice(b"trailing bytes of the next object\0\x01\x02\x03");
    o.label(8);

    if spec.elf {
        elf_header(&mut o, spec);
    }
    Built {
        image: o.b,
        syms: syms.to_vec(),
        num_syms,
        names,
        markers: markers_at,
        token_table,
        token_index,
        addresses,
        relative_base: base_at,
        seqs,
        records,
    }
}

/// An ELF header and one executable `PT_LOAD` over everything from `HEAD` on (gABI 4.eheader, 5.pheader).
fn elf_header(o: &mut Out, spec: &Spec) {
    let size = (o.b.len() - HEAD) as u64;
    o.b[..4].copy_from_slice(b"\x7fELF");
    o.b[4] = if spec.pointer == 8 { 2 } else { 1 };
    o.b[5] = if spec.big_endian { 2 } else { 1 };
    o.b[6] = 1;
    o.set(16, 2, 2); // ET_EXEC
    o.set(18, if spec.pointer == 8 { 62 } else { 3 }, 2);
    o.set(20, 1, 4);
    let ph = 0x80usize;
    if spec.pointer == 8 {
        o.set(24, spec.base, 8);
        o.set(32, ph as u64, 8);
        o.set(52, 64, 2);
        o.set(54, 56, 2);
        o.set(56, 1, 2);
        o.set(ph, 1, 4);
        o.set(ph + 4, 5, 4);
        o.set(ph + 8, HEAD as u64, 8);
        o.set(ph + 16, spec.base, 8);
        o.set(ph + 24, spec.base & 0x7fff_ffff, 8);
        o.set(ph + 32, size, 8);
        o.set(ph + 40, size, 8);
        o.set(ph + 48, 0x1000, 8);
    } else {
        o.set(24, spec.base, 4);
        o.set(28, ph as u64, 4);
        o.set(40, 52, 2);
        o.set(42, 32, 2);
        o.set(44, 1, 2);
        o.set(ph, 1, 4);
        o.set(ph + 4, HEAD as u64, 4);
        o.set(ph + 8, spec.base, 4);
        o.set(ph + 12, spec.base & 0x3fff_ffff, 4);
        o.set(ph + 16, size, 4);
        o.set(ph + 20, size, 4);
        o.set(ph + 24, 5, 4);
        o.set(ph + 28, 0x1000, 4);
    }
}
