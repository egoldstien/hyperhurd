//! A `vmlinux` with export tables, for the `ksymtab.*` tests. Written from the descriptions in
//! `docs/facts-kallsyms.md` section 2 and `docs/sources.md`, "ksymtab re-verified" (entry fields, the linker
//! script's section order, the CRC and flag arrays) and the gABI's ELF figures. It shares no code with the reader.
#![allow(dead_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::single_match_else,
    clippy::single_match
)]

/// The address the image is linked at.
pub const BASE64: u64 = 0xffff_ffff_8100_0000;
pub const BASE32: u64 = 0xc010_0000;
/// File offset of the loaded segment.
pub const SEG: usize = 0x1000;
const TEXT: usize = 0x2000;
/// Memory beyond the file bytes (`.bss`).
pub const BSS: u64 = 0x4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// Three `s32`, each `target - field`.
    Prel12,
    /// Two `s32`.
    Prel8,
    /// Value, name, namespace pointers.
    Abs3,
    /// Value and name pointers.
    Abs2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Crcs {
    None,
    Literal,
    /// `.long __crc_sym - .`: the slot holds the distance to a word holding the CRC.
    Relative,
    /// Room for the array, all zero.
    Zero,
    /// `unsigned long` slots holding the CRC as the value of an absolute symbol (up to v4.9): eight bytes on a
    /// 64-bit kernel, zero-extended; four bytes on a 32-bit one, which is `Literal`.
    Pointer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split {
    /// One table and nothing to say which are GPL.
    One,
    /// `__ksymtab` then `__ksymtab_gpl` (up to v7.0).
    Two,
    /// One table and a `__kflagstab` byte each (v7.1 on).
    Flags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Names {
    /// Section headers named after the tables.
    Sections,
    /// Section headers with other names, and `__start_`/`__stop_` symbols.
    Symbols,
    /// No section headers.
    Stripped,
}

#[derive(Debug, Clone, Copy)]
pub struct Opts {
    pub bits: u8,
    pub be: bool,
    pub shape: Shape,
    pub crcs: Crcs,
    pub split: Split,
    pub names: Names,
    pub machine: u16,
    /// No namespace points at an empty string (v6.5 on) instead of holding 0.
    pub empty_ns_string: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            bits: 64,
            be: false,
            shape: Shape::Prel12,
            crcs: Crcs::Literal,
            split: Split::Flags,
            names: Names::Stripped,
            machine: 62,
            empty_ns_string: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sym {
    pub name: String,
    pub ns: Option<String>,
    pub gpl: bool,
    pub value: u64,
    pub crc: u32,
}

#[derive(Debug, Clone)]
pub struct Image {
    pub bytes: Vec<u8>,
    /// In table order: all of `__ksymtab`, then all of `__ksymtab_gpl`.
    pub syms: Vec<Sym>,
    /// Entries in the first table.
    pub first: usize,
    /// File offset of the first entry, the CRCs, the flags and the strings.
    pub ksymtab: usize,
    pub kcrctab: usize,
    pub kflagstab: usize,
    pub strings: usize,
    pub strings_len: usize,
    pub entry_size: usize,
}

const WORDS: [&str; 40] = [
    "BUG_func",
    "IO_wait",
    "__SCK__tp_func_x",
    "__alloc_pages",
    "__wake_up",
    "_printk",
    "alloc_chrdev_region",
    "bdi_alloc",
    "bio_put",
    "cdev_add",
    "complete",
    "consume_skb",
    "crc32_le",
    "d_alloc",
    "dev_err",
    "dput",
    "filp_open",
    "free_irq",
    "get_random_bytes",
    "init_uts_ns",
    "iomem_resource",
    "jiffies",
    "kfree",
    "kmalloc_trace",
    "kthread_stop",
    "memcpy",
    "memset",
    "mutex_lock",
    "netif_rx",
    "nr_cpu_ids",
    "param_ops_int",
    "pci_read_config",
    "printk_ratelimit",
    "queue_work_on",
    "register_netdev",
    "schedule",
    "seq_printf",
    "simple_strtoul",
    "vkfree",
    "vmalloc",
];

/// The sample exports: every fifth is GPL, a few carry a namespace.
pub fn symbols(base: u64) -> Vec<Sym> {
    WORDS
        .iter()
        .enumerate()
        .map(|(i, &w)| {
            let value = match w {
                // Past the file bytes: a `.bss` object.
                "jiffies" => base + 0x5000,
                _ => base + 0x40 + 16 * i as u64,
            };
            Sym {
                name: w.to_string(),
                ns: match i % 11 {
                    3 => Some("CRYPTO".to_string()),
                    7 => Some("module:kvm-intel,kvm-amd".to_string()),
                    _ => None,
                },
                gpl: i % 5 == 4,
                value,
                crc: 0x1234_5678u32.wrapping_mul(i as u32 + 1) | 1,
            }
        })
        .collect()
}

struct Out {
    b: Vec<u8>,
    be: bool,
}

impl Out {
    fn u16(&mut self, at: usize, v: u16) {
        let x = if self.be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.b[at..at + 2].copy_from_slice(&x);
    }
    fn u32(&mut self, at: usize, v: u32) {
        let x = if self.be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.b[at..at + 4].copy_from_slice(&x);
    }
    fn u64(&mut self, at: usize, v: u64) {
        let x = if self.be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.b[at..at + 8].copy_from_slice(&x);
    }
    fn word(&mut self, at: usize, v: u64, wide: bool) {
        if wide {
            self.u64(at, v);
        } else {
            self.u32(at, v as u32);
        }
    }
    fn append(&mut self, len: usize) -> usize {
        let at = self.b.len();
        self.b.resize(at + len, 0);
        at
    }
    fn align(&mut self, n: usize) {
        while self.b.len() % n != 0 {
            self.b.push(0);
        }
    }
}

pub fn build(o: Opts) -> Image {
    let base = if o.bits == 64 { BASE64 } else { BASE32 };
    build_with(o, symbols(base))
}

pub fn build_with(o: Opts, syms: Vec<Sym>) -> Image {
    build_padded(o, syms, 0)
}

/// As `build_with`, with `crc_pad` unused bytes between the CRC array and what follows it.
pub fn build_padded(o: Opts, mut syms: Vec<Sym>, crc_pad: usize) -> Image {
    let wide = o.bits == 64;
    let base = if wide { BASE64 } else { BASE32 };
    if !matches!(o.shape, Shape::Prel12 | Shape::Abs3) {
        for s in &mut syms {
            s.ns = None;
        }
    }
    // The linker sorts each table by name (`SORT(___ksymtab+*)`).
    syms.sort_by(|a, b| a.name.cmp(&b.name));
    if o.split == Split::Two {
        syms.sort_by_key(|s| s.gpl);
    }
    let first = if o.split == Split::Two {
        syms.iter().filter(|s| !s.gpl).count()
    } else {
        syms.len()
    };
    let n = syms.len();
    let word = if wide { 8 } else { 4 };
    let entry_size = match o.shape {
        Shape::Prel12 => 12,
        Shape::Prel8 => 8,
        Shape::Abs3 => 3 * word,
        Shape::Abs2 => 2 * word,
    };

    let mut w = Out {
        b: vec![0u8; SEG],
        be: o.be,
    };
    let text = w.append(TEXT);
    w.b[text..text + TEXT].fill(0xcc);
    w.align(8);
    let ksymtab = w.append(n * entry_size);
    let kcrctab = w.b.len();
    let cw = if o.crcs == Crcs::Pointer && wide {
        8
    } else {
        4
    };
    if o.crcs != Crcs::None {
        w.append(cw * n + crc_pad);
    }
    let kflagstab = w.b.len();
    if o.split == Split::Flags {
        w.append(n);
    }

    // `__ksymtab_strings`: name then namespace per export; "kfree" is the tail of "vkfree".
    let strings = w.b.len();
    let mut name_at = vec![0usize; n];
    let mut ns_at = vec![0usize; n];
    let mut empty_at = None;
    let mut vkfree_at = None;
    for (i, s) in syms.iter().enumerate() {
        if s.name != "kfree" {
            let at = w.append(s.name.len() + 1);
            w.b[at..at + s.name.len()].copy_from_slice(s.name.as_bytes());
            name_at[i] = at;
            empty_at.get_or_insert(at + s.name.len());
            if s.name == "vkfree" {
                vkfree_at = Some(at);
            }
        }
        if let Some(ns) = &s.ns {
            let at = w.append(ns.len() + 1);
            w.b[at..at + ns.len()].copy_from_slice(ns.as_bytes());
            ns_at[i] = at;
        }
    }
    if let Some(i) = syms.iter().position(|s| s.name == "kfree") {
        name_at[i] = match vkfree_at {
            Some(at) => at + 1,
            None => {
                let at = w.append(6);
                w.b[at..at + 5].copy_from_slice(b"kfree");
                at
            }
        };
    }
    let strings_len = w.b.len() - strings;
    // Bytes after the strings, as the next section.
    let after = w.append(64);
    w.b[after + 1..after + 64].fill(0x90);
    w.align(4);
    let crc_words = w.b.len();
    if o.crcs == Crcs::Relative {
        w.append(4 * n);
    }
    w.align(16);
    let seg_end = w.b.len();
    let vaddr = |off: usize| base + (off - SEG) as u64;

    for (i, s) in syms.iter().enumerate() {
        let at = ksymtab + i * entry_size;
        let ns = if s.ns.is_some() {
            Some(vaddr(ns_at[i]))
        } else if o.empty_ns_string {
            empty_at.map(vaddr)
        } else {
            None
        };
        let targets = [Some(s.value), Some(vaddr(name_at[i])), ns];
        let fields = if matches!(o.shape, Shape::Prel12 | Shape::Abs3) {
            3
        } else {
            2
        };
        for (f, t) in targets.iter().take(fields).enumerate() {
            match o.shape {
                Shape::Prel12 | Shape::Prel8 => {
                    let slot = at + 4 * f;
                    let v = t.map_or(0, |t| t.wrapping_sub(vaddr(slot)) as u32);
                    w.u32(slot, v);
                }
                Shape::Abs3 | Shape::Abs2 => w.word(at + word * f, t.unwrap_or(0), wide),
            }
        }
        let slot = kcrctab + cw * i;
        match o.crcs {
            Crcs::Pointer if wide => w.u64(slot, u64::from(s.crc)),
            Crcs::Literal | Crcs::Pointer => w.u32(slot, s.crc),
            Crcs::Relative => {
                let target = crc_words + 4 * i;
                w.u32(target, s.crc);
                w.u32(slot, vaddr(target).wrapping_sub(vaddr(slot)) as u32);
            }
            Crcs::None | Crcs::Zero => {}
        }
        if o.split == Split::Flags {
            w.b[kflagstab + i] = u8::from(s.gpl);
        }
    }

    // Program header and ELF header.
    let phoff = if wide { 64 } else { 52 };
    let phsize = if wide { 56 } else { 32 };
    let len = (seg_end - SEG) as u64;
    w.b[..4].copy_from_slice(b"\x7fELF");
    w.b[4] = if wide { 2 } else { 1 };
    w.b[5] = if o.be { 2 } else { 1 };
    w.b[6] = 1;
    w.u16(16, 2);
    w.u16(18, o.machine);
    w.u32(20, 1);
    if wide {
        w.u64(24, base);
        w.u64(32, phoff as u64);
        w.u16(54, phsize);
        w.u16(56, 1);
        w.u32(phoff, 1);
        w.u32(phoff + 4, 5);
        w.u64(phoff + 8, SEG as u64);
        w.u64(phoff + 16, base);
        w.u64(phoff + 24, base & 0x7fff_ffff);
        w.u64(phoff + 32, len);
        w.u64(phoff + 40, len + BSS);
        w.u64(phoff + 48, 0x1000);
    } else {
        w.u32(24, base as u32);
        w.u32(28, phoff as u32);
        w.u16(42, phsize);
        w.u16(44, 1);
        w.u32(phoff, 1);
        w.u32(phoff + 4, SEG as u32);
        w.u32(phoff + 8, base as u32);
        w.u32(phoff + 12, (base & 0x3fff_ffff) as u32);
        w.u32(phoff + 16, len as u32);
        w.u32(phoff + 20, (len + BSS) as u32);
        w.u32(phoff + 24, 5);
        w.u32(phoff + 28, 0x1000);
    }

    if o.names != Names::Stripped {
        // (name, file offset, size) of the tables.
        let mut tables = vec![("__ksymtab", ksymtab, first * entry_size)];
        if o.split == Split::Two {
            tables.push((
                "__ksymtab_gpl",
                ksymtab + first * entry_size,
                (n - first) * entry_size,
            ));
        }
        if o.crcs != Crcs::None {
            tables.push(("__kcrctab", kcrctab, cw * first));
            if o.split == Split::Two {
                tables.push(("__kcrctab_gpl", kcrctab + cw * first, cw * (n - first)));
            }
        }
        if o.split == Split::Flags {
            tables.push(("__kflagstab", kflagstab, n));
        }
        tables.push(("__ksymtab_strings", strings, strings_len));
        sections(&mut w, o, &tables, &vaddr);
    }

    Image {
        bytes: w.b,
        syms,
        first,
        ksymtab,
        kcrctab,
        kflagstab,
        strings,
        strings_len,
        entry_size,
    }
}

struct Section {
    name: String,
    kind: u32,
    addr: u64,
    offset: usize,
    size: usize,
    link: u32,
    entsize: usize,
}

fn sections(w: &mut Out, o: Opts, tables: &[(&str, usize, usize)], vaddr: &dyn Fn(usize) -> u64) {
    let wide = o.bits == 64;
    let mut list = vec![Section {
        name: String::new(),
        kind: 0,
        addr: 0,
        offset: 0,
        size: 0,
        link: 0,
        entsize: 0,
    }];
    let plain = |name: &str, kind, addr, offset, size| Section {
        name: name.to_string(),
        kind,
        addr,
        offset,
        size,
        link: 0,
        entsize: 0,
    };
    if o.names == Names::Sections {
        for &(name, off, size) in tables {
            list.push(plain(name, 1, vaddr(off), off, size));
        }
    } else {
        list.push(plain(".rodata", 1, vaddr(SEG), SEG, 64));
        let mut strtab = vec![0u8];
        let symsize = if wide { 24 } else { 16 };
        let mut syms: Vec<(u32, u64)> = vec![(0, 0)];
        for &(name, off, size) in tables {
            for (prefix, value) in [("__start_", vaddr(off)), ("__stop_", vaddr(off + size))] {
                syms.push((strtab.len() as u32, value));
                strtab.extend_from_slice(format!("{prefix}{name}\0").as_bytes());
            }
        }
        w.align(8);
        let symoff = w.append(syms.len() * symsize);
        for (i, &(name, value)) in syms.iter().enumerate() {
            let at = symoff + i * symsize;
            w.u32(at, name);
            if wide {
                w.u64(at + 8, value);
            } else {
                w.u32(at + 4, value as u32);
            }
        }
        let stroff = w.append(strtab.len());
        w.b[stroff..].copy_from_slice(&strtab);
        let link = list.len() as u32 + 1;
        list.push(Section {
            name: ".symtab".to_string(),
            kind: 2,
            addr: 0,
            offset: symoff,
            size: syms.len() * symsize,
            link,
            entsize: symsize,
        });
        list.push(plain(".strtab", 3, 0, stroff, strtab.len()));
    }
    let mut names = vec![0u8];
    let mut name_at = Vec::new();
    list.push(plain(".shstrtab", 3, 0, 0, 0));
    for s in &list {
        name_at.push(names.len() as u32);
        names.extend_from_slice(s.name.as_bytes());
        names.push(0);
    }
    let at = w.append(names.len());
    w.b[at..].copy_from_slice(&names);
    let last = list.len() - 1;
    list[last].offset = at;
    list[last].size = names.len();

    w.align(8);
    let shsize = if wide { 64 } else { 40 };
    let shoff = w.append(list.len() * shsize);
    for (i, s) in list.iter().enumerate() {
        let at = shoff + i * shsize;
        w.u32(at, name_at[i]);
        w.u32(at + 4, s.kind);
        if wide {
            w.u64(at + 16, s.addr);
            w.u64(at + 24, s.offset as u64);
            w.u64(at + 32, s.size as u64);
            w.u32(at + 40, s.link);
            w.u64(at + 56, s.entsize as u64);
        } else {
            w.u32(at + 12, s.addr as u32);
            w.u32(at + 16, s.offset as u32);
            w.u32(at + 20, s.size as u32);
            w.u32(at + 24, s.link);
            w.u32(at + 36, s.entsize as u32);
        }
    }
    let (at_off, at_counts) = if wide { (40, 58) } else { (32, 46) };
    w.word(at_off, shoff as u64, wide);
    w.u16(at_counts, shsize as u16);
    w.u16(at_counts + 2, list.len() as u16);
    w.u16(at_counts + 4, last as u16);
}
