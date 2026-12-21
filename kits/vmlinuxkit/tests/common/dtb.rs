//! A flattened-devicetree emitter for the tests. It is written from the field tables of the Devicetree
//! Specification v0.4, chapter 5 (`docs/sources.md`), and shares no code with the crate's reader.
#![allow(dead_code)]

pub enum Item {
    Prop(String, Vec<u8>),
    Node(String, Vec<Item>),
}

pub fn node(name: &str, items: Vec<Item>) -> Item {
    Item::Node(name.to_string(), items)
}

pub fn prop(name: &str, value: &[u8]) -> Item {
    Item::Prop(name.to_string(), value.to_vec())
}

pub fn pstr(name: &str, s: &str) -> Item {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    Item::Prop(name.to_string(), v)
}

pub fn pstrs(name: &str, s: &[&str]) -> Item {
    let mut v = Vec::new();
    for x in s {
        v.extend_from_slice(x.as_bytes());
        v.push(0);
    }
    Item::Prop(name.to_string(), v)
}

pub fn pu32(name: &str, n: u32) -> Item {
    Item::Prop(name.to_string(), n.to_be_bytes().to_vec())
}

pub fn pu64(name: &str, n: u64) -> Item {
    Item::Prop(name.to_string(), n.to_be_bytes().to_vec())
}

pub struct Opts {
    pub version: u32,
    pub last_comp: u32,
    /// Put an `FDT_NOP` before every token.
    pub nops: bool,
    pub rsv: Vec<(u64, u64)>,
    /// Zero bytes between the blocks (a multiple of 8) and after the last one.
    pub gap: usize,
    /// Bytes appended after `totalsize`.
    pub store: Vec<u8>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            version: 17,
            last_comp: 16,
            nops: false,
            rsv: Vec::new(),
            gap: 0,
            store: Vec::new(),
        }
    }
}

fn be32(v: &mut Vec<u8>, n: u32) {
    v.extend_from_slice(&n.to_be_bytes());
}

fn pad4(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}

struct Emit {
    st: Vec<u8>,
    strings: Vec<u8>,
    names: Vec<(String, u32)>,
    nops: bool,
}

impl Emit {
    fn tok(&mut self, t: u32) {
        if self.nops {
            be32(&mut self.st, 4);
        }
        be32(&mut self.st, t);
    }

    fn name_off(&mut self, n: &str) -> u32 {
        if let Some((_, o)) = self.names.iter().find(|(k, _)| k == n) {
            return *o;
        }
        let o = u32::try_from(self.strings.len()).unwrap();
        self.strings.extend_from_slice(n.as_bytes());
        self.strings.push(0);
        self.names.push((n.to_string(), o));
        o
    }

    fn item(&mut self, it: &Item) {
        match it {
            Item::Prop(n, v) => {
                let off = self.name_off(n);
                self.tok(3);
                be32(&mut self.st, u32::try_from(v.len()).unwrap());
                be32(&mut self.st, off);
                self.st.extend_from_slice(v);
                pad4(&mut self.st);
            }
            Item::Node(n, kids) => {
                self.tok(1);
                self.st.extend_from_slice(n.as_bytes());
                self.st.push(0);
                pad4(&mut self.st);
                // The format puts properties before children.
                for k in kids.iter().filter(|k| matches!(k, Item::Prop(..))) {
                    self.item(k);
                }
                for k in kids.iter().filter(|k| matches!(k, Item::Node(..))) {
                    self.item(k);
                }
                self.tok(2);
            }
        }
    }
}

pub fn build(root: &Item, o: &Opts) -> Vec<u8> {
    let mut e = Emit {
        st: Vec::new(),
        strings: Vec::new(),
        names: Vec::new(),
        nops: o.nops,
    };
    e.item(root);
    e.tok(9);
    let mut rsv = Vec::new();
    for (a, s) in &o.rsv {
        rsv.extend_from_slice(&a.to_be_bytes());
        rsv.extend_from_slice(&s.to_be_bytes());
    }
    rsv.extend_from_slice(&[0u8; 16]);

    let off_rsv = 40usize;
    let off_st = off_rsv + rsv.len() + o.gap;
    let off_str = off_st + e.st.len() + o.gap;
    let total = off_str + e.strings.len() + o.gap;
    let mut b = Vec::new();
    for w in [
        0xd00d_feedu32,
        u32::try_from(total).unwrap(),
        u32::try_from(off_st).unwrap(),
        u32::try_from(off_str).unwrap(),
        u32::try_from(off_rsv).unwrap(),
        o.version,
        o.last_comp,
        0, // boot_cpuid_phys
        u32::try_from(e.strings.len()).unwrap(),
        u32::try_from(e.st.len()).unwrap(),
    ] {
        be32(&mut b, w);
    }
    b.extend_from_slice(&rsv);
    b.resize(off_st, 0);
    b.extend_from_slice(&e.st);
    b.resize(off_str, 0);
    b.extend_from_slice(&e.strings);
    b.resize(total, 0);
    b.extend_from_slice(&o.store);
    b
}

/// Overwrite one header word of a built blob.
pub fn set_word(b: &mut [u8], index: usize, v: u32) {
    b[index * 4..index * 4 + 4].copy_from_slice(&v.to_be_bytes());
}
