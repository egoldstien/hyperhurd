//! Synthesised Microsoft cabinets for tests, written from the CFHEADER, CFFOLDER, CFFILE and CFDATA layouts and MSZIP
//! framing (`CK` then RFC 1951 blocks). No cabinet is vendored and nothing here uses `cabkit`.

#![allow(dead_code)]

/// How the single folder's blocks are made.
#[derive(Clone, Copy)]
pub enum Kind {
    /// typeCompress 0.
    Stored,
    /// typeCompress 1, each block one stored RFC 1951 block.
    Mszip,
    /// typeCompress 1, each block a fixed-Huffman stream of two zero literals and 127 matches of 258 bytes at distance
    /// one: 32 KiB of zeros from about 210 bytes.
    Bomb,
}

fn le16(v: usize) -> [u8; 2] {
    u16::try_from(v).unwrap().to_le_bytes()
}

fn le32(v: usize) -> [u8; 4] {
    u32::try_from(v).unwrap().to_le_bytes()
}

/// RFC 1951 fixed-Huffman bits, packed least-significant first.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    used: u32,
}

impl Bits {
    fn bit(&mut self, bit: bool) {
        if self.used % 8 == 0 {
            self.bytes.push(0);
        }
        if bit {
            *self.bytes.last_mut().unwrap() |= 1 << (self.used % 8);
        }
        self.used += 1;
    }

    /// Header fields and extra bits go least-significant bit first.
    fn field(&mut self, value: u32, count: u32) {
        for i in 0..count {
            self.bit(value >> i & 1 == 1);
        }
    }

    /// Huffman codes go most-significant bit first.
    fn code(&mut self, value: u32, count: u32) {
        for i in (0..count).rev() {
            self.bit(value >> i & 1 == 1);
        }
    }
}

/// One MSZIP block (`CK` and a deflate stream) that inflates to 32 KiB of zeros.
fn bomb_block() -> Vec<u8> {
    let mut bits = Bits::default();
    bits.field(1, 1); // BFINAL
    bits.field(1, 2); // BTYPE 01, fixed Huffman
    for _ in 0..2 {
        bits.code(0x30, 8); // literal 0
    }
    for _ in 0..127 {
        bits.code(0xC5, 8); // length code 285: 258 bytes
        bits.code(0, 5); // distance code 0: one back
    }
    bits.code(0, 7); // end of block
    let mut block = b"CK".to_vec();
    block.extend(bits.bytes);
    block
}

/// A cabinet with one folder holding `files` one after another.
///
/// `declared` overrides the size each CFFILE claims, so that a lie can be told.
pub fn cabinet(kind: Kind, files: &[(&str, &[u8])], declared: Option<usize>) -> Vec<u8> {
    let mut stream = Vec::new();
    let mut entries = Vec::new();
    for (name, data) in files {
        let size = declared.unwrap_or(data.len());
        entries.extend(le32(size));
        entries.extend(le32(stream.len()));
        entries.extend(le16(0)); // folder 0
        entries.extend(le16(0x5A21)); // date
        entries.extend(le16(0x6000)); // time
        entries.extend(le16(0x20)); // archive
        entries.extend(name.bytes());
        entries.push(0);
        stream.extend_from_slice(data);
    }
    let mut blocks = Vec::new();
    let mut count = 0;
    let chunks: Vec<&[u8]> = if let Kind::Bomb = kind {
        // Files are ignored: the folder is as many zero blocks as the first file's length asks for.
        let n = files[0].1.len().div_ceil(32 * 1024);
        vec![&[][..]; n]
    } else {
        stream.chunks(32 * 1024).collect()
    };
    for chunk in chunks {
        let (payload, uncompressed) = match kind {
            Kind::Stored => (chunk.to_vec(), chunk.len()),
            Kind::Mszip => {
                let mut p = b"CK".to_vec();
                p.push(1); // BFINAL, stored
                p.extend(le16(chunk.len()));
                p.extend(le16(chunk.len() ^ 0xFFFF));
                p.extend_from_slice(chunk);
                (p, chunk.len())
            }
            Kind::Bomb => (bomb_block(), 32 * 1024),
        };
        blocks.extend(le32(0)); // no checksum
        blocks.extend(le16(payload.len()));
        blocks.extend(le16(uncompressed));
        blocks.extend(payload);
        count += 1;
    }
    let files_at = 36 + 8;
    let data_at = files_at + entries.len();
    let total = data_at + blocks.len();
    let mut cab = b"MSCF".to_vec();
    cab.extend(le32(0));
    cab.extend(le32(total));
    cab.extend(le32(0));
    cab.extend(le32(files_at));
    cab.extend(le32(0));
    cab.extend([3, 1]); // version 1.3
    cab.extend(le16(1)); // folders
    cab.extend(le16(files.len()));
    cab.extend(le16(0)); // flags
    cab.extend(le16(0x1234)); // set id
    cab.extend(le16(0)); // cabinet number
    cab.extend(le32(data_at));
    cab.extend(le16(count));
    cab.extend(le16(match kind {
        Kind::Stored => 0,
        Kind::Mszip | Kind::Bomb => 1,
    }));
    cab.extend(entries);
    cab.extend(blocks);
    cab
}

/// A Big MSF file whose PDBI stream carries `guid` and age 1, padded to about 100 KiB.
pub fn pdb(guid: [u8; 16]) -> Vec<u8> {
    const PAGE: usize = 512;
    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }
    fn place(file: &mut Vec<u8>, data: &[u8]) -> Vec<u32> {
        data.chunks(PAGE)
            .map(|chunk| {
                let page = u32::try_from(file.len() / PAGE).unwrap();
                file.extend_from_slice(chunk);
                file.resize(file.len().next_multiple_of(PAGE), 0);
                page
            })
            .collect()
    }
    let mut pdbi = words(&[20_000_404, 0x5566_7788, 1]);
    pdbi.extend(guid);
    let mut file = vec![0; 3 * PAGE];
    let stream_pages = place(&mut file, &pdbi);
    let mut directory = words(&[2, 0, u32::try_from(pdbi.len()).unwrap()]);
    directory.extend(words(&stream_pages));
    let dir_pages = place(&mut file, &directory);
    let map_pages = place(&mut file, &words(&dir_pages));
    let mut head = pdbkit::pdb::BIG_MAGIC.to_vec();
    head.extend(words(&[
        u32::try_from(PAGE).unwrap(),
        1,
        u32::try_from(file.len() / PAGE).unwrap(),
        u32::try_from(directory.len()).unwrap(),
        0,
    ]));
    head.extend(words(&map_pages));
    file[..head.len()].copy_from_slice(&head);
    file.resize(file.len() + 100_000, 7);
    file
}
