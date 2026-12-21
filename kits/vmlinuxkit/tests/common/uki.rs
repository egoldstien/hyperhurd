//! An independent emitter for PE images carrying UKI sections. Field offsets are typed from the Microsoft PE format
//! document (COFF file header, PE32+ optional header, section table), not from the crate's reader.
#![allow(dead_code)]

/// One section to emit.
pub struct Sec {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    /// `VirtualSize` when it should differ from the data length.
    pub virt: Option<u32>,
}

pub fn sec(name: &str, data: &[u8]) -> Sec {
    Sec {
        name: name.as_bytes().to_vec(),
        data: data.to_vec(),
        virt: None,
    }
}

/// The emitted image and where each section's bytes landed.
pub struct Built {
    pub bytes: Vec<u8>,
    /// File offset of each section's data, in order.
    pub offsets: Vec<usize>,
}

const PE_AT: usize = 0x80;
const OPT_SIZE: usize = 0xf0;
const TABLE_AT: usize = PE_AT + 4 + 20 + OPT_SIZE;
const FILE_ALIGN: usize = 0x200;

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

pub fn build(machine: u16, secs: &[Sec]) -> Built {
    let data_at = (TABLE_AT + secs.len() * 40).div_ceil(FILE_ALIGN) * FILE_ALIGN;
    let mut offsets = Vec::new();
    let mut total = data_at;
    for s in secs {
        offsets.push(total);
        total += s.data.len().div_ceil(FILE_ALIGN).max(1) * FILE_ALIGN;
    }
    let mut b = vec![0u8; total];
    put(&mut b, 0, b"MZ");
    put(&mut b, 0x3c, &u32::try_from(PE_AT).unwrap().to_le_bytes());
    put(&mut b, PE_AT, b"PE\0\0");
    let coff = PE_AT + 4;
    put(&mut b, coff, &machine.to_le_bytes());
    put(
        &mut b,
        coff + 2,
        &u16::try_from(secs.len()).unwrap().to_le_bytes(),
    );
    put(
        &mut b,
        coff + 16,
        &u16::try_from(OPT_SIZE).unwrap().to_le_bytes(),
    );
    put(&mut b, coff + 18, &0x0022u16.to_le_bytes());
    let opt = coff + 20;
    put(&mut b, opt, &0x20bu16.to_le_bytes());
    put(&mut b, opt + 16, &0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    put(&mut b, opt + 68, &10u16.to_le_bytes()); // Subsystem: EFI application
    for (i, s) in secs.iter().enumerate() {
        let h = TABLE_AT + i * 40;
        assert!(s.name.len() <= 8);
        put(&mut b, h, &s.name);
        let virt = s.virt.unwrap_or(u32::try_from(s.data.len()).unwrap());
        put(&mut b, h + 8, &virt.to_le_bytes());
        put(
            &mut b,
            h + 12,
            &(0x1000u32 * (u32::try_from(i).unwrap() + 1)).to_le_bytes(),
        );
        let raw = s.data.len().div_ceil(FILE_ALIGN).max(1) * FILE_ALIGN;
        put(&mut b, h + 16, &u32::try_from(raw).unwrap().to_le_bytes());
        put(
            &mut b,
            h + 20,
            &u32::try_from(offsets[i]).unwrap().to_le_bytes(),
        );
        put(&mut b, h + 36, &0x4000_0040u32.to_le_bytes());
        put(&mut b, offsets[i], &s.data);
    }
    Built { bytes: b, offsets }
}
