//! Hand-built images for the tests. The offsets below are typed from the field tables in
//! `docs/facts-boot.md` (read from the kernel's boot documentation), not taken from the crate's code,
//! so a test checks the crate against the description rather than against itself.
#![allow(dead_code)]

pub fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

/// Parameters of a synthetic x86 `bzImage`.
pub struct Bz<'a> {
    pub protocol: u16,
    pub setup_sects: u8,
    pub loader: u8,
    pub loadflags: u8,
    pub xloadflags: u16,
    pub version_ptr: u16,
    pub version: &'a [u8],
    pub payload_offset: u32,
    pub payload: &'a [u8],
    /// `payload_length` as written, which a test can make lie.
    pub payload_length: Option<u32>,
    pub efi_stub: Option<u16>,
}

impl Default for Bz<'_> {
    fn default() -> Self {
        Bz {
            protocol: 0x020f,
            setup_sects: 15,
            loader: 0xff,
            loadflags: 0x01,
            xloadflags: 0x01,
            version_ptr: 0x1c00,
            version: b"6.1.0-test (builder@host) #1 SMP",
            payload_offset: 0x40,
            payload: &[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0xaa, 0xbb],
            payload_length: None,
            efi_stub: None,
        }
    }
}

impl Bz<'_> {
    pub fn build(&self) -> Vec<u8> {
        let sects = if self.setup_sects == 0 {
            4
        } else {
            usize::from(self.setup_sects)
        };
        let start = (sects + 1) * 512;
        let total = start + self.payload_offset as usize + self.payload.len();
        let mut b = vec![0u8; total.max(0x300)];
        b[0x1f1] = self.setup_sects;
        put(&mut b, 0x1f4, &0x0001_2345u32.to_le_bytes()); // syssize
        put(&mut b, 0x1fe, &[0x55, 0xaa]);
        put(&mut b, 0x200, &[0xeb, 0x66]);
        put(&mut b, 0x202, b"HdrS");
        put(&mut b, 0x206, &self.protocol.to_le_bytes());
        put(&mut b, 0x20e, &self.version_ptr.to_le_bytes());
        b[0x210] = self.loader;
        b[0x211] = self.loadflags;
        put(&mut b, 0x214, &0x0010_0000u32.to_le_bytes()); // code32_start
        put(&mut b, 0x230, &0x0100_0000u32.to_le_bytes()); // kernel_alignment
        b[0x234] = 1; // relocatable_kernel
        b[0x235] = 21; // min_alignment
        put(&mut b, 0x236, &self.xloadflags.to_le_bytes());
        put(&mut b, 0x238, &2047u32.to_le_bytes()); // cmdline_size
        put(&mut b, 0x23c, &2u32.to_le_bytes()); // hardware_subarch
        put(&mut b, 0x248, &self.payload_offset.to_le_bytes());
        let len = self
            .payload_length
            .unwrap_or_else(|| u32::try_from(self.payload.len()).unwrap());
        put(&mut b, 0x24c, &len.to_le_bytes());
        put(&mut b, 0x258, &0x0100_0000u64.to_le_bytes()); // pref_address
        put(&mut b, 0x260, &0x0200_0000u32.to_le_bytes()); // init_size
        put(&mut b, 0x264, &0x0000_1000u32.to_le_bytes()); // handover_offset
        put(&mut b, 0x268, &0x0000_2000u32.to_le_bytes()); // kernel_info_offset
        let vptr = 0x200 + usize::from(self.version_ptr);
        if self.version_ptr != 0 && vptr + self.version.len() < b.len() {
            put(&mut b, vptr, self.version);
        }
        put(&mut b, start + self.payload_offset as usize, self.payload);
        if let Some(machine) = self.efi_stub {
            put(&mut b, 0, b"MZ");
            put(&mut b, 0x3c, &0x40u32.to_le_bytes());
            put(&mut b, 0x40, b"PE\0\0");
            put(&mut b, 0x44, &machine.to_le_bytes());
        }
        b
    }
}

/// A 64-byte arm64 header with the given fields.
pub fn arm64(text_offset: u64, image_size: u64, flags: u64, pe_offset: u32) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    put(&mut b, 8, &text_offset.to_le_bytes());
    put(&mut b, 0x10, &image_size.to_le_bytes());
    put(&mut b, 0x18, &flags.to_le_bytes());
    put(&mut b, 0x38, b"ARM\x64");
    put(&mut b, 0x3c, &pe_offset.to_le_bytes());
    b
}

/// A bare 64-byte ELF header; `class` 1 or 2, `data` 1 or 2.
pub fn elf(class: u8, data: u8, e_type: u16, machine: u16, entry: u64) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    put(&mut b, 0, b"\x7fELF");
    b[4] = class;
    b[5] = data;
    b[6] = 1;
    let be = data == 2;
    let u16b = |v: u16| if be { v.to_be_bytes() } else { v.to_le_bytes() };
    put(&mut b, 16, &u16b(e_type));
    put(&mut b, 18, &u16b(machine));
    if class == 2 {
        let e = if be {
            entry.to_be_bytes()
        } else {
            entry.to_le_bytes()
        };
        put(&mut b, 24, &e);
    } else {
        let e32 = u32::try_from(entry).unwrap();
        let e = if be {
            e32.to_be_bytes()
        } else {
            e32.to_le_bytes()
        };
        put(&mut b, 24, &e);
    }
    b
}

/// A DOS stub with `MZ`, `e_lfanew` at 0x3C and a COFF machine, `signature_ok` false for a bad `PE` tag.
pub fn pe(machine: u16, lfanew: u32, signature_ok: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x100];
    put(&mut b, 0, b"MZ");
    put(&mut b, 0x3c, &lfanew.to_le_bytes());
    let at = lfanew as usize;
    if at + 6 <= b.len() {
        put(&mut b, at, if signature_ok { b"PE\0\0" } else { b"PX\0\0" });
        put(&mut b, at + 4, &machine.to_le_bytes());
    }
    b
}

/// Leaks a built image so a `Report` that borrows it can outlive the expression (tests only).
pub fn leak(v: Vec<u8>) -> &'static [u8] {
    Box::leak(v.into_boxed_slice())
}
