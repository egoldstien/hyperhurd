//! ROADMAP row `fat.read.file`: reading a file allocates nothing. A test binary of its own, because
//! the counting allocator's counters are process-wide.

#![allow(clippy::cast_possible_truncation, dead_code)]

#[path = "../../tests/common/mod.rs"]
mod common;

use common::K;
use common::img::Img;
use fatkit::volume::Volume;
use fatkit_allocprobe::counting_alloc::Counting;

#[global_allocator]
static ALLOC: Counting = Counting::new();

#[test]
fn reading_a_file_allocates_nothing() {
    let mut img = Img::new(K::F16, 5000, 1);
    img.chain(&[9, 5, 12]);
    let file = img.short(b"FILE    BIN", 0x20, 9, 1300);
    img.put_root(&[file]);
    let vol = Volume::open(img.src).unwrap();
    let entry = vol.resolve("file.bin").unwrap().unwrap();
    let mut buf = [0u8; 700];

    ALLOC.reset();
    assert_eq!(vol.read_file(&entry, 400, &mut buf).unwrap(), 700);
    let mut reader = vol.file_reader(&entry).unwrap();
    while reader.read(&mut buf).unwrap() != 0 {}
    assert_eq!(reader.position(), 1300);
    assert_eq!(ALLOC.stats().calls, 0);
}
