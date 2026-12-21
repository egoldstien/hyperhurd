//! Tests for the `fat.chain.*` rows of ROADMAP.md. Images are built by hand from `docs/sources.md` S12 to S14 and S34.

use fatkit::chain::{self, Chain, Link};
use fatkit::{Error, Geometry, Kind};

const SECTOR: u64 = 512;
const FAT_AT: u64 = SECTOR;

fn geom(kind: Kind, cluster_count: u32, fat_sectors: u64) -> Geometry {
    Geometry {
        kind,
        bytes_per_sector: 512,
        sectors_per_cluster: 1,
        fat_offset: FAT_AT,
        fat_bytes: fat_sectors * SECTOR,
        num_fats: 1,
        root_dir_offset: FAT_AT + fat_sectors * SECTOR,
        root_dir_bytes: 0,
        data_offset: FAT_AT + fat_sectors * SECTOR,
        cluster_count,
        root_cluster: 0,
        fsinfo_sector: 0,
    }
}

fn image(g: &Geometry) -> Vec<u8> {
    vec![0; usize::try_from(g.fat_offset + g.fat_bytes).unwrap()]
}

fn set16(img: &mut [u8], g: &Geometry, n: u32, value: u16) {
    let off = usize::try_from(g.fat_offset).unwrap() + usize::try_from(n).unwrap() * 2;
    img[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn set32(img: &mut [u8], g: &Geometry, n: u32, value: u32) {
    let off = usize::try_from(g.fat_offset).unwrap() + usize::try_from(n).unwrap() * 4;
    img[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn set12(img: &mut [u8], g: &Geometry, n: u32, value: u16) {
    let off = usize::try_from(g.fat_offset).unwrap() + usize::try_from(n + n / 2).unwrap();
    let mut word = u16::from_le_bytes([img[off], img[off + 1]]);
    if n & 1 == 1 {
        word = (word & 0x000F) | (value << 4);
    } else {
        word = (word & 0xF000) | (value & 0x0FFF);
    }
    img[off..off + 2].copy_from_slice(&word.to_le_bytes());
}

/// A FAT16 volume of 100 clusters (valid clusters 2..=101) with room for 100 entries.
fn fat16() -> (Geometry, Vec<u8>) {
    let g = geom(Kind::Fat16, 100, 1);
    let img = image(&g);
    (g, img)
}

fn collect(img: &[u8], g: &Geometry, first: u32) -> Vec<Result<u32, Error>> {
    Chain::new(img, g, first).collect()
}

#[test]
fn eoc_classification_per_kind() {
    // (kind, eoc threshold, bad value, a max_cluster below both)
    let cases = [
        (Kind::Fat12, 0x0FF8_u32, 0x0FF7_u32, 4084_u32),
        (Kind::Fat16, 0xFFF8, 0xFFF7, 65524),
        (Kind::Fat32, 0x0FFF_FFF8, 0x0FFF_FFF7, 1000),
    ];
    for (kind, eoc, bad, max) in cases {
        let c = |v| Link::classify(kind, max, v);
        assert_eq!(c(0), Link::Free, "{kind:?}");
        assert_eq!(c(1), Link::Invalid(1), "{kind:?}");
        assert_eq!(c(2), Link::Next(2), "{kind:?}");
        assert_eq!(c(max), Link::Next(max), "{kind:?}");
        assert_eq!(c(max + 1), Link::Invalid(max + 1), "{kind:?}");
        assert_eq!(c(bad - 1), Link::Invalid(bad - 1), "{kind:?}");
        assert_eq!(c(bad), Link::Bad, "{kind:?}");
        assert_eq!(c(eoc - 1), Link::Bad, "{kind:?}");
        assert_eq!(c(eoc), Link::Eoc, "{kind:?}");
        assert_eq!(c(eoc + 1), Link::Eoc, "{kind:?}");
    }
    // The top of each kind's range.
    assert_eq!(Link::classify(Kind::Fat12, 100, 0x0FFF), Link::Eoc);
    assert_eq!(Link::classify(Kind::Fat16, 100, 0xFFFF), Link::Eoc);
    assert_eq!(Link::classify(Kind::Fat32, 100, 0x0FFF_FFFF), Link::Eoc);
    // A FAT16 value that is EOC on FAT16 is a plain out-of-range value on FAT12's scale only if it
    // is below 0x0FF8; and 0x0FF8 is not EOC on FAT16.
    assert_eq!(
        Link::classify(Kind::Fat16, 100, 0x0FF8),
        Link::Invalid(0x0FF8)
    );
    assert_eq!(
        Link::classify(Kind::Fat32, 100, 0xFFF8),
        Link::Invalid(0xFFF8)
    );
}

#[test]
fn eoc_every_kind_ends_a_walk_with_its_own_marks() {
    // FAT12: chain 2 -> 3 (EOC 0xFF8) and 4 -> 5 (EOC 0xFFF).
    let g = geom(Kind::Fat12, 100, 1);
    let mut img = image(&g);
    set12(&mut img, &g, 2, 3);
    set12(&mut img, &g, 3, 0xFF8);
    set12(&mut img, &g, 4, 5);
    set12(&mut img, &g, 5, 0xFFF);
    assert_eq!(collect(&img, &g, 2), vec![Ok(2), Ok(3)]);
    assert_eq!(collect(&img, &g, 4), vec![Ok(4), Ok(5)]);
    // FAT16.
    let (g, mut img) = fat16();
    set16(&mut img, &g, 2, 3);
    set16(&mut img, &g, 3, 0xFFF8);
    set16(&mut img, &g, 4, 0xFFFF);
    assert_eq!(collect(&img, &g, 2), vec![Ok(2), Ok(3)]);
    assert_eq!(collect(&img, &g, 4), vec![Ok(4)]);
    // FAT32, with garbage in the reserved top bits.
    let g = geom(Kind::Fat32, 100, 1);
    let mut img = image(&g);
    set32(&mut img, &g, 2, 0xA000_0003);
    set32(&mut img, &g, 3, 0xFFFF_FFF8);
    set32(&mut img, &g, 4, 0x0FFF_FFFF);
    assert_eq!(collect(&img, &g, 2), vec![Ok(2), Ok(3)]);
    assert_eq!(collect(&img, &g, 4), vec![Ok(4)]);
}

#[test]
fn eoc_a_value_just_below_the_threshold_is_not_a_chain_end() {
    // 0xFFF7 is the bad value, not EOC: a chain through it is corrupt rather than ended.
    let (g, mut img) = fat16();
    set16(&mut img, &g, 2, 0xFFF7);
    assert_eq!(
        collect(&img, &g, 2),
        vec![Ok(2), Err(Error::Corrupt("bad cluster in a chain"))]
    );
}

#[test]
fn eoc_free_in_chain_is_corruption() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 2, 3);
    set16(&mut img, &g, 3, 4);
    // Entry 4 stays 0: free. The walk yields 2, 3, 4, then reads 4's entry and refuses it.
    assert_eq!(
        collect(&img, &g, 2),
        vec![
            Ok(2),
            Ok(3),
            Ok(4),
            Err(Error::Corrupt("free cluster in a chain"))
        ]
    );
    // A first cluster that is itself free is a one-cluster walk, then corruption (never read through).
    let walk = collect(&img, &g, 7);
    assert_eq!(
        walk,
        vec![Ok(7), Err(Error::Corrupt("free cluster in a chain"))]
    );
}

#[test]
fn eoc_bad_cluster_in_chain_is_corruption() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 2, 3);
    set16(&mut img, &g, 3, 0xFFF7);
    assert_eq!(
        collect(&img, &g, 2),
        vec![Ok(2), Ok(3), Err(Error::Corrupt("bad cluster in a chain"))]
    );
    // FAT32 bad value, and FAT12.
    let g32 = geom(Kind::Fat32, 100, 1);
    let mut img32 = image(&g32);
    set32(&mut img32, &g32, 2, 0x0FFF_FFF7);
    assert_eq!(
        collect(&img32, &g32, 2),
        vec![Ok(2), Err(Error::Corrupt("bad cluster in a chain"))]
    );
    let g12 = geom(Kind::Fat12, 100, 1);
    let mut img12 = image(&g12);
    set12(&mut img12, &g12, 2, 0xFF7);
    assert_eq!(
        collect(&img12, &g12, 2),
        vec![Ok(2), Err(Error::Corrupt("bad cluster in a chain"))]
    );
}

#[test]
fn eoc_invalid_entries_in_chain_are_corruption() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 2, 1); // reserved value 1
    set16(&mut img, &g, 3, 102); // one past max_cluster (101)
    set16(&mut img, &g, 4, 0xFF00); // reserved range, neither bad nor EOC
    for first in [2, 3, 4] {
        assert_eq!(
            collect(&img, &g, first),
            vec![Ok(first), Err(Error::Corrupt("invalid entry in a chain"))]
        );
    }
}

#[test]
fn walk_self_loop_is_a_cycle() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 5, 5);
    // Brent: the first cluster is the mark, and the next visit of it is the cycle. The repeat is not yielded.
    assert_eq!(
        collect(&img, &g, 5),
        vec![Ok(5), Err(Error::Corrupt("cycle"))]
    );
    assert_eq!(
        chain::chain_len(&img[..], &g, 5),
        Err(Error::Corrupt("cycle"))
    );
    assert_eq!(
        chain::cluster_at(&img[..], &g, 5, 50),
        Err(Error::Corrupt("cycle"))
    );
}

#[test]
fn walk_two_cycle_is_a_cycle() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 6, 7);
    set16(&mut img, &g, 7, 6);
    assert_eq!(
        collect(&img, &g, 6),
        vec![Ok(6), Ok(7), Err(Error::Corrupt("cycle"))]
    );
}

#[test]
fn walk_loop_onto_earlier_cluster_is_a_cycle() {
    let (g, mut img) = fat16();
    // 2 -> 3 -> 4 -> 5 -> 3: a tail then a loop (the rho shape).
    set16(&mut img, &g, 2, 3);
    set16(&mut img, &g, 3, 4);
    set16(&mut img, &g, 4, 5);
    set16(&mut img, &g, 5, 3);
    let walk = collect(&img, &g, 2);
    // The mark moves to 2, then 4; the walk is stopped when 4 comes round again.
    assert_eq!(
        walk,
        vec![
            Ok(2),
            Ok(3),
            Ok(4),
            Ok(5),
            Ok(3),
            Err(Error::Corrupt("cycle"))
        ]
    );
}

/// Link `tail` clusters from 2 into a loop of `cycle` clusters and walk it; returns the clusters yielded
/// before the error, after checking that the error is the cycle.
fn looping_walk(tail: u32, cycle: u32) -> u32 {
    let count = 1000;
    let g = geom(Kind::Fat16, count, 8);
    let mut img = image(&g);
    let total = tail + cycle;
    for i in 0..total {
        let next = if i + 1 == total { 2 + tail } else { 3 + i };
        set16(&mut img, &g, 2 + i, u16::try_from(next).unwrap());
    }
    let walk = collect(&img, &g, 2);
    assert_eq!(walk.last(), Some(&Err(Error::Corrupt("cycle"))));
    let yielded = u32::try_from(walk.len() - 1).unwrap();
    assert!(walk[..walk.len() - 1].iter().all(Result::is_ok));
    // The walk follows the chain in order up to the stop, so a repeat can only be a loop cluster coming round.
    for (i, r) in walk[..walk.len() - 1].iter().enumerate() {
        let i = u32::try_from(i).unwrap();
        let want = if i < total {
            2 + i
        } else {
            2 + tail + (i - tail) % cycle
        };
        assert_eq!(*r, Ok(want));
    }
    yielded
}

#[test]
fn walk_cycle_is_found_within_a_bound_of_tail_and_cycle() {
    // At most 2 * max(tail, cycle) + cycle clusters are yielded (and always fewer than the volume's 1000).
    for tail in [0, 1, 2, 3, 7, 31, 100, 300] {
        for cycle in [1, 2, 3, 5, 16, 64, 200] {
            let yielded = looping_walk(tail, cycle);
            let bound = 2 * tail.max(cycle) + cycle;
            assert!(
                yielded <= bound,
                "tail {tail} cycle {cycle}: {yielded} yielded, bound {bound}"
            );
        }
    }
}

#[test]
fn walk_long_valid_chain_is_never_taken_for_a_cycle() {
    // Distinct clusters never equal the mark: a chain through every even cluster, then every odd one.
    let count = 20_000_u32;
    let g = geom(Kind::Fat16, count, 79);
    let mut img = image(&g);
    let order: Vec<u32> = (2..=count + 1)
        .filter(|n| n % 2 == 0)
        .chain((2..=count + 1).filter(|n| n % 2 == 1))
        .collect();
    for w in order.windows(2) {
        set16(&mut img, &g, w[0], u16::try_from(w[1]).unwrap());
    }
    set16(&mut img, &g, *order.last().unwrap(), 0xFFFF);
    let walked: Vec<u32> = Chain::new(&img[..], &g, 2).map(Result::unwrap).collect();
    assert_eq!(walked, order);
    assert_eq!(chain::chain_len(&img[..], &g, 2), Ok(count));
}

#[test]
fn walk_chain_of_exactly_cluster_count_clusters_is_valid() {
    // 100 clusters, the whole volume: 2 -> 3 -> ... -> 101 -> EOC.
    let (g, mut img) = fat16();
    for n in 2..=100 {
        set16(&mut img, &g, n, u16::try_from(n + 1).unwrap());
    }
    set16(&mut img, &g, 101, 0xFFFF);
    let walk = collect(&img, &g, 2);
    assert_eq!(walk.len(), 100);
    assert!(walk.iter().all(Result::is_ok));
    assert_eq!(walk[99], Ok(101));
    assert_eq!(chain::chain_len(&img[..], &g, 2), Ok(100));

    // One longer than the volume can hold: 101 points back to 2. Exactly 100 clusters are yielded
    // and then the cycle is reported.
    set16(&mut img, &g, 101, 2);
    let walk = collect(&img, &g, 2);
    assert_eq!(walk.len(), 101);
    assert_eq!(walk[99], Ok(101));
    assert_eq!(walk[100], Err(Error::Corrupt("cycle")));
}

#[test]
fn walk_ends_after_one_error() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 2, 0xFFF7);
    let mut walk = Chain::new(&img[..], &g, 2);
    assert_eq!(walk.next(), Some(Ok(2)));
    assert!(matches!(walk.next(), Some(Err(_))));
    assert_eq!(walk.next(), None);
    assert_eq!(walk.next(), None);
}

#[test]
fn walk_zero_first_cluster_is_an_empty_chain() {
    let (g, img) = fat16();
    assert_eq!(collect(&img, &g, 0), vec![]);
    assert_eq!(chain::chain_len(&img[..], &g, 0), Ok(0));
    assert_eq!(chain::cluster_at(&img[..], &g, 0, 0), Ok(None));
}

#[test]
fn walk_cluster_below_two_or_past_end_refused() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 101, 0xFFFF);
    // 101 is max_cluster: valid. 1, 102 and u32::MAX are refused with exactly one error.
    assert_eq!(collect(&img, &g, 101), vec![Ok(101)]);
    for first in [1, 102, 103, 1 << 31, u32::MAX] {
        assert_eq!(
            collect(&img, &g, first),
            vec![Err(Error::Corrupt("first cluster outside the data area"))],
            "first {first}"
        );
    }
    // The same through the entry that leads out of the data area: 2 -> 102 is invalid, not a read.
    set16(&mut img, &g, 2, 102);
    assert_eq!(
        collect(&img, &g, 2),
        vec![Ok(2), Err(Error::Corrupt("invalid entry in a chain"))]
    );
    // link() refuses clusters 0, 1 and past the end without touching the FAT.
    for n in [0, 1, 102, u32::MAX] {
        assert_eq!(
            chain::link(&img[..], &g, n),
            Err(Error::Invalid("cluster number"))
        );
    }
    assert_eq!(chain::link(&img[..], &g, 101), Ok(Link::Eoc));
    assert_eq!(chain::link(&img[..], &g, 2), Ok(Link::Invalid(102)));
}

#[test]
fn walk_source_ending_mid_chain_is_truncated_once() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 2, 3);
    set16(&mut img, &g, 3, 4);
    // The source stops right after entry 3: entry 4 is unreadable.
    let cut = usize::try_from(g.fat_offset).unwrap() + 8;
    let short = &img[..cut];
    assert_eq!(
        collect(short, &g, 2),
        vec![Ok(2), Ok(3), Ok(4), Err(Error::Truncated)]
    );
}

#[test]
fn walk_cluster_at_chain_len_and_at_least() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 10, 20);
    set16(&mut img, &g, 20, 30);
    set16(&mut img, &g, 30, 0xFFFF);
    let src = &img[..];
    assert_eq!(chain::cluster_at(src, &g, 10, 0), Ok(Some(10)));
    assert_eq!(chain::cluster_at(src, &g, 10, 1), Ok(Some(20)));
    assert_eq!(chain::cluster_at(src, &g, 10, 2), Ok(Some(30)));
    assert_eq!(chain::cluster_at(src, &g, 10, 3), Ok(None));
    assert_eq!(chain::cluster_at(src, &g, 10, u32::MAX), Ok(None));
    assert_eq!(chain::chain_len(src, &g, 10), Ok(3));
    assert_eq!(chain::chain_at_least(src, &g, 10, 0), Ok(true));
    assert_eq!(chain::chain_at_least(src, &g, 10, 3), Ok(true));
    assert_eq!(chain::chain_at_least(src, &g, 10, 4), Ok(false));
    assert_eq!(chain::chain_at_least(src, &g, 0, 1), Ok(false));
    assert_eq!(chain::chain_at_least(src, &g, 0, 0), Ok(true));
}

#[test]
fn walk_at_least_reads_no_entry_it_does_not_need() {
    let (g, mut img) = fat16();
    set16(&mut img, &g, 10, 20);
    set16(&mut img, &g, 20, 0xFFF7); // 20's entry is bad
    // Two clusters (10, 20) are enough; 20's entry is never read, so the answer is true.
    assert_eq!(chain::chain_at_least(&img[..], &g, 10, 2), Ok(true));
    assert_eq!(chain::cluster_at(&img[..], &g, 10, 1), Ok(Some(20)));
    // A third would need 20's entry.
    assert_eq!(
        chain::chain_at_least(&img[..], &g, 10, 3),
        Err(Error::Corrupt("bad cluster in a chain"))
    );
    assert_eq!(
        chain::chain_len(&img[..], &g, 10),
        Err(Error::Corrupt("bad cluster in a chain"))
    );
    // And a source that ends right after entry 10 still answers "at least 2" without reading 20.
    let cut = usize::try_from(g.fat_offset).unwrap() + 22;
    assert_eq!(chain::chain_at_least(&img[..cut], &g, 10, 2), Ok(true));
}

#[test]
fn walk_long_chain_does_not_allocate() {
    // `unsafe` is forbidden crate-wide (tests included), so a counting allocator is not available.
    // The proof is structural: the walk is a fixed-size value, the module names no allocating type,
    // and a chain of 60000 clusters is walked through it.
    assert!(std::mem::size_of::<Chain<'_, [u8]>>() <= 128);
    let src = include_str!("../src/chain.rs");
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for word in [
        "Vec", "Box", "String", "alloc", "Rc", "Arc", "BTree", "HashMap",
    ] {
        assert!(!code.contains(word), "src/chain.rs mentions {word}");
    }
    let count = 60_000_u32;
    let g = geom(Kind::Fat16, count, 235);
    let mut img = image(&g);
    for n in 2..=count {
        set16(&mut img, &g, n, u16::try_from(n + 1).unwrap());
    }
    set16(&mut img, &g, count + 1, 0xFFFF);
    assert_eq!(chain::chain_len(&img[..], &g, 2), Ok(count));
    assert_eq!(
        chain::cluster_at(&img[..], &g, 2, count - 1),
        Ok(Some(count + 1))
    );
    // A cycle over the same volume is found by counting, not by remembering clusters.
    set16(&mut img, &g, count + 1, 2);
    assert_eq!(
        chain::chain_len(&img[..], &g, 2),
        Err(Error::Corrupt("cycle"))
    );
}
