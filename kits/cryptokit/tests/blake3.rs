//! BLAKE3 (C2SP specification at commit 09f3e51): the appendix's two worked examples are checked inside the module (the
//! compress outputs of the trace); here the whole of the algorithm is checked against oracle data from the python
//! `blake3` package (clearly oracle data, `tests/data/blake3_oracle.tsv`), for lengths around every chunk and tree
//! boundary, in all three modes, with 131 octets of output (two blocks and a partial third).

#![cfg(feature = "blake3")]

use cryptokit::blake3::Blake3;

const KEY: &[u8; 32] = b"cryptokit BLAKE3 oracle key 0123";
const CONTEXT: &[u8] = b"cryptokit BLAKE3 oracle context 2026";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn input(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn rows() -> Vec<(String, usize, Vec<u8>)> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/blake3_oracle.tsv"
    ))
    .unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let mut f = l.split('\t');
            (
                f.next().unwrap().to_string(),
                f.next().unwrap().parse().unwrap(),
                unhex(f.next().unwrap()),
            )
        })
        .collect()
}

#[test]
fn oracle_table_all_modes_and_lengths() {
    let rows = rows();
    assert_eq!(rows.len(), 84);
    for (mode, len, want) in rows {
        let data = input(len);
        let mut got = vec![0u8; want.len()];
        match mode.as_str() {
            "hash" => {
                let mut h = Blake3::new();
                h.update(&data);
                h.finalize_into(&mut got);
                assert_eq!(&Blake3::hash(&data)[..], &want[..32]);
            }
            "keyed" => {
                let mut h = Blake3::new_keyed(KEY);
                h.update(&data);
                h.finalize_into(&mut got);
                assert_eq!(&Blake3::keyed_hash(KEY, &data)[..], &want[..32]);
            }
            "derive" => Blake3::derive_key(CONTEXT, &data, &mut got),
            other => panic!("mode {other}"),
        }
        assert_eq!(got, want, "{mode} of {len} octets");
    }
}

/// Feeding the input in pieces of any size gives the same output as one call, and the output can be read in pieces and
/// sought: octets 100 to 131 of the 131-octet output equal the same octets of a seek.
#[test]
fn pieces_and_seek() {
    let rows = rows();
    for (mode, len, want) in rows
        .iter()
        .filter(|r| r.0 == "hash" && [0, 64, 1025, 3073, 31745].contains(&r.1))
    {
        assert_eq!(mode, "hash");
        let data = input(*len);
        for step in [1usize, 7, 64, 65, 1000, 1024, 1025] {
            let mut h = Blake3::new();
            for piece in data.chunks(step) {
                h.update(piece);
            }
            let mut r = h.finalize_xof();
            let mut got = vec![0u8; 131];
            for part in got.chunks_mut(13) {
                r.fill(part);
            }
            assert_eq!(&got, want, "hash of {len} octets in pieces of {step}");
            assert_eq!(r.position(), 131);
            r.seek(100);
            let mut tail = [0u8; 31];
            r.fill(&mut tail);
            assert_eq!(&tail[..], &want[100..]);
        }
    }
}

#[test]
fn finalize_does_not_consume_and_clone_diverges() {
    let mut h = Blake3::new();
    h.update(b"abc");
    let first = h.finalize();
    assert_eq!(first, h.finalize());
    let mut c = h.clone();
    c.update(b"d");
    h.update(b"d");
    assert_eq!(c.finalize(), h.finalize());
    assert_ne!(first, h.finalize());
}

#[test]
fn modes_are_domain_separated() {
    let d = b"same input";
    let a = Blake3::hash(d);
    let b = Blake3::keyed_hash(&[0u8; 32], d);
    let mut c = [0u8; 32];
    Blake3::derive_key(b"ctx", d, &mut c);
    assert!(a != b && b != c && a != c);
    // an empty context and the key-derivation of the empty input are defined
    Blake3::derive_key(b"", b"", &mut c);
}

#[test]
fn policy_and_debug() {
    use cryptokit::policy::Policy;
    assert!(Blake3::new_keyed_under_policy(&[1u8; 32], &Policy::PERMISSIVE).is_ok());
    assert!(Blake3::new_keyed_under_policy(&[1u8; 32], &Policy::FIPS).is_err());
    assert!(Blake3::new_keyed_under_policy(&[1u8; 32], &Policy::CNSA2).is_err());
    let h = Blake3::new_keyed(&[0x41u8; 32]);
    let s = format!("{h:?} {:?}", h.finalize_xof());
    assert!(s.contains("redacted") && !s.contains("41"), "{s}");
}

/// The output counter is 64 bits: a seek past `2^32` blocks needs the high word (a mutation that drops it survived the
/// 131-octet table). Values from the python `blake3` package (`digest(length, seek)`), an oracle, input `abc`.
#[test]
fn seek_past_two_to_the_32_blocks() {
    let mut h = Blake3::new();
    h.update(b"abc");
    let mut r = h.finalize_xof();
    r.seek((1 << 38) + 5);
    let mut got = [0u8; 32];
    r.fill(&mut got);
    assert_eq!(
        got.to_vec(),
        unhex("52a2ccff10e83701421d48d249234bbab4d3c3b6a2d5626dca8db832d6274dee")
    );
    // across the block boundary where the counter reaches 2^32
    r.seek((1 << 32) * 64 - 8);
    let mut got = [0u8; 16];
    r.fill(&mut got);
    assert_eq!(got.to_vec(), unhex("6300116a459bbbb227db0cdf9952a2cc"));
}
