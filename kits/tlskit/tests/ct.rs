//! Constant-time helpers: equality, select, and zeroize. The timing behaviour itself is a documented limit
//! of `src/ct.rs`, not something a test can show; these tests pin the logical behaviour.

use tlskit::ct;

#[test]
fn ct_eq_and_select() {
    // Equality: every position matters, and unequal length is not equal.
    let base = [0x5au8; 33];
    assert!(ct::eq(&base, &base));
    assert!(ct::eq(&[], &[]));
    for i in 0..base.len() {
        let mut other = base;
        other[i] ^= 0x01;
        assert!(!ct::eq(&base, &other), "difference at {i}");
    }
    assert!(!ct::eq(&base, &base[..32]));
    assert!(!ct::eq(&[], &[0]));

    // Select picks the first arm on true and the second on false.
    assert_eq!(ct::select_u32(true, 1, 2), 1);
    assert_eq!(ct::select_u32(false, 1, 2), 2);
    assert_eq!(ct::select_u64(true, u64::MAX, 0), u64::MAX);
    assert_eq!(ct::select_u64(false, u64::MAX, 7), 7);
    let mut out = [0u8; 3];
    ct::select_bytes(true, &[1, 2, 3], &[4, 5, 6], &mut out);
    assert_eq!(out, [1, 2, 3]);
    ct::select_bytes(false, &[1, 2, 3], &[4, 5, 6], &mut out);
    assert_eq!(out, [4, 5, 6]);

    let mut buf = [9u8; 5];
    ct::zeroize(&mut buf);
    assert_eq!(buf, [0; 5]);
}
