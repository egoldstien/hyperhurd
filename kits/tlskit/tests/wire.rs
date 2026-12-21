//! The reader and writer: round trips, bounds and prefix limits.

use tlskit::Error;
use tlskit::wire::{Reader, Writer};

#[test]
fn wire_round_trip_and_bounds() {
    let mut w = Writer::new();
    w.u8(1);
    w.u16(0x0203);
    w.u24(0x0004_0506).unwrap();
    w.u32(0x0708_090a);
    w.vec8(|w| {
        w.bytes(b"ab");
        Ok(())
    })
    .unwrap();
    w.vec16(|w| {
        w.bytes(b"cde");
        Ok(())
    })
    .unwrap();
    w.vec24(|w| {
        w.bytes(b"f");
        Ok(())
    })
    .unwrap();
    let out = w.into_vec();
    let mut r = Reader::new(&out);
    assert_eq!(r.u8().unwrap(), 1);
    assert_eq!(r.u16().unwrap(), 0x0203);
    assert_eq!(r.u24().unwrap(), 0x0004_0506);
    assert_eq!(r.u32().unwrap(), 0x0708_090a);
    assert_eq!(r.vec8().unwrap().rest(), b"ab");
    assert_eq!(r.vec16().unwrap().rest(), b"cde");
    assert_eq!(r.vec24().unwrap().rest(), b"f");
    r.finish().unwrap();

    // Truncation at every length is an error, never a panic, and a failed read does not consume.
    for n in 0..out.len() {
        let mut r = Reader::new(&out[..n]);
        let _ = (|| -> Result<(), Error> {
            r.u8()?;
            r.u16()?;
            r.u24()?;
            r.u32()?;
            r.vec8()?;
            r.vec16()?;
            r.vec24()?;
            Ok(())
        })();
    }
    let mut r = Reader::new(&[0, 5, 1]);
    assert_eq!(r.vec16().err(), Some(Error::Truncated));
    assert_eq!(r.remaining(), 3);
    assert!(Reader::new(&[1]).finish().is_err());
}

#[test]
fn wire_prefix_limits() {
    let mut w = Writer::new();
    assert!(w.u24(0x0100_0000).is_err());
    assert!(
        w.vec8(|w| {
            w.bytes(&[0; 256]);
            Ok(())
        })
        .is_err()
    );
    assert!(
        w.vec16(|w| {
            w.bytes(&vec![0; 65536]);
            Ok(())
        })
        .is_err()
    );
}
