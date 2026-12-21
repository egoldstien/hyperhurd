# berkit

ASN.1 BER and DER reading and writing in Rust, built clause by clause from ITU-T X.690 (02/2021) and X.680
(02/2021).

- `#![no_std]`, no allocation, no dependencies of any kind. Readers borrow from the input slice; writers fill a
  caller-supplied `&mut [u8]` and return the length written.
- Every public item cites the clause it implements. Where the standard is silent (limits, receiver-side
  errors) the choice is a recorded POLICY, not a claim about the standard.
- Minimum supported Rust version: 1.85 (edition 2024).
- Mode (`Mode::Ber` or `Mode::Der`) is an argument of every decoding function. Offsets in an `Error` count
  from the start of the input given.

berkit is a young library, not a vetted one, and is not yet on crates.io. It is not a certificate parser or an
ASN.1 compiler. What is pinned by tests, and what is not, is in the repository's `README.md`, `ROADMAP.md` and
`docs/matrix.md`: <https://github.com/b1tninja-labs/berkit>.

## Read a value, walk a SEQUENCE, write one

```rust
use berkit::tag::{Class, Tag};
use berkit::tlv::{Limits, Tlv, write_tlv};
use berkit::{Mode, integer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 30 06 | 02 01 05 | 02 01 07: a SEQUENCE holding the INTEGERs 5 and 7.
    let der = [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07];

    // Read one element and check the whole tree, in DER.
    let seq = Tlv::parse_exact(&der, Mode::Der, &Limits::DEFAULT)?;
    assert!(seq.is_constructed());

    // Walk the children; each borrows from `der`.
    let mut sum = 0;
    for child in seq.children() {
        let child = child?;
        sum += integer::decode(child.content(), Mode::Der)?
            .to_i64()
            .expect("small");
    }
    assert_eq!(sum, 12);

    // Write: the contents of an INTEGER, then its TLV, then a SEQUENCE around it.
    let mut contents = [0u8; 16];
    let n = integer::encode_i64(300, &mut contents).expect("fits");
    let mut inner = [0u8; 16];
    let integer_tag = Tag::new(Class::Universal, false, 2);
    let m = write_tlv(&integer_tag, &contents[..n], &mut inner)?;
    let mut out = [0u8; 32];
    let sequence_tag = Tag::new(Class::Universal, true, 16);
    let len = write_tlv(&sequence_tag, &inner[..m], &mut out)?;
    assert_eq!(&out[..len], [0x30, 0x04, 0x02, 0x02, 0x01, 0x2C]);
    Ok(())
}
```

An encoding that breaks a rule is an `Error` with a class and an offset, never a panic:

```rust
use berkit::{ErrorClass, Mode, integer};

// Contents 00 05 (the INTEGER 5 with a redundant leading zero octet) are not minimal, X.690 §8.3.2.
let padded = integer::decode(&[0x00, 0x05], Mode::Der);
assert_eq!(padded.unwrap_err().class, ErrorClass::NonMinimalInteger);
```

## Command line

The repository's `berkit-cli` package builds a `berkit` binary that dumps a BER or DER file as a tree, checks
whether it is DER and converts OIDs. It is a separate package and is not part of this crate. See
`docs/cli.md` in the repository.

## Licence

Apache-2.0.
