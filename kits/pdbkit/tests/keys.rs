//! ROADMAP rows of the `keys` area. Both rows stay `[open]`: the id text form is unconfirmed (`symsrvkit` `docs/protocol.md` rows
//! 6 to 8), so these tests pin what the crate does, not what a server or a debugger expects.

use pdbkit::key::SymbolId;
use pdbkit::pdb::pdb_id;
use pdbkit::pe::pe_id;

#[test]
fn row_proto_id_canonical() {
    let pdb = pdb_id([0xAB; 16], 0x1f).unwrap();
    assert_eq!(pdb.as_str(), "ABABABABABABABABABABABABABABABAB1F");
    assert_eq!(SymbolId::new(&pdb.as_str().to_ascii_lowercase()), Ok(pdb));
    let pe = pe_id(0x0000_00ab, 2).unwrap();
    assert_eq!(pe.as_str(), "000000AB2");
    assert_eq!(SymbolId::new("000000ab2"), Ok(pe));
    // The extremes stay inside what `SymbolId` accepts.
    assert!(pdb_id([0xFF; 16], u32::MAX).is_ok());
    assert!(pdb_id([0; 16], 0).is_ok());
    assert!(pe_id(0, 0).is_ok());
    assert!(pe_id(u32::MAX, u32::MAX).is_ok());
}

#[test]
fn row_proto_guid_order() {
    let on_disk = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    assert_eq!(
        pdb_id(on_disk, 1).unwrap().as_str(),
        "33221100554477668899AABBCCDDEEFF1"
    );
}
