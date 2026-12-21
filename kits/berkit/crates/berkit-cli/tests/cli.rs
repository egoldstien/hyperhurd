//! Tests of the `berkit` command line: golden dumps, exit codes, limits and hostile input.
//! Everything runs through `berkit_cli::run` on in-memory streams, except the process tests at the end.

use std::io::Cursor;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

/// Run the CLI; returns (exit code, stdout, stderr).
fn run(args: &[&str], stdin: &[u8]) -> (i32, Vec<u8>, String) {
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = berkit_cli::run(&args, &mut Cursor::new(stdin.to_vec()), &mut out, &mut err);
    (code, out, String::from_utf8_lossy(&err).into_owned())
}

fn text(v: &[u8]) -> String {
    String::from_utf8(v.to_vec()).expect("stdout is UTF-8")
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The personnel record printed in X.690 Annex A.3 (BER, 136 octets); `docs/design/annex-examples.md` A.3.
const ANNEX_A3: &str = "60818561101a044a6f686e1a01501a05536d697468a00a1a084469726563746f72420133a10a43083139373130393137a21261101a044d6172791a01541a05536d697468a342311f61111a0552616c70681a01541a05536d697468a00a43083139353731313131311f61111a05537573616e1a01421a054a6f6e6573a00a43083139353930373137";

/// constructed: SEQUENCE { INTEGER 5, BOOLEAN TRUE, NULL, OID 1.2.840.113549.1.1.11, `UTF8String` "hi",
/// BIT STRING 3 bits 101, OCTET STRING 01 02, [0] { INTEGER -1 } }.
const DER_SAMPLE: &str =
    "3024020105 0101ff 0500 06092a864886f70d01010b 0c026869 030205a0 04020102 a003 0201ff";

fn golden(name: &str, got: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("BERKIT_BLESS").is_some() {
        std::fs::write(&path, got).expect("write golden");
    }
    let want = std::fs::read_to_string(&path).expect("golden file");
    assert_eq!(got, want.replace("\r\n", "\n"), "golden {name}");
}

fn real_cert() -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../berkit/tests/data/real/01.der");
    std::fs::read(p).expect("real certificate")
}

#[test]
fn golden_annex_a3_dump_ber() {
    let (code, out, err) = run(&["dump", "--hex", "--offsets"], ANNEX_A3.as_bytes());
    assert_eq!((code, err.as_str()), (0, ""));
    golden("annex_a3_ber_offsets.txt", &text(&out));
}

#[test]
fn golden_der_sample_dump_der() {
    let (code, out, err) = run(&["dump", "--mode", "der", "--hex"], DER_SAMPLE.as_bytes());
    assert_eq!((code, err.as_str()), (0, ""));
    golden("der_sample_der.txt", &text(&out));
}

#[test]
fn golden_real_certificate_dump() {
    let cert = real_cert();
    let (code, out, err) = run(&["dump", "--mode", "der", "--offsets"], &cert);
    assert_eq!((code, err.as_str()), (0, ""));
    golden("real_01_der_offsets.txt", &text(&out));
}

#[test]
fn der_check_accepts_the_sample_and_the_real_certificate() {
    let (code, out, _) = run(&["der-check", "--hex"], DER_SAMPLE.as_bytes());
    assert_eq!(code, 0);
    assert!(
        text(&out).starts_with("ok: valid DER, 10 element(s)"),
        "{}",
        text(&out)
    );
    assert_eq!(run(&["der-check"], &real_cert()).0, 0);
}

#[test]
fn der_check_names_the_first_violation_with_offset_and_clause() {
    // (input hex, the diagnostic). Constructed, one defect each; offsets count from the start of the input.
    let cases = [
        ("3081010a", "non_minimal_length at octet 1 (X.690 §10.1)"),
        ("3080 0000", "indefinite_length at octet 1 (X.690 §10.1)"),
        ("0101 01", "boolean_not_ff at octet 2 (X.690 §11.1)"),
        ("2403 040100", "constructed_string at octet 0 (X.690 §10.2)"),
        (
            "020100 00",
            "trailing_data at octet 3 (policy, derived from X.690 §8.1.1.1)",
        ),
        ("3004 0203 0102 03", "length_overrun"),
        ("0200", "bad_contents at octet 2"),
        ("3004 0202 0005", "non_minimal_integer"),
        ("030205ff", "unused_bits_nonzero at octet 3 (X.690 §11.2.1)"),
        ("0101", "truncated at octet 2"),
        ("1000", "wrong_form at octet 0"),
        ("0500 00", "trailing_data"),
    ];
    for (hex, want) in cases {
        let (code, out, err) = run(&["der-check", "--hex"], hex.as_bytes());
        assert_eq!(code, 1, "{hex}: {err}");
        assert!(out.is_empty(), "{hex}: nothing on stdout");
        assert!(err.contains(want), "{hex}: wanted {want:?}, got {err}");
    }
}

#[test]
fn dump_marks_content_faults_and_exits_1() {
    // INTEGER with a redundant leading zero, inside a SEQUENCE: the tree is printed, the fault marked.
    let (code, out, err) = run(&["dump", "--hex"], b"30040202 0005");
    assert_eq!(code, 1);
    let o = text(&out);
    assert!(
        o.contains("INTEGER prim hl=2 l=2 : 0x0005  !! non_minimal_integer"),
        "{o}"
    );
    assert!(err.contains("1 element(s)"), "{err}");
}

#[test]
fn dump_stops_at_a_structural_fault_after_printing_what_precedes_it() {
    let (code, out, err) = run(&["dump", "--hex"], b"3007 3005 020105 0201");
    assert_eq!(code, 1);
    assert!(text(&out).contains("INTEGER prim hl=2 l=1 : 5"));
    assert!(
        err.contains("invalid BER") && err.contains("length_overrun"),
        "{err}"
    );
}

#[test]
fn control_and_non_ascii_octets_are_escaped() {
    // UTF8String "a ESC b e-acute".
    let (code, out, _) = run(&["dump", "--hex"], b"0c06 61 1b 62 c3a9 20");
    assert_eq!(code, 0);
    let o = text(&out);
    assert!(
        o.contains(r#"UTF8String prim hl=2 l=6 : "a\u{1b}b\u{e9} ""#),
        "{o}"
    );
    assert!(!out.contains(&0x1b));
}

#[test]
fn oid_encoding_and_decoding() {
    // from X.690 §8.19.5: {2 999 3} encodes as 88 37 03.
    assert_eq!(run(&["oid", "2.999.3"], b"").1, b"883703\n");
    assert_eq!(run(&["oid", "--tlv", "2.999.3"], b"").1, b"0603883703\n");
    assert_eq!(
        text(&run(&["oid", "--decode", "883703"], b"").1),
        "2.999.3\n"
    );
    assert_eq!(
        text(&run(&["oid", "--decode", "2a864886f70d01010b"], b"").1),
        "1.2.840.113549.1.1.11 (sha256WithRSAEncryption)\n"
    );
    assert_eq!(text(&run(&["oid", "ID-AT-COMMONNAME"], b"").1), "550403\n");
    for bad in [
        "1",
        "3.1",
        "1.40",
        "1..2",
        "01.2",
        "1.2.x",
        "nosuchname",
        "1.2.340282366920938463463374607431768211456",
    ] {
        let (code, out, err) = run(&["oid", bad], b"");
        assert_eq!((code, out.len()), (1, 0), "{bad}: {err}");
    }
    for bad in ["", "80", "2a86", "zz", "8"] {
        assert_eq!(run(&["oid", "--decode", bad], b"").0, 1, "{bad:?}");
    }
}

#[test]
fn hex_and_unhex_round_trip() {
    let (code, out, _) = run(&["hex"], &[0, 1, 0xab, 0xff]);
    assert_eq!((code, text(&out).as_str()), (0, "0001abff\n"));
    let (code, out, _) = run(&["unhex"], b"00 01\nAB ff\n");
    assert_eq!((code, out), (0, vec![0, 1, 0xab, 0xff]));
    assert_eq!(run(&["unhex"], b"abc").0, 1);
    assert_eq!(run(&["unhex"], b"zz").0, 1);
}

#[test]
fn usage_errors_exit_2() {
    let cases: &[&[&str]] = &[
        &[],
        &["nosuch"],
        &["dump", "--nosuch"],
        &["dump", "--mode"],
        &["dump", "--mode", "xer"],
        &["dump", "--max-depth", "x"],
        &["dump", "--max-depth", "0"],
        &["dump", "--hex", "--pem"],
        &["dump", "a", "b"],
        &["dump", "--offsets=1"],
        &["dump", "--max-output", "-1"],
        &["oid"],
        &["oid", "1.2", "3"],
        &["oid", "--decode", "--tlv", "00"],
        &["hex", "--hex"],
    ];
    for c in cases {
        let (code, out, err) = run(c, b"");
        assert_eq!(code, 2, "{c:?}: {err}");
        assert!(out.is_empty(), "{c:?}");
    }
    assert_eq!(run(&["help"], b"").0, 0);
    assert_eq!(run(&["dump", "--help"], b"").0, 0);
    assert_eq!(run(&["--version"], b"").0, 0);
}

#[test]
fn input_limits() {
    assert_eq!(run(&["dump", "--max-input", "4"], &[0x02, 0x01, 0x05]).0, 0);
    // the limit is inclusive: exactly 3 octets are accepted under --max-input=3
    assert_eq!(run(&["dump", "--max-input=3"], &[0x02, 0x01, 0x05]).0, 0);
    assert_eq!(run(&["dump", "--max-input=2"], &[0x02, 0x01, 0x05]).0, 1);
    let (code, _, err) = run(&["dump", "--max-input", "2"], &[0x02, 0x01, 0x05]);
    assert_eq!(code, 1);
    assert!(err.contains("--max-input"), "{err}");
    let (code, _, err) = run(&["dump", "/no/such/file.der"], b"");
    assert_eq!(code, 1);
    assert!(err.contains("cannot open"), "{err}");
    // empty input is truncated, not an empty success
    assert_eq!(run(&["dump"], b"").0, 1);
    assert_eq!(run(&["der-check"], b"").0, 1);
}

#[test]
fn output_and_element_bounds() {
    let a3 = unhex(ANNEX_A3);
    let (code, out, err) = run(&["dump", "--max-output", "100"], &a3);
    assert_eq!(code, 1);
    assert!(out.len() <= 100, "{}", out.len());
    assert!(err.contains("output limit"), "{err}");
    let (code, out, err) = run(&["dump", "--max-elements", "3"], &a3);
    assert_eq!(code, 1);
    assert_eq!(text(&out).lines().count(), 3);
    assert!(err.contains("element limit"), "{err}");
    let (code, _, err) = run(&["der-check", "--max-elements", "2"], &unhex(DER_SAMPLE));
    assert_eq!(code, 1);
    assert!(err.contains("element limit"), "{err}");
    // depth: 3 levels of SEQUENCE need --max-depth 3
    let nested = unhex("3006 3004 3002 0500");
    assert_eq!(run(&["dump", "--max-depth", "4"], &nested).0, 0);
    let (code, _, err) = run(&["dump", "--max-depth", "3"], &nested);
    assert_eq!(code, 1);
    assert!(err.contains("limit_exceeded"), "{err}");
}

fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

#[test]
fn pem_input_equals_binary_input() {
    for data in [
        unhex(ANNEX_A3),
        unhex(DER_SAMPLE),
        real_cert(),
        vec![0x05, 0x00],
    ] {
        let b64 = base64(&data);
        let mut pem = String::from("junk before\n-----BEGIN TEST-----\n");
        for line in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).expect("ascii"));
            pem.push('\n');
        }
        pem.push_str("-----END TEST-----\n");
        let a = run(&["dump", "--pem"], pem.as_bytes());
        let b = run(&["dump"], &data);
        assert_eq!((a.0, a.1), (b.0, b.1));
    }
    for bad in [
        "no armour",
        "-----BEGIN A-----\nAAAA\n",
        "-----BEGIN A-----\nAAA\n-----END A-----\n",
        "-----BEGIN A-----\nAA=A\n-----END A-----\n",
        "-----BEGIN A-----\nA!AA\n-----END A-----\n",
        "-----BEGIN A-----\nProc-Type: 4,ENCRYPTED\nAAAA\n-----END A-----\n",
        "-----BEGIN A-----\nBQA=\n-----END B-----\n",
    ] {
        assert_eq!(run(&["dump", "--pem"], bad.as_bytes()).0, 1, "{bad:?}");
    }
}

/// Every truncation and every single-bit flip of the samples, in both modes, must come back with exit 0 or 1,
/// never a panic, and never more output than asked for.
#[test]
fn no_panic_on_any_truncation_or_bit_flip() {
    let samples = [unhex(ANNEX_A3), unhex(DER_SAMPLE), real_cert()];
    let mut runs = 0usize;
    let mut check = |input: &[u8]| {
        for args in [
            &["dump", "--max-output", "20000"][..],
            &[
                "dump",
                "--mode",
                "der",
                "--offsets",
                "--max-output",
                "20000",
            ][..],
            &["der-check"][..],
        ] {
            let r = catch_unwind(AssertUnwindSafe(|| run(args, input)));
            let (code, out, _) =
                r.unwrap_or_else(|_| panic!("panic on {args:?} {}", berkit_hex(input)));
            assert!(code == 0 || code == 1, "{code}");
            assert!(out.len() <= 20000 + 200);
            runs += 1;
        }
    };
    for s in &samples {
        for n in 0..=s.len() {
            check(&s[..n]);
        }
        for i in 0..s.len() {
            for bit in 0..8 {
                let mut m = s.clone();
                m[i] ^= 1 << bit;
                check(&m);
            }
        }
    }
    assert!(runs > 10_000, "{runs}");
}

fn berkit_hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

#[test]
fn hostile_shapes_are_refused_without_panic_or_blowup() {
    let mut deep_indef = Vec::new();
    for _ in 0..100_000 {
        deep_indef.extend_from_slice(&[0x30, 0x80]);
    }
    let mut deep_definite = vec![0x05, 0x00];
    for _ in 0..3_000 {
        let mut v = vec![0u8; deep_definite.len() + 8];
        let m = berkit::tlv::write_tlv(
            &berkit::tag::Tag::new(berkit::tag::Class::Universal, true, 16),
            &deep_definite,
            &mut v,
        )
        .expect("fits");
        v.truncate(m);
        deep_definite = v;
    }
    let mut many = vec![0x30, 0x83, 0x0f, 0xff, 0xff];
    many.extend(std::iter::repeat_n([0x05u8, 0x00], 0x7_ffff).flatten());
    let inputs: Vec<Vec<u8>> = vec![
        deep_indef,
        deep_definite,
        many,
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        vec![0x30, 0xff],
        vec![
            0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00,
        ],
        vec![0xff; 1000],
        vec![0x00; 1000],
        vec![0x04, 0x82, 0xff, 0xff],
        vec![0x30, 0x80, 0x00, 0x00, 0x00, 0x00],
    ];
    for (i, input) in inputs.iter().enumerate() {
        for args in [
            &["dump"][..],
            &["dump", "--mode", "der", "--max-depth", "512"][..],
            &["der-check"][..],
        ] {
            let (code, out, _) = catch_unwind(AssertUnwindSafe(|| run(args, input)))
                .unwrap_or_else(|_| panic!("panic, input {i}, {args:?}"));
            assert!(code == 0 || code == 1, "input {i}: {code}");
            assert!(
                out.len() <= 1 << 20,
                "input {i}: {} octets of output",
                out.len()
            );
        }
    }
    // with the default limits the 100,000 nested indefinite SEQUENCEs are limit_exceeded
    let (code, _, err) = run(&["der-check"], &inputs[0]);
    assert_eq!(code, 1);
    assert!(
        err.contains("indefinite_length") || err.contains("limit_exceeded"),
        "{err}"
    );
    let (code, _, err) = run(&["dump"], &inputs[0]);
    assert_eq!(code, 1);
    assert!(err.contains("limit_exceeded"), "{err}");
}

fn bin() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_berkit"))
}

#[test]
fn the_binary_exits_cleanly_on_hostile_files() {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("berkit-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut files = Vec::new();
    let mut deep = Vec::new();
    for _ in 0..50_000 {
        deep.extend_from_slice(&[0xa0, 0x80]);
    }
    for (name, data) in [
        ("deep.bin", deep),
        ("ff.bin", vec![0xff; 4096]),
        ("cut.bin", unhex(ANNEX_A3)[..77].to_vec()),
        ("empty.bin", vec![]),
    ] {
        let p = dir.join(name);
        std::fs::write(&p, data).expect("write");
        files.push(p);
    }
    for f in &files {
        for sub in ["dump", "der-check"] {
            let o = bin().arg(sub).arg(f).output().expect("run binary");
            assert_eq!(o.status.code(), Some(1), "{sub} {f:?}");
            let e = String::from_utf8_lossy(&o.stderr);
            assert!(!e.contains("panicked"), "{e}");
        }
    }
    // stdin through the binary, and the usage exit code
    let mut child = bin()
        .args(["dump", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(&[0x05, 0x00])
        .expect("write");
    let o = child.wait_with_output().expect("wait");
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "NULL prim hl=2 l=0\n");
    assert_eq!(
        bin().arg("bogus").output().expect("run").status.code(),
        Some(2)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_licence_shipped_with_the_crate_is_the_root_licence() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let a = std::fs::read_to_string(root.join("LICENSE")).expect("root LICENSE");
    let b = std::fs::read_to_string(root.join("crates/berkit/LICENSE")).expect("crate LICENSE");
    assert_eq!(a.replace("\r\n", "\n"), b.replace("\r\n", "\n"));
}
