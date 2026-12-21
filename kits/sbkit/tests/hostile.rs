//! Rows `sb.hostile.alloc` (the crafted-input table below) and its trace half (still a stub: sbkit has no trace yet).
//! Every input is built here; each must end in `Ok` or an `Err`, never a panic, and what comes back must be bounded by
//! the input: at most one row per two bytes (a row is at least one byte and a separator), at most 6 columns per image
//! row and 3 per level row (the parsers take at most that many per line), and never more than `MAX_ROWS` rows.

use sbkit::hash::{Error as HashError, HashAlg, HashEntry};
use sbkit::sbat::{Error, MAX_ROWS, parse_image, parse_level};

fn repeat(unit: &[u8], times: usize) -> Vec<u8> {
    unit.repeat(times)
}

fn table() -> Vec<(&'static str, Vec<u8>)> {
    let mut wide = vec![b'a'; 1];
    for _ in 0..100_000 {
        wide.extend_from_slice(b",a");
    }
    wide.push(b'\n');
    let mut bom_nul = b"\xEF\xBB\xBF".to_vec();
    bom_nul.extend_from_slice(&[0; 4096]);
    vec![
        ("empty", vec![]),
        ("bom only", b"\xEF\xBB\xBF".to_vec()),
        ("bom twice", b"\xEF\xBB\xBF\xEF\xBB\xBFa,1\n".to_vec()),
        ("bom then nuls", bom_nul),
        ("nul padded", vec![0; 1 << 16]),
        (
            "nul after text",
            [&b"a,1\n"[..], &[0; 1 << 16][..], b"b,2\n"].concat(),
        ),
        ("1 MiB of commas", repeat(b",", 1 << 20)),
        ("1 MiB of newlines", repeat(b"\n", 1 << 20)),
        ("1 MiB of CRLF", repeat(b"\r\n", 1 << 19)),
        ("many short rows", repeat(b"a,1\n", 1 << 18)),
        ("many one-byte rows", repeat(b"a\n", 1 << 19)),
        ("one row, 100000 columns", wide.clone()),
        ("many wide rows", repeat(&wide, 8)),
        ("invalid utf-8", b"a,1\xFF\xFE\n".to_vec()),
        ("lone continuation byte", b"\x80".to_vec()),
        ("truncated multibyte", b"a,1,\xE2\x82".to_vec()),
        ("all 0xFF", vec![0xFF; 1 << 16]),
        ("just a comma", b",".to_vec()),
        ("max rows exactly", repeat(b"a,1,b,c,d,e\n", MAX_ROWS)),
        ("max rows plus one", repeat(b"a,1,b,c,d,e\n", MAX_ROWS + 1)),
    ]
}

#[test]
fn crafted_counts_and_sizes_refuse_without_allocating() {
    for (name, input) in table() {
        let rows_bound = (input.len() / 2 + 1).min(MAX_ROWS);
        match parse_image(&input) {
            Ok(rows) => {
                assert!(
                    rows.len() <= rows_bound,
                    "{name}: {} image rows",
                    rows.len()
                );
                for r in &rows {
                    // At most six columns per row: component, generation and four vendor fields, each a slice of
                    // the input, so no row's text can exceed the input.
                    let total = r.component.len()
                        + r.generation.len()
                        + r.vendor.iter().map(|v| v.len()).sum::<usize>();
                    assert!(total <= input.len(), "{name}");
                }
            }
            Err(e) => assert!(
                matches!(e, Error::TooFewColumns { row } if row < rows_bound)
                    || matches!(e, Error::EmptyField { row } if row < rows_bound)
                    || matches!(e, Error::NotUtf8 | Error::TooManyRows),
                "{name}: {e:?}"
            ),
        }
        match parse_level(&input) {
            Ok(rows) => {
                assert!(
                    rows.len() <= rows_bound,
                    "{name}: {} level rows",
                    rows.len()
                );
                for r in &rows {
                    let total =
                        r.component.len() + r.generation.len() + r.datestamp.map_or(0, str::len);
                    assert!(total <= input.len(), "{name}");
                }
            }
            Err(e) => assert!(
                matches!(e, Error::TooFewColumns { row } if row < rows_bound)
                    || matches!(e, Error::EmptyField { row } if row < rows_bound)
                    || matches!(e, Error::NotUtf8 | Error::TooManyRows),
                "{name}: {e:?}"
            ),
        }
    }
}

#[test]
fn row_cap_is_exact_and_columns_are_capped() {
    // MAX_ROWS rows pass, one more is refused, in both parsers.
    let at = repeat(b"a,1,b,c,d,e\n", MAX_ROWS);
    assert_eq!(parse_image(&at).unwrap().len(), MAX_ROWS);
    assert_eq!(parse_level(&at).unwrap().len(), MAX_ROWS);
    let over = repeat(b"a,1,b,c,d,e\n", MAX_ROWS + 1);
    assert_eq!(parse_image(&over), Err(Error::TooManyRows));
    assert_eq!(parse_level(&over), Err(Error::TooManyRows));
    // Empty lines do not count toward the cap.
    let mut spaced = repeat(b"\n", 1 << 16);
    spaced.extend_from_slice(&at);
    assert_eq!(parse_image(&spaced).unwrap().len(), MAX_ROWS);
    // A row of 100000 columns yields at most 6 (image) or 3 (level) columns: extras are not kept.
    let mut wide = b"a,1,b,c,d,e".to_vec();
    for _ in 0..100_000 {
        wide.extend_from_slice(b",x");
    }
    let image = parse_image(&wide).unwrap();
    assert_eq!(image.len(), 1);
    assert_eq!(image[0].vendor, ["b", "c", "d", "e"]);
    let level = parse_level(&wide).unwrap();
    assert_eq!(level[0].datestamp, Some("b"));
    // An empty column among the extras is dropped with them, not an error.
    assert!(parse_image(b"a,1,b,c,d,e,,,,\n").is_ok());
    assert_eq!(
        parse_image(b"a,1,b,c,d,,e\n"),
        Err(Error::EmptyField { row: 0 })
    );
}

#[test]
fn hash_entry_refuses_every_wrong_length() {
    // A digest slice never sizes anything: a wrong length is refused, whatever it is.
    let big = vec![0u8; 1 << 20];
    for alg in [
        HashAlg::Sha1,
        HashAlg::Sha224,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ] {
        for len in [0, 1, alg.len() - 1, alg.len() + 1, 1 << 20] {
            assert_eq!(
                HashEntry::new([0; 16], alg, &big[..len]),
                Err(HashError::BadLength { alg, got: len }),
                "{alg:?} {len}"
            );
        }
        assert!(HashEntry::new([0; 16], alg, &big[..alg.len()]).is_ok());
    }
}

#[test]
fn trace_is_capped_and_says_so() {
    use sbkit::verdict::{MAX_STEPS, Rule, Step, Trace, Verdict};
    let mut trace = Trace::default();
    for i in 0..MAX_STEPS {
        let mut step = Step::new(Rule::NoMatch, Verdict::NotFound);
        step.entry = Some(i);
        trace.push(step);
    }
    assert_eq!((trace.steps().len(), trace.truncated()), (MAX_STEPS, false));
    trace.push(Step::new(Rule::DbxHash, Verdict::Forbidden));
    assert_eq!((trace.steps().len(), trace.truncated()), (MAX_STEPS, true));
    // The first steps are kept and the late one is dropped.
    assert_eq!(trace.steps()[0].entry, Some(0));
    assert!(trace.steps().iter().all(|s| s.rule == Rule::NoMatch));
}
