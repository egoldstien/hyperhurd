# Mutation record

One mutant at a time, each applied once to the real file, the whole suite run (`cargo test --no-fail-fast`, 120 s cap), the file restored byte for byte. `CARGO_TARGET_DIR` under `D:/temp/claude/pemmut/target`, harness `D:/temp/claude/pemmut/mut.py` (outside the repository), 2026-12-04. 114 mutants: 109 killed, 5 survive, none for a reason that is a missing test (see below). The table lists the first failing tests (the list is cut at 300 characters in the log).

## Survivors

| Mutant | Why it survives |
|---|---|
| B4 padding bound `pad > 2` to `pad > 3` | **Equivalent**: `Z===` still ends in `BadPadding` through the one-character quad (same as `tlskit-der`'s B5) |
| P19 a `-` accepted by the PEM line filter | **Equivalent**: the base64 decoder refuses it with the same `BadBase64` |
| D10 a control mutant that changes nothing | Survives by construction; it shows the harness reports survivors |
| Z6 `zeroize_vec` no longer widens to the capacity | **Not observable** from safe code: only spare capacity differs |
| Z7 the partial decode is not wiped on error | **Not observable** from safe code (freed memory) |

Six mutants survived the first run and were killed after a test was added or tightened: L4 (lower-case `ec private key` mapped to a label: cases added to `labels::legacy_spellings_are_not_aliases_and_matching_is_exact`), K18 (a second `attributes` field accepted) and D7 (an empty version 1 `publicKey` accepted): `key::attributes_may_appear_once_and_a_v1_public_key_may_not_be_empty` added; K19 (`modulus_bits` sign error, invisible when the top bit is set): `key::modulus_bits_counts_from_the_top_bit` added; D8 (nesting bound 32 to 512): `key::the_nesting_bound_is_thirty_two_levels` added; W9 (point prefix range in the writer): cases with first octet 0, 1 and 5 added to `write::writers_refuse_what_cannot_be_encoded`. Four more were re-run after the harness or the mutant was fixed: first run: pattern did not match (formatting); R3: file had CRLF line ends (an editing slip, normalised to LF); R7: the first mutant was a legal backward edge, replaced by an M1 row depending on an M5 test; N6: the first mutant changed one of several mentions, replaced by all.

Not mutation-tested: the wipe itself and its call sites (`Drop` impls, Z6, Z7: no safe test observes freed memory; `noleak::the_wipe_helpers_zero_what_they_are_given` checks only the buffer handed in), `Display` wording outside what the tests compare, the `thumbv7em` and `x86_64-unknown-none` CI builds, and `tests/roadmap_rows.rs` beyond the mutants R1 to R9 (it is `certpath`'s file; its own mutation list is in `docs/notes/roadmap-rows.md` there).

## Table

| Mutant | File | Mutation | Result | Killed by |
|---|---|---|---|---|
| B1 | `src/base64.rs` | `ghijklmnopqrstuvwxyz0123456789+/` to `ghijklmnopqrstuvwxyz0123456789/+` | killed | `ec_writers_reproduce_the_openssl_files_byte_for_byte`, `encode_wraps_at_64_and_round_trips_every_length`, `every_length_round_trips` |
| B2 | `src/base64.rs` | `if produced < 3 && bytes[1 + produced..].iter().any(\|&b\| b != 0)` to `if false && bytes[1 + produced..].iter().any(\|&b\| b != 0)` | killed | `base64_is_strict`, `malformed_boundaries_labels_and_bodies_are_refused` |
| B3 | `src/base64.rs` | `if text.len() % 4 != 0 {` to `if text.len() % 4 > 1 {` | killed | `base64_is_strict` |
| B4 | `src/base64.rs` | `if pad > 2 {` to `if pad > 3 {` | SURVIVED |  |
| B5 | `src/base64.rs` | `b'a'..=b'z' => Some(c - b'a' + 26)` to `b'a'..=b'z' => Some(c - b'a' + 27)` | killed | `a_bundle_keeps_order_and_labels`, `ber_ec_keys_and_pem_through_options`, `bundles_skip_other_blocks_and_find_every_key` |
| B6 | `src/base64.rs` | `out.push('=');` to `out.push('-');` | killed | `ber_ec_keys_and_pem_through_options`, `ec_writers_reproduce_the_openssl_files_byte_for_byte`, `encode_wraps_at_64_and_round_trips_every_length` |
| B7 | `src/base64.rs` | `b'0'..=b'9' => Some(c - b'0' + 52)` to `b'0'..=b'9' => Some(c - b'0' + 53)` | killed | `bundles_skip_other_blocks_and_find_every_key`, `ec_keys_load_from_pkcs8_and_sec1_with_the_scalar_openssl_printed`, `ec_writers_reproduce_the_openssl_files_byte_for_byte` |
| B8 | `src/base64.rs` | `let v = value(c).ok_or(PemError::BadBase64)?;` to `let v = value(c).unwrap_or(0);` | killed | `base64_is_strict`, `malformed_boundaries_labels_and_bodies_are_refused` |
| P1 | `src/pem.rs` | `if end != label {` to `if false {` | killed | `malformed_boundaries_labels_and_bodies_are_refused` |
| P2 | `src/pem.rs` | `if b64.is_empty() { continue;` to `if true { continue;` | killed | `lenient_ignores_text_between_and_after_blocks`, `malformed_boundaries_labels_and_bodies_are_refused` |
| P3 | `src/pem.rs` | `if mode == Mode::Lenient \|\| blocks.is_empty() \|\| is_blank(raw) {` to `if true {` | killed | `bundles_skip_other_blocks_and_find_every_key`, `lenient_ignores_text_between_and_after_blocks`, `strict_allows_text_only_before_the_first_block` |
| P4 | `src/pem.rs` | `if body.contains(':') {` to `if false {` | killed | `encrypted_keys_are_refused_by_name`, `malformed_boundaries_labels_and_bodies_are_refused` |
| P5 | `src/pem.rs` | `chunks(64)` to `chunks(76)` | killed | `ec_writers_reproduce_the_openssl_files_byte_for_byte`, `encode_wraps_at_64_and_round_trips_every_length`, `rfc7468_figure_12_round_trips_through_the_pkcs8_writer` |
| P6 | `src/pem.rs` | `if last_len % 4 != 0 \|\| body.len() > MAX_LINE {` to `if body.len() > MAX_LINE {` | killed | `other_line_widths_are_accepted_in_whole_groups` |
| P7 | `src/pem.rs` | `if text.len() > MAX_INPUT {` to `if false {` | killed | `oversized_and_overfull_inputs_are_bounded` |
| P8 | `src/pem.rs` | `if blocks.len() >= MAX_BLOCKS {` to `if false {` | killed | `oversized_and_overfull_inputs_are_bounded` |
| P9 | `src/pem.rs` | `if b[i] == b'\r' && b.get(i + 1) == Some(&b'\n') {` to `if false {` | killed | `line_ends_blanks_and_a_missing_final_newline_are_tolerated` |
| P10 | `src/pem.rs` | `let mut prev_sep = true;` to `let mut prev_sep = false;` | killed | `malformed_boundaries_labels_and_bodies_are_refused` |
| P11 | `src/pem.rs` | `if b64.is_empty() { return Err(PemError::EmptyBody);` to `if false { return Err(PemError::EmptyBody);` | killed | `malformed_boundaries_labels_and_bodies_are_refused` |
| P12 | `src/pem.rs` | `if mode == Mode::Lenient \|\| blocks.is_empty()` to `if blocks.is_empty()` | killed | `bundles_skip_other_blocks_and_find_every_key`, `lenient_ignores_text_between_and_after_blocks` |
| P13 | `src/pem.rs` | `s.trim_end_matches([' ', '\t'])` to `s` | killed | `line_ends_blanks_and_a_missing_final_newline_are_tolerated` |
| P14 | `src/pem.rs` | `body.len() > MAX_LINE` to `body.len() > MAX_LINE * 1000` | killed | `oversized_and_overfull_inputs_are_bounded` |
| P15 | `src/pem.rs` | `b.is_empty() \|\| !prev_sep` to `!prev_sep` | killed | `an_empty_label_is_allowed_by_the_grammar` |
| P16 | `src/pem.rs` | `pub fn encode(label: &str, data: &[u8]) -> Result<String, PemError> {...` to `pub fn encode(label: &str, data: &[u8]) -> Result<String, PemError> {...` | killed | `encode_wraps_at_64_and_round_trips_every_length` |
| P17 | `src/pem.rs` | `.strip_suffix("-----").ok_or(PemError::BadBegin)?` to `.strip_suffix("-----").unwrap_or(rest)` | killed | `lenient_ignores_text_between_and_after_blocks`, `malformed_boundaries_labels_and_bodies_are_refused` |
| P18 | `src/pem.rs` | `self.data.len() )` to `alloc::format!("{:?}", self.data) )` | killed | `a_block_shows_no_octets_in_debug`, `loaded_keys_from_files_show_no_key_material` |
| P19 | `src/pem.rs` | `\|\| matches!(c, b'+' \| b'/' \| b'=')` to `\|\| matches!(c, b'+' \| b'/' \| b'=' \| b'-')` | SURVIVED |  |
| P20 | `src/pem.rs` | `if blocks.is_empty() { return Err(PemError::NoBlock);` to `if false { return Err(PemError::NoBlock);` | killed | `bundles_skip_other_blocks_and_find_every_key`, `lenient_ignores_text_between_and_after_blocks`, `malformed_boundaries_labels_and_bodies_are_refused` |
| P21 | `src/pem.rs` | `if all.len() != 1 {` to `if all.is_empty() {` | killed | `strict_allows_text_only_before_the_first_block` |
| L1 | `src/label.rs` | `"PRIVATE KEY" => Self::PrivateKey,` to `"PRIVATE KEY" => Self::RsaPrivateKey,` | killed | `a_bundle_keeps_order_and_labels`, `bundles_skip_other_blocks_and_find_every_key`, `ec_keys_load_from_pkcs8_and_sec1_with_the_scalar_openssl_printed` |
| L2 | `src/label.rs` | `Self::PrivateKey \| Self::EncryptedPrivateKey \| Self::RsaPrivateKey \| ...` to `Self::PrivateKey \| Self::EncryptedPrivateKey \| Self::RsaPrivateKey` | killed | `only_the_key_labels_are_private` |
| L3 | `src/label.rs` | `"CERTIFICATE" => Self::Certificate,` to `"CERTIFICATE" \| "X509 CERTIFICATE" => Self::Certificate,` | killed | `legacy_spellings_are_not_aliases_and_matching_is_exact` |
| L4 | `src/label.rs` | `"EC PRIVATE KEY" => Self::EcPrivateKey,` to `"EC PRIVATE KEY" \| "ec private key" => Self::EcPrivateKey,` | killed after a test was added | `legacy_spellings_are_not_aliases_and_matching_is_exact` |
| O1 | `src/oids.rs` | `pub const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];` to `pub const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];` | killed | `constants_are_distinct`, `dotted_text_and_named_curves`, `rfc_arcs_encode_to_the_constants` |
| O2 | `src/oids.rs` | `s.push('.');` to `s.push(',');` | killed | `dotted_text_and_named_curves`, `key_structs_show_no_key_material` |
| O3 | `src/oids.rs` | `pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02...` to `pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02...` | killed | `bundles_skip_other_blocks_and_find_every_key`, `crafted_keys_round_trip_and_match_the_independent_builder`, `ec_keys_load_from_pkcs8_and_sec1_with_the_scalar_openssl_printed` |
| O4 | `src/oids.rs` | `c if c == SECP256R1 => Self::Secp256r1,` to `c if c == SECP256R1 => Self::Secp384r1,` | killed | `dotted_text_and_named_curves` |
| O5 | `src/oids.rs` | `0xf7, 0x0d, 0x01, 0x01, 0x01];` to `0xf7, 0x0d, 0x01, 0x01, 0x02];` | killed | `ber_is_refused_by_default_and_read_on_request`, `crafted_keys_round_trip_and_match_the_independent_builder`, `depth_bombs_from_one_to_five_thousand_levels` |
| O6 | `src/oids.rs` | `pub const EC_MQV: &[u8] = &[0x2b, 0x81, 0x04, 0x01, 0x0d];` to `pub const EC_MQV: &[u8] = &[0x2b, 0x81, 0x04, 0x01, 0x0c];` | killed | `constants_are_distinct`, `rfc_arcs_encode_to_the_constants` |
| K1 | `src/key.rs` | `if alg.tag() == der::SEQUENCE && der::is_universal_octet_string(body)...` to `if false {` | killed | `encrypted_keys_are_refused_by_name` |
| K2 | `src/key.rs` | `if version > 1 {` to `if version > 2 {` | killed | `pkcs8_refusals` |
| K3 | `src/key.rs` | `if version == 0 {` to `if false {` | killed | `pkcs8_refusals` |
| K4 | `src/key.rs` | `_ => return Err(KeyError::Invalid("rsaEncryption parameters must be N...` to `_ => {}` | killed | `pkcs8_refusals` |
| K5 | `src/key.rs` | `if p.tag() != der::OID {` to `if false {` | killed | `pkcs8_refusals` |
| K6 | `src/key.rs` | `1 => return Err(KeyError::Unsupported("multi-prime RSA")),` to `1 => {}` | killed | `rsa_pkcs1_refusals` |
| K7 | `src/key.rs` | `if fields.len() != 8 {` to `if fields.len() < 8 {` | killed | `rsa_pkcs1_refusals` |
| K8 | `src/key.rs` | `Ok(m) if m == [0] =>` to `Ok(m) if false =>` | killed | `rsa_pkcs1_refusals` |
| K9 | `src/key.rs` | `"ECPrivateKey version")? != 1 {` to `"ECPrivateKey version")? > 2 {` | killed | `sec1_refusals` |
| K10 | `src/key.rs` | `if curve.is_some_and(\|c\| c != named) {` to `if false {` | killed | `sec1_refusals` |
| K11 | `src/key.rs` | `Some(0x02..=0x04)` to `Some(0x01..=0x07)` | killed | `sec1_refusals` |
| K12 | `src/key.rs` | `if scalar.is_empty() {` to `if false {` | killed | `sec1_refusals` |
| K13 | `src/key.rs` | `der::ctx_constructed(0) && !seen_params && public.is_none()` to `der::ctx_constructed(0) && public.is_none()` | killed | `sec1_refusals` |
| K14 | `src/key.rs` | `Label::EncryptedPrivateKey => return Err(KeyError::Encrypted),` to `Label::EncryptedPrivateKey => None,` | killed | `encrypted_keys_are_refused_by_name` |
| K15 | `src/key.rs` | `Err(PemError::EncapsulatedHeader) if text.contains("ENCRYPTED") =>` to `Err(PemError::EncapsulatedHeader) if false =>` | killed | `encrypted_keys_are_refused_by_name` |
| K16 | `src/key.rs` | `if keys.is_empty() {` to `if false {` | killed | `bundles_skip_other_blocks_and_find_every_key` |
| K17 | `src/key.rs` | `Self::Ber => Mode::Ber,` to `Self::Ber => Mode::Der,` | killed | `ber_does_not_loosen_what_berkit_refuses_in_both_modes`, `ber_ec_keys_and_pem_through_options`, `ber_is_refused_by_default_and_read_on_request` |
| K18 | `src/key.rs` | `der::ctx_constructed(0) && !seen_attr && public_key.is_none()` to `der::ctx_constructed(0) && public_key.is_none()` | killed after a test was added | `attributes_may_appear_once_and_a_v1_public_key_may_not_be_empty` |
| K19 | `src/key.rs` | `- top.leading_zeros() as usize` to `+ top.leading_zeros() as usize` | killed after a test was added | `modulus_bits_counts_from_the_top_bit` |
| K20 | `src/key.rs` | `parameters: params.map(\|p\| p.encoding().to_vec()),` to `parameters: params.map(\|p\| p.content().to_vec()),` | killed | `other_algorithms_come_back_as_pieces` |
| K21 | `src/key.rs` | `Label::PrivateKey => Some(parse_pkcs8(&b.data, enc)?),` to `Label::PrivateKey => None,` | killed | `bundles_skip_other_blocks_and_find_every_key`, `ec_keys_load_from_pkcs8_and_sec1_with_the_scalar_openssl_printed`, `ec_writers_reproduce_the_openssl_files_byte_for_byte` |
| K22 | `src/key.rs` | `if !matches!(point.first()` to `if false && !matches!(point.first()` | killed | `sec1_refusals` |
| K23 | `src/key.rs` | `if der::small_unsigned(version, "ECPrivateKey version")` to `if false && der::small_unsigned(version, "ECPrivateKey version")` | killed | `sec1_refusals` |
| K24 | `src/key.rs` | `Err(e) => result = Err(e),` to `Err(_) => {}` | killed | `ber_does_not_loosen_what_berkit_refuses_in_both_modes`, `rsa_pkcs1_refusals` |
| K25 | `src/key.rs` | `public_key: public_key.map(<[u8]>::to_vec),` to `public_key: None,` | killed | `other_algorithms_are_written_with_their_pieces`, `other_algorithms_come_back_as_pieces` |
| D1 | `src/der.rs` | `if t.tag().class == Class::Universal && t.tag().number == 3 && t.tag(...` to `if false {` | killed | `ber_does_not_loosen_what_berkit_refuses_in_both_modes` |
| D2 | `src/der.rs` | `if depth >= MAX_STRING_NESTING {` to `if depth >= 1000 {` | killed | `ber_does_not_loosen_what_berkit_refuses_in_both_modes` |
| D3 | `src/der.rs` | `if mode.is_der() { return Err(KeyError::Invalid("constructed OCTET ST...` to `if false { return Err(KeyError::Invalid("constructed OCTET STRING in ...` | killed | `ber_is_refused_by_default_and_read_on_request` |
| D4 | `src/der.rs` | `if !is_universal_octet_string(t) {` to `if false {` | killed | `pkcs8_refusals`, `sec1_refusals` |
| D5 | `src/der.rs` | `if !is_universal_octet_string(&c) {` to `if false {` | killed | `ber_does_not_loosen_what_berkit_refuses_in_both_modes` |
| D6 | `src/der.rs` | `if bits.unused_bits() != 0 \|\| bits.is_empty() {` to `if bits.is_empty() {` | killed | `pkcs8_refusals`, `sec1_refusals` |
| D7 | `src/der.rs` | `if bits.unused_bits() != 0 \|\| bits.is_empty() {` to `if bits.unused_bits() != 0 {` | killed after a test was added | `attributes_may_appear_once_and_a_v1_public_key_may_not_be_empty` |
| D8 | `src/der.rs` | `max_depth: 32,` to `max_depth: 512,` | killed after a test was added | `the_nesting_bound_is_thirty_two_levels` |
| D9 | `src/der.rs` | `integer::encode_magnitude(false, magnitude, &mut tmp)` to `integer::encode_magnitude(true, magnitude, &mut tmp)` | killed | `crafted_keys_round_trip_and_match_the_independent_builder`, `ec_writers_reproduce_the_openssl_files_byte_for_byte`, `leading_zeros_in_numbers_are_normalised_and_high_bits_get_a_pad_octet` |
| D10 | `src/der.rs` | `.ok_or(KeyError::Invalid(what)) } /// An INTEGER small` to `.ok_or(KeyError::Invalid(what)) } /// An INTEGER small` | SURVIVED |  |
| W1 | `src/write.rs` | `der::unsigned_integer(&[0]).0` to `der::unsigned_integer(&[1]).0` | killed | `crafted_keys_round_trip_and_match_the_independent_builder`, `rsa_writers_reproduce_the_openssl_files_byte_for_byte`, `written_keys_parse_back_equal` |
| W2 | `src/write.rs` | `Ok(finish(&ec_private_key(key, true)?))` to `Ok(finish(&ec_private_key(key, false)?))` | killed | `crafted_keys_round_trip_and_match_the_independent_builder`, `ec_writers_reproduce_the_openssl_files_byte_for_byte` |
| W3 | `src/write.rs` | `ec_private_key(k, false)?` to `ec_private_key(k, true)?` | killed | `crafted_keys_round_trip_and_match_the_independent_builder`, `ec_writers_reproduce_the_openssl_files_byte_for_byte`, `rfc7468_figure_12_round_trips_through_the_pkcs8_writer` |
| W4 | `src/write.rs` | `if fields.iter().any(\|f\| !nonzero(f)) {` to `if false {` | killed | `writers_refuse_what_cannot_be_encoded` |
| W5 | `src/write.rs` | `u64::from(public_key.is_some()),` to `0,` | killed | `other_algorithms_are_written_with_their_pieces` |
| W6 | `src/write.rs` | `let mut bits = alloc::vec![0u8];` to `let mut bits = alloc::vec![1u8];` | killed | `crafted_keys_round_trip_and_match_the_independent_builder`, `ec_writers_reproduce_the_openssl_files_byte_for_byte`, `rfc7468_figure_12_round_trips_through_the_pkcs8_writer` |
| W7 | `src/write.rs` | `Label::RsaPrivateKey,` to `Label::PrivateKey,` | killed | `rsa_writers_reproduce_the_openssl_files_byte_for_byte` |
| W8 | `src/write.rs` | `check_oid(&key.curve_oid, "EC curve is not an OBJECT IDENTIFIER")?;` removed | killed | `writers_refuse_what_cannot_be_encoded` |
| W9 | `src/write.rs` | `Some(0x02..=0x04)` to `Some(0x01..=0x07)` | killed after a test was added | `writers_refuse_what_cannot_be_encoded` |
| W10 | `src/write.rs` | `Some(der::wrap(&der::NULL, &[])),` to `None,` | killed | `crafted_keys_round_trip_and_match_the_independent_builder`, `rsa_writers_reproduce_the_openssl_files_byte_for_byte`, `written_keys_parse_back_equal` |
| W11 | `src/write.rs` | `berkit::tlv::Tlv::parse_exact(p, Mode::Der, &der::LIMITS)?;` removed | killed | `writers_refuse_what_cannot_be_encoded` |
| W12 | `src/write.rs` | `if key.scalar.is_empty() {` to `if false {` | killed | `writers_refuse_what_cannot_be_encoded` |
| W13 | `src/write.rs` | `let mut bits = alloc::vec![0u8];` to `let mut bits = alloc::vec![0u8, 0u8];` | killed | `other_algorithms_are_written_with_their_pieces` |
| W14 | `src/write.rs` | `der::wrap(&der::ctx_primitive(1), &bits)` to `der::wrap(&der::ctx_constructed(1), &bits)` | killed | `other_algorithms_are_written_with_their_pieces` |
| Z1 | `src/zeroize.rs` | `buf.fill(0);` to `let _ = &buf;` | killed | `the_wipe_helpers_zero_what_they_are_given` |
| Z2 | `src/zeroize.rs` | `write!(f, "Secret(<{} octets>)", self.0.len())` to `write!(f, "Secret({:?})", self.0)` | killed | `secret_buffers_and_writer_output_show_no_octets` |
| Z3 | `src/key.rs` | `"RsaPrivate {{ modulus_bits: {}, .. }}", self.modulus_bits()` to `"RsaPrivate {{ modulus_bits: {:?}, .. }}", self.d` | killed | `key_structs_show_no_key_material`, `loaded_keys_from_files_show_no_key_material` |
| Z4 | `src/key.rs` | `oids::dotted(&self.curve_oid) )` to `self.scalar )` | killed | `key_structs_show_no_key_material`, `loaded_keys_from_files_show_no_key_material` |
| Z5 | `src/key.rs` | `oids::dotted(&self.algorithm_oid) )` to `self.private_key )` | killed | `key_structs_show_no_key_material` |
| Z6 | `src/zeroize.rs` | `v.resize(cap, 0);` removed | SURVIVED |  |
| Z7 | `src/base64.rs` | `crate::zeroize::zeroize_vec(&mut out);` removed | SURVIVED |  |
| N1 | `Cargo.toml` | `path = "../berkit/crates/berkit"` to `path = "../berkit/crates/berkit/"` | killed | `sibling_berkit_is_declared_by_relative_path_and_checked_out_in_ci` |
| N2 | `.github/workflows/ci.yml` | `working-directory: pemkit` to `working-directory: .` | killed | `sibling_berkit_is_declared_by_relative_path_and_checked_out_in_ci` |
| N3 | `clippy.toml` | `msrv = "1.85"` to `msrv = "1.84"` | killed | `msrv_is_declared_consistently` |
| N4 | `src/lib.rs` | `pub const fn name()` to `pub const TLSKIT_NOTE: &str = "tlskit"; /// The name. #[must_use] pub...` | killed | `nothing_in_src_names_tlskit` |
| N5 | `src/lib.rs` | `pub const fn name()` to `pub const UNSAFE_NOTE: &str = "unsafe"; /// The name. #[must_use] pub...` | killed | `unsafe_is_forbidden_by_the_lint_table_and_absent_from_src` |
| N6 | `docs/sources.md` | `RFC 4648` to `RFC 4649` | killed | `every_rfc_in_the_matrix_is_in_sources` |
| N7 | `docs/layout.md` | `\| `robustness.md` \|` to `\| `robustnes.md` \|` | killed | `every_note_is_listed_in_layout` |
| N8 | `.github/workflows/ci.yml` | `dtolnay/rust-toolchain@1.85` to `dtolnay/rust-toolchain@1.84` | killed | `msrv_is_declared_consistently` |
| N9 | `Cargo.toml` | `unsafe_code = "forbid"` to `unsafe_code = "deny"` | killed | `unsafe_is_forbidden_by_the_lint_table_and_absent_from_src` |
| N10 | `.github/workflows/ci.yml` | `repository: b1tninja-labs/berkit path: berkit - uses: dtolnay/rust-to...` to `path: berkit - uses: dtolnay/rust-toolchain@1.85` | killed | `sibling_berkit_is_declared_by_relative_path_and_checked_out_in_ci` |
| R1 | `ROADMAP.md` | `Depends on: base64::rfc4648_section_10_base64_vectors. \|` to `Depends on: key::oids_do_not_exist. \|` | killed | `dependency_check_rejects_a_forward_edge`, `roadmap_rows_match_the_test_suite` |
| R2 | `ROADMAP.md` | `\| [ok] \| The OID constants` to `\| [wip] \| The OID constants` | killed | `roadmap_rows_match_the_test_suite` |
| R3 | `tests/encrypted.rs` | `#[ignore = "not implemented: needs PBKDF2, HMAC and AES-CBC; owner de...` removed | killed | `pbes2_decrypts_an_encrypted_pkcs8_key`, `roadmap_rows_match_the_test_suite` |
| R4 | `ROADMAP.md` | ``docs/notes/encodings.md` \| `key::ber_is_refused` to ``docs/notes/nope.md` \| `key::ber_is_refused` | killed | `roadmap_rows_match_the_test_suite` |
| R5 | `tests/oids.rs` | `fn constants_are_distinct()` to `fn constants_are_distinct_renamed()` | killed | `roadmap_rows_match_the_test_suite` |
| R6 | `ROADMAP.md` | ``oids::dotted_text_and_named_curves` \|` to ``oids::dotted_text_and_named_curves`; `oids::constants_are_distinct` \|` | killed | `roadmap_rows_match_the_test_suite` |
| R7 | `ROADMAP.md` | `Depends on: nothing. \| RFC 4648 §4, §10 (read)` to `Depends on: encrypted::pbes2_decrypts_an_encrypted_pkcs8_key. \| RFC 4...` | killed | `dependency_check_rejects_a_forward_edge`, `roadmap_rows_match_the_test_suite` |
| R8 | `tests/curve25519.rs` | `fn edwards_and_montgomery_keys_load_and_write()` to `fn orphan_stub_a()` | killed | `roadmap_rows_match_the_test_suite` |
| R9 | `tests/roadmap_rows.rs` | `0x5A82_7999` to `0x5A82_799A` | killed | `derived_id_matches_the_projecthub_rule`, `sha1_matches_the_rfc_3174_vectors` |


## Second record: the RFC 8410 keys, the `spki` module and the new labels (2026-12-04)

Same method (one mutant at a time on the real file, `cargo test --no-fail-fast` under a 120 s cap, the file restored byte for
byte, own `CARGO_TARGET_DIR` `D:/temp/claude/pemmore/mutt`, harness `D:/temp/claude/pemmore/mut.py` outside the repository).
52 mutants: 49 killed on the first run, **3 survived** and were killed after a test was added (below); none survives now.
The kill lists are cut at the first three tests.

| Survivor | Why, and the test added |
|---|---|
| C8 the inner `CurvePrivateKey` parsed in BER mode inside a DER read | no test fed a non-minimal length to the inner element; `curve25519::ber_reads_a_constructed_wrapper_and_der_does_not` now does (`04 81 20 <32>`: BER reads it, DER refuses) |
| S11 the bare `RSAPublicKey` parsed in BER mode inside a DER read | no test fed an indefinite length; `spki::an_rsa_public_key_block_and_bundles_of_public_keys` now does |
| E1 the text of `KeyError::NoPublicKey` copied from `NoKey` | `Display` was not compared; the same test now checks it names a public key |

Not mutation-tested: the `Drop` of `CurvePrivate` (the wipe is unobservable from safe code, as recorded above for the other key
types), the `README` and doc text, the ignored stubs of the two open decryption rows, and the CI builds. The hostile and no-leak
tests were exercised through the mutants that reach them (C2, C3 by the sweep; C9, C10 by the no-leak test).

| Mutant | File | Mutation | Result | Killed by |
|---|---|---|---|---|
| C1 | `src/key.rs` | `if params.is_some() { return Err(KeyError::Invalid( "the ...` to `if false { return Err(KeyError::Invalid( "the parameters ...` | killed | `curve_keys_are_refused_when_malformed`, `curve_keys_show_no_key_material` |
| C2 | `src/key.rs` | `if key.len() != kind.private_len() {` to `if key.len() > kind.private_len() {` | killed | `curve_and_public_key_parsers_survive_depth_bombs_shapes_and_lengths`, `curve_keys_are_refused_when_malformed`, `curve_keys_show_no_key_material` |
| C3 | `src/key.rs` | `if key.len() != kind.private_len() {` to `if key.len() < kind.private_len() {` | killed | `curve_and_public_key_parsers_survive_depth_bombs_shapes_and_lengths`, `curve_keys_are_refused_when_malformed` |
| C4 | `src/key.rs` | `public_key.is_some_and(\|p\| p.len() != kind.public_len())` to `public_key.is_some_and(\|p\| p.len() > kind.public_len())` | killed | `curve_keys_are_refused_when_malformed`, `curve_keys_show_no_key_material` |
| C5 | `src/key.rs` | `public_key.is_some_and(\|p\| p.len() != kind.public_len())` to `public_key.is_some_and(\|p\| p.len() < kind.public_len())` | killed | `curve_keys_are_refused_when_malformed` |
| C6 | `src/key.rs` | `let key = der::octet_string(&wrapped, mode, "CurvePrivate...` to `let key = crate::zeroize::Secret::new(inner.to_vec()); le...` | killed | `a_public_key_makes_version_one_and_round_trips`, `ber_reads_a_constructed_wrapper_and_der_does_not`, `curve_and_public_key_parsers_survive_depth_bombs_shapes_and_lengths` |
| C7 | `src/key.rs` | `if let Some(kind) = oids::CurveKind::from_oid(alg_oid) {` to `if false { let kind = oids::CurveKind::X448;` | killed | `a_public_key_makes_version_one_and_round_trips`, `ber_reads_a_constructed_wrapper_and_der_does_not`, `curve_and_public_key_parsers_survive_depth_bombs_shapes_and_lengths` |
| C8 | `src/key.rs` | `let wrapped = der::parse_exact(inner, mode)?;` to `let wrapped = der::parse_exact(inner, Mode::Ber)?;` | SURVIVED, then killed after a test was added | `ber_reads_a_constructed_wrapper_and_der_does_not` |
| C9 | `src/key.rs` | `self.public_key.is_some() )` to `alloc::format!("{:?}", self.private_key) )` | killed | `curve_keys_show_no_key_material` |
| C10 | `src/key.rs` | `"CurvePrivate {{ kind: {:?}, has_public_key: {}, .. }}", ...` to `"CurvePrivate {{ kind: {:?}, has_public_key: {}, .. }}", ...` | killed | `curve_keys_show_no_key_material` |
| O1 | `src/oids.rs` | `pub const ID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];` to `pub const ID_X25519: &[u8] = &[0x2b, 0x65, 0x6f];` | killed | `a_public_key_makes_version_one_and_round_trips`, `constants_are_distinct`, `curve_and_public_key_parsers_survive_depth_bombs_shapes_and_lengths` |
| O2 | `src/oids.rs` | `Self::X448 => 56,` to `Self::X448 => 55,` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_keys_are_refused_when_malformed`, `curve_keys_in_a_bundle_are_found_in_order` |
| O3 | `src/oids.rs` | `Self::Ed448 => 57,` to `Self::Ed448 => 56,` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_keys_are_refused_when_malformed`, `curve_keys_show_no_key_material` |
| O4 | `src/oids.rs` | `Self::X25519 \| Self::Ed25519 => 32,` to `Self::X25519 \| Self::Ed25519 => 33,` | killed | `a_public_key_makes_version_one_and_round_trips`, `ber_reads_a_constructed_wrapper_and_der_does_not`, `curve_and_public_key_parsers_survive_depth_bombs_shapes_and_lengths` |
| O5 | `src/oids.rs` | `self.private_len() }` to `self.private_len() + 1 }` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_keys_are_refused_when_malformed`, `curve_keys_show_no_key_material` |
| O6 | `src/oids.rs` | `c if c == ID_X448 => Self::X448,` to `c if c == ID_X448 => Self::X25519,` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_and_public_key_parsers_survive_depth_bombs_shapes_and_lengths`, `curve_keys_are_refused_when_malformed` |
| O7 | `src/oids.rs` | `Self::Ed448 => ID_ED448,` to `Self::Ed448 => ID_ED25519,` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_kinds_know_their_oids_lengths_and_names`, `curve_writers_refuse_what_cannot_be_encoded` |
| O8 | `src/oids.rs` | `Self::Ed25519 => "Ed25519",` to `Self::Ed25519 => "Ed448",` | killed | `curve_keys_show_no_key_material`, `curve_kinds_know_their_oids_lengths_and_names` |
| O9 | `src/oids.rs` | `pub const ID_ED448: &[u8] = &[0x2b, 0x65, 0x71];` to `pub const ID_ED448: &[u8] = &[0x2b, 0x65, 0x72];` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_keys_show_no_key_material`, `curve_kinds_know_their_oids_lengths_and_names` |
| W1 | `src/write.rs` | `u64::from(k.public_key.is_some()),` to `0,` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_writers_refuse_what_cannot_be_encoded`, `edwards_and_montgomery_keys_load_and_write` |
| W2 | `src/write.rs` | `if k.private_key.len() != k.kind.private_len() {` to `if false {` | killed | `curve_keys_show_no_key_material`, `curve_writers_refuse_what_cannot_be_encoded` |
| W3 | `src/write.rs` | `.is_some_and(\|p\| p.len() != k.kind.public_len())` to `.is_some_and(\|_\| false)` | killed | `curve_writers_refuse_what_cannot_be_encoded` |
| W4 | `src/write.rs` | `k.kind.oid(), None,` to `k.kind.oid(), Some(der::wrap(&der::NULL, &[])),` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_writers_refuse_what_cannot_be_encoded`, `edwards_and_montgomery_keys_load_and_write` |
| W5 | `src/write.rs` | `der::wrap(&der::OCTET_STRING, &k.private_key),` to `Buf(k.private_key.clone()),` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_writers_refuse_what_cannot_be_encoded`, `edwards_and_montgomery_keys_load_and_write` |
| W6 | `src/write.rs` | `PrivateKey::Curve(k) => curve_parts(k)?,` to `PrivateKey::Curve(k) => { let mut p = curve_parts(k)?; p....` | killed | `a_public_key_makes_version_one_and_round_trips`, `curve_writers_refuse_what_cannot_be_encoded`, `edwards_and_montgomery_keys_load_and_write` |
| S1 | `src/spki.rs` | `let [alg, bits] = kids.as_slice() else {` to `let [alg, bits, ..] = kids.as_slice() else {` | killed | `spki_refusals` |
| S2 | `src/spki.rs` | `Some(p.encoding().to_vec()),` to `Some(p.content().to_vec()),` | killed | `a_subject_public_key_info_parses_and_writes`, `an_rsa_public_key_block_and_bundles_of_public_keys`, `any_algorithm_round_trips_with_keys_of_every_length_class` |
| S3 | `src/spki.rs` | `let key = der::whole_octets_bit_string(bits, "subjectPubl...` to `let key = der::primitive(bits, der::BIT_STRING, "subjectP...` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys`, `spki_refusals` |
| S4 | `src/spki.rs` | `if !nonzero(n) \|\| !nonzero(e) {` to `if false {` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys` |
| S5 | `src/spki.rs` | `let [n, e] = kids.as_slice() else {` to `let [n, e, ..] = kids.as_slice() else {` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys` |
| S6 | `src/spki.rs` | `Label::RsaPublicKey => Some(PublicKeyInfo::from_rsa(&pars...` to `Label::RsaPublicKey => None,` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys` |
| S7 | `src/spki.rs` | `Label::PublicKey => Some(parse_der(data, enc)?),` to `Label::PublicKey => None,` | killed | `a_subject_public_key_info_parses_and_writes`, `an_rsa_public_key_block_and_bundles_of_public_keys`, `any_algorithm_round_trips_with_keys_of_every_length_class` |
| S8 | `src/spki.rs` | `if keys.is_empty() { return Err(KeyError::NoPublicKey);` to `if false { return Err(KeyError::NoPublicKey);` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys` |
| S9 | `src/spki.rs` | `[o] => (der::oid(o, "algorithm is not an OBJECT IDENTIFIE...` to `[o] => (der::oid(o, "algorithm is not an OBJECT IDENTIFIE...` | killed | `a_subject_public_key_info_parses_and_writes`, `any_algorithm_round_trips_with_keys_of_every_length_class`, `the_public_keys_openssl_wrote_round_trip_byte_for_byte` |
| S10 | `src/spki.rs` | `let top = der::parse_exact(data, enc.mode())?; let kids =...` to `let top = der::parse_exact(data, Mode::Ber)?; let kids = ...` | killed | `spki_refusals` |
| S11 | `src/spki.rs` | `let top = der::parse_exact(data, enc.mode())?; let kids =...` to `let top = der::parse_exact(data, Mode::Ber)?; let kids = ...` | SURVIVED, then killed after a test was added | `an_rsa_public_key_block_and_bundles_of_public_keys` |
| S12 | `src/spki.rs` | `if info.key_bits.is_empty() {` to `if false {` | killed | `spki_writers_refuse_what_cannot_be_encoded` |
| S13 | `src/spki.rs` | `check_oid(&info.algorithm_oid, "algorithm is not an OBJEC...` to `if info` | killed | `spki_writers_refuse_what_cannot_be_encoded` |
| S14 | `src/spki.rs` | `berkit::tlv::Tlv::parse_exact(p, Mode::Der, &der::LIMITS)...` to `` | killed | `spki_writers_refuse_what_cannot_be_encoded` |
| S15 | `src/spki.rs` | `let mut bits = alloc::vec![0u8]; bits.extend_from_slice(&...` to `let mut bits = alloc::vec![1u8]; bits.extend_from_slice(&...` | killed | `a_subject_public_key_info_parses_and_writes`, `any_algorithm_round_trips_with_keys_of_every_length_class`, `public_keys_are_built_from_neutral_parts` |
| S16 | `src/spki.rs` | `parameters: Some(der::wrap(&der::NULL, &[]).0.clone()),` to `parameters: None,` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys`, `public_keys_are_built_from_neutral_parts` |
| S17 | `src/spki.rs` | `parameters: Some(der::wrap(&der::OID, curve_oid).0.clone()),` to `parameters: None,` | killed | `public_keys_are_built_from_neutral_parts` |
| S18 | `src/spki.rs` | `if !matches!(point.first(), Some(0x02..=0x04)) {` to `if false {` | killed | `public_keys_are_built_from_neutral_parts` |
| S19 | `src/spki.rs` | `check_oid(curve_oid, "EC curve is not an OBJECT IDENTIFIE...` to `` | killed | `public_keys_are_built_from_neutral_parts` |
| S20 | `src/spki.rs` | `if key.len() != kind.public_len() {` to `if key.len() > kind.public_len() {` | killed | `public_keys_are_built_from_neutral_parts` |
| S21 | `src/spki.rs` | `if !nonzero(&key.n) \|\| !nonzero(&key.e) {` to `if false {` | killed | `public_keys_are_built_from_neutral_parts` |
| S22 | `src/spki.rs` | `if key.len() != kind.public_len() {` to `if key.len() < kind.public_len() {` | killed | `public_keys_are_built_from_neutral_parts` |
| S23 | `src/spki.rs` | `algorithm_oid: oids::RSA_ENCRYPTION.to_vec(),` to `algorithm_oid: oids::EC_PUBLIC_KEY.to_vec(),` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys`, `public_keys_are_built_from_neutral_parts` |
| L1 | `src/label.rs` | `"RSA PUBLIC KEY" => Self::RsaPublicKey,` to `"RSA PUBLIC KEY" => Self::PublicKey,` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys` |
| L2 | `src/label.rs` | `Self::RsaPublicKey => "RSA PUBLIC KEY",` to `Self::RsaPublicKey => "RSA PRIVATE KEY",` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys`, `public_keys_are_built_from_neutral_parts` |
| L3 | `src/label.rs` | `Self::PrivateKey \| Self::EncryptedPrivateKey \| Self::Rs...` to `Self::PrivateKey \| Self::EncryptedPrivateKey \| Self::Rs...` | killed | `an_rsa_public_key_block_and_bundles_of_public_keys` |
| E1 | `src/error.rs` | `Self::NoPublicKey => f.write_str("no public key block in ...` to `Self::NoPublicKey => f.write_str("no private key block in...` | SURVIVED, then killed after a test was added | `an_rsa_public_key_block_and_bundles_of_public_keys` |
