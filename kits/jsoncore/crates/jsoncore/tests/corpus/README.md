# Corpus manifest

Hand-written; no third-party suite is vendored. The file name prefix says what a conforming strict reader does:

- `y_` must accept (default `Options`).
- `n_` must refuse (default `Options`), with an error offset inside the input.
- `i_` is implementation-defined by RFC 8259; the crate pins its own policy (`PLAN.md`, section Policies), and
  `tests/corpus.rs` holds the expected result and the `Options` for each file.

JSON cannot carry a comment, so the clause each file exercises is recorded here. `tests/corpus.rs` fails if a file is
missing from this table, if a row names a file that does not exist, or if a clause cell does not start with `RFC 8259`.
Files are raw bytes where the case is about bytes; do not let an editor or `git` normalise line endings or encoding in
this directory (the `.gitattributes` in this directory marks every file `-text`, because `core.autocrlf` would otherwise rewrite
the line endings inside the cases).

| File | RFC clause | What it checks |
|---|---|---|
| `y_literal_true.json` | RFC 8259 section 3 | lowercase literal |
| `y_literal_false.json` | RFC 8259 section 3 | lowercase literal |
| `y_literal_null.json` | RFC 8259 section 3 | lowercase literal |
| `y_ws_around_value.json` | RFC 8259 section 2 | ws before and after the value: space, HT, CR, LF |
| `y_ws_between_tokens.json` | RFC 8259 section 2 | all four ws bytes around every structural token |
| `y_ws_empty_containers.json` | RFC 8259 section 2 | ws inside an empty array |
| `y_ws_empty_object.json` | RFC 8259 section 2 | ws inside an empty object |
| `y_scalar_top_string.json` | RFC 8259 section 2 | a string is a JSON text |
| `y_scalar_top_number.json` | RFC 8259 section 2 | a number is a JSON text |
| `y_array_empty.json` | RFC 8259 section 5 | zero values |
| `y_array_nested.json` | RFC 8259 section 5 | arrays in arrays |
| `y_array_mixed.json` | RFC 8259 section 5 | one of each value kind |
| `y_object_empty.json` | RFC 8259 section 2 | zero members |
| `y_object_nested.json` | RFC 8259 section 2 | objects in objects |
| `y_object_empty_name.json` | RFC 8259 section 4 | the empty string is a name |
| `y_object_distinct_names.json` | RFC 8259 section 4 | names differing in case or space are distinct |
| `y_object_same_name_in_siblings.json` | RFC 8259 section 4 | uniqueness is per object, not per document |
| `y_object_member_order.json` | RFC 8259 section 4 | source order is kept (checked by the round trip) |
| `y_number_zero.json` | RFC 8259 section 6 | zero is an int |
| `y_number_negative.json` | RFC 8259 section 6 | minus then int |
| `y_number_fraction.json` | RFC 8259 section 6 | zero, point, digits (eid 7600: leading zero rule is for the int) |
| `y_number_fraction_trailing_zero.json` | RFC 8259 section 6 | frac is 1*DIGIT, trailing zeros allowed |
| `y_number_zero_fraction.json` | RFC 8259 section 6 | frac of zeros |
| `y_number_exp_lower.json` | RFC 8259 section 6 | lowercase e |
| `y_number_exp_upper_plus.json` | RFC 8259 section 6 | uppercase E and plus |
| `y_number_exp_minus.json` | RFC 8259 section 6 | minus in the exponent |
| `y_number_exp_leading_zero.json` | RFC 8259 section 6 | exp is 1*DIGIT, leading zeros allowed (eid 7600) |
| `y_number_frac_exp.json` | RFC 8259 section 6 | minus, frac and exp together |
| `y_number_max_double.json` | RFC 8259 section 6 | largest finite binary64 |
| `y_number_min_subnormal.json` | RFC 8259 section 6 | smallest subnormal binary64 |
| `y_number_many_digits.json` | RFC 8259 section 6 | excess precision is approximated, not refused |
| `y_string_empty.json` | RFC 8259 section 7 | empty string |
| `y_string_escapes_all.json` | RFC 8259 section 7 | every two-character escape |
| `y_string_escape_solidus.json` | RFC 8259 section 7 | escaped solidus (eid 5318: solidus may be escaped) |
| `y_string_raw_solidus.json` | RFC 8259 section 7 | raw solidus is unescaped (eid 5318) |
| `y_string_u_hex_cases.json` | RFC 8259 section 7 | hex digits in either case |
| `y_string_u_nul.json` | RFC 8259 section 7 | U+0000 escaped is allowed |
| `y_string_u_escaped_control.json` | RFC 8259 section 7 | control escaped, DEL escaped |
| `y_string_escaped_quote_backslash_u.json` | RFC 8259 section 7 | quote and reverse solidus via \u |
| `y_string_surrogate_pair.json` | RFC 8259 section 7 | G clef as a surrogate pair |
| `y_string_surrogate_pair_lower.json` | RFC 8259 section 7 | pair in lowercase hex |
| `y_string_surrogate_pair_max.json` | RFC 8259 section 7 | U+10FFFF as a pair |
| `y_string_bmp_around_surrogates.json` | RFC 8259 section 7 | last code point below and first above the surrogate block |
| `y_string_noncharacter_escaped.json` | RFC 8259 section 7 | noncharacters are code points |
| `y_string_raw_del.json` | RFC 8259 section 7 | DEL (U+007F) is unescaped |
| `y_string_raw_utf8.json` | RFC 8259 section 8.1 | 2, 3 and 4-byte UTF-8 raw |
| `y_string_raw_u2028_u2029.json` | RFC 8259 section 7 | U+2028, U+2029 raw are valid JSON |
| `y_string_raw_max_codepoint.json` | RFC 8259 section 8.1 | U+10FFFF raw |
| `y_string_raw_noncharacter.json` | RFC 8259 section 7 | U+FFFF raw is a valid code point |
| `y_string_raw_boundary_1byte.json` | RFC 8259 section 7 | unescaped = %x20-21 / %x23-5B / %x5D-10FFFF |
| `y_string_raw_boundaries_utf8.json` | RFC 8259 section 8.1 | smallest and largest of each UTF-8 length |
| `y_name_escaped.json` | RFC 8259 section 7 | names use the string grammar |
| `y_name_raw_utf8.json` | RFC 8259 section 8.1 | raw UTF-8 name |
| `y_depth_shallow.json` | RFC 8259 section 9 | ten levels |
| `n_empty.json` | RFC 8259 section 2 | empty input is not a JSON text |
| `n_ws_only.json` | RFC 8259 section 2 | ws alone is not a JSON text |
| `n_comment_line.json` | RFC 8259 section 9 | comment is an extension; strict refuses |
| `n_comment_block.json` | RFC 8259 section 9 | comment is an extension; strict refuses |
| `n_comment_inside_array.json` | RFC 8259 section 9 | comment inside a container |
| `n_trailing_comma_array.json` | RFC 8259 section 5 | no trailing comma |
| `n_trailing_comma_object.json` | RFC 8259 section 2 | no trailing comma |
| `n_leading_comma_array.json` | RFC 8259 section 5 | comma before the first value |
| `n_double_comma.json` | RFC 8259 section 5 | two commas |
| `n_missing_comma.json` | RFC 8259 section 5 | values need a separator |
| `n_missing_comma_object.json` | RFC 8259 section 2 | members need a separator |
| `n_only_comma.json` | RFC 8259 section 5 | comma alone |
| `n_object_only_comma.json` | RFC 8259 section 2 | comma alone |
| `n_single_quote_string.json` | RFC 8259 section 7 | strings use quotation-mark only |
| `n_single_quote_name.json` | RFC 8259 section 7 | names are strings |
| `n_unquoted_name.json` | RFC 8259 section 2 | names are strings |
| `n_name_number.json` | RFC 8259 section 2 | names are strings |
| `n_name_literal.json` | RFC 8259 section 2 | names are strings |
| `n_object_missing_colon.json` | RFC 8259 section 2 | name-separator required |
| `n_object_missing_value.json` | RFC 8259 section 2 | value required |
| `n_object_missing_name.json` | RFC 8259 section 2 | name required |
| `n_object_double_colon.json` | RFC 8259 section 2 | one name-separator |
| `n_object_comma_for_colon.json` | RFC 8259 section 2 | comma is not name-separator |
| `n_object_unclosed.json` | RFC 8259 section 2 | end-object required |
| `n_array_unclosed.json` | RFC 8259 section 5 | end-array required |
| `n_array_unclosed_nested.json` | RFC 8259 section 5 | inner closed, outer not |
| `n_array_mismatched_close.json` | RFC 8259 section 5 | wrong closer |
| `n_object_mismatched_close.json` | RFC 8259 section 2 | wrong closer |
| `n_extra_close.json` | RFC 8259 section 2 | extra end-array after the value |
| `n_number_plus.json` | RFC 8259 section 6 | no leading plus |
| `n_number_leading_zero.json` | RFC 8259 section 6 | leading zeros are not allowed |
| `n_number_neg_leading_zero.json` | RFC 8259 section 6 | leading zeros after minus |
| `n_number_zero_zero.json` | RFC 8259 section 6 | leading zeros |
| `n_number_leading_dot.json` | RFC 8259 section 6 | int required |
| `n_number_neg_leading_dot.json` | RFC 8259 section 6 | int required |
| `n_number_trailing_dot.json` | RFC 8259 section 6 | frac needs 1*DIGIT |
| `n_number_dot_exp.json` | RFC 8259 section 6 | frac needs 1*DIGIT |
| `n_number_exp_no_digits.json` | RFC 8259 section 6 | exp needs 1*DIGIT |
| `n_number_exp_sign_no_digits.json` | RFC 8259 section 6 | exp needs 1*DIGIT |
| `n_number_two_dots.json` | RFC 8259 section 6 | one decimal-point |
| `n_number_two_exps.json` | RFC 8259 section 6 | one exp |
| `n_number_bare_minus.json` | RFC 8259 section 6 | int required after minus |
| `n_number_minus_space.json` | RFC 8259 section 6 | no ws inside a number |
| `n_number_double_minus.json` | RFC 8259 section 6 | one minus |
| `n_number_minus_plus_exp_sign.json` | RFC 8259 section 6 | one exponent sign |
| `n_number_hex.json` | RFC 8259 section 6 | base 10 only |
| `n_number_nan.json` | RFC 8259 section 6 | NaN is not permitted |
| `n_number_infinity.json` | RFC 8259 section 6 | Infinity is not permitted |
| `n_number_neg_infinity.json` | RFC 8259 section 6 | Infinity is not permitted |
| `n_number_in_array_nan.json` | RFC 8259 section 6 | NaN is not permitted inside a container |
| `n_number_comma_decimal.json` | RFC 8259 section 6 | comma is not a decimal point (and a lone 1,5 is trailing content) |
| `n_number_non_ascii_digit.json` | RFC 8259 section 6 | DIGIT is ASCII only |
| `n_literal_true_upper.json` | RFC 8259 section 3 | lowercase only |
| `n_literal_null_upper.json` | RFC 8259 section 3 | lowercase only |
| `n_literal_false_mixed.json` | RFC 8259 section 3 | lowercase only |
| `n_literal_truncated.json` | RFC 8259 section 3 | incomplete literal |
| `n_literal_extended.json` | RFC 8259 section 3 | letters after a literal |
| `n_literal_undefined.json` | RFC 8259 section 3 | not a JSON literal |
| `n_trailing_second_value.json` | RFC 8259 section 2 | one value per text |
| `n_trailing_garbage.json` | RFC 8259 section 2 | any byte after the value other than ws |
| `n_trailing_two_arrays.json` | RFC 8259 section 2 | one value per text |
| `n_trailing_nul.json` | RFC 8259 section 2 | NUL is not ws |
| `n_trailing_comma_after_value.json` | RFC 8259 section 2 | comma after a top-level value |
| `n_ws_form_feed.json` | RFC 8259 section 2 | ws is exactly SP, HT, LF, CR: form feed is not |
| `n_ws_vertical_tab.json` | RFC 8259 section 2 | vertical tab is not ws |
| `n_ws_nbsp.json` | RFC 8259 section 2 | U+00A0 is not ws |
| `n_ws_u2028_between_tokens.json` | RFC 8259 section 2 | U+2028 is not ws |
| `n_ws_inside_literal.json` | RFC 8259 section 3 | no ws inside a literal |
| `n_utf16_bom.json` | RFC 8259 section 8.1 | UTF-16 is not UTF-8 |
| `n_utf16le_text.json` | RFC 8259 section 8.1 | UTF-16LE is not UTF-8 (NUL is not ws) |
| `n_string_unterminated.json` | RFC 8259 section 7 | closing quotation-mark required |
| `n_string_unterminated_escape.json` | RFC 8259 section 7 | escape at end of input |
| `n_string_raw_lf.json` | RFC 8259 section 7 | U+000A must be escaped |
| `n_string_raw_cr.json` | RFC 8259 section 7 | U+000D must be escaped |
| `n_string_raw_tab.json` | RFC 8259 section 7 | U+0009 must be escaped |
| `n_string_raw_nul.json` | RFC 8259 section 7 | U+0000 must be escaped |
| `n_string_raw_us.json` | RFC 8259 section 7 | U+001F is the last control character |
| `n_string_raw_bs.json` | RFC 8259 section 7 | U+0008 must be escaped |
| `n_name_raw_control.json` | RFC 8259 section 7 | control character in a name |
| `n_string_escape_unknown.json` | RFC 8259 section 7 | only the listed escapes exist |
| `n_string_escape_a.json` | RFC 8259 section 7 | no bell escape |
| `n_string_escape_v.json` | RFC 8259 section 7 | no vertical-tab escape |
| `n_string_escape_zero.json` | RFC 8259 section 7 | no octal escapes |
| `n_string_escape_single_quote.json` | RFC 8259 section 7 | no escaped apostrophe |
| `n_string_escape_capital_u.json` | RFC 8259 section 7 | lowercase u only |
| `n_string_escape_capital_b.json` | RFC 8259 section 7 | escape letters are lowercase |
| `n_string_escape_u_short.json` | RFC 8259 section 7 | 4HEXDIG |
| `n_string_escape_u_short_at_end.json` | RFC 8259 section 7 | 4HEXDIG, input ends |
| `n_string_escape_u_nonhex.json` | RFC 8259 section 7 | 4HEXDIG |
| `n_string_escape_u_plus.json` | RFC 8259 section 7 | 4HEXDIG: plus is not a digit |
| `n_string_escape_u_space.json` | RFC 8259 section 7 | 4HEXDIG: space is not a digit |
| `n_string_escape_u_braces.json` | RFC 8259 section 7 | no brace form |
| `n_string_escape_x_name.json` | RFC 8259 section 7 | bad escape in a name |
| `n_string_escape_line_continuation.json` | RFC 8259 section 7 | backslash-newline is not an escape |
| `n_string_missing_quote_after_name.json` | RFC 8259 section 7 | unterminated name swallows the rest |
| `n_utf8_stray_continuation.json` | RFC 8259 section 8.1 | continuation byte alone |
| `n_utf8_stray_continuation_bf.json` | RFC 8259 section 8.1 | continuation byte alone |
| `n_utf8_overlong_2_c0.json` | RFC 8259 section 8.1 | overlong NUL (RFC 3629) |
| `n_utf8_overlong_2_c1.json` | RFC 8259 section 8.1 | overlong U+007F (RFC 3629) |
| `n_utf8_overlong_slash.json` | RFC 8259 section 8.1 | overlong solidus |
| `n_utf8_overlong_3_e0.json` | RFC 8259 section 8.1 | overlong 3-byte |
| `n_utf8_overlong_3_e0_9f.json` | RFC 8259 section 8.1 | overlong 3-byte at the boundary |
| `n_utf8_overlong_4_f0.json` | RFC 8259 section 8.1 | overlong 4-byte |
| `n_utf8_overlong_4_f0_8f.json` | RFC 8259 section 8.1 | overlong 4-byte at the boundary |
| `n_utf8_surrogate_low_end.json` | RFC 8259 section 8.1 | U+D800 encoded in UTF-8 |
| `n_utf8_surrogate_high_end.json` | RFC 8259 section 8.1 | U+DFFF encoded in UTF-8 |
| `n_utf8_surrogate_pair_encoded.json` | RFC 8259 section 8.1 | CESU-8 pair |
| `n_utf8_above_max_f4.json` | RFC 8259 section 8.1 | U+110000 |
| `n_utf8_above_max_f5.json` | RFC 8259 section 8.1 | F5 never appears in UTF-8 |
| `n_utf8_byte_ff.json` | RFC 8259 section 8.1 | FF never appears in UTF-8 |
| `n_utf8_byte_fe.json` | RFC 8259 section 8.1 | FE never appears in UTF-8 |
| `n_utf8_truncated_2.json` | RFC 8259 section 8.1 | lead byte then the closing quote |
| `n_utf8_truncated_3.json` | RFC 8259 section 8.1 | two of three bytes then the closing quote |
| `n_utf8_truncated_4.json` | RFC 8259 section 8.1 | three of four bytes then the closing quote |
| `n_utf8_truncated_at_end.json` | RFC 8259 section 8.1 | input ends inside a sequence |
| `n_utf8_bad_continuation.json` | RFC 8259 section 8.1 | second byte is not a continuation |
| `n_utf8_in_name.json` | RFC 8259 section 8.1 | invalid UTF-8 in a name |
| `n_utf8_outside_string.json` | RFC 8259 section 2 | valid UTF-8 outside a string is not a value |
| `n_duplicate_key.json` | RFC 8259 section 4 | default policy Reject |
| `n_duplicate_key_nested.json` | RFC 8259 section 4 | duplicates inside a nested object |
| `n_duplicate_key_in_array.json` | RFC 8259 section 4 | duplicates inside an array element |
| `n_duplicate_key_far_apart.json` | RFC 8259 section 4 | not only adjacent members |
| `n_duplicate_key_escaped_equal.json` | RFC 8259 section 8.3 | names compare after unescaping |
| `n_duplicate_key_unicode_equal.json` | RFC 8259 section 8.3 | escaped and raw spellings of one code point |
| `n_duplicate_key_empty.json` | RFC 8259 section 4 | the empty name repeated |
| `n_duplicate_key_surrogate_pair.json` | RFC 8259 section 8.3 | pair escape equals raw non-BMP |
| `i_bom_utf8.json` | RFC 8259 section 8.1 | policy: UTF-8 BOM refused by default (ErrorKind::ByteOrderMark at offset 0) |
| `i_bom_utf8_before_scalar.json` | RFC 8259 section 8.1 | policy: BOM refused before a scalar too |
| `i_surrogate_lone_high.json` | RFC 8259 section 8.2 | policy: lone high surrogate escape refused (BadSurrogate) |
| `i_surrogate_lone_low.json` | RFC 8259 section 8.2 | policy: lone low surrogate escape refused (BadSurrogate) |
| `i_surrogate_reversed.json` | RFC 8259 section 8.2 | policy: low then high refused (BadSurrogate) |
| `i_surrogate_high_then_escape.json` | RFC 8259 section 8.2 | policy: high followed by a non-surrogate escape refused |
| `i_surrogate_high_then_raw.json` | RFC 8259 section 8.2 | policy: high followed by a raw character refused |
| `i_surrogate_high_then_high.json` | RFC 8259 section 8.2 | policy: two highs refused |
| `i_surrogate_high_at_end.json` | RFC 8259 section 8.2 | policy: last high surrogate alone refused |
| `i_surrogate_low_last.json` | RFC 8259 section 8.2 | policy: last low surrogate alone refused |
| `i_surrogate_in_name.json` | RFC 8259 section 8.2 | policy: the same rule applies to names |
| `i_duplicate_key_policies.json` | RFC 8259 section 4 | policy: Reject errors; FirstWins keeps 1; LastWins keeps 2 |
| `i_duplicate_key_last_wins_position.json` | RFC 8259 section 4 | policy: LastWins keeps the last value in the first position (options.rs); FirstWins keeps the first |
| `i_duplicate_key_escaped_equal.json` | RFC 8259 section 8.3 | policy: names compare after unescaping, so LastWins leaves one member |
| `i_duplicate_key_nested_last_wins.json` | RFC 8259 section 4 | policy: the option applies at every depth |
| `i_big_integer_above_u64.json` | RFC 8259 section 6 | policy: integer above u64::MAX is IntegerRange; LossyF64 gives F64 |
| `i_big_integer_below_i64.json` | RFC 8259 section 6 | policy: integer below i64::MIN is IntegerRange; LossyF64 gives F64 |
| `i_int_i64_min.json` | RFC 8259 section 6 | policy: I64 |
| `i_int_i64_max.json` | RFC 8259 section 6 | policy: I64 |
| `i_int_above_i64_max.json` | RFC 8259 section 6 | policy: U64 only above i64::MAX |
| `i_int_u64_max.json` | RFC 8259 section 6 | policy: U64, no digit lost |
| `i_int_in_interoperable_range.json` | RFC 8259 section 6 | policy: 2^53-1 is an exact I64 |
| `i_int_above_2_53.json` | RFC 8259 section 6 | policy: 2^53+1 stays an exact I64 (no f64 detour) |
| `i_neg_zero.json` | RFC 8259 section 6 | policy: F64(-0.0), sign kept |
| `i_neg_zero_fraction.json` | RFC 8259 section 6 | policy: F64(-0.0) |
| `i_number_exp_integral.json` | RFC 8259 section 6 | policy: a number with exponent is F64 even when integral |
| `i_number_frac_zero.json` | RFC 8259 section 6 | policy: a number with fraction is F64 |
| `i_float_overflow.json` | RFC 8259 section 6 | policy: overflow to infinity is FloatRange (section 6 calls 1E400 an interop risk) |
| `i_float_overflow_negative.json` | RFC 8259 section 6 | policy: overflow to -infinity is FloatRange |
| `i_float_overflow_in_array.json` | RFC 8259 section 6 | policy: FloatRange inside a container |
| `i_float_underflow.json` | RFC 8259 section 6 | policy: underflow to zero is accepted as F64(0.0) |
| `i_float_exponent_huge.json` | RFC 8259 section 6 | policy: an absurd exponent is refused without hanging (FloatRange or NumberLen) |
| `i_number_lexeme_too_long.json` | RFC 8259 section 9 | policy: a lexeme above max_number_len (64) is Limit(NumberLen) |
| `i_depth_64.json` | RFC 8259 section 9 | policy: depth 64 is accepted by default |
| `i_depth_65.json` | RFC 8259 section 9 | policy: depth 65 is Limit(Depth) by default |
| `i_depth_65_objects.json` | RFC 8259 section 9 | policy: depth counts objects too |
| `i_depth_hostile.json` | RFC 8259 section 9 | policy: unclosed nesting stops at the depth limit, not at the stack |
| `i_scalar_top_levels.json` | RFC 8259 section 2 | policy: a top-level scalar with ws is accepted |
