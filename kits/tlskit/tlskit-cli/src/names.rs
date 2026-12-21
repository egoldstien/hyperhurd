//! Names for code points and small text helpers. The code points are those of RFC 9846 Appendix B (read through
//! `primarysource` for this crate, see `docs/notes/cli.md`) and of the constants `tlskit` itself defines; a value not
//! in a table is shown as hex, never guessed.

use std::fmt::Write as _;

use tlskit::Alert;

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Octets that came from the peer, as text that is safe to print on a terminal: printable ASCII as it is, every other
/// octet (control characters, DEL, an escape sequence, anything not ASCII) and the backslash as `\xNN`. The ALPN
/// protocol a server names is such a value and was printed as lossy UTF-8, which carries an `ESC [` sequence to the
/// terminal unchanged.
#[must_use]
pub fn printable(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..0x7f).contains(&b) && b != b'\\' {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "\\x{b:02x}");
        }
    }
    s
}

/// A GREASE value (RFC 8701 section 2): `0x0A0A`, `0x1A1A` up to `0xFAFA`. The same sixteen 16-bit values are reserved for
/// cipher suites, extensions, named groups, signature algorithms and versions, and the same pattern as octets for ALPN
/// identifiers. A peer that sends one is exercising the extension points; it never means anything else.
#[must_use]
pub const fn is_grease(v: u16) -> bool {
    (v >> 8) == (v & 0xff) && (v & 0x0f) == 0x0a
}

fn grease(v: u16) -> String {
    format!("GREASE(0x{v:04x})")
}

/// Decodes hex (either case); `None` for an odd length or a non-hex character.
#[must_use]
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    b.chunks(2)
        .map(|p| {
            let hi = char::from(p[0]).to_digit(16)?;
            let lo = char::from(p[1]).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// The alert's `snake_case` name and number, `handshake_failure(40)`.
#[must_use]
pub fn alert_name(a: Alert) -> String {
    let dbg = format!("{a:?}");
    let name = dbg.split('(').next().unwrap_or("");
    let mut s = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                s.push('_');
            }
            s.push(c.to_ascii_lowercase());
        } else {
            s.push(c);
        }
    }
    if matches!(a, Alert::Unknown(_)) {
        s = "unknown_alert".to_owned();
    }
    format!("{s}({})", a.to_u8())
}

/// `HandshakeType` (RFC 9846 B.3; the TLS 1.2 messages carry the names that appendix gives their code points).
#[must_use]
pub fn handshake_type(t: u8) -> String {
    let n = match t {
        0 => "hello_request",
        1 => "client_hello",
        2 => "server_hello",
        3 => "hello_verify_request",
        4 => "new_session_ticket",
        5 => "end_of_early_data",
        8 => "encrypted_extensions",
        11 => "certificate",
        12 => "server_key_exchange",
        13 => "certificate_request",
        14 => "server_hello_done",
        15 => "certificate_verify",
        16 => "client_key_exchange",
        20 => "finished",
        24 => "key_update",
        254 => "message_hash",
        _ => return format!("unknown_handshake_type({t})"),
    };
    format!("{n}({t})")
}

/// `ExtensionType` (RFC 9846 B.3.1, plus the TLS 1.2 code points `tlskit::tls12_msg::extension_type` defines).
#[must_use]
pub fn extension(t: u16) -> String {
    let n = match t {
        _ if is_grease(t) => return grease(t),
        0 => "server_name",
        // RFC 6066 section 1.1: the extension types of the original list.
        1 => "max_fragment_length",
        2 => "client_certificate_url",
        3 => "trusted_ca_keys",
        4 => "truncated_hmac",
        5 => "status_request",
        10 => "supported_groups",
        11 => "ec_point_formats",
        13 => "signature_algorithms",
        14 => "use_srtp",
        15 => "heartbeat",
        16 => "application_layer_protocol_negotiation",
        // RFC 6961 section 2.1 (obsolete), RFC 6962 section 6 (obsolete; RFC 9162 replaces it), RFC 7366 section 5.
        17 => "status_request_v2",
        18 => "signed_certificate_timestamp",
        19 => "client_certificate_type",
        20 => "server_certificate_type",
        21 => "padding",
        22 => "encrypt_then_mac",
        23 => "extended_master_secret",
        35 => "session_ticket",
        27 => "compress_certificate",
        28 => "record_size_limit",
        33 => "tls_cert_with_extern_psk",
        34 => "delegated_credential",
        39 => "supported_ekt_ciphers",
        41 => "pre_shared_key",
        42 => "early_data",
        43 => "supported_versions",
        44 => "cookie",
        45 => "psk_key_exchange_modes",
        47 => "certificate_authorities",
        48 => "oid_filters",
        49 => "post_handshake_auth",
        50 => "signature_algorithms_cert",
        51 => "key_share",
        52 => "transparency_info",
        55 => "external_id_hash",
        56 => "external_session_id",
        57 => "quic_transport_parameters",
        58 => "ticket_request",
        0xff01 => "renegotiation_info",
        64768 => "ech_outer_extensions",
        65037 => "encrypted_client_hello",
        _ => return format!("unknown_extension({t})"),
    };
    format!("{n}({t})")
}

/// `NamedGroup` (RFC 9846 B.3.1.4).
#[must_use]
pub fn group(g: u16) -> String {
    let n = match g {
        _ if is_grease(g) => return grease(g),
        // RFC 4492 section 5.1.1 (obsolete; RFC 8422 keeps 23 to 25, 29 and 30 and deprecates the rest).
        0x0001..=0x0016 => {
            const OLD: [&str; 22] = [
                "sect163k1",
                "sect163r1",
                "sect163r2",
                "sect193r1",
                "sect193r2",
                "sect233k1",
                "sect233r1",
                "sect239k1",
                "sect283k1",
                "sect283r1",
                "sect409k1",
                "sect409r1",
                "sect571k1",
                "sect571r1",
                "secp160k1",
                "secp160r1",
                "secp160r2",
                "secp192k1",
                "secp192r1",
                "secp224k1",
                "secp224r1",
                "secp256k1",
            ];
            OLD[usize::from(g) - 1]
        }
        0xff01 => "arbitrary_explicit_prime_curves",
        0xff02 => "arbitrary_explicit_char2_curves",
        // RFC 7027 section 2 (TLS 1.2), RFC 8734 section 3 (TLS 1.3), RFC 8998 section 2.
        26 => "brainpoolP256r1",
        27 => "brainpoolP384r1",
        28 => "brainpoolP512r1",
        31 => "brainpoolP256r1tls13",
        32 => "brainpoolP384r1tls13",
        33 => "brainpoolP512r1tls13",
        41 => "curveSM2",
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x001d => "x25519",
        0x001e => "x448",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        0x0103 => "ffdhe6144",
        0x0104 => "ffdhe8192",
        // draft-ietf-tls-mlkem-11 (an Internet-Draft) and RFC 10024; the names of the IANA registry.
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11eb => "SecP256r1MLKEM768",
        0x11ec => "X25519MLKEM768",
        0x11ed => "SecP384r1MLKEM1024",
        _ => return format!("unknown_group(0x{g:04x})"),
    };
    n.to_owned()
}

/// The group named on the command line (case does not matter), or `None`.
#[must_use]
pub fn group_from_name(n: &str) -> Option<u16> {
    [
        0x0017, 0x0018, 0x0019, 0x001d, 0x001e, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104, 0x0200,
        0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed,
    ]
    .into_iter()
    .find(|g| group(*g).eq_ignore_ascii_case(n))
}

/// `SignatureScheme` (RFC 9846 B.3.1.3).
#[must_use]
pub fn scheme(s: u16) -> String {
    let n = match s {
        _ if is_grease(s) => return grease(s),
        0x0904 => "mldsa44",
        0x0905 => "mldsa65",
        0x0906 => "mldsa87",
        0x0401 => "rsa_pkcs1_sha256",
        0x0501 => "rsa_pkcs1_sha384",
        0x0601 => "rsa_pkcs1_sha512",
        0x0403 => "ecdsa_secp256r1_sha256",
        0x0503 => "ecdsa_secp384r1_sha384",
        0x0603 => "ecdsa_secp521r1_sha512",
        0x0804 => "rsa_pss_rsae_sha256",
        0x0805 => "rsa_pss_rsae_sha384",
        0x0806 => "rsa_pss_rsae_sha512",
        0x0807 => "ed25519",
        0x0808 => "ed448",
        0x0809 => "rsa_pss_pss_sha256",
        0x080a => "rsa_pss_pss_sha384",
        0x080b => "rsa_pss_pss_sha512",
        0x0201 => "rsa_pkcs1_sha1",
        0x0203 => "ecdsa_sha1",
        // RFC 8734 section 4, RFC 9963 section 3 (a server may ask for them in a CertificateRequest only), RFC 8998
        // section 2.
        0x081a => "ecdsa_brainpoolP256r1tls13_sha256",
        0x081b => "ecdsa_brainpoolP384r1tls13_sha384",
        0x081c => "ecdsa_brainpoolP512r1tls13_sha512",
        0x0420 => "rsa_pkcs1_sha256_legacy",
        0x0520 => "rsa_pkcs1_sha384_legacy",
        0x0620 => "rsa_pkcs1_sha512_legacy",
        0x0708 => "sm2sig_sm3",
        // Not an IANA code point: the crate's own value for the `MD5 || SHA-1` RSA signature of TLS 1.0 and 1.1
        // (`tlskit::sigverify::LEGACY_RSA_MD5_SHA1`), which the report shows for those versions.
        0xfe01 => "rsa_md5_sha1",
        _ => return format!("unknown_scheme(0x{s:04x})"),
    };
    n.to_owned()
}

/// The scheme named on the command line, or `None`.
#[must_use]
pub fn scheme_from_name(n: &str) -> Option<u16> {
    [
        0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a,
        0x080b, 0x0904, 0x0905, 0x0906,
    ]
    .into_iter()
    .find(|s| scheme(*s) == n)
}

/// The cipher suites `tlskit` implements, by code point and standard name.
pub const SUITES: &[(u16, &str)] = &[
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    // The RSA key transport suites of TLS 1.0 and 1.1 (RFC 5246 appendix A.5 code points, as `tlskit::tls10` names them);
    // the facade lists them only behind the explicit RSA key transport flag, which this tool never sets.
    (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    // The CBC suites the TLS 1.2 engine can negotiate when a caller enables them (`tlskit::tls12_cbc`,
    // `tlskit::record_tls12`); named as those modules name them (RFC 8422 section 6, RFC 5289 section 3.1).
    (0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
];

/// A cipher suite as `NAME (0xXXXX)`.
#[must_use]
pub fn suite(c: u16) -> String {
    if is_grease(c) {
        return grease(c);
    }
    SUITES
        .iter()
        .chain(SIGNALLING_VALUES)
        .chain(NAMED_ONLY_SUITES)
        .find(|(v, _)| *v == c)
        .map_or_else(
            || format!("unknown_suite(0x{c:04x})"),
            |(_, n)| format!("{n} (0x{c:04x})"),
        )
}

/// Cipher suites the crate does not implement but a `ClientHello` commonly lists: named by `inspect` and the report, never
/// accepted by [`suite_from_text`] (a user cannot ask for a suite the crate cannot negotiate). Each value and name is the
/// one the defining RFC gives: RFC 5246 appendix A.5, RFC 5288 section 3, RFC 4492 section 6 (obsolete; RFC 8422 no longer
/// lists them), RFC 5289 sections 3.1 and 3.2, RFC 7905 section 2, RFC 9846 appendix B.4 and RFC 8998 section 2.
const NAMED_ONLY_SUITES: &[(u16, &str)] = &[
    (0x0001, "TLS_RSA_WITH_NULL_MD5"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x003b, "TLS_RSA_WITH_NULL_SHA256"),
    (0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x0040, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006a, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256"),
    (0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0x00a0, "TLS_DH_RSA_WITH_AES_128_GCM_SHA256"),
    (0x00a1, "TLS_DH_RSA_WITH_AES_256_GCM_SHA384"),
    (0x00a2, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256"),
    (0x00a3, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384"),
    (0x00a4, "TLS_DH_DSS_WITH_AES_128_GCM_SHA256"),
    (0x00a5, "TLS_DH_DSS_WITH_AES_256_GCM_SHA384"),
    (0x00a6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"),
    (0x00a7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384"),
    (0x00c6, "TLS_SM4_GCM_SM3"),
    (0x00c7, "TLS_SM4_CCM_SM3"),
    (0x1304, "TLS_AES_128_CCM_SHA256"),
    (0x1305, "TLS_AES_128_CCM_8_SHA256"),
    (0xc001, "TLS_ECDH_ECDSA_WITH_NULL_SHA"),
    (0xc002, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA"),
    (0xc003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xc005, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xc006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"),
    (0xc007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0xc008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc00b, "TLS_ECDH_RSA_WITH_NULL_SHA"),
    (0xc00c, "TLS_ECDH_RSA_WITH_RC4_128_SHA"),
    (0xc00d, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc00e, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA"),
    (0xc00f, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA"),
    (0xc010, "TLS_ECDHE_RSA_WITH_NULL_SHA"),
    (0xc011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc015, "TLS_ECDH_anon_WITH_NULL_SHA"),
    (0xc016, "TLS_ECDH_anon_WITH_RC4_128_SHA"),
    (0xc017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0xc018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
    (0xc019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"),
    (0xc025, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xc026, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xc029, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256"),
    (0xc02a, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384"),
    (0xc02d, "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xc02e, "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xc031, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"),
    (0xc032, "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384"),
    (0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xccab, "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xccac, "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xccad, "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xccae, "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256"),
];

/// The signalling cipher suite values a `ClientHello` may carry (they are not suites and never negotiated): named in
/// `inspect` so that the hello of `connect --fallback-scsv` and of a client that sends the renegotiation SCSV does not
/// show `unknown_suite`. Not accepted by [`suite_from_text`]: `--suites` is a list of suites.
const SIGNALLING_VALUES: &[(u16, &str)] = &[
    (0x00ff, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"),
    (0x5600, "TLS_FALLBACK_SCSV"),
];

/// A suite given as a name (`TLS_AES_128_GCM_SHA256`, with or without `TLS_`) or as `0x1301`.
#[must_use]
pub fn suite_from_text(t: &str) -> Option<u16> {
    if let Some(h) = t.strip_prefix("0x") {
        return u16::from_str_radix(h, 16).ok();
    }
    SUITES
        .iter()
        .find(|(_, n)| n.eq_ignore_ascii_case(t) || n[4..].eq_ignore_ascii_case(t))
        .map(|(v, _)| *v)
}

/// A protocol version field as text (`0x0303` is `TLS 1.2`; `0xfefd` is `DTLS 1.2`).
#[must_use]
pub fn version_field(v: u16) -> String {
    match v {
        _ if is_grease(v) => grease(v),
        0x0300 => "SSL 3.0".to_owned(),
        0x0301 => "TLS 1.0".to_owned(),
        0x0302 => "TLS 1.1".to_owned(),
        0x0303 => "TLS 1.2".to_owned(),
        0x0304 => "TLS 1.3".to_owned(),
        0xfeff => "DTLS 1.0".to_owned(),
        0xfefd => "DTLS 1.2".to_owned(),
        0xfefc => "DTLS 1.3".to_owned(),
        _ => format!("0x{v:04x}"),
    }
}
