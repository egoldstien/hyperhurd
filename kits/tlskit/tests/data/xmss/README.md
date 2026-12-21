# XMSS, XMSS^MT and HSS certificate vectors

`rfc9802_certs.txt` has three lines per certificate, `<name>_tbs`, `<name>_pub`, `<name>_sig` (hex), for the self-signed X.509
certificates of RFC 9802 Appendix A (`hss`: an HSS key with one level, LMS_SHA256_M32_H5 and LMOTS_SHA256_N32_W8), Appendix B (`xmss`:
XMSS-SHA2_10_256) and Appendix C (`xmssmt`: XMSSMT-SHA2_20/2_256). They are the only third-party XMSS and XMSS^MT signatures in the
test set: RFC 8391 prints no test vectors and NIST ACVP has no XMSS algorithm. A script kept outside the repository cut the PEM
certificates out of the local RFC mirror text (`D:/reference/rfc/mirror/rfc/rfc9802.txt`, sha256
`6c38403a3c6c14149a9f44c979320d7d26451e13148c5d760e604d002ba23d2a`), decoded the DER by hand, and wrote the `tbsCertificate` (the signed
message, with its tag and length), the `subjectPublicKey` (the key octets as RFC 9802 section 5 defines them) and the signature
octets (the `BIT STRING` content without its unused-bits octet). The signature algorithm of the certificates is `id-alg-xmss-hashsig`
or `id-alg-xmssmt-hashsig` (or `id-alg-hss-lms-hashsig` for A), with absent parameters, as RFC 9802 section 4 requires.

All three examples sign with leaf index 0 (the first one-time key of the key), so they do not exercise a leaf index above zero, the
right-hand branch of the authentication path or the split of an XMSS^MT index into tree and leaf numbers; those paths are covered by
the signer's own round trips only (`docs/notes/lms-xmss.md`, "What is not independently verified").
