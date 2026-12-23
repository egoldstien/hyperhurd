#!/bin/sh
# The "certs-only" CMS messages of tests/data/caissuers (RFC 5280 4.2.2.1 paragraph 13), made once with Git's OpenSSL 3.5.6
# from the fixtures of tests/data/chains and tests/data/chains/crl (oracle for the reader in extras/certpath-fetch/src/cms.rs;
# docs/notes/oracles.md). Run in an empty scratch directory outside the repository, with this directory's parent as $DATA.
# No key is involved: a certs-only message has no signer. `crl2pkcs7 -nocrl` writes the degenerate SignedData of RFC 5652
# 5.2 paragraph 8 (version 1, no digest algorithms, id-data without content, no signers) in DER.
#   root-int-leaf.p7c      the three certificates of chains/ (root, int-ca, leaf)
#   int.p7c                the one certificate chains/crl/int.der
#   root-int-with-crl.p7c  chains/crl/root.der and int.der, and the CRL chains/crl/int.crl.der in the crls [1] field
set -e
O="${OPENSSL:-/c/Program Files/Git/usr/bin/openssl.exe}"
DATA="${DATA:?set DATA to the tests/data directory}"
for c in root int-ca leaf; do "$O" x509 -inform DER -in "$DATA/chains/$c.der" -out "$c.pem"; done
"$O" x509 -inform DER -in "$DATA/chains/crl/root.der" -out root2.pem
"$O" x509 -inform DER -in "$DATA/chains/crl/int.der" -out int2.pem
"$O" crl -inform DER -in "$DATA/chains/crl/int.crl.der" -out int.crl.pem
cat root.pem int-ca.pem leaf.pem > all.pem
cat root2.pem int2.pem > all2.pem
"$O" crl2pkcs7 -nocrl -certfile all.pem -outform DER -out root-int-leaf.p7c
"$O" crl2pkcs7 -nocrl -certfile int2.pem -outform DER -out int.p7c
"$O" crl2pkcs7 -certfile all2.pem -in int.crl.pem -outform DER -out root-int-with-crl.p7c
# The oracle's reading of them: three PEM blocks, one, and three (the two certificates and the CRL).
for f in root-int-leaf int root-int-with-crl; do
  "$O" pkcs7 -inform DER -in "$f.p7c" -print_certs | grep -c BEGIN
done
# A decoy for the path building tests: a self-signed CA certificate with the subject and the subjectKeyIdentifier of
# chains/int-ca.der (D4:0A:63:...:2E:58, which the leaf's authorityKeyIdentifier names) and another key (the key is
# discarded). Its identifier ties with the real intermediate's, so a pool that lists it first has it tried first: the path
# through it dead-ends in its own signature, and the path builder backs out of it (extras/certpath-cli/tests/cli.rs).
"$O" ecparam -name prime256v1 -genkey -noout -out decoy.key
"$O" req -x509 -new -key decoy.key -subj "/CN=certpath Test Int ca" -sha256 -days 3650 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"   -addext "subjectKeyIdentifier=D4:0A:63:A4:53:08:B5:9D:9D:A4:95:1C:58:87:AF:23:01:59:2E:58" -out decoy.pem
"$O" x509 -in decoy.pem -outform DER -out decoy-int-ca.der
