#!/bin/sh
# OCSP vectors for certpath's tests, generated once with Git's OpenSSL 3.5.6 (oracle only; docs/notes/oracles.md).
# Run in an empty scratch directory outside the repository: sh gen_ocsp.sh; then copy the *.der files to tests/data/ocsp.
# ECDSA signatures are not deterministic and thisUpdate is the wall-clock time of the run, so the committed .der files are
# the fixtures and this script is the record of how they were made. The keys are discarded with the scratch directory.
set -e
O="/c/Program Files/Git/usr/bin/openssl.exe"
export MSYS_NO_PATHCONV=1
NB=20260101000000Z
NA=20360101000000Z
ec() { "$O" ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>/dev/null; }
rsa() { "$O" genrsa -out "$1.key" 2048 2>/dev/null; }
# selfsign NAME SUBJ SECTION SERIAL
selfsign() {
  "$O" req -new -key "$1.key" -subj "$2" -out "$1.csr"
  "$O" x509 -req -in "$1.csr" -signkey "$1.key" -not_before $NB -not_after $NA -extfile ext.cnf -extensions "$3" -set_serial "$4" -out "$1.pem" 2>/dev/null
  "$O" x509 -in "$1.pem" -outform DER -out "$1.der"
}
# issue NAME SUBJ ISSUER SECTION SERIAL [NOT_BEFORE NOT_AFTER]
issue() {
  "$O" req -new -key "$1.key" -subj "$2" -out "$1.csr"
  "$O" x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -not_before "${6:-$NB}" -not_after "${7:-$NA}" -extfile ext.cnf -extensions "$4" -set_serial "$5" -out "$1.pem" 2>/dev/null
  "$O" x509 -in "$1.pem" -outform DER -out "$1.der"
}
cat > ext.cnf <<'CNF'
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
[resp-nocheck]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=OCSPSigning
1.3.6.1.5.5.7.48.1.5=ASN1:NULL
[resp-nonocheck]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=OCSPSigning
[resp-badeku]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
1.3.6.1.5.5.7.48.1.5=ASN1:NULL
[resp-noeku]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
1.3.6.1.5.5.7.48.1.5=ASN1:NULL
CNF
S='/C=US/O=Test'
# EC CA and everything under it.
ec ca;      selfsign ca "$S/CN=OCSP Test CA" ca 1
ec other;   selfsign other "$S/CN=OCSP Other CA" ca 2
ec leaf-good;    issue leaf-good "$S/CN=good.example" ca leaf 4097
ec leaf-revoked; issue leaf-revoked "$S/CN=revoked.example" ca leaf 4098
ec leaf-unknown; issue leaf-unknown "$S/CN=unknown.example" ca leaf 4099
ec other-leaf;   issue other-leaf "$S/CN=other.example" other leaf 4097
ec resp;        issue resp "$S/CN=OCSP Responder" ca resp-nocheck 8193
ec resp-nonocheck; issue resp-nonocheck "$S/CN=OCSP Responder No Check" ca resp-nonocheck 8194
ec resp-badeku; issue resp-badeku "$S/CN=Not A Responder" ca resp-badeku 8195
ec resp-noeku;  issue resp-noeku "$S/CN=No Eku Responder" ca resp-noeku 8196
ec resp-expired; issue resp-expired "$S/CN=Expired Responder" ca resp-nocheck 8197 20260101000000Z 20260201000000Z
ec resp-other;  issue resp-other "$S/CN=Other CA Responder" other resp-nocheck 8198
# RSA CA.
rsa rsaca;  selfsign rsaca "$S/CN=OCSP RSA CA" ca 3
rsa rsaleaf; issue rsaleaf "$S/CN=rsa.example" rsaca leaf 4100
# The CA database: V valid, R revoked with a reason. 4099 is absent: unknown.
EXP=360101000000Z
printf 'V\t%s\t\t1001\tunknown\t%s\n' $EXP "$S/CN=good.example" > index.txt
printf 'R\t%s\t261101000000Z,keyCompromise\t1002\tunknown\t%s\n' $EXP "$S/CN=revoked.example" >> index.txt
printf 'V\t%s\t\t1004\tunknown\t%s\n' $EXP "$S/CN=rsa.example" > rsaindex.txt
printf 'V\t%s\t\t1001\tunknown\t%s\n' $EXP "$S/CN=other.example" > otherindex.txt
# Requests: CertID with SHA-1 (default) and SHA-256, with and without a nonce, one and two certificates.
"$O" ocsp -issuer ca.pem -cert leaf-good.pem -reqout req-good.der
"$O" ocsp -issuer ca.pem -cert leaf-good.pem -no_nonce -reqout req-good-nononce.der
"$O" ocsp -issuer ca.pem -sha256 -cert leaf-good.pem -reqout req-good-sha256.der
"$O" ocsp -issuer ca.pem -cert leaf-revoked.pem -reqout req-revoked.der
"$O" ocsp -issuer ca.pem -cert leaf-unknown.pem -reqout req-unknown.der
"$O" ocsp -issuer ca.pem -cert leaf-good.pem -cert leaf-revoked.pem -reqout req-two.der
"$O" ocsp -issuer rsaca.pem -cert rsaleaf.pem -reqout req-rsa.der
"$O" ocsp -issuer other.pem -cert other-leaf.pem -reqout req-other.der
# resp REQ INDEX CA RSIGNER RKEY OUT [more ocsp options]
resp() {
  req=$1; idx=$2; ca=$3; rs=$4; rk=$5; out=$6; shift 6
  "$O" ocsp -reqin "$req" -index "$idx" -CA "$ca.pem" -rsigner "$rs.pem" -rkey "$rk.key" -respout "$out" -rmd sha256 "$@" 2>/dev/null
}
resp req-good.der index.txt ca ca ca r-ca-good.der -ndays 7 -resp_no_certs
resp req-good.der index.txt ca resp resp r-del-good.der -ndays 7
resp req-good.der index.txt ca resp resp r-del-good-bykey.der -ndays 7 -resp_key_id
resp req-good-nononce.der index.txt ca resp resp r-del-good-nononce.der -ndays 7
resp req-good-sha256.der index.txt ca resp resp r-del-good-sha256.der -ndays 7
resp req-good.der index.txt ca resp resp r-del-good-nonext.der
resp req-revoked.der index.txt ca resp resp r-del-revoked.der -ndays 7
resp req-unknown.der index.txt ca resp resp r-del-unknown.der -ndays 7
resp req-two.der index.txt ca resp resp r-del-two.der -ndays 7
resp req-good.der index.txt ca resp-nonocheck resp-nonocheck r-del-nonocheck.der -ndays 7
resp req-good.der index.txt ca resp-badeku resp-badeku r-del-badeku.der -ndays 7
resp req-good.der index.txt ca resp-noeku resp-noeku r-del-noeku.der -ndays 7
resp req-good.der index.txt ca resp-expired resp-expired r-del-expired.der -ndays 7
resp req-good.der index.txt ca resp-other resp-other r-del-othercaresp.der -ndays 7
resp req-rsa.der rsaindex.txt rsaca rsaca rsaca r-rsa-good.der -ndays 7 -resp_no_certs
resp req-other.der otherindex.txt other other other r-other-good.der -ndays 7 -resp_no_certs
# What the oracle itself says about each response (Git's OpenSSL verifying against the CA, with the CA as the other
# signer candidate for the responses that carry no certificates): oracle.txt. Verdict line, then the fields certpath reads.
{
  for f in r-*.der; do
    echo "== $f"
    ca=ca; case $f in r-rsa*) ca=rsaca;; r-other*) ca=other;; esac
    "$O" ocsp -respin "$f" -CAfile $ca.pem -verify_other $ca.pem -resp_text 2>&1 \
      | grep -E "verif|error:|Responder Id|Hash Algorithm|Serial Number|Cert Status|Produced At|This Update|Next Update|OCSP Nonce|Signature Algorithm|^ +0[0-9A-F]{8}" \
      | grep -v "^        " || true
  done
} > oracle.txt
for f in req-*.der; do echo "== $f"; "$O" ocsp -reqin "$f" -text 2>&1 | grep -E "Hash Algorithm|Issuer (Name|Key) Hash|Serial Number|OCSP Nonce|^ +0[0-9A-F]{8}"; done > requests.txt || true
