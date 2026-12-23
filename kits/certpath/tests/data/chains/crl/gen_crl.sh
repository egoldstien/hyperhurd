#!/bin/sh
# Generates the revocation fixtures of tests/data/chains/crl: a P-256 root, an intermediate that signs certificates and
# CRLs, a good leaf, a revoked leaf (keyCompromise), a leaf on hold (certificateHold), and the CRLs of both CAs; then
# records `openssl verify` for a few combinations (oracle only, see docs/notes/oracles.md).
# Run once, in an empty scratch directory outside the repository, with Git's OpenSSL 3.5.6 (OPENSSL overrides the
# path). The keys are discarded. ECDSA signatures are not deterministic, so re-running gives different bytes: the
# committed .der files are the fixtures and this script is the record of how they were made.
set -e
O="${OPENSSL:-/c/Program Files/Git/usr/bin/openssl.exe}"
NB=20260101000000Z
NA=20360101000000Z
ATTIME=1798761600   # 2027-01-01T00:00:00Z

cat > ext.cnf <<'CNF'
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[leaf_ext]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:http://crl.example/int.crl
CNF
cat > ca.cnf <<'CNF'
[ca]
default_ca = CA_default
[CA_default]
default_md = sha256
database = $ENV::DB
crlnumber = $ENV::CRLNUM
[crl_ext]
authorityKeyIdentifier = keyid
CNF

"$O" ecparam -name prime256v1 -genkey -noout -out root.key
"$O" req -x509 -new -key root.key -subj "/CN=oracle Root" -sha256 -set_serial 1 \
  -not_before $NB -not_after $NA -config ext.cnf -extensions ca_ext -out root.pem
"$O" ecparam -name prime256v1 -genkey -noout -out int.key
"$O" req -new -key int.key -subj "/CN=oracle Int" -out int.csr
"$O" x509 -req -in int.csr -CA root.pem -CAkey root.key -set_serial 2 -sha256 \
  -not_before $NB -not_after $NA -extfile ext.cnf -extensions ca_ext -out int.pem
for pair in good:5 revoked:6 hold:7; do
  n=${pair%%:*}; s=${pair##*:}
  "$O" ecparam -name prime256v1 -genkey -noout -out leaf-$n.key
  "$O" req -new -key leaf-$n.key -subj "/CN=oracle leaf-$n" -out leaf-$n.csr
  "$O" x509 -req -in leaf-$n.csr -CA int.pem -CAkey int.key -set_serial $s -sha256 \
    -not_before $NB -not_after $NA -extfile ext.cnf -extensions leaf_ext -out leaf-$n.pem
done

# The CRL databases: the root revokes nothing; the intermediate revokes leaf-revoked and puts leaf-hold on hold.
: > root.index
printf 'V\t360101000000Z\t\t05\tunknown\t/CN=oracle leaf-good\n' > int.index
printf 'R\t360101000000Z\t261101000000Z,keyCompromise\t06\tunknown\t/CN=oracle leaf-revoked\n' >> int.index
printf 'R\t360101000000Z\t261101000000Z,certificateHold\t07\tunknown\t/CN=oracle leaf-hold\n' >> int.index
echo 01 > root.crlnumber
echo 01 > int.crlnumber
for ca in root int; do
  DB=$ca.index CRLNUM=$ca.crlnumber "$O" ca -config ca.cnf -gencrl -keyfile $ca.key -cert $ca.pem \
    -crl_lastupdate 20261101000000Z -crl_nextupdate 20271101000000Z -crlexts crl_ext -md sha256 -out $ca.crl.pem
done
cat root.crl.pem int.crl.pem > both.crl.pem

: > oracle.txt
v() { # label, args...
  label=$1; shift
  { echo "== $label"; "$O" verify -attime $ATTIME "$@" 2>&1 | tr -d '\r'; } >> oracle.txt || true
}
for n in good revoked hold; do
  v "leaf-$n, crl_check_all, both CRLs" -CAfile root.pem -untrusted int.pem -crl_check_all -CRLfile both.crl.pem leaf-$n.pem
done
v "leaf-good, crl_check_all, intermediate CRL only" -CAfile root.pem -untrusted int.pem -crl_check_all -CRLfile int.crl.pem leaf-good.pem
v "leaf-good, crl_check (leaf only), intermediate CRL only" -CAfile root.pem -untrusted int.pem -crl_check -CRLfile int.crl.pem leaf-good.pem
v "leaf-good, crl_check, no CRL" -CAfile root.pem -untrusted int.pem -crl_check leaf-good.pem
v "leaf-good, crl_check_all, both CRLs, no checking requested" -CAfile root.pem -untrusted int.pem leaf-good.pem
{ echo "== leaf-good, crl_check_all, both CRLs, time 2028-01-01 (past nextUpdate)"; \
  "$O" verify -attime 1830297600 -CAfile root.pem -untrusted int.pem -crl_check_all -CRLfile both.crl.pem leaf-good.pem 2>&1 | tr -d '\r'; } >> oracle.txt || true
for f in root int leaf-good leaf-revoked leaf-hold; do "$O" x509 -in $f.pem -outform DER -out $f.der; done
for f in root int; do "$O" crl -in $f.crl.pem -outform DER -out $f.crl.der; done
"$O" crl -in int.crl.pem -noout -text > int.crl.txt
