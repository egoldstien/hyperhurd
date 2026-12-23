#!/bin/sh
# Throwaway chains for certpath's tests, generated once with Git's OpenSSL 3.5.6 (oracle only; docs/notes/oracles.md).
# Every certificate is valid 2026-01-01 to 2036-01-01. The keys are discarded with the scratch directory.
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
# issue NAME SUBJ ISSUER SECTION SERIAL
issue() {
  "$O" req -new -key "$1.key" -subj "$2" -out "$1.csr"
  "$O" x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -not_before $NB -not_after $NA -extfile ext.cnf -extensions "$4" -set_serial "$5" -out "$1.pem" 2>/dev/null
  "$O" x509 -in "$1.pem" -outform DER -out "$1.der"
}
cat > ext.cnf <<'CNF'
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[ca0]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign
[ca-noca]
basicConstraints=critical,CA:FALSE
keyUsage=critical,keyCertSign
[ca-nobc]
keyUsage=critical,keyCertSign
[ca-noks]
basicConstraints=critical,CA:TRUE
keyUsage=critical,digitalSignature
[ca-nc]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
nameConstraints=critical,permitted;DNS:example.com
[ca-pc]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
policyConstraints=critical,requireExplicitPolicy:0
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:leaf.example.com
[leaf-clientauth]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
[leaf-crit-unknown]
basicConstraints=CA:FALSE
1.3.6.1.4.1.99999.1=critical,DER:0500
[leaf-noncrit-unknown]
basicConstraints=CA:FALSE
1.3.6.1.4.1.99999.1=DER:0500
CNF
ec root; selfsign root "/CN=certpath Test Root" root 1
for v in ca0:ca0 ca:ca noca:ca-noca nobc:ca-nobc noks:ca-noks nc:ca-nc pc:ca-pc; do
  n=${v%%:*}; s=${v##*:}
  ec int-$n; issue int-$n "/CN=certpath Test Int $n" root $s 10
done
ec sub; issue sub "/CN=certpath Test Sub" int-ca0 ca 20
ec leaf; issue leaf "/CN=leaf.example.com" int-ca leaf 30
for v in ca0 noca nobc noks nc pc; do ec leaf-$v; issue leaf-$v "/CN=leaf under $v" int-$v leaf 31; done
ec leaf-sub; issue leaf-sub "/CN=leaf under sub" sub leaf 32
ec leaf-cu; issue leaf-cu "/CN=leaf critical unknown" int-ca leaf-crit-unknown 33
ec leaf-nu; issue leaf-nu "/CN=leaf noncritical unknown" int-ca leaf-noncrit-unknown 34
ec leaf-client; issue leaf-client "/CN=leaf clientauth" int-ca leaf-clientauth 35
rsa rroot; selfsign rroot "/CN=certpath RSA Root" root 2
rsa rleaf; issue rleaf "/CN=rsa.example.com" rroot leaf 40
ec root2; selfsign root2 "/CN=certpath Test Root" root 3
# openssl verify, one line per case: name TAB result. Time 2027-01-01T00:00:00Z.
v() {
  name=$1; shift
  r=$("$O" verify -attime 1798761600 "$@" 2>&1 | tr '\n' ' ' | sed 's/[A-Za-z0-9-]*\.pem: //g;s/  */ /g')
  printf '%s\t%s\n' "$name" "$r"
}
{
v good-chain -CAfile root.pem -untrusted int-ca.pem leaf.pem
v pathlen0-ok -CAfile root.pem -untrusted int-ca0.pem leaf-ca0.pem
v pathlen0-violated -CAfile root.pem -untrusted int-ca0.pem -untrusted sub.pem leaf-sub.pem
v ca-false -CAfile root.pem -untrusted int-noca.pem leaf-noca.pem
v no-basic-constraints -CAfile root.pem -untrusted int-nobc.pem leaf-nobc.pem
v no-keycertsign -CAfile root.pem -untrusted int-noks.pem leaf-noks.pem
v critical-unknown-leaf -CAfile root.pem -untrusted int-ca.pem leaf-cu.pem
v noncritical-unknown-leaf -CAfile root.pem -untrusted int-ca.pem leaf-nu.pem
v wrong-root -CAfile root2.pem -untrusted int-ca.pem leaf.pem
v rsa-chain -CAfile rroot.pem rleaf.pem
v name-constraints-intermediate -CAfile root.pem -untrusted int-nc.pem leaf-nc.pem
v policy-constraints-intermediate -CAfile root.pem -untrusted int-pc.pem leaf-pc.pem
} > oracle.txt 2>&1
