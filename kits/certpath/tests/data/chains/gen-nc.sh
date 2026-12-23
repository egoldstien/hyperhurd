#!/bin/sh
# Throwaway chains for certpath's name constraint tests, generated once with Git's OpenSSL 3.5.6 (oracle only;
# docs/notes/oracles.md). One root, one CA carrying every constraint below, leaves under it. Every certificate is
# valid 2026-01-01 to 2036-01-01. The keys are discarded with the scratch directory. Run it in an empty directory
# outside the repository: `sh gen-nc.sh` leaves nc-*.der and oracle-nc.txt there. ECDSA signatures differ on every
# run, so the committed .der files are the fixtures and this script is the record of how they were made.
set -e
O="/c/Program Files/Git/usr/bin/openssl.exe"
export MSYS_NO_PATHCONV=1
NB=20260101000000Z
NA=20360101000000Z
ec() { "$O" ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>/dev/null; }
issue() { # NAME SUBJ ISSUER SECTION SERIAL
  "$O" req -new -key "$1.key" -subj "$2" -out "$1.csr"
  "$O" x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -not_before $NB -not_after $NA -extfile ext.cnf -extensions "$4" -set_serial "$5" -out "$1.pem" 2>/dev/null
  "$O" x509 -in "$1.pem" -outform DER -out "$1.der"
}
cat > ext.cnf <<'CNF'
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
nameConstraints=critical,@nc
[nc]
permitted;DNS.1=example.com
excluded;DNS.1=bad.example.com
permitted;IP.1=192.0.2.0/255.255.255.0
excluded;IP.1=192.0.2.128/255.255.255.128
permitted;email.1=example.com
permitted;URI.1=.example.com
permitted;dirName.1=nc_dn
[nc_dn]
C=US
O=Test
[leaf-dns-ok]
basicConstraints=CA:FALSE
subjectAltName=DNS:www.example.com
[leaf-dns-other]
basicConstraints=CA:FALSE
subjectAltName=DNS:www.example.net
[leaf-dns-excluded]
basicConstraints=CA:FALSE
subjectAltName=DNS:x.bad.example.com
[leaf-ip-ok]
basicConstraints=CA:FALSE
subjectAltName=IP:192.0.2.5
[leaf-ip-outside]
basicConstraints=CA:FALSE
subjectAltName=IP:198.51.100.1
[leaf-ip-excluded]
basicConstraints=CA:FALSE
subjectAltName=IP:192.0.2.200
[leaf-email-ok]
basicConstraints=CA:FALSE
subjectAltName=email:user@example.com
[leaf-email-sub]
basicConstraints=CA:FALSE
subjectAltName=email:user@mail.example.com
[leaf-uri-ok]
basicConstraints=CA:FALSE
subjectAltName=URI:http://a.example.com/x
[leaf-uri-bare]
basicConstraints=CA:FALSE
subjectAltName=URI:http://example.com/x
[leaf-uri-ip]
basicConstraints=CA:FALSE
subjectAltName=URI:http://192.0.2.1/x
[leaf-nosan]
basicConstraints=CA:FALSE
CNF
ec ncroot
ec ncca
"$O" req -new -key ncroot.key -subj "/CN=NC Root" -out ncroot.csr
"$O" x509 -req -in ncroot.csr -signkey ncroot.key -not_before $NB -not_after $NA -extfile ext.cnf -extensions root -set_serial 1 -out ncroot.pem 2>/dev/null
"$O" x509 -in ncroot.pem -outform DER -out nc-root.der
issue ncca "/CN=NC CA" ncroot ca 2
cp ncca.der nc-ca.der
n=10
for l in dns-ok dns-other dns-excluded ip-ok ip-outside ip-excluded email-ok email-sub uri-ok uri-bare uri-ip nosan; do
  n=$((n+1))
  ec "lf-$l"
  issue "lf-$l" "/C=US/O=Test/CN=leaf $l" ncca "leaf-$l" $n
  cp "lf-$l.der" "nc-leaf-$l.der"
done
# a leaf whose subject is outside the permitted directory name, with an acceptable SAN
ec lf-dn-other
issue lf-dn-other "/C=DE/O=Test/CN=leaf dn" ncca leaf-dns-ok 40
cp lf-dn-other.der nc-leaf-dn-other.der
# a leaf whose subject is deeper than the permitted directory name: still within it
ec lf-dn-deep
issue lf-dn-deep "/C=US/O=Test/OU=Dept/CN=leaf deep" ncca leaf-dns-ok 41
cp lf-dn-deep.der nc-leaf-dn-deep.der
# the oracle: openssl verify of every leaf at 2027-01-01T00:00:00Z, run once
: > oracle-nc.txt
for f in nc-leaf-*.der; do
  "$O" x509 -inform DER -in "$f" -out "${f%.der}.pem"
  r=$("$O" verify -attime 1798761600 -CAfile ncroot.pem -untrusted ncca.pem "${f%.der}.pem" 2>&1 | tr '\n' ' ')
  echo "${f%.der}: $r" >> oracle-nc.txt
done
cat oracle-nc.txt
