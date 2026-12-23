#!/bin/sh
# Fixtures with TeletexString, BMPString and UniversalString names for certpath's tests (backlog B1), generated once with
# Git's OpenSSL 3.5.6 (oracle only; docs/notes/oracles.md, section "Legacy string names"). Run in an empty scratch
# directory outside the repository. Every certificate is valid 2026-01-01 to 2036-01-01; the keys are discarded.
#
# For each string type T in t61, bmp (OpenSSL never emits a UniversalString for a DirectoryString: the table masks of the
# name attributes exclude it, so that type is covered by hand-built DER in the tests) a root `lg-T-root` is self-signed with `O=Caf<e acute> Unicode` in that type
# (string_mask selects it: OpenSSL picks the first type of the mask that can hold the text), and
#   lg-T-leaf  : a leaf signed by it whose issuer field (`-set_issuer`) names the same text as a UTF8String, so the
#                issuer differs from the root's subject in encoding only (a root is self-signed: its issuer is its
#                subject, byte for byte).
# `lg-t61c-root` has the T61 text in other case (CAFE acute) to measure case folding across encodings.
set -e
O="/c/Program Files/Git/usr/bin/openssl.exe"
export MSYS_NO_PATHCONV=1
NB=20260101000000Z
NA=20360101000000Z
NAME_ISS=$(printf '/C=US/O=Caf\351 \334n\357code/CN=Legacy Root') # Latin-1 octets: x509 -set_issuer reads its argument as ISO 8859-1 and stores UTF8String
NAME_T61='/C=US/O=Café Ünïcode/CN=Legacy Root' # the roots: req -utf8 reads UTF-8
cat > ext.cnf <<'CNF'
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[leaf]
basicConstraints=critical,CA:FALSE
CNF
mkcnf() { # name mask
cat > "$1.cnf" <<CNF
[req]
distinguished_name=dn
string_mask=$2
utf8=yes
prompt=no
[dn]
C=US
CNF
}
key() { "$O" ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>/dev/null; }
root() { # tag maskspec subject
  mkcnf "$1" "$2"
  key "$1-root"
  OPENSSL_CONF="$1.cnf" "$O" req -utf8 -new -key "$1-root.key" -subj "$3" -out "$1-root.csr" -config "$1.cnf"
  OPENSSL_CONF="$1.cnf" "$O" x509 -req -in "$1-root.csr" -signkey "$1-root.key" -not_before $NB -not_after $NA -extfile ext.cnf -extensions root -set_serial 1 -out "$1-root.pem" 2>/dev/null
  "$O" x509 -in "$1-root.pem" -outform DER -out "lg-$1-root.der"
}
leaf() { # tag issuer_subj conf suffix
  key "$1-leaf$4"
  OPENSSL_CONF="$3.cnf" "$O" req -utf8 -new -key "$1-leaf$4.key" -subj "/C=US/CN=Leaf $1" -out "$1-leaf$4.csr" -config "$3.cnf"
  OPENSSL_CONF="$3.cnf" "$O" x509 -req -in "$1-leaf$4.csr" -CA "$1-root.pem" -CAkey "$1-root.key" -set_issuer "$2" -not_before $NB -not_after $NA -extfile ext.cnf -extensions leaf -set_serial 2 -out "$1-leaf$4.pem" 2>/dev/null
  "$O" x509 -in "$1-leaf$4.pem" -outform DER -out "lg-$1-leaf$4.der"
}
# MASK: T61STRING 0x4, UNIVERSALSTRING 0x100, BMPSTRING 0x800, UTF8STRING 0x2000, PRINTABLESTRING 0x2
mkcnf utf8 utf8only
for spec in "t61 MASK:0x6" "bmp MASK:0x802"; do
  set -- $spec
  root "$1" "$2" "$NAME_T61"
  leaf "$1" "$NAME_ISS" "$1" ""
done
root t61c MASK:0x6 '/C=US/O=CAFÉ ÜNÏCODE/CN=Legacy Root'
for f in lg-*.der; do echo "== $f"; "$O" x509 -inform DER -in "$f" -noout -subject -issuer -nameopt multiline,show_type; done > oracle.txt
for t in t61 bmp; do
  echo "== $t-leaf" >> verify.txt
  "$O" verify -no_check_time -CAfile "$t-root.pem" "$t-leaf.pem" >> verify.txt 2>&1 || true
done
# the T61 root in other case against the UTF8 issuer: OpenSSL folds ASCII case only
echo "== t61-leaf against t61c-root" >> verify.txt
"$O" verify -no_check_time -CAfile t61c-root.pem t61-leaf.pem >> verify.txt 2>&1 || true
