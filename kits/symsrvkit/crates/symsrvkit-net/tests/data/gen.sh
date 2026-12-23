#!/bin/sh
# Test certificates for the upstream client, run in this directory. Everything is made up; the keys protect nothing.
set -e
export MSYS_NO_PATHCONV=1
W=tmp
mkdir "$W"
trap 'rm -rf "$W"' EXIT
ec() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }
ca() {
    ec "$W/$1.key"
    openssl req -new -x509 -key "$W/$1.key" -sha256 -not_before 20200101000000Z -not_after 20990101000000Z \
        -subj "/CN=symsrvkit test $1" -addext basicConstraints=critical,CA:TRUE \
        -addext keyUsage=critical,keyCertSign,cRLSign -out "$1.pem"
}
ca root
ca other-root
ec "$W/leaf.key"
ec "$W/wrong.key"
openssl req -new -key "$W/leaf.key" -subj "/CN=symsrvkit test leaf" -out "$W/leaf.csr"
# output, issuer, DNS name, not before, not after
leaf() {
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$3" >"$W/ext"
    openssl x509 -req -in "$W/leaf.csr" -CA "$2.pem" -CAkey "$W/$2.key" -set_serial "0x$(openssl rand -hex 8)" \
        -sha256 -not_before "$4" -not_after "$5" -extfile "$W/ext" -out "$1.pem"
}
leaf good root localhost 20200101000000Z 20980101000000Z
leaf expired root localhost 20200101000000Z 20210101000000Z
leaf wrong-host root other.test 20200101000000Z 20980101000000Z
leaf untrusted other-root localhost 20200101000000Z 20980101000000Z
# The private scalar as 64 hex digits.
scalar() {
    openssl ec -in "$1" -text -noout 2>/dev/null | sed -n '/^priv:/,/^pub:/p' | sed '1d;$d' | tr -d ' :\n' |
        sed 's/^00\(.\{64\}\)$/\1/'
}
scalar "$W/leaf.key" >leaf.scalar
scalar "$W/wrong.key" >wrong.scalar
