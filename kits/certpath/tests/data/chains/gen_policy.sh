#!/bin/sh
# Policy chains for certpath's tests, generated once with Git's OpenSSL 3.5.6 (oracle only; docs/notes/oracles.md).
# Run in an empty scratch directory outside the repository; it writes pol-*.der (root, intermediates, leaf per
# chain) and oracle-policy.txt (the `openssl verify -policy_check ...` results). Every certificate is valid
# 2026-01-01 to 2036-01-01; the keys are discarded with the scratch directory. ECDSA signatures are not
# deterministic, so re-running gives different bytes: the committed .der files are the fixtures.
# Policies: A 1.3.6.1.4.1.99999.2.1, B ...2.2, C ...2.3.
set -e
O="/c/Program Files/Git/usr/bin/openssl.exe"
export MSYS_NO_PATHCONV=1
NB=20260101000000Z
NA=20360101000000Z
A=1.3.6.1.4.1.99999.2.1
B=1.3.6.1.4.1.99999.2.2
C=1.3.6.1.4.1.99999.2.3
ec() { "$O" ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>/dev/null; }
selfsign() { "$O" req -new -key "$1.key" -subj "$2" -out "$1.csr"
  "$O" x509 -req -in "$1.csr" -signkey "$1.key" -not_before $NB -not_after $NA -extfile ext.cnf -extensions "$3" -set_serial "$4" -out "$1.pem" 2>/dev/null
  "$O" x509 -in "$1.pem" -outform DER -out "$1.der"; }
issue() { "$O" req -new -key "$1.key" -subj "$2" -out "$1.csr"
  "$O" x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -not_before $NB -not_after $NA -extfile ext.cnf -extensions "$4" -set_serial "$5" -out "$1.pem" 2>/dev/null
  "$O" x509 -in "$1.pem" -outform DER -out "$1.der"; }
cat > ext.cnf <<CNF
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
[ca-A]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
certificatePolicies=$A
[ca-A-map-B]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
certificatePolicies=$A
policyMappings=$A:$B
[ca-any]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
certificatePolicies=anyPolicy
[ca-A-inhibit-map]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
certificatePolicies=$A
policyConstraints=critical,inhibitPolicyMapping:0
[ca-A-require]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
certificatePolicies=$A
policyConstraints=critical,requireExplicitPolicy:0
[ca-A-inhibit-any]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
certificatePolicies=$A
inhibitAnyPolicy=critical,0
[ca-dup]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
certificatePolicies=$A,$A
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
[leaf-A]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
certificatePolicies=$A
[leaf-B]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
certificatePolicies=$B
CNF
ec root; selfsign root "/CN=certpath Policy Root" root 1
# NAME:CA-SECTION:LEAF-SECTION (one intermediate), or NAME:CA1:CA2:LEAF (two).
one() { n=$1; ec pol-$n-ca; issue pol-$n-ca "/CN=policy $n CA" root $2 10; ec pol-$n-leaf; issue pol-$n-leaf "/CN=policy $n leaf" pol-$n-ca $3 11; }
one same ca-A leaf-A
one map ca-A-map-B leaf-B
one any ca-any leaf-A
one require ca-A-require leaf
one requirea ca-A-require leaf-A
one dup ca-dup leaf-A
# two intermediates
ec pol-inhmap-ca1; issue pol-inhmap-ca1 "/CN=policy inhmap CA1" root ca-A-inhibit-map 10
ec pol-inhmap-ca2; issue pol-inhmap-ca2 "/CN=policy inhmap CA2" pol-inhmap-ca1 ca-A-map-B 11
ec pol-inhmap-leaf; issue pol-inhmap-leaf "/CN=policy inhmap leaf" pol-inhmap-ca2 leaf-B 12
ec pol-inhany-ca1; issue pol-inhany-ca1 "/CN=policy inhany CA1" root ca-A-inhibit-any 10
ec pol-inhany-ca2; issue pol-inhany-ca2 "/CN=policy inhany CA2" pol-inhany-ca1 ca-any 11
ec pol-inhany-leaf; issue pol-inhany-leaf "/CN=policy inhany leaf" pol-inhany-ca2 leaf-A 12
# oracle: NAME<TAB>options<TAB>result
v() { name=$1; shift
  inter=""; for f in $INT; do inter="$inter -untrusted $f.pem"; done
  r=$("$O" verify -attime 1798761600 -CAfile root.pem $inter "$@" $LEAF.pem 2>&1 | tr '\n' ' ' || true)
  printf '%s\t%s\t%s\n' "$name" "$*" "$r" >> oracle-policy.txt; }
: > oracle-policy.txt
for n in same map any require requirea dup; do
  INT=pol-$n-ca LEAF=pol-$n-leaf
  v $n -policy_check
  v $n -policy_check -explicit_policy
  v $n -policy_check -explicit_policy -policy $A
  v $n -policy_check -explicit_policy -policy $B
  v $n -policy_check -explicit_policy -inhibit_any
  v $n -policy_check -explicit_policy -inhibit_map
done
for n in inhmap inhany; do
  INT="pol-$n-ca1 pol-$n-ca2" LEAF=pol-$n-leaf
  v $n -policy_check
  v $n -policy_check -explicit_policy
  v $n -policy_check -explicit_policy -policy $A
  v $n -policy_check -explicit_policy -policy $B
done
cp root.der pol-root.der
