#!/bin/sh
# The explicit-policy rows of oracle-policy.txt with the user-initial-policy-set given as anyPolicy (2.5.29.32.0)
# and with it left out, to find why OpenSSL rejects every chain when an explicit policy is required and no -policy
# is given (docs/notes/oracles.md, "Explicit policy with no -policy"). Uses the committed fixtures: run in an empty
# scratch directory outside the repository with the path of tests/data/chains as the only argument. It writes
# oracle-policy-any.txt, rows NAME<TAB>options<TAB>result as gen_policy.sh does. Oracle only: no test runs OpenSSL.
set -e
O="/c/Program Files/Git/usr/bin/openssl.exe"
export MSYS_NO_PATHCONV=1
SRC=$1
ANY=2.5.29.32.0
for d in $SRC/pol-*.der; do b=$(basename "$d" .der); "$O" x509 -inform DER -in "$d" -out "$b.pem"; done
v() { name=$1; shift
  inter=""; for f in $INT; do inter="$inter -untrusted $f.pem"; done
  r=$("$O" verify -attime 1798761600 -CAfile pol-root.pem $inter "$@" $LEAF.pem 2>&1 | tr '\n' ' ' || true)
  printf '%s\t%s\t%s\n' "$name" "$*" "$r" >> oracle-policy-any.txt; }
: > oracle-policy-any.txt
for n in same map any require requirea; do
  INT=pol-$n-ca LEAF=pol-$n-leaf
  v $n -policy_check -policy $ANY
  v $n -policy_check -explicit_policy -policy $ANY
  v $n -policy_check -explicit_policy -policy $ANY -inhibit_any
  v $n -policy_check -explicit_policy -policy $ANY -inhibit_map
done
for n in inhmap inhany; do
  INT="pol-$n-ca1 pol-$n-ca2" LEAF=pol-$n-leaf
  v $n -policy_check -policy $ANY
  v $n -policy_check -explicit_policy -policy $ANY
done
