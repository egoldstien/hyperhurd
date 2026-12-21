#!/usr/bin/env python3
"""Copies the binary-curve ECDSA vectors of RFC 6979 appendix A.2.9 to A.2.17 (K/B-233, 283, 409, 571) into
rfc6979_ecdsa_binary.tsv, as printed (lower case, no spaces). K-163 and B-163 (A.2.8, A.2.13) are not copied: the curves'
parameters are in no served text (SP 800-186 sections 3.3.1.1 and 3.3.2.1 say "see FIPS 186-4").
Run: python -I rfc6979_binary_extract.py D:/reference/rfc/mirror/rfc/rfc6979.txt > rfc6979_ecdsa_binary.tsv
"""
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
# drop page furniture
lines = [l.replace("\f", "") for l in text.split("\n")]
lines = [l for l in lines if not l.startswith("Pornin") and not l.startswith("RFC 6979   ")]
# a value wrapped onto an indented line of hex digits only continues the previous line
joined = []
for l in lines:
    if joined and re.fullmatch(r"\s{4,}[0-9A-Fa-f]+", l) and re.search(r"= [0-9A-Fa-f]+$", joined[-1]):
        joined[-1] += l.strip()
    else:
        joined.append(l)
text = "\n".join(joined)
secs = re.split(r"\n(?=A\.2\.\d+\.\s+ECDSA, )", text)
print("# RFC 6979 appendix A.2.9 to A.2.17 (ECDSA over the NIST binary curves 233, 283, 409, 571 bits), every \"With SHA-n, message\" block, copied by script from the text.")
print("# columns: curve, private x, public Ux, public Uy, hash, message, nonce k, r, s (all hex, as printed, lower case, without spaces)")
count = 0
for s in secs:
    m = re.match(r"A\.2\.(\d+)\.\s+ECDSA, (\d+) Bits \(Binary Field", s)
    if not m or int(m.group(2)) == 163:
        continue
    curve = re.search(r"curve: NIST ([KB]-\d+)", s).group(1)
    def field(name):
        mm = re.search(r"\n\s+%s = ([0-9A-Fa-f]+)\n" % name, s)
        return mm.group(1).lower()
    x, ux, uy = field("x"), field("Ux"), field("Uy")
    # the order the RFC prints for the curve, an independent check of the SP 800-186 value
    print("\t".join(["q", curve, field("q")]))
    for mm in re.finditer(r"With (SHA-\d+), message = \"(\w+)\":\n\s+k = ([0-9A-F]+)\n\s+r = ([0-9A-F]+)\n\s+s = ([0-9A-F]+)\n", s):
        h, msg, k, r, ss = mm.groups()
        print("\t".join([curve, x, ux, uy, h, msg, k.lower(), r.lower(), ss.lower()]))
        count += 1
sys.stderr.write("%d vectors\n" % count)
