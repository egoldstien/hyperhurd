#!/usr/bin/env python3
"""Extracts the RC4 keystream test vectors of RFC 6229 section 2 into tests/data/rfc6229_rc4.tsv (standard library only).

PUBLISHED VECTORS, copied from the text of the RFC (Simplified BSD, RFC 6229 section 4: "intended to be considered a Code
Component"); nothing is computed. Usage:  python tests/data/rfc6229_extract.py path/to/rfc6229.txt
Each block of the RFC is "Key length: N bits." / "key: 0x..." followed by lines "DEC <offset> HEX <hex>:  <16 octets>".
The output has one row per block: key bits | key (hex) | offset | 16 keystream octets (hex).
"""

import os
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
rows = []
key = None
bits = None
for line in text.splitlines():
    m = re.match(r"\s*Key length: (\d+) bits\.", line)
    if m:
        bits = int(m.group(1))
        continue
    m = re.match(r"\s*key: 0x([0-9a-f]+)\s*$", line)
    if m:
        key = m.group(1)
        assert len(key) * 4 == bits, (key, bits)
        continue
    m = re.match(r"\s*DEC\s+(\d+) HEX\s+([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+[0-9a-f]{2})\s*$", line)
    if m:
        off = int(m.group(1))
        assert int(m.group(2), 16) == off
        octets = "".join(m.group(3).split())
        assert len(octets) == 32
        rows.append((bits, key, off, octets))
assert len(rows) == 14 * 18, len(rows)
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "rfc6229_rc4.tsv"), "w", newline="\n") as f:
    f.write("# RFC 6229 section 2: RC4 keystream test vectors, copied from the RFC text by tests/data/rfc6229_extract.py (published vectors).\n")
    f.write("# RFC 6229 section 4: the document is a Code Component under the Simplified BSD License.\n")
    f.write("# key bits|key (hex)|offset (decimal)|keystream octets at offset .. offset + 15 (hex)\n")
    for r in rows:
        f.write("|".join(str(x) for x in r) + "\n")
print(len(rows), "rows")
