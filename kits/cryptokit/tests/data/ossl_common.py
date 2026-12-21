"""Shared helpers of the OpenSSL cross-check generators (tests/data/ossl_*_oracle.py).

ORACLE, NOT A SOURCE OF CONSTANTS. OpenSSL 3.5.x (the `openssl` command line, or the Python `cryptography` package that links
it) is used only to produce labelled test data for `tests/crosscheck_*.rs`. Nothing here is linked into, copied into or needed
by the crate: the Rust tests read the `.tsv` files this writes and do not need OpenSSL. Run with `python` from this directory.

    OPENSSL=/mingw64/bin/openssl python tests/data/ossl_slhdsa_oracle.py
"""

import os
import subprocess
import sys
import tempfile

OPENSSL = os.environ.get("OPENSSL", "openssl")
HERE = os.path.dirname(os.path.abspath(__file__))


def run(*args, check=True):
    p = subprocess.run([OPENSSL, *args], capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError("openssl %s failed: %s" % (" ".join(args), p.stderr.decode(errors="replace")))
    return p


def version():
    return run("version").stdout.decode().strip()


class Tmp:
    """A scratch directory outside the repository (the system temporary directory)."""

    def __init__(self):
        self.d = tempfile.mkdtemp(prefix="ossl_xcheck_")

    def path(self, name):
        return os.path.join(self.d, name)

    def write(self, name, data):
        p = self.path(name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()


def header(tag, columns):
    return "# %s (OpenSSL oracle data, %s)\n# columns: %s\n" % (tag, version(), columns)


def write_tsv(name, text):
    p = os.path.join(HERE, name)
    with open(p, "w", newline="\n") as f:
        f.write(text)
    print("wrote", p, file=sys.stderr)


def spki_raw(der):
    """The BIT STRING content of a SubjectPublicKeyInfo (short and long DER lengths), without the unused-bits octet."""
    def rd(b, i):
        l = b[i + 1]
        if l < 0x80:
            return l, i + 2
        k = l & 0x7F
        return int.from_bytes(b[i + 2:i + 2 + k], "big"), i + 2 + k
    _, i = rd(der, 0)
    assert der[i] == 0x30
    l, j = rd(der, i)
    k = j + l
    assert der[k] == 0x03
    l, j = rd(der, k)
    assert der[j] == 0
    return der[j + 1:j + l]
