"""Independent oracle for SLH-DSA (FIPS 205): a literal transcription of the pseudocode of FIPS 205 into Python.

ORACLE, NOT A SOURCE OF CONSTANTS. It was written from the text of FIPS 205 (read through the primarysource `nist_read` tool,
document `fips205`: Algorithms 1 to 25, Tables 1 to 3, section 11) and shares no code with `src/slhdsa.rs`. It uses `hashlib`
and `hmac` of the Python standard library for SHA-256, SHA-512 and SHAKE256. It is slow (pure Python, no midstates) and is
meant for generating the known-answer table `slhdsa_oracle.tsv`:

    python -I slhdsa_oracle.py            # writes slhdsa_oracle.tsv next to this file
    python -I slhdsa_oracle.py check      # recomputes the first row of every set and compares with the file

Table 2 of FIPS 205 gives (n, h, d, h', a, k, lg_w, m) of the six shapes; the family chooses the functions of section 11.

Each row of the table: set name, SK.seed, SK.prf, PK.seed (hex, n octets each), PK.root (hex), then for three signing inputs
the hex of M' (the message after the domain separation of Algorithms 22 and 23), the hex of `opt_rand` ("-" for the
deterministic variant) and the SHA-256 of the signature.
"""

import hashlib
import hmac
import os
import sys

# Table 2: name -> (family, n, h, d, h', a, k, lg_w, m)
PARAMS = {}
for fam in ("SHA2", "SHAKE"):
    for name, shape in (
        ("128s", (16, 63, 7, 9, 12, 14, 4, 30)),
        ("128f", (16, 66, 22, 3, 6, 33, 4, 34)),
        ("192s", (24, 63, 7, 9, 14, 17, 4, 39)),
        ("192f", (24, 66, 22, 3, 8, 33, 4, 42)),
        ("256s", (32, 64, 8, 8, 14, 22, 4, 47)),
        ("256f", (32, 68, 17, 4, 9, 35, 4, 49)),
    ):
        PARAMS["SLH-DSA-%s-%s" % (fam, name)] = (fam,) + shape

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


def to_int(x):
    return int.from_bytes(x, "big")


def to_byte(x, n):
    return x.to_bytes(n, "big")


class Adrs:
    """A 32-byte ADRS with the member functions of Table 1."""

    def __init__(self, b=None):
        self.b = bytearray(b if b is not None else 32)

    def copy(self):
        return Adrs(bytes(self.b))

    def set_layer(self, v):
        self.b[0:4] = to_byte(v, 4)

    def set_tree(self, v):
        self.b[4:16] = to_byte(v, 12)

    def set_type_and_clear(self, v):
        self.b[16:20] = to_byte(v, 4)
        self.b[20:32] = bytes(12)

    def set_key_pair(self, v):
        self.b[20:24] = to_byte(v, 4)

    def set_chain(self, v):
        self.b[24:28] = to_byte(v, 4)

    def set_tree_height(self, v):
        self.b[24:28] = to_byte(v, 4)

    def set_hash(self, v):
        self.b[28:32] = to_byte(v, 4)

    def set_tree_index(self, v):
        self.b[28:32] = to_byte(v, 4)

    def get_key_pair(self):
        return to_int(self.b[20:24])

    def get_tree_index(self):
        return to_int(self.b[28:32])

    def compressed(self):
        # ADRS_c = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]
        return bytes(self.b[3:4]) + bytes(self.b[8:16]) + bytes(self.b[19:20]) + bytes(self.b[20:32])


def mgf1(hashfn, seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashfn(seed + to_byte(counter, 4)).digest()
        counter += 1
    return out[:length]


class Funcs:
    """Section 11: H_msg, PRF, PRF_msg, F, H, T_l for one parameter set."""

    def __init__(self, name):
        fam, n, h, d, hp, a, k, lgw, m = PARAMS[name]
        self.fam, self.n, self.h, self.d, self.hp, self.a, self.k, self.lgw, self.m = fam, n, h, d, hp, a, k, lgw, m
        self.shake = fam == "SHAKE"
        self.cat1 = n == 16

    def h_msg(self, r, pk_seed, pk_root, msg):
        if self.shake:
            return hashlib.shake_256(r + pk_seed + pk_root + msg).digest(self.m)
        hf = hashlib.sha256 if self.cat1 else hashlib.sha512
        return mgf1(hf, r + pk_seed + hf(r + pk_seed + pk_root + msg).digest(), self.m)

    def prf(self, pk_seed, sk_seed, adrs):
        if self.shake:
            return hashlib.shake_256(pk_seed + bytes(adrs.b) + sk_seed).digest(self.n)
        return hashlib.sha256(pk_seed + bytes(64 - self.n) + adrs.compressed() + sk_seed).digest()[: self.n]

    def prf_msg(self, sk_prf, opt_rand, msg):
        if self.shake:
            return hashlib.shake_256(sk_prf + opt_rand + msg).digest(self.n)
        hf = hashlib.sha256 if self.cat1 else hashlib.sha512
        return hmac.new(sk_prf, opt_rand + msg, hf).digest()[: self.n]

    def _t(self, pk_seed, adrs, m, wide):
        if self.shake:
            return hashlib.shake_256(pk_seed + bytes(adrs.b) + m).digest(self.n)
        if wide and not self.cat1:
            return hashlib.sha512(pk_seed + bytes(128 - self.n) + adrs.compressed() + m).digest()[: self.n]
        return hashlib.sha256(pk_seed + bytes(64 - self.n) + adrs.compressed() + m).digest()[: self.n]

    def f(self, pk_seed, adrs, m1):
        return self._t(pk_seed, adrs, m1, False)

    def hh(self, pk_seed, adrs, m2):
        return self._t(pk_seed, adrs, m2, True)

    def t_l(self, pk_seed, adrs, ml):
        return self._t(pk_seed, adrs, ml, True)


def base_2b(x, b, out_len):
    i = 0
    bits = 0
    total = 0
    base = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[i]
            i += 1
            bits += 8
        bits -= b
        base.append((total >> bits) % (1 << b))
    return base


class SLH:
    def __init__(self, name):
        self.name = name
        self.F = Funcs(name)
        self.n = self.F.n
        self.w = 16
        self.len1 = 2 * self.n
        self.len2 = 3
        self.len = self.len1 + self.len2

    # Algorithm 5
    def chain(self, x, i, s, pk_seed, adrs):
        tmp = x
        for j in range(i, i + s):
            adrs.set_hash(j)
            tmp = self.F.f(pk_seed, adrs, tmp)
        return tmp

    # Algorithm 6
    def wots_pk_gen(self, sk_seed, pk_seed, adrs):
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(WOTS_PRF)
        sk_adrs.set_key_pair(adrs.get_key_pair())
        tmp = b""
        for i in range(self.len):
            sk_adrs.set_chain(i)
            sk = self.F.prf(pk_seed, sk_seed, sk_adrs)
            adrs.set_chain(i)
            tmp += self.chain(sk, 0, self.w - 1, pk_seed, adrs)
        wotspk_adrs = adrs.copy()
        wotspk_adrs.set_type_and_clear(WOTS_PK)
        wotspk_adrs.set_key_pair(adrs.get_key_pair())
        return self.F.t_l(pk_seed, wotspk_adrs, tmp)

    def _msg_digits(self, m):
        msg = base_2b(m, 4, self.len1)
        csum = 0
        for i in range(self.len1):
            csum += self.w - 1 - msg[i]
        csum <<= (8 - ((self.len2 * 4) % 8)) % 8
        return msg + base_2b(to_byte(csum, (self.len2 * 4 + 7) // 8), 4, self.len2)

    # Algorithm 7
    def wots_sign(self, m, sk_seed, pk_seed, adrs):
        msg = self._msg_digits(m)
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(WOTS_PRF)
        sk_adrs.set_key_pair(adrs.get_key_pair())
        sig = b""
        for i in range(self.len):
            sk_adrs.set_chain(i)
            sk = self.F.prf(pk_seed, sk_seed, sk_adrs)
            adrs.set_chain(i)
            sig += self.chain(sk, 0, msg[i], pk_seed, adrs)
        return sig

    # Algorithm 8
    def wots_pk_from_sig(self, sig, m, pk_seed, adrs):
        msg = self._msg_digits(m)
        n = self.n
        tmp = b""
        for i in range(self.len):
            adrs.set_chain(i)
            tmp += self.chain(sig[i * n : (i + 1) * n], msg[i], self.w - 1 - msg[i], pk_seed, adrs)
        wotspk_adrs = adrs.copy()
        wotspk_adrs.set_type_and_clear(WOTS_PK)
        wotspk_adrs.set_key_pair(adrs.get_key_pair())
        return self.F.t_l(pk_seed, wotspk_adrs, tmp)

    # Algorithm 9
    def xmss_node(self, sk_seed, i, z, pk_seed, adrs):
        if z == 0:
            adrs.set_type_and_clear(WOTS_HASH)
            adrs.set_key_pair(i)
            return self.wots_pk_gen(sk_seed, pk_seed, adrs)
        lnode = self.xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
        rnode = self.xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
        adrs.set_type_and_clear(TREE)
        adrs.set_tree_height(z)
        adrs.set_tree_index(i)
        return self.F.hh(pk_seed, adrs, lnode + rnode)

    # Algorithm 10
    def xmss_sign(self, m, sk_seed, idx, pk_seed, adrs):
        auth = b""
        for j in range(self.F.hp):
            k = (idx >> j) ^ 1
            auth += self.xmss_node(sk_seed, k, j, pk_seed, adrs)
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_key_pair(idx)
        sig = self.wots_sign(m, sk_seed, pk_seed, adrs)
        return sig + auth

    # Algorithm 11
    def xmss_pk_from_sig(self, idx, sig_xmss, m, pk_seed, adrs):
        n = self.n
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_key_pair(idx)
        sig = sig_xmss[: self.len * n]
        auth = sig_xmss[self.len * n :]
        node = self.wots_pk_from_sig(sig, m, pk_seed, adrs)
        adrs.set_type_and_clear(TREE)
        adrs.set_tree_index(idx)
        for k in range(self.F.hp):
            adrs.set_tree_height(k + 1)
            a = auth[k * n : (k + 1) * n]
            if (idx >> k) % 2 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node = self.F.hh(pk_seed, adrs, node + a)
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node = self.F.hh(pk_seed, adrs, a + node)
        return node

    # Algorithm 12
    def ht_sign(self, m, sk_seed, pk_seed, idx_tree, idx_leaf):
        F = self.F
        adrs = Adrs()
        adrs.set_tree(idx_tree)
        sig_tmp = self.xmss_sign(m, sk_seed, idx_leaf, pk_seed, adrs)
        sig_ht = sig_tmp
        root = self.xmss_pk_from_sig(idx_leaf, sig_tmp, m, pk_seed, adrs)
        for j in range(1, F.d):
            idx_leaf = idx_tree % (1 << F.hp)
            idx_tree >>= F.hp
            adrs.set_layer(j)
            adrs.set_tree(idx_tree)
            sig_tmp = self.xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
            sig_ht += sig_tmp
            if j < F.d - 1:
                root = self.xmss_pk_from_sig(idx_leaf, sig_tmp, root, pk_seed, adrs)
        return sig_ht

    # Algorithm 13
    def ht_verify(self, m, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root):
        F = self.F
        n = self.n
        step = (F.hp + self.len) * n
        adrs = Adrs()
        adrs.set_tree(idx_tree)
        node = self.xmss_pk_from_sig(idx_leaf, sig_ht[:step], m, pk_seed, adrs)
        for j in range(1, F.d):
            idx_leaf = idx_tree % (1 << F.hp)
            idx_tree >>= F.hp
            adrs.set_layer(j)
            adrs.set_tree(idx_tree)
            node = self.xmss_pk_from_sig(idx_leaf, sig_ht[j * step : (j + 1) * step], node, pk_seed, adrs)
        return node == pk_root

    # Algorithm 14
    def fors_sk_gen(self, sk_seed, pk_seed, adrs, idx):
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(FORS_PRF)
        sk_adrs.set_key_pair(adrs.get_key_pair())
        sk_adrs.set_tree_index(idx)
        return self.F.prf(pk_seed, sk_seed, sk_adrs)

    # Algorithm 15
    def fors_node(self, sk_seed, i, z, pk_seed, adrs):
        if z == 0:
            sk = self.fors_sk_gen(sk_seed, pk_seed, adrs, i)
            adrs.set_tree_height(0)
            adrs.set_tree_index(i)
            return self.F.f(pk_seed, adrs, sk)
        lnode = self.fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
        rnode = self.fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
        adrs.set_tree_height(z)
        adrs.set_tree_index(i)
        return self.F.hh(pk_seed, adrs, lnode + rnode)

    # Algorithm 16
    def fors_sign(self, md, sk_seed, pk_seed, adrs):
        F = self.F
        sig = b""
        indices = base_2b(md, F.a, F.k)
        for i in range(F.k):
            sig += self.fors_sk_gen(sk_seed, pk_seed, adrs, (i << F.a) + indices[i])
            for j in range(F.a):
                s = (indices[i] >> j) ^ 1
                sig += self.fors_node(sk_seed, (i << (F.a - j)) + s, j, pk_seed, adrs)
        return sig

    # Algorithm 17
    def fors_pk_from_sig(self, sig_fors, md, pk_seed, adrs):
        F = self.F
        n = self.n
        indices = base_2b(md, F.a, F.k)
        roots = b""
        for i in range(F.k):
            off = i * (F.a + 1) * n
            sk = sig_fors[off : off + n]
            adrs.set_tree_height(0)
            adrs.set_tree_index((i << F.a) + indices[i])
            node = self.F.f(pk_seed, adrs, sk)
            auth = sig_fors[off + n : off + (F.a + 1) * n]
            for j in range(F.a):
                adrs.set_tree_height(j + 1)
                a = auth[j * n : (j + 1) * n]
                if (indices[i] >> j) % 2 == 0:
                    adrs.set_tree_index(adrs.get_tree_index() // 2)
                    node = self.F.hh(pk_seed, adrs, node + a)
                else:
                    adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                    node = self.F.hh(pk_seed, adrs, a + node)
            roots += node
        forspk_adrs = adrs.copy()
        forspk_adrs.set_type_and_clear(FORS_ROOTS)
        forspk_adrs.set_key_pair(adrs.get_key_pair())
        return self.F.t_l(pk_seed, forspk_adrs, roots)

    # Algorithm 18
    def keygen_internal(self, sk_seed, sk_prf, pk_seed):
        adrs = Adrs()
        adrs.set_layer(self.F.d - 1)
        pk_root = self.xmss_node(sk_seed, 0, self.F.hp, pk_seed, adrs)
        return (sk_seed, sk_prf, pk_seed, pk_root), (pk_seed, pk_root)

    def _split(self, digest):
        F = self.F
        ka = (F.k * F.a + 7) // 8
        t = (F.h - F.h // F.d + 7) // 8
        leaf_len = (F.h // F.d + 7) // 8
        md = digest[:ka]
        idx_tree = to_int(digest[ka : ka + t]) % (1 << (F.h - F.h // F.d))
        idx_leaf = to_int(digest[ka + t : ka + t + leaf_len]) % (1 << (F.h // F.d))
        return md, idx_tree, idx_leaf

    # Algorithm 19
    def sign_internal(self, msg, sk, opt_rand=None):
        sk_seed, sk_prf, pk_seed, pk_root = sk
        adrs = Adrs()
        if opt_rand is None:
            opt_rand = pk_seed
        r = self.F.prf_msg(sk_prf, opt_rand, msg)
        sig = r
        digest = self.F.h_msg(r, pk_seed, pk_root, msg)
        md, idx_tree, idx_leaf = self._split(digest)
        adrs.set_tree(idx_tree)
        adrs.set_type_and_clear(FORS_TREE)
        adrs.set_key_pair(idx_leaf)
        sig_fors = self.fors_sign(md, sk_seed, pk_seed, adrs)
        sig += sig_fors
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        sig += self.ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)
        return sig

    # Algorithm 20
    def verify_internal(self, msg, sig, pk):
        F = self.F
        n = self.n
        pk_seed, pk_root = pk
        if len(sig) != (1 + F.k * (1 + F.a) + F.h + F.d * self.len) * n:
            return False
        adrs = Adrs()
        r = sig[:n]
        sig_fors = sig[n : (1 + F.k * (1 + F.a)) * n]
        sig_ht = sig[(1 + F.k * (1 + F.a)) * n :]
        digest = F.h_msg(r, pk_seed, pk_root, msg)
        md, idx_tree, idx_leaf = self._split(digest)
        adrs.set_tree(idx_tree)
        adrs.set_type_and_clear(FORS_TREE)
        adrs.set_key_pair(idx_leaf)
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        return self.ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)


def sig_len(name):
    fam, n, h, d, hp, a, k, lgw, m = PARAMS[name]
    return (1 + k * (1 + a) + h + d * (2 * n + 3)) * n


def inputs(name, which):
    """The three signing inputs: pure with the empty context (deterministic), pure with the context "ctx" (hedged), and
    the pre-hash form of Algorithm 23 with SHA-256 and the empty context (hedged)."""
    n = PARAMS[name][1]
    m_a = b"\x00\x00" + b"abc"
    m_b = b"\x00\x03ctx" + bytes(range(40))
    oid = bytes.fromhex("0609608648016503040201")
    m_c = b"\x01\x00" + oid + hashlib.sha256(b"abc").digest()
    return [
        (m_a, None),
        (m_b, bytes((which + 100 + i) & 255 for i in range(n))),
        (m_c, bytes((which + 200 + i) & 255 for i in range(n))),
    ]


def seeds(name, which):
    n = PARAMS[name][1]
    base = 16 * which + 3
    return tuple(bytes((base + 31 * j + i) & 255 for i in range(n)) for j in range(3))


def row(name, which):
    s = SLH(name)
    sk_seed, sk_prf, pk_seed = seeds(name, which)
    sk, pk = s.keygen_internal(sk_seed, sk_prf, pk_seed)
    cols = [name, sk_seed.hex(), sk_prf.hex(), pk_seed.hex(), pk[1].hex()]
    for m, rnd in inputs(name, which):
        sig = s.sign_internal(m, sk, rnd)
        assert len(sig) == sig_len(name), (name, len(sig))
        assert s.verify_internal(m, sig, pk)
        cols += [m.hex(), rnd.hex() if rnd is not None else "-", hashlib.sha256(sig).hexdigest()]
    return "\t".join(cols)


HEADER = (
    "# SLH-DSA oracle table (tests/data/slhdsa_oracle.py): name, SK.seed, SK.prf, PK.seed, PK.root, then three times "
    "(M', opt_rand or -, SHA-256 of the signature). ORACLE data: produced by an independent Python transcription of "
    "FIPS 205, not by this crate and not by FIPS 205 itself."
)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "slhdsa_oracle.tsv")
    names = sorted(PARAMS)
    if len(sys.argv) > 1 and sys.argv[1] == "check":
        lines = [x for x in open(path).read().splitlines() if not x.startswith("#")]
        seen = {}
        for x in lines:
            seen.setdefault(x.split("\t")[0], x)
        for name in names:
            assert row(name, 0) == seen[name], name
            print("ok", name, flush=True)
        return
    with open(path, "w", newline="\n") as f:
        f.write(HEADER + "\n")
        for name in names:
            for which in (0, 1):
                f.write(row(name, which) + "\n")
                f.flush()
                print(name, which, flush=True)


if __name__ == "__main__":
    main()
