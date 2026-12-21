"""OpenSSL 3.5 as the peer of cryptokit's TLS 1.3 hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024).
ORACLE, see ossl_common.py. Not a generator of a table: a run-by-hand orchestration, whose result is recorded in
docs/notes/crosscheck-pk.md. Needs `cargo` (it runs `tests/crosscheck_emit.rs`, ignored tests, from the repository root).

    OPENSSL=openssl python ossl_hybrid_oracle.py [DIR]

OpenSSL 3.5 has no encoder for the hybrid keys (`genpkey -algorithm X25519MLKEM768` makes a key that cannot be written), so
the hybrids are only reachable through TLS. Two loopback handshakes per group, each cut after the ServerHello:

  A. cryptokit is the CLIENT. Its client share (deterministic random source) goes into a hand-built ClientHello to
     `openssl s_server -tls1_3 -groups G -keylogfile`; the ServerHello's key_share goes back to cryptokit, which decapsulates.
  B. cryptokit is the SERVER. `openssl s_client -tls1_3 -groups G -keylogfile` connects to a socket held here; its ClientHello's
     key_share goes to cryptokit's `tls_encapsulate`; the ServerHello built here carries cryptokit's share.

In both, the hybrid shared secret cryptokit computed is run through the TLS 1.3 key schedule (RFC 8446 7.1: HKDF-Extract and
Derive-Secret over SHA-256, cipher suite TLS_AES_128_GCM_SHA256) with the transcript ClientHello || ServerHello, and the
`CLIENT_HANDSHAKE_TRAFFIC_SECRET` and `SERVER_HANDSHAKE_TRAFFIC_SECRET` of OpenSSL's key log must equal the result. A key log
line can only match if both sides derived the same (EC)DHE input, so this checks the share layout, the order of the two halves
and the secret layout of RFC 10024 against a second implementation. The key schedule code here is first run on a plain X25519
handshake, whose secret is computed with the `cryptography` package, as a check of the script itself.
"""

import hashlib
import hmac
import os
import socket
import subprocess
import sys
import time

import ossl_common as C

ROOT = os.path.dirname(os.path.dirname(C.HERE))
GROUPS = {  # name -> (code point, key_share group id)
    "X25519MLKEM768": 0x11EC, "SecP256r1MLKEM768": 0x11EB, "SecP384r1MLKEM1024": 0x11ED, "X25519": 0x001D,
}


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret, label, context, length):
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def handshake_secrets(shared, transcript):
    zero = bytes(32)
    early = hkdf_extract(zero, zero)
    derived = hkdf_expand_label(early, b"derived", hashlib.sha256(b"").digest(), 32)
    hs = hkdf_extract(derived, shared)
    th = hashlib.sha256(transcript).digest()
    return hkdf_expand_label(hs, b"c hs traffic", th, 32), hkdf_expand_label(hs, b"s hs traffic", th, 32)


def u16(n):
    return n.to_bytes(2, "big")


def ext(t, body):
    return u16(t) + u16(len(body)) + body


def client_hello(group_id, share, random, sid):
    exts = (
        ext(0x002B, b"\x02\x03\x04")
        + ext(0x000A, u16(2) + u16(group_id))
        + ext(0x000D, u16(6) + u16(0x0403) + u16(0x0804) + u16(0x0807))
        + ext(0x0033, u16(len(share) + 4) + u16(group_id) + u16(len(share)) + share)
    )
    body = b"\x03\x03" + random + bytes([len(sid)]) + sid + u16(2) + u16(0x1301) + b"\x01\x00" + u16(len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def record(hs):
    return b"\x16\x03\x01" + u16(len(hs)) + hs


def read_record(s):
    hdr = b""
    while len(hdr) < 5:
        c = s.recv(5 - len(hdr))
        if not c:
            raise RuntimeError("closed")
        hdr += c
    n = int.from_bytes(hdr[3:5], "big")
    body = b""
    while len(body) < n:
        c = s.recv(n - len(body))
        if not c:
            raise RuntimeError("closed")
        body += c
    assert hdr[0] == 0x16, "not a handshake record: %r" % hdr
    return body


def parse_hello(msg, server):
    """(random, session id, key_share (group, share)) of a ClientHello or ServerHello handshake message."""
    assert msg[0] == (2 if server else 1)
    b = msg[4:]
    random = b[2:34]
    sl = b[34]
    sid = b[35:35 + sl]
    i = 35 + sl
    i += 3 if server else 2 + int.from_bytes(b[i:i + 2], "big") + 2  # server: suite + compression; client: suites, compression
    el = int.from_bytes(b[i:i + 2], "big")
    i += 2
    end = i + el
    share = None
    while i < end:
        t, n = int.from_bytes(b[i:i + 2], "big"), int.from_bytes(b[i + 2:i + 4], "big")
        body = b[i + 4:i + 4 + n]
        if t == 0x0033:
            if server:
                share = (int.from_bytes(body[:2], "big"), body[4:4 + int.from_bytes(body[2:4], "big")])
            else:
                g = int.from_bytes(body[2:4], "big")
                share = (g, body[6:6 + int.from_bytes(body[4:6], "big")])
        i += 4 + n
    return random, sid, share


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def cargo(name, d, group):
    env = dict(os.environ, CRYPTOKIT_XCHECK_DIR=d, CRYPTOKIT_XCHECK_GROUP=group)
    r = subprocess.run(["cargo", "test", "--all-features", "--test", "crosscheck_emit", name, "--", "--ignored"],
                       cwd=ROOT, env=env, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(r.stdout.decode() + r.stderr.decode())


def keylog(path, label, client_random, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if os.path.exists(path):
            for line in open(path):
                p = line.split()
                if len(p) == 3 and p[0] == label and p[1] == client_random.hex():
                    return bytes.fromhex(p[2])
        time.sleep(0.1)
    raise RuntimeError("no %s in the key log: %s" % (label, open(path).read()[:600] if os.path.exists(path) else "(no file)"))


def wait_for(path, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if os.path.exists(path):
            return
        time.sleep(0.1)
    raise RuntimeError("timeout waiting for " + path)


def make_cert(t):
    C.run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", t.path("key.pem"),
          "-out", t.path("cert.pem"), "-subj", "/CN=localhost", "-days", "2")


def direction_a(t, d, group, x25519_control=False):
    """cryptokit client, OpenSSL server."""
    gid = GROUPS[group]
    port = free_port()
    log = t.path("log_a_%s.txt" % group)
    if os.path.exists(log):
        os.remove(log)
    if x25519_control:
        from cryptography.hazmat.primitives.asymmetric import x25519
        from cryptography.hazmat.primitives import serialization as S
        sk = x25519.X25519PrivateKey.generate()
        share = sk.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
    else:
        cargo("emit_hybrid_client_share", d, group)
        share = bytes.fromhex(open(os.path.join(d, "client_share.hex")).read().strip())
    srv = subprocess.Popen([C.OPENSSL, "s_server", "-tls1_3", "-groups", group, "-cert", t.path("cert.pem"), "-key", t.path("key.pem"),
                            "-accept", str(port), "-naccept", "1", "-keylogfile", log, "-no_ticket", "-www"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.0)
        s = socket.create_connection(("127.0.0.1", port), timeout=15)
        rnd, sid = os.urandom(32), os.urandom(32)
        ch = client_hello(gid, share, rnd, sid)
        s.sendall(record(ch))
        sh = read_record(s)
        assert sh[0] == 2, "no ServerHello (HelloRetryRequest or alert?)"
        _, _, (g, sshare) = parse_hello(sh, True)
        assert g == gid
        if x25519_control:
            secret = sk.exchange(x25519.X25519PublicKey.from_public_bytes(sshare))
        else:
            open(os.path.join(d, "server_share.hex"), "w").write(sshare.hex())
            cargo("emit_hybrid_client_finish", d, group)
            secret = bytes.fromhex(open(os.path.join(d, "client_secret.hex")).read().strip())
        ch_s, sh_s = handshake_secrets(secret, ch + sh[:4 + int.from_bytes(sh[1:4], "big")])
        got_c = keylog(log, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", rnd)
        got_s = keylog(log, "SERVER_HANDSHAKE_TRAFFIC_SECRET", rnd)
        s.close()
        return len(share), len(sshare), len(secret), got_c == ch_s and got_s == sh_s
    finally:
        srv.kill()


def direction_b(t, d, group):
    """cryptokit server, OpenSSL client."""
    gid = GROUPS[group]
    port = free_port()
    log = t.path("log_b_%s.txt" % group)
    if os.path.exists(log):
        os.remove(log)
    ls = socket.socket()
    ls.bind(("127.0.0.1", port))
    ls.listen(1)
    ls.settimeout(20)
    cli = subprocess.Popen([C.OPENSSL, "s_client", "-tls1_3", "-groups", group, "-connect", "127.0.0.1:%d" % port,
                            "-keylogfile", log, "-msg"], stdin=subprocess.PIPE, stdout=open(t.path("s_client.out"), "wb"),
                           stderr=subprocess.STDOUT)
    try:
        s, _ = ls.accept()
        s.settimeout(20)
        ch = read_record(s)
        rnd, sid, (g, cshare) = parse_hello(ch, False)
        assert g == gid, "s_client offered %x" % g
        open(os.path.join(d, "ossl_client_share.hex"), "w").write(cshare.hex())
        cargo("emit_hybrid_server", d, group)
        sshare = bytes.fromhex(open(os.path.join(d, "server_share_ck.hex")).read().strip())
        secret = bytes.fromhex(open(os.path.join(d, "server_secret.hex")).read().strip())
        exts = ext(0x002B, b"\x03\x04") + ext(0x0033, u16(gid) + u16(len(sshare)) + sshare)
        body = b"\x03\x03" + os.urandom(32) + bytes([len(sid)]) + sid + u16(0x1301) + b"\x00" + u16(len(exts)) + exts
        sh = b"\x02" + len(body).to_bytes(3, "big") + body
        s.sendall(b"\x16\x03\x03" + u16(len(sh)) + sh)
        ch_s, sh_s = handshake_secrets(secret, ch + sh)
        time.sleep(1.0)
        s.close()  # s_client then fails on the missing EncryptedExtensions and exits; the key log is flushed when it does
        try:
            cli.wait(timeout=10)
        except subprocess.TimeoutExpired:
            cli.kill()
            cli.wait()
        # s_client logs the server's traffic secret first and the client's only after it has read EncryptedExtensions, so with
        # the handshake cut after the ServerHello only the server's line is there
        got_s = keylog(log, "SERVER_HANDSHAKE_TRAFFIC_SECRET", rnd)
        return len(cshare), len(sshare), len(secret), got_s == sh_s
    finally:
        cli.kill()
        ls.close()
        if os.environ.get("XCHECK_DEBUG"):
            print("\n".join(l for l in t.read("s_client.out").decode(errors="replace").splitlines() if not l.startswith("   ")))


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.environ.get("TEMP", "."), "ossl_hybrid")
    os.makedirs(d, exist_ok=True)
    t = C.Tmp()
    make_cert(t)
    print(C.version())
    r = direction_a(t, d, "X25519", x25519_control=True)
    print("control (plain X25519, secret by `cryptography`): shares %d/%d, secret %d, key log equal: %s" % r)
    assert r[3], "the key schedule code of this script is wrong"
    bad = 0
    for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
        for name, f in (("cryptokit client / OpenSSL server", direction_a), ("cryptokit server / OpenSSL client", direction_b)):
            r = f(t, d, g)
            print("%s %-34s shares %d/%d, secret %d octets, handshake traffic secrets equal: %s" % (g, name, *r))
            bad += not r[3]
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
