# An independent Python rendering of RFC 6979 3.2 for DSA (the algorithm read through rfc_read), used as an oracle for
# parameter sets that RFC 6979 does not publish: first checked against the RFC's own vectors (A.2.1, A.2.2).
import hashlib, hmac, json, random
H={"SHA-1":hashlib.sha1,"SHA-224":hashlib.sha224,"SHA-256":hashlib.sha256,"SHA-384":hashlib.sha384,"SHA-512":hashlib.sha512}
def bits2int(b,qlen):
    v=int.from_bytes(b,"big"); blen=8*len(b)
    return v>>(blen-qlen) if blen>qlen else v
def int2octets(x,qlen): return x.to_bytes((qlen+7)//8,"big")
def bits2octets(b,q): return int2octets(bits2int(b,q.bit_length())%q,q.bit_length())
def gen_k(q,x,h1,hf):
    qlen=q.bit_length(); hlen=hf().digest_size
    V=b"\x01"*hlen; K=b"\x00"*hlen
    xo=int2octets(x,qlen); ho=bits2octets(h1,q)
    K=hmac.new(K,V+b"\x00"+xo+ho,hf).digest(); V=hmac.new(K,V,hf).digest()
    K=hmac.new(K,V+b"\x01"+xo+ho,hf).digest(); V=hmac.new(K,V,hf).digest()
    while True:
        T=b""
        while 8*len(T)<qlen:
            V=hmac.new(K,V,hf).digest(); T+=V
        k=bits2int(T,qlen)
        yield k
        K=hmac.new(K,V+b"\x00",hf).digest(); V=hmac.new(K,V,hf).digest()
def sign(p,q,g,x,msg,hname):
    hf=H[hname]; h1=hf(msg).digest()
    h=bits2int(h1,q.bit_length())%q
    for k in gen_k(q,x,h1,hf):
        if not (1<=k<=q-1): continue
        r=pow(g,k,p)%q
        if r==0: continue
        s=pow(k,-1,q)*(h+x*r)%q
        if s==0: continue
        return k,r,s
def is_prime(n):
    if n<2: return False
    for sp in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n%sp==0: return n==sp
    d=n-1;a=0
    while d%2==0: d//=2;a+=1
    rnd=random.Random(n&0xffffff)
    for _ in range(30):
        b=rnd.randrange(2,n-1); z=pow(b,d,n)
        if z in(1,n-1): continue
        for _ in range(a-1):
            z=z*z%n
            if z==n-1: break
        else: return False
    return True
if __name__=="__main__":
    # check against the RFC vectors
    rows=[l.rstrip("\n").split("\t") for l in open("rfc6979_dsa.tsv") if not l.startswith("#")]
    ps={}
    for r in rows:
        if r[0]=="param": ps.setdefault(r[1],{})[r[2]]=int(r[3],16)
    n=0
    for r in rows:
        if r[0]=="sig":
            P=ps[r[1]]; k,rr,s=sign(P["p"],P["q"],P["g"],P["x"],r[3].encode(),r[2])
            assert (k,rr,s)==(int(r[4],16),int(r[5],16),int(r[6],16)),r
            n+=1
    print("oracle reproduces",n,"RFC 6979 DSA vectors")
    out=["# Signatures of the Python oracle `ref6979.py` (an independent rendering of RFC 6979 3.2), for parameter sets RFC 6979 does not publish.","# set\thash\tmessage\tk\tr\ts"]
    sets={}
    # (1) tiny group, q of 4 bits
    sets["tiny_23_11"]=(23,11,4,7)
    # (2) RFC 5114 2048/224 with a fixed private key
    G=json.load(open("groups.json"))["rfc5114_2048_224"]
    sets["rfc5114_2048_224"]=(int(G["p"],16),int(G["q"],16),int(G["g"],16),int("0123456789abcdef0123456789abcdef0123456789abcdef01234567"[:56],16)%int(G["q"],16))
    G=json.load(open("groups.json"))["rfc5114_2048_256"]
    sets["rfc5114_2048_256"]=(int(G["p"],16),int(G["q"],16),int(G["g"],16),int("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",16)%int(G["q"],16))
    # (3) a 170-bit q (not a multiple of 8) with a 512-bit p, built here and printed so that the test can use it
    rnd=random.Random(6979)
    while True:
        q=rnd.getrandbits(170)|(1<<169)|1
        if is_prime(q): break
    while True:
        k=rnd.getrandbits(512-170)|(1<<(512-170-1))
        k&=~1
        p=k*q+1
        if p.bit_length()==512 and is_prime(p): break
    e=(p-1)//q; h=2
    while pow(h,e,p)==1: h+=1
    g=pow(h,e,p)
    sets["odd_512_170"]=(p,q,g,rnd.randrange(1,q))
    params=["# parameters of the oracle sets: set\tname\thex","# (RFC 5114 sets use the groups of that RFC; the others are defined here)"]
    for name,(p,q,g,x) in sets.items():
        params.append("param\t%s\tp\t%x"%(name,p)); params.append("param\t%s\tq\t%x"%(name,q)); params.append("param\t%s\tg\t%x"%(name,g)); params.append("param\t%s\tx\t%x"%(name,x))
        for hn in ["SHA-1","SHA-224","SHA-256","SHA-384","SHA-512"]:
            for m in ["sample","test"]:
                k,r,s=sign(p,q,g,x,m.encode(),hn)
                out.append("sig\t%s\t%s\t%s\t%x\t%x\t%x"%(name,hn,m,k,r,s))
    open("dsa_cross.tsv","w",newline="\n").write("\n".join(out[:2]+params[2:]+out[2:])+"\n")
    print(len(out)+len(params))
