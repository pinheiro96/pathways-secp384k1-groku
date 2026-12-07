#!/usr/bin/env python3
"""Independent Python re-implementation of the repo's secp384k1 Schnorr (BIP-340 moved to the curve, tagged SHA-384).
Re-derives each Go signature from (sk, aux, msg) byte for byte and verifies it; then checks tampered and out-of-range cases."""
import json, hashlib
p = 2**384 - 225114369
n = 0xfffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71
exec(open('check_curve.py').read().split('def chk')[0].split('\n',1)[1]) if False else None
src=open('check_curve.py').read()
ns={}; exec('\n'.join(l for l in src.splitlines() if l.startswith(('Gx','Gy','Gx =','Gy ='))), ns)
G=(ns['Gx'],ns['Gy'])
def add(P,Q):
    if P is None: return Q
    if Q is None: return P
    if P[0]==Q[0] and (P[1]+Q[1])%p==0: return None
    l=(3*P[0]*P[0]*pow(2*P[1],-1,p) if P==Q else (Q[1]-P[1])*pow(Q[0]-P[0],-1,p))%p
    x=(l*l-P[0]-Q[0])%p; return (x,(l*(P[0]-x)-P[1])%p)
def mul(k,P):
    R=None
    while k:
        if k&1: R=add(R,P)
        P=add(P,P); k>>=1
    return R
def th(tag,*parts):
    t=hashlib.sha384(tag.encode()).digest(); return hashlib.sha384(t+t+b''.join(parts)).digest()
i2b=lambda x:x.to_bytes(48,'big'); b2i=lambda b:int.from_bytes(b,'big')
def lift(x):
    if x>=p: return None
    y=pow((x**3+7)%p,(p+1)//4,p)
    if y*y%p!=(x**3+7)%p: return None
    return (x, y if y%2==0 else p-y)
def sign(sk,msg,aux):
    d=b2i(sk); P=mul(d,G); d= d if P[1]%2==0 else n-d
    t=bytes(a^b for a,b in zip(th('secp384k1/aux',aux),i2b(d)))
    k=b2i(th('secp384k1/nonce',t,i2b(P[0]),msg))%n; R=mul(k,G); k= k if R[1]%2==0 else n-k
    e=b2i(th('secp384k1/challenge',i2b(R[0]),i2b(P[0]),msg))%n
    return i2b(R[0])+i2b((k+e*d)%n), i2b(P[0])
def verify(pk,msg,sig):
    P=lift(b2i(pk)); r=b2i(sig[:48]); s=b2i(sig[48:])
    if P is None or r>=p or s>=n: return False
    e=b2i(th('secp384k1/challenge',sig[:48],pk,msg))%n
    R=add(mul(s,G),mul(n-e,P))
    return R is not None and R[1]%2==0 and R[0]==r
V=json.load(open('bench/vectors.json')); ok_eq=ok_v=0; bad=0
for v in V:
    sk,pk,m,a,sg=(bytes.fromhex(v[k]) for k in ('Sk','Pk','Msg','Aux','Sig'))
    s2,pk2=sign(sk,m,a); ok_eq+= (s2==sg and pk2==pk); ok_v+=verify(pk,m,sg)
    t=bytearray(sg); t[50]^=1; bad+= verify(pk,m,bytes(t))
    hi=sg[:48]+i2b(b2i(sg[48:])+n) if b2i(sg[48:])+n<2**384 else None
    if hi is not None: bad+=verify(pk,m,hi)
print(f"{len(V)} Go signatures: {ok_eq} re-derived byte-for-byte by this Python code, {ok_v} verify; tampered/s+n variants accepted: {bad}")
assert ok_eq==len(V)==ok_v and bad==0; print("XCHECK PASS")
