#!/usr/bin/env python3
"""libsecp256k1 BIP-340 timing through coincurve 21 (C library; CFFI call overhead ~20 ns is negligible). Median of 7 runs."""
import coincurve, time, hashlib, statistics, json
k=coincurve.PrivateKey(); m=hashlib.sha256(b'groku bigcurve bench').digest(); s=k.sign_schnorr(m); x=coincurve.PublicKeyXOnly(k.public_key_xonly.format()); assert x.verify(s,m)
def t(f,n=3000):
    r=[]
    for _ in range(7):
        a=time.perf_counter_ns()
        for i in range(n): f()
        r.append((time.perf_counter_ns()-a)/n)
    return statistics.median(r)
o={'libsecp256k1_verify_ns':t(lambda:x.verify(s,m)),'libsecp256k1_sign_ns':t(lambda:k.sign_schnorr(m)),'coincurve':coincurve.__version__}
json.dump(o,open('bench/libsecp.json','w'),indent=1); print(o)
