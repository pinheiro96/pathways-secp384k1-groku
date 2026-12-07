#!/usr/bin/env python3
"""Bytes and verify time of a 1-in-1-out hybrid P2MR script-path spend (depth-1 leaf: <classical key> CHECKSIG-type op + <PQ key> PQ-CHECKSIG op),
classical half on secp256k1 (32-B x-only key, 64-B BIP-340 sig) vs secp384k1 (48-B key, 96-B sig). Same weight model as the Presidio re-check (recheck.py pq_spend_wu).
Assumptions: 1-byte opcodes for both checks (no PQ opcode is final; BIP PR #2395 drafts OP_CHECKSIGPQ), PQ key in the leaf, output 43 B P2MR."""
import json
cs=lambda n: 1 if n<253 else 3 if n<=0xffff else 5
push=lambda n:(1 if n<76 else 2 if n<256 else 3)+n
def spend(pq_pk,pq_sig,ck,csig,depth=1):
    leaf=push(ck)+1+push(pq_pk)+1
    items=[cs(pq_sig)+pq_sig, cs(csig)+csig, cs(leaf)+leaf, cs(1+32*depth)+1+32*depth]
    wit=cs(len(items))+sum(items); base=4+1+41+1+43+4
    return base*4+2+wit, wit
B=json.load(open('bench/bench.json')); C=json.load(open('bench/libsecp.json'))
out={}
for nm,pk,sg,vk in (('ML-DSA-44',1312,2420,'mldsa44_verify_ns'),('ML-DSA-65',1952,3309,'mldsa65_verify_ns')):
    w256,_=spend(pk,sg,32,64); w384,_=spend(pk,sg,48,96)
    pq=B[vk]/1e3; c256=C['libsecp256k1_verify_ns']/1e3; c256go=B['secp256k1_btcec_verify_ns']/1e3; c384=B['secp384k1_verify_ns']/1e3
    out[nm]={'wu_256':w256,'wu_384':w384,'extra_wu':w384-w256,'extra_pct':(w384-w256)/w256*100,'pq_verify_us':pq,'libsecp256k1_us':c256,'btcec_go_us':c256go,'secp384k1_go_us':c384,
      'hybrid_us_256lib':pq+c256,'hybrid_us_384':pq+c384,'verify_increase_pct':(c384-c256)/(pq+c256)*100,'classical_share_256':c256/(pq+c256)*100,'classical_share_384':c384/(pq+c384)*100}
    o=out[nm]
    print(f"{nm} hybrid: {w256:,} WU (secp256k1 half) vs {w384:,} WU (secp384k1 half): +{w384-w256} WU (+{o['extra_pct']:.2f}%)")
    print(f"   verify: PQ {pq:.1f} us + classical {c256:.1f} us (libsecp256k1, C) = {pq+c256:.1f} us  vs  + {c384:.1f} us (secp384k1, Go) = {pq+c384:.1f} us  -> +{o['verify_increase_pct']:.0f}% CPU; classical half {o['classical_share_256']:.0f}% -> {o['classical_share_384']:.0f}% of hybrid verify")
print(f"secp384k1 (Go, GLV) verify / libsecp256k1 (C) verify = {B['secp384k1_verify_ns']/C['libsecp256k1_verify_ns']:.2f}x; same-language Go: secp384k1 {B['secp384k1_verify_ns']/1e3:.1f} us vs btcec secp256k1 {B['secp256k1_btcec_verify_ns']/1e3:.1f} us (btcec has no GLV-optimised verify; not a fair curve comparison)")
print(f"sign: secp384k1 {B['secp384k1_sign_ns']/1e3:.1f} us (Go), libsecp256k1 {C['libsecp256k1_sign_ns']/1e3:.1f} us (C), ML-DSA-44 {B['mldsa44_sign_ns']/1e3:.1f} us (Go)")
json.dump(out,open('hybrid_results.json','w'),indent=1)
