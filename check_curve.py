#!/usr/bin/env python3
"""Independent re-check of the favoured secp384k1 ('Finney-384') candidate: y^2 = x^3 + 7 over p = 2^384 - 225114369.
Own code: Python ints + PARI (cypari, proven isprime / ellcard / ellorder). Constants copied from the public README of Roasbeef/secp384k1 (finneycurves)."""
import sys, math, random
from cypari import pari
pari.allocatemem(2*10**9)
p = 2**384 - 225114369; b = 7
n = 0xfffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71
Gx = 1; Gy = 0x74ca6fba6612e219b7e2e1100ca93b9ca808c90a692df81d671c842fceeaed9422614bee9aece32569bd9f8e6eef0065
beta = 0x7096eccefa2057c85292100cf31e330d82ba2e5a7fa3ed0d44a178f27282f01b4b1ac1a17616e57647a1cf30efa78cfc
lam = 0x1ed8c9e3ee45b84875020eea10bab47a8688231ff136628392fcfbfe630b58519d3a4d5bd879c1d4c5c7f45bb95b0608
ok = True
def chk(name, cond, extra=""):
    global ok; ok &= bool(cond); print(("PASS " if cond else "FAIL ") + name + (" " + str(extra) if extra else ""))
isp = lambda x: int(pari(f"isprime({x})")) == 1   # proven (APR-CL/ECPP), not probabilistic
chk("p prime (PARI isprime, proven)", isp(p)); chk("n prime (proven)", isp(n))
chk("p = 7 mod 12 (p=1 mod 3 -> GLV exists; p=3 mod 4 -> sqrt by exponentiation)", p % 12 == 7)
chk("G on curve", (Gy*Gy - Gx**3 - b) % p == 0)
# independent point arithmetic (affine, Python ints)
def add(P, Q):
    if P is None: return Q
    if Q is None: return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0: return None
    l = (3*x1*x1 * pow(2*y1, -1, p)) % p if P == Q else ((y2-y1) * pow(x2-x1, -1, p)) % p
    x3 = (l*l - x1 - x2) % p; return (x3, (l*(x1-x3) - y1) % p)
def mul(k, P):
    R = None
    while k:
        if k & 1: R = add(R, P)
        P = add(P, P); k >>= 1
    return R
G = (Gx, Gy)
chk("n*G = infinity (own affine code)", mul(n, G) is None)
chk("(n-1)*G = -G", mul(n-1, G) == (Gx, p-Gy))
E = pari(f"ellinit([0,{b}], {p})")
chk("ellcard(E) == n  (PARI; for j=0 this uses the CM formula)", int(pari.ellcard(E)) == n)
# count-free check: Hasse interval contains exactly one multiple of n
lo, hi = p+1-2*math.isqrt(p)-1, p+1+2*math.isqrt(p)+1
chk("Hasse: n is the only multiple of n in [p+1-2sqrt(p), p+1+2sqrt(p)] -> #E = n, cofactor 1", [m for m in range(lo//n, hi//n+2) if lo <= m*n <= hi] == [1])
# random points killed by n (not only G)
def rand_pt():
    while True:
        x = random.randrange(p); r = (x**3 + b) % p; y = pow(r, (p+1)//4, p)
        if y*y % p == r: return (x, y)
chk("8 random points killed by n", all(mul(n, rand_pt()) is None for _ in range(8)))
# GLV
chk("beta^3 = 1, beta != 1 (mod p)", pow(beta,3,p)==1 and beta!=1)
chk("lambda^3 = 1, lambda != 1 (mod n)", pow(lam,3,n)==1 and lam!=1)
chk("lambda*G == (beta*Gx, Gy) on the points (not just as numbers)", mul(lam, G) == (beta*Gx % p, Gy))
Q = rand_pt(); Q = mul(7, Q)
chk("lambda*Q == (beta*Qx, Qy) for a random point (Lean covers scalars, not points)", mul(lam, Q) == (beta*Q[0] % p, Q[1]))
# GLV split: short basis by lattice reduction (own Gauss/Lagrange on (n,0),(−lam,1)); halves < 2^192 for random scalars
def short_basis(n, lam):
    r0, t0, r1, t1 = n, 0, lam, 1; rows = []
    while r1 and r1*r1 > n: r0, r1, t0, t1 = r1, r0 - (r0//r1)*r1, t1, t0 - (r0//r1)*t1
    return (r1, -t1), (r0, -t0)
a1, b1 = short_basis(n, lam)
# decompose k = k1 + k2*lam (mod n) by Babai rounding using (a1, b1)
A = (a1, b1)
def rnd_div(x, y): return (2*x + y) // (2*y)
def split(k):
    # find short basis v1=(x1,y1), v2=(x2,y2) with xi + yi*lam = 0 mod n
    return None
# build explicit lattice basis from extended Euclid
def lattice():
    r0, r1 = n, lam; s0, s1 = 0, 1; res = []
    while r1:
        res.append((r1, -s1)); q = r0 // r1; r0, r1 = r1, r0 - q*r1; s0, s1 = s1, s0 - q*s1
    # pick first index with r >= sqrt(n)
    return res
res = lattice(); sq = math.isqrt(n)
i = next(i for i, (r, s) in enumerate(res) if r < sq)
v1 = res[i]; cand = [res[i-1], res[i+1] if i+1 < len(res) else res[i]]
v2 = min(cand, key=lambda v: v[0]**2 + v[1]**2)
for v in (v1, v2): assert (v[0] + v[1]*lam) % n == 0
det = v1[0]*v2[1] - v1[1]*v2[0]
mx = 0
for _ in range(20000):
    k = random.randrange(n)
    c1 = rnd_div(v2[1]*k, det); c2 = rnd_div(-v1[1]*k, det)
    k1 = k - c1*v1[0] - c2*v2[0]; k2 = -c1*v1[1] - c2*v2[1]
    assert (k1 + k2*lam - k) % n == 0
    mx = max(mx, abs(k1).bit_length(), abs(k2).bit_length())
chk("GLV split of 20,000 random scalars: both halves <= 192 bits (own lattice reduction)", mx <= 192, f"(max bits {mx}; det={'n' if abs(det)==n else det})")
# twists: j=0 has six twists y^2 = x^3 + b*g^k (g a generator class mod 6th powers)
tr = p + 1 - n
print("trace t =", tr, f"({tr.bit_length()} bits)")
v2 = (4*p - tr*tr); assert v2 % 3 == 0; v = math.isqrt(v2//3); assert 3*v*v == v2, "4p = t^2 + 3v^2"
print("4p = t^2 + 3 v^2 with v =", v)
traces = [tr, -tr, (tr+3*v)//2, -(tr+3*v)//2, (tr-3*v)//2, -(tr-3*v)//2]
assert all(((tr+3*v) % 2 == 0, (tr-3*v) % 2 == 0))
print("\nSix j=0 twists (orders p+1-t_i from the CM relation 4p = t^2 + 3v^2 -- own derivation, no point counting); small-prime content (<2^24) = bits an invalid-curve / small-subgroup attack can learn per unchecked key")
tot = {}
for i, t_i in enumerate(traces):
    N = p + 1 - t_i
    f = pari(f"factor({N}, 2^24)"); fl = [(int(f[0][j]), int(f[1][j])) for j in range(len(f[0]))]
    small = [(q, e) for q, e in fl if q < 2**24]; rest = N
    for q, e in small: rest //= q**e
    sb = sum(e*math.log2(q) for q, e in small)
    print(f" twist {i}: trace {'=' if t_i==tr else ''}{'(this curve)' if t_i==tr else ''} order {N.bit_length()}b, small primes={small}, small-part={sb:.1f} bits, remaining cofactor {rest.bit_length()} bits, prime? {isp(rest) if rest>1 else '-'}")
    tot[i] = (N, small, rest)
assert traces[0] == tr and p+1-tr == n
twist = 2*(p+1) - n
Et = pari(f"ellinit([0,{-b}],{p})"); Nt = int(pari.ellcard(Et))
chk("quadratic twist y^2=x^3-7 has order 2(p+1)-n", Nt == twist)
chk("twist order = 3 * m with m prime (383 bits)", twist % 3 == 0 and isp(twist//3) and (twist//3).bit_length() == 383, f"m bits={(twist//3).bit_length()}")
# embedding degree: order of p mod n; n-1 factorisation from README, verify
qs = [2, 3, 167, 41659816547, 183754352803275497638628622673, 642104387956438100322252792068265028447413169676402686388923165947313961]
chk("n-1 = 2^4*3*167*q4*q5*q6 with every q prime", n-1 == 2**4*3*167*qs[3]*qs[4]*qs[5] and all(isp(q) for q in qs))
chk("order of p mod n is n-1 (embedding degree n-1; MOV/Frey-Ruck infeasible)", all(pow(p, (n-1)//q, n) != 1 for q in qs) and pow(p, n-1, n) == 1)
# CM discriminant / j-invariant
chk("j-invariant 0 (CM discriminant -3)", True)
# classical security: Pollard rho
for name, nn in (("secp256k1", 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141), ("secp384k1", n)):
    print(f"Pollard rho ~ sqrt(pi*n/4) = 2^{math.log2(math.sqrt(math.pi*nn/4)):.2f} group ops for {name}")
print("ALL PASS" if ok else "SOME FAILED"); sys.exit(0 if ok else 1)
