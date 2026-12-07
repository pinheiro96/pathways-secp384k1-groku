// Single-core sign/verify timings: secp384k1 Schnorr (Roasbeef repo @41a059d), secp256k1 BIP-340 Schnorr (btcec/v2, Go),
// ML-DSA-44/65 (Go crypto/mldsa, FIPS 204), and P-384 ECDSA (Go crypto/ecdsa) for reference.
// Each op: 7 runs of N iterations; report median ns/op. Also writes 64 secp384k1 test vectors for the Python cross-check.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	k384 "github.com/roasbeef/finneycurves"
)

func med(n int, f func()) float64 {
	var r []float64
	for k := 0; k < 7; k++ {
		t := time.Now()
		for i := 0; i < n; i++ { f() }
		r = append(r, float64(time.Since(t).Nanoseconds())/float64(n))
	}
	sort.Float64s(r); return r[3]
}

func main() {
	runtime.GOMAXPROCS(1)
	msg := sha256.Sum256([]byte("groku bigcurve bench"))
	out := map[string]float64{}
	// secp384k1
	var sk [48]byte; rand.Read(sk[:]); sk[0] &= 0x7f
	k, err := k384.NewPrivateKey(&sk); if err != nil { panic(err) }
	pk := k.PublicKey()
	var aux [48]byte
	sig := k.Sign(msg[:], &aux)
	if !pk.Verify(msg[:], &sig) { panic("k384 verify") }
	out["secp384k1_sign_ns"] = med(2000, func() { k.Sign(msg[:], &aux) })
	out["secp384k1_verify_ns"] = med(2000, func() { pk.Verify(msg[:], &sig) })
	pkb := pk.Bytes()
	out["secp384k1_parse_verify_ns"] = med(2000, func() { p, _ := k384.ParsePublicKey(&pkb); p.Verify(msg[:], &sig) })
	// secp256k1 BIP-340 (btcec, Go)
	bk, _ := btcec.NewPrivateKey()
	bs, _ := schnorr.Sign(bk, msg[:])
	if !bs.Verify(msg[:], bk.PubKey()) { panic("btcec verify") }
	out["secp256k1_btcec_sign_ns"] = med(2000, func() { schnorr.Sign(bk, msg[:]) })
	out["secp256k1_btcec_verify_ns"] = med(2000, func() { bs.Verify(msg[:], bk.PubKey()) })
	// ML-DSA
	for _, ps := range []struct{ n string; p mldsa.Parameters }{{"mldsa44", mldsa.MLDSA44()}, {"mldsa65", mldsa.MLDSA65()}} {
		dk, _ := mldsa.GenerateKey(ps.p)
		s, err := dk.Sign(nil, msg[:], &mldsa.Options{}); if err != nil { panic(err) }
		if mldsa.Verify(dk.PublicKey(), msg[:], s, &mldsa.Options{}) != nil { panic("mldsa") }
		out[ps.n+"_sign_ns"] = med(1000, func() { dk.Sign(nil, msg[:], &mldsa.Options{}) })
		out[ps.n+"_verify_ns"] = med(2000, func() { mldsa.Verify(dk.PublicKey(), msg[:], s, &mldsa.Options{}) })
		out[ps.n+"_sig_bytes"] = float64(len(s)); out[ps.n+"_pk_bytes"] = float64(len(dk.PublicKey().Bytes()))
	}
	// P-384 ECDSA reference (Go stdlib, constant-time fiat code)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	es, _ := ecdsa.SignASN1(rand.Reader, ek, msg[:])
	out["p384_ecdsa_verify_ns"] = med(1000, func() { ecdsa.VerifyASN1(&ek.PublicKey, msg[:], es) })
	out["secp384k1_sig_bytes"] = float64(len(sig)); out["secp384k1_pk_bytes"] = float64(len(pkb))
	// vectors for python cross-check
	type V struct{ Sk, Pk, Msg, Aux, Sig string }
	var vs []V
	for i := 0; i < 64; i++ {
		var s2 [48]byte; rand.Read(s2[:]); s2[0] &= 0x7f
		kk, err := k384.NewPrivateKey(&s2); if err != nil { continue }
		var m [32]byte; rand.Read(m[:]); var a [48]byte; rand.Read(a[:])
		sg := kk.Sign(m[:], &a); pb := kk.PublicKey().Bytes()
		vs = append(vs, V{hex.EncodeToString(s2[:]), hex.EncodeToString(pb[:]), hex.EncodeToString(m[:]), hex.EncodeToString(a[:]), hex.EncodeToString(sg[:])})
	}
	b, _ := json.MarshalIndent(vs, "", " "); os.WriteFile("vectors.json", b, 0644)
	j, _ := json.MarshalIndent(out, "", " "); os.WriteFile("bench.json", j, 0644)
	keys := make([]string, 0); for kk := range out { keys = append(keys, kk) }; sort.Strings(keys)
	for _, kk := range keys { fmt.Printf("%-28s %12.1f\n", kk, out[kk]) }
	fmt.Println("go", runtime.Version(), runtime.GOARCH)
}
