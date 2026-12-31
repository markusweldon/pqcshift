package pairings

import (
	"math/big"

	"github.com/cloudflare/bn256"
	"github.com/cloudflare/circl/ecc/bls12381"
	"github.com/cloudflare/circl/sign/bls"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/backend/groth16"
	kbls "github.com/drand/kyber/sign/bls"
	hbls "github.com/herumi/bls-eth-go-binary/bls"
	bls381 "github.com/kilic/bls12-381"
	blst "github.com/supranational/blst/bindings/go"
)

func signatures(ikm, msg, dst []byte) {
	k, _ := bls.KeyGen[bls.KeyG1SigG2](ikm, nil, nil) // pqs: BLS authentication curve=BLS12-381
	s := bls.Sign(k, msg)                             // pqs: BLS authentication curve=BLS12-381
	bls.Verify[bls.KeyG1SigG2](k.PublicKey(), msg, s) // pqs: BLS authentication curve=BLS12-381

	sk := blst.KeyGen(ikm)                        // pqs: BLS authentication curve=BLS12-381
	sig := new(blst.P2Affine).Sign(sk, msg, dst) // pqs: BLS authentication curve=BLS12-381
	_ = sig

	hbls.Init(hbls.BLS12_381)    // pqs: BLS authentication curve=BLS12-381
	kbls.NewSchemeOnG1(suite()) // pqs: BLS authentication
}

func pairs(p, q any) {
	bls12381.Pair(p, q)            // pqs: Pairing unknown curve=BLS12-381
	bn254.PairingCheck(p, q)       // pqs: Pairing unknown curve=BN254
	bn256.Pair(p, q)               // pqs: Pairing unknown curve=BN256
	e := bls381.NewEngine()        // pqs: Pairing unknown curve=BLS12-381
	e.AddPair(p, q)
	groth16.Prove(p, q, nil)       // pqs: Pairing unknown
	groth16.Verify(p, q, nil)      // pqs: Pairing unknown
}

func notCrypto() {
	n := new(big.Int).SetBytes([]byte("bls"))
	xs := []int{1, 2}
	_ = xs[0]
	_ = n
}
