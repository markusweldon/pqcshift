package example

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"filippo.io/hpke"

	jwt "github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/pbkdf2"
)

const bits = 1024 * 2

var hashFn = sha256.New

func keys() {
	priv, _ := rsa.GenerateKey(rand.Reader, bits) // pqs: RSA unknown keySize=2048
	_ = priv
	ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // pqs: ECDSA authentication curve=P-384
	ecdh.P256().GenerateKey(rand.Reader) // pqs: ECDH key-establishment curve=P-256
	curve := ecdh.X25519()
	curve.GenerateKey(rand.Reader) // pqs: X25519 key-establishment
	ed25519.GenerateKey(rand.Reader) // pqs: Ed25519 authentication
	mlkem.GenerateKey768() // pqs: ML-KEM key-establishment parameterSet=ML-KEM-768
	curve25519.X25519(scalar, curve25519.Basepoint) // pqs: X25519 key-establishment
}

func sign(priv *rsa.PrivateKey, digest []byte) {
	rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest) // pqs: RSA authentication padding=pkcs1v15 hash=SHA-256
	rsa.SignPSS(rand.Reader, priv, crypto.SHA1, digest, nil) // pqs: RSA authentication padding=pss hash=SHA-1
	rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, digest, nil) // pqs: RSA data-encryption padding=oaep hash=SHA-256
	rsa.DecryptPKCS1v15SessionKey(nil, priv, digest, key) // pqs: RSA key-establishment padding=pkcs1v15
	ecdsa.SignASN1(rand.Reader, nil, digest) // pqs: ECDSA authentication
	x509.CreateCertificate(rand.Reader, nil, nil, nil, priv) // pqs: ? authentication
}

func ciphers(key []byte) {
	block, err := aes.NewCipher(key) // pqs: AES data-encryption mode=gcm
	if err != nil {
		return
	}
	gcm, err := cipher.NewGCM(block)
	_ = gcm
	ecb, _ := aes.NewCipher(key) // pqs: AES data-encryption mode=ecb
	ecb.Encrypt(dst, src)
	chacha20poly1305.NewX(key) // pqs: ChaCha20-Poly1305 data-encryption
	cipher.NewCTR(other, iv) // pqs: ? data-encryption mode=ctr
}

func hashes(data, key []byte) {
	md5.Sum(data) // pqs: MD5 integrity
	sha1.New() // pqs: SHA-1 integrity
	hmac.New(hashFn, key) // pqs: HMAC integrity hash=SHA-256
	pbkdf2.Key(pw, salt, 4096, 32, sha1.New) // pqs: PBKDF2 key-derivation iterations=4096 hash=SHA-1
	bcrypt.GenerateFromPassword(pw, 12) // pqs: bcrypt password-storage
}

func tlsConfigs() {
	_ = &tls.Config{MinVersion: tls.VersionTLS10} // pqs: TLS transport-security tlsMinVersion=TLSv1
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} // pqs: X25519MLKEM768 transport-security
	_ = tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}} // pqs: TLS transport-security parameterSet=classical-groups
	cfg := &tls.Config{} // pqs: TLS transport-security
	cfg.MinVersion = tls.VersionTLS12 // pqs: TLS transport-security tlsMinVersion=TLSv1.2
}

func token(claims jwt.MapClaims) {
	jwt.NewWithClaims(jwt.SigningMethodRS256, claims) // pqs: RSA authentication hash=SHA-256
	jwt.New(jwt.GetSigningMethod("ES384")) // pqs: ECDSA authentication hash=SHA-384
}

func hybrid(pub []byte) {
	hpke.MLKEM768X25519().NewPublicKey(pub) // pqs: X25519MLKEM768 key-establishment
	hpke.DHKEM(ecdh.P256()).NewPublicKey(pub) // pqs: ECDH key-establishment curve=P-256
	_ = len(pub) == hpke.MLKEM768P256().ID() // pqs: SecP256r1MLKEM768 key-establishment
}

func TestHash(t *testing.T) {
	sha256.Sum256(nil) // pqs: SHA-256 integrity
}

func notCrypto() {
	x := map[string]int{"rsa": 1}
	_ = x
	s := struct{ MinVersion int }{MinVersion: 1}
	s.MinVersion = 2
	md5 := "md5"
	_ = md5
}
