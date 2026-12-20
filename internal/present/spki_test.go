package present

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// A certificate, its public key and its private key hash to one value, the
// SHA-256 of the DER SubjectPublicKeyInfo.
func TestSPKIHash(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sum := sha256.Sum256(spki)
	want := hex.EncodeToString(sum[:])
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.example.com"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	ec, _ := x509.MarshalECPrivateKey(k)
	for name, b := range map[string]*pem.Block{
		"certificate": {Type: "CERTIFICATE", Bytes: der}, "public": {Type: "PUBLIC KEY", Bytes: spki},
		"pkcs8": {Type: "PRIVATE KEY", Bytes: p8}, "ec": {Type: "EC PRIVATE KEY", Bytes: ec},
	} {
		data := append(pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: []byte{1}}), pem.EncodeToMemory(b)...)
		if got, err := SPKIHash(data); err != nil || got != want {
			t.Errorf("%s: %s %v", name, got, err)
		}
	}
	if _, err := SPKIHash([]byte("no pem")); err == nil {
		t.Fatal("no PEM")
	}
}
