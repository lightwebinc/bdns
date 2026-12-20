package present

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
)

// SPKIHash is the SHA-256 of the SubjectPublicKeyInfo of the key in PEM
// data, in lower-case hexadecimal: what a host record's key 10 lists and a
// TLSA 3 1 1 record holds (RFC 7671 section 5.1). The first block that is
// a certificate, a public key or a private key is read; a private key is
// hashed by its public half and never kept.
func SPKIHash(data []byte) (string, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return "", errors.New("no certificate, public key or private key in PEM form")
		}
		var spki []byte
		switch b.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return "", err
			}
			spki = c.RawSubjectPublicKeyInfo
		case "PUBLIC KEY":
			if _, err := x509.ParsePKIXPublicKey(b.Bytes); err != nil {
				return "", err
			}
			spki = b.Bytes
		case "PRIVATE KEY", "EC PRIVATE KEY":
			var k any
			var err error
			if b.Type == "PRIVATE KEY" {
				k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
			} else {
				k, err = x509.ParseECPrivateKey(b.Bytes)
			}
			if err != nil {
				return "", err
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return "", errors.New("a private key with no public half")
			}
			if spki, err = x509.MarshalPKIXPublicKey(s.Public()); err != nil {
				return "", err
			}
		default:
			continue
		}
		h := sha256.Sum256(spki)
		return hex.EncodeToString(h[:]), nil
	}
}
