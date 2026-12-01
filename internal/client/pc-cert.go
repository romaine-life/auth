package client

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"time"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

// PCCertName is the subject and issuer of every PC sign-in certificate. It is the same
// on every PC so that auth can ask browsers for exactly this issuer and Chrome's
// certificate auto-selection can filter on it; auth tells PCs apart by the public key,
// which is the PC's enrolled device key (AUT-13).
const PCCertName = "romaine.life PC sign-in"

// pcCertLife is how long a PC sign-in certificate lasts. Nothing checks its dates:
// auth trusts the key it carries, not the certificate, and revoking the device ends
// it. It is long so that nothing has to renew it.
const pcCertLife = 10 * 365 * 24 * time.Hour

// pcCertRenewBefore is how close to its end a certificate is replaced.
const pcCertRenewBefore = 365 * 24 * time.Hour

// tpmCryptoSigner signs a certificate with the device key, which only gives raw r||s.
type tpmCryptoSigner struct {
	s   authclient.Key
	pub *ecdsa.PublicKey
}

func (t tpmCryptoSigner) Public() crypto.PublicKey { return t.pub }
func (t tpmCryptoSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	sig, err := t.s.SignDigest(digest)
	if err != nil {
		return nil, err
	}
	if len(sig) != 64 {
		return nil, errors.New("invalid P-256 signature from the device key")
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
}

func jwkPublicKey(jwk map[string]string) (*ecdsa.PublicKey, error) {
	x, errX := base64.RawURLEncoding.DecodeString(jwk["x"])
	y, errY := base64.RawURLEncoding.DecodeString(jwk["y"])
	if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 || jwk["crv"] != "P-256" {
		return nil, errors.New("unexpected device public key")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
}

// newPCCert makes the self-signed PC sign-in certificate over the device key.
func newPCCert(s authclient.Key, pub *ecdsa.PublicKey, now time.Time) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	name := pkix.Name{CommonName: PCCertName}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               name,
		Issuer:                name,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(pcCertLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	return x509.CreateCertificate(rand.Reader, template, template, pub, tpmCryptoSigner{s, pub})
}

// pcCertCurrent says whether an installed certificate can stay: it is a PC sign-in
// certificate over this device key with more than pcCertRenewBefore left.
func pcCertCurrent(c *x509.Certificate, pub *ecdsa.PublicKey, now time.Time) bool {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Equal(pub) && c.Subject.CommonName == PCCertName && c.NotAfter.After(now.Add(pcCertRenewBefore))
}
