package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"
)

func TestPCCertIsSelfSignedOverTheDeviceKey(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	der, err := newPCCert(softwareSigner{k}, &k.PublicKey, now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject.CommonName != PCCertName || c.Issuer.CommonName != PCCertName {
		t.Fatalf("subject %q issuer %q", c.Subject, c.Issuer)
	}
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		t.Fatalf("not signed by its own key: %v", err)
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("extended key usage %v", c.ExtKeyUsage)
	}
	if !pcCertCurrent(c, &k.PublicKey, now) {
		t.Fatal("a new certificate should be current")
	}
	if pcCertCurrent(c, &k.PublicKey, now.Add(pcCertLife-pcCertRenewBefore+time.Hour)) {
		t.Fatal("a certificate within a year of its end should be replaced")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if pcCertCurrent(c, &other.PublicKey, now) {
		t.Fatal("a certificate over another key should be replaced")
	}
}

func TestJWKPublicKeyRoundTrips(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, err := jwkPublicKey(ecPublicJWK(&k.PublicKey))
	if err != nil || !pub.Equal(&k.PublicKey) {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := jwkPublicKey(map[string]string{"crv": "P-384", "x": "", "y": ""}); err == nil {
		t.Fatal("accepted a non-P-256 key")
	}
}
