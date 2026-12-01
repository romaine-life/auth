package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// softwareSigner signs with a key in memory, in place of the machine's.
type softwareSigner struct{ k *ecdsa.PrivateKey }

func (s softwareSigner) Close() {}
func (s softwareSigner) SignDigest(d []byte) ([]byte, error) {
	r, t, e := ecdsa.Sign(rand.Reader, s.k, d)
	if e != nil {
		return nil, e
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	t.FillBytes(out[32:])
	return out, nil
}
func jwt(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
}
func machineJWT(exp int64) string {
	return jwt(map[string]any{"sub": "device:owner/testpc", "email": "machine@service.machine.romaine.life", "name": "Machine: testpc", "role": "service", "purpose": "machine", "device": "testpc", "exp": exp, "apps": map[string]any{"fzt": map[string]string{"owner_sub": "owner"}}})
}
func fixture(t *testing.T, status int, answer string) *int {
	t.Helper()
	hits := 0
	oldReg, oldKey, oldClient := machineRegistration, machineKey, requestClient
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	machineRegistration = func() (authclient.Registration, error) {
		return authclient.Registration{DeviceID: "dev_test", Name: "testpc", TokenURL: authclient.TokenURL}, nil
	}
	machineKey = func(bool) (authclient.Key, error) { return softwareSigner{key}, nil }
	requestClient = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		hits++
		if r.URL.String() != authclient.TokenURL {
			t.Fatalf("unexpected credential destination %s", r.URL)
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(answer)), Request: r}, nil
	})}
	t.Cleanup(func() { machineRegistration, machineKey, requestClient = oldReg, oldKey, oldClient })
	return &hits
}

// ecPublicJWK is k as a JWK, the form auth-client's PublicJWK gives.
func ecPublicJWK(k *ecdsa.PublicKey) map[string]string {
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	return map[string]string{"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y)}
}
