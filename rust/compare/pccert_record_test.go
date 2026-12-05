package client

// Records the PC sign-in certificates the Rust's pc_cert tests rebuild: copied into the Go's
// internal/client (at the last Go commit) and run with
// `PCCERT_OUT=<folder> go test -run TestRecordPCCert`.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestRecordPCCert(t *testing.T) {
	scalar := make([]byte, 32)
	for i := range scalar {
		scalar[i] = byte(i + 1)
	}
	k := new(ecdsa.PrivateKey)
	k.Curve = elliptic.P256()
	k.D = new(big.Int).SetBytes(scalar)
	k.X, k.Y = k.Curve.ScalarBaseMult(scalar)
	for _, now := range []int64{1764900000, 2366841600} {
		der, err := newPCCert(softwareSigner{k}, &k.PublicKey, time.Unix(now, 123456789))
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(os.Getenv("PCCERT_OUT"), "pc-cert-"+strconv.FormatInt(now, 10)+".der")
		if err := os.WriteFile(name, der, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
