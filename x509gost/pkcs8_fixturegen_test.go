//go:build gostfixtures

package x509gost_test

import (
	"crypto/rand"
	"encoding/asn1"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/tarantool/go-gostcrypto/gost3410curves"
)

// TestGenerateKeyFixtures is step 2 of testdata/keys/generate.sh, not a test:
// it runs only with the gostfixtures build tag. It reads the keys gost-engine
// generated in step 1 and writes, for every key, the signature of
// message.txt made by this package (*.go.sig) and, for the keys listed in
// legacyKeyFixtures, the same key re-encoded in the older gost-engine formats
// and in the CryptoPro masked format. Step 3 has gost-engine verify the
// signatures and read the re-encoded keys back.
func TestGenerateKeyFixtures(t *testing.T) {
	t.Parallel()

	msg := readKeyFixture(t, "message.txt")

	for _, fx := range keyFixtures {
		priv := mustParseKeyFixture(t, fx.name+".key")

		sig, err := priv.Sign(rand.Reader, fixtureDigest(t, fx.algo, msg), nil)
		if err != nil {
			t.Fatalf("%s: Sign: %v", fx.name, err)
		}

		writeKeyFixture(t, fx.name+".go.sig", sig)
	}

	for _, name := range legacyKeyFixtures {
		der := readPEMKeyFixture(t, name+".key")

		var info fixturePKCS8

		if _, err := asn1.Unmarshal(der, &info); err != nil {
			t.Fatalf("%s: unmarshal PKCS#8: %v", name, err)
		}

		writeKeyFixture(t, name+".octet.der", reencodePKCS8(t, info, mustMarshal(t, info.PrivateKey)))
		writeKeyFixture(t, name+".integer.der",
			reencodePKCS8(t, info, mustMarshal(t, leToBig(info.PrivateKey))))
		writeKeyFixture(t, name+".masked.der", reencodePKCS8(t, info, maskScalar(t, info)))
	}
}

// maskScalar returns the CryptoPro masked form of the key in info with one
// random mask: masked||mask, both little-endian, with
// masked·mask ≡ d (mod q).
func maskScalar(t *testing.T, info fixturePKCS8) []byte {
	t.Helper()

	var params struct {
		Curve asn1.ObjectIdentifier
		Rest  asn1.RawContent `asn1:"optional"`
	}

	if _, err := asn1.Unmarshal(info.Algo.Parameters.FullBytes, &params); err != nil {
		t.Fatalf("unmarshal key parameters: %v", err)
	}

	curve, err := gost3410curves.CurveByOID(params.Curve.String())
	if err != nil {
		t.Fatalf("CurveByOID: %v", err)
	}

	size := len(info.PrivateKey)

	mask, err := rand.Int(rand.Reader, new(big.Int).Sub(curve.Q, big.NewInt(1)))
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}

	mask.Add(mask, big.NewInt(1))

	// masked = d · mask⁻¹ mod q.
	masked := new(big.Int).ModInverse(mask, curve.Q)
	masked.Mod(masked.Mul(masked, leToBig(info.PrivateKey)), curve.Q)

	return append(
		reverseBytes(masked.FillBytes(make([]byte, size))),
		reverseBytes(mask.FillBytes(make([]byte, size)))...,
	)
}

func reencodePKCS8(t *testing.T, info fixturePKCS8, content []byte) []byte {
	t.Helper()

	info.PrivateKey = content

	return mustMarshal(t, info)
}

func leToBig(le []byte) *big.Int {
	return new(big.Int).SetBytes(reverseBytes(le))
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()

	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("asn1.Marshal: %v", err)
	}

	return der
}

func writeKeyFixture(t *testing.T, name string, data []byte) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(keyFixtureDir, name), data, 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", name, err)
	}
}
