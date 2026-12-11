package x509gost_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gost "github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

// keyFixtureDir holds the gost-engine key fixtures (see generate.sh there).
const keyFixtureDir = "testdata/keys"

// keyFixture describes one gost-engine key in keyFixtureDir: name.key (PKCS#8
// PEM), name.crt (a self-signed certificate for it), name.engine.sig (the
// engine's signature of message.txt) and name.go.sig (this package's
// signature of message.txt, verified by the engine).
type keyFixture struct {
	name     string
	algo     x509gost.GOSTAlgorithm
	curveOID asn1.ObjectIdentifier
}

// keyFixtures covers every curve OID gost.CurveByOID supports, plus
// GOST R 34.10-2001 keys on the five CryptoPro parameter sets.
var keyFixtures = []keyFixture{
	{"gost2001_a", x509gost.AlgoR341001, x509gost.OIDParamCryptoProA},
	{"gost2001_b", x509gost.AlgoR341001, x509gost.OIDParamCryptoProB},
	{"gost2001_c", x509gost.AlgoR341001, x509gost.OIDParamCryptoProC},
	{"gost2001_xa", x509gost.AlgoR341001, x509gost.OIDParamCryptoProXchA},
	{"gost2001_xb", x509gost.AlgoR341001, x509gost.OIDParamCryptoProXchB},
	{"gost2012_256_a", x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProA},
	{"gost2012_256_b", x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProB},
	{"gost2012_256_c", x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProC},
	{"gost2012_256_xa", x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProXchA},
	{"gost2012_256_xb", x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProXchB},
	{"gost2012_256_tca", x509gost.AlgoR341012_256, x509gost.OIDParamTC26_256A},
	{"gost2012_256_tcb", x509gost.AlgoR341012_256, x509gost.OIDParamTC26_256B},
	{"gost2012_256_tcc", x509gost.AlgoR341012_256, x509gost.OIDParamTC26_256C},
	{"gost2012_256_tcd", x509gost.AlgoR341012_256, x509gost.OIDParamTC26_256D},
	{"gost2012_512_a", x509gost.AlgoR341012_512, x509gost.OIDParamTC26_512A},
	{"gost2012_512_b", x509gost.AlgoR341012_512, x509gost.OIDParamTC26_512B},
	{"gost2012_512_c", x509gost.AlgoR341012_512, x509gost.OIDParamTC26_512C},
}

// legacyKeyFixtures are the keys that also exist as name.octet.der,
// name.integer.der and name.masked.der.
var legacyKeyFixtures = []string{"gost2001_a", "gost2012_256_a", "gost2012_512_a"}

// fixturePKCS8 is a PKCS#8 PrivateKeyInfo for building test inputs.
type fixturePKCS8 struct {
	Version int
	Algo    fixtureAlgorithmIdentifier
	// PrivateKey is the content of the privateKey OCTET STRING.
	PrivateKey []byte
}

type fixtureAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

func readKeyFixture(tb testing.TB, name string) []byte {
	tb.Helper()

	data, err := os.ReadFile(filepath.Join(keyFixtureDir, name))
	if err != nil {
		tb.Fatalf("ReadFile(%s): %v", name, err)
	}

	return data
}

// readPEMKeyFixture returns the DER of the single PEM block in the fixture.
func readPEMKeyFixture(tb testing.TB, name string) []byte {
	tb.Helper()

	block, rest := pem.Decode(readKeyFixture(tb, name))
	if block == nil || len(rest) != 0 {
		tb.Fatalf("pem.Decode(%s) failed: block=%v rest=%d", name, block != nil, len(rest))
	}

	return block.Bytes
}

func mustParseKeyFixture(tb testing.TB, name string) *x509gost.PrivateKey {
	tb.Helper()

	priv, err := x509gost.ParsePKCS8PrivateKey(readPEMKeyFixture(tb, name))
	if err != nil {
		tb.Fatalf("ParsePKCS8PrivateKey(%s): %v", name, err)
	}

	return priv
}

func mustParseCertFixture(tb testing.TB, name string) *x509gost.Certificate {
	tb.Helper()

	cert, err := x509gost.ParseCertificate(readPEMKeyFixture(tb, name))
	if err != nil {
		tb.Fatalf("ParseCertificate(%s): %v", name, err)
	}

	return cert
}

// fixtureDigest hashes msg with the hash of the key family and returns the
// digest as hash.Hash.Sum returns it.
func fixtureDigest(tb testing.TB, algo x509gost.GOSTAlgorithm, msg []byte) []byte {
	tb.Helper()

	switch algo {
	case x509gost.AlgoR341001:
		return gost.GOSTR341194(msg)
	case x509gost.AlgoR341012_256:
		return gost.Streebog256(msg)
	case x509gost.AlgoR341012_512:
		return gost.Streebog512(msg)
	default:
		tb.Fatalf("no digest for %v", algo)

		return nil
	}
}

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i, v := range b {
		out[len(b)-1-i] = v
	}

	return out
}

func publicKeyOf(tb testing.TB, priv *x509gost.PrivateKey) *x509gost.PublicKey {
	tb.Helper()

	pub, ok := priv.Public().(*x509gost.PublicKey)
	if !ok {
		tb.Fatalf("Public() returned %T, want *x509gost.PublicKey", priv.Public())
	}

	return pub
}

// marshalFixturePKCS8 builds a PKCS#8 key with the given algorithm, curve and
// privateKey content.
func marshalFixturePKCS8(tb testing.TB, algo, curve asn1.ObjectIdentifier, content []byte) []byte {
	tb.Helper()

	params, err := asn1.Marshal([]asn1.ObjectIdentifier{curve})
	if err != nil {
		tb.Fatalf("marshal parameters: %v", err)
	}

	der, err := asn1.Marshal(fixturePKCS8{
		Algo: fixtureAlgorithmIdentifier{
			Algorithm:  algo,
			Parameters: asn1.RawValue{FullBytes: params},
		},
		PrivateKey: content,
	})
	if err != nil {
		tb.Fatalf("marshal PKCS#8: %v", err)
	}

	return der
}

// TestParsePKCS8PrivateKey_EngineKeys parses the keys gost-engine generated
// for every supported parameter set and checks that each matches the
// certificate gost-engine issued for it.
func TestParsePKCS8PrivateKey_EngineKeys(t *testing.T) {
	t.Parallel()

	for _, fx := range keyFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			der := readPEMKeyFixture(t, fx.name+".key")
			cert := mustParseCertFixture(t, fx.name+".crt")

			// Act.
			priv, err := x509gost.ParsePKCS8PrivateKey(der)

			// Assert.
			if err != nil {
				t.Fatalf("ParsePKCS8PrivateKey: %v", err)
			}

			pub := publicKeyOf(t, priv)

			if pub.Algorithm != fx.algo {
				t.Errorf("Algorithm = %v, want %v", pub.Algorithm, fx.algo)
			}

			if !pub.CurveOID.Equal(fx.curveOID) {
				t.Errorf("CurveOID = %v, want %v", pub.CurveOID, fx.curveOID)
			}

			if !pub.Equal(cert.GOSTPublicKey()) {
				t.Errorf("public key does not match the certificate:\n key  %x\n cert %x", pub.Raw, cert.PubKeyRaw)
			}
		})
	}
}

// TestPublicKey_Equal_OtherCertificate checks that a key does not match the
// certificate of another key, including one of the same size.
func TestPublicKey_Equal_OtherCertificate(t *testing.T) {
	t.Parallel()

	cases := []struct{ key, cert string }{
		{"gost2012_256_a", "gost2012_256_b"},
		{"gost2012_256_a", "gost2001_a"},
		{"gost2012_512_a", "gost2012_256_a"},
	}

	for _, tc := range cases {
		t.Run(tc.key+"/"+tc.cert, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			pub := publicKeyOf(t, mustParseKeyFixture(t, tc.key+".key"))
			cert := mustParseCertFixture(t, tc.cert+".crt")

			// Act.
			equal := pub.Equal(cert.GOSTPublicKey())

			// Assert.
			if equal {
				t.Fatal("key matches the certificate of another key")
			}
		})
	}
}

// TestVerifyDigest_EngineSignatures verifies the signatures gost-engine made
// with `openssl dgst -sign`: the digest is the hash as hash.Hash.Sum returns
// it, and the signature is s||r as the engine writes it.
func TestVerifyDigest_EngineSignatures(t *testing.T) {
	t.Parallel()

	msg := readKeyFixture(t, "message.txt")

	for _, fx := range keyFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			pub := mustParseCertFixture(t, fx.name+".crt").GOSTPublicKey()
			sig := readKeyFixture(t, fx.name+".engine.sig")
			digest := fixtureDigest(t, fx.algo, msg)
			otherDigest := fixtureDigest(t, fx.algo, append(bytes.Clone(msg), '!'))

			// Act.
			ok := x509gost.VerifyDigest(pub, digest, sig)
			okOther := x509gost.VerifyDigest(pub, otherDigest, sig)

			// Assert.
			if !ok {
				t.Error("engine signature does not verify")
			}

			if okOther {
				t.Error("engine signature verifies for another message")
			}
		})
	}
}

// TestPrivateKey_Sign_EngineVerifiedSignatures verifies the signatures this
// package made when the fixtures were generated, which gost-engine verified
// with `openssl dgst -verify` (generate.sh, step 3).
func TestPrivateKey_Sign_EngineVerifiedSignatures(t *testing.T) {
	t.Parallel()

	msg := readKeyFixture(t, "message.txt")

	for _, fx := range keyFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			pub := mustParseCertFixture(t, fx.name+".crt").GOSTPublicKey()
			sig := readKeyFixture(t, fx.name+".go.sig")

			// Act.
			ok := x509gost.VerifyDigest(pub, fixtureDigest(t, fx.algo, msg), sig)

			// Assert.
			if !ok {
				t.Fatal("signature verified by gost-engine does not verify")
			}
		})
	}
}

// TestPrivateKey_Sign_RoundTrip signs with every engine key and verifies the
// signature with the public key of its certificate.
func TestPrivateKey_Sign_RoundTrip(t *testing.T) {
	t.Parallel()

	msg := []byte("round trip")

	for _, fx := range keyFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			priv := mustParseKeyFixture(t, fx.name+".key")
			pub := mustParseCertFixture(t, fx.name+".crt").GOSTPublicKey()
			digest := fixtureDigest(t, fx.algo, msg)

			// Act.
			sig, err := priv.Sign(rand.Reader, digest, nil)

			// Assert.
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}

			if want := 2 * len(digest); len(sig) != want {
				t.Errorf("len(sig) = %d, want %d", len(sig), want)
			}

			if !x509gost.VerifyDigest(pub, digest, sig) {
				t.Error("signature does not verify")
			}
		})
	}
}

// TestPrivateKey_Sign_ByteOrder pins the byte order of Sign against the
// facade primitives: the digest is read as a little-endian integer, so
// gost.VerifyDigestOnCurve (which reads it big-endian) accepts the signature
// only for the reversed digest, and the signature is s||r with big-endian
// halves, which the facade reads as is.
func TestPrivateKey_Sign_ByteOrder(t *testing.T) {
	t.Parallel()

	// Arrange.
	priv := mustParseKeyFixture(t, "gost2012_256_a.key")
	pub := publicKeyOf(t, priv)
	digest := gost.Streebog256([]byte("byte order"))

	curve, err := gost.CurveByOID(pub.CurveOID)
	if err != nil {
		t.Fatalf("CurveByOID: %v", err)
	}

	// Act.
	sig, err := priv.Sign(nil, digest, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	okReversed, errReversed := gost.VerifyDigestOnCurve(curve, pub.Raw, reverseBytes(digest), sig)
	okAsIs, errAsIs := gost.VerifyDigestOnCurve(curve, pub.Raw, digest, sig)

	// Assert.
	if errReversed != nil || !okReversed {
		t.Errorf("VerifyDigestOnCurve(reversed digest) = %v, %v; want true", okReversed, errReversed)
	}

	if errAsIs != nil || okAsIs {
		t.Errorf("VerifyDigestOnCurve(digest as is) = %v, %v; want false", okAsIs, errAsIs)
	}
}

// TestPrivateKey_Sign_Rejects checks the arguments Sign refuses.
func TestPrivateKey_Sign_Rejects(t *testing.T) {
	t.Parallel()

	priv256 := mustParseKeyFixture(t, "gost2012_256_a.key")
	priv512 := mustParseKeyFixture(t, "gost2012_512_a.key")

	cases := []struct {
		name    string
		priv    *x509gost.PrivateKey
		digest  []byte
		opts    crypto.SignerOpts
		wantErr string
	}{
		{"stdlib hash", priv256, make([]byte, 32), crypto.SHA256, "HashFunc"},
		{"short digest", priv256, make([]byte, 31), nil, "digest length"},
		{"256-bit digest for 512-bit key", priv512, make([]byte, 32), nil, "digest length"},
		{"512-bit digest for 256-bit key", priv256, make([]byte, 64), nil, "digest length"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			sig, err := tc.priv.Sign(rand.Reader, tc.digest, tc.opts)

			// Assert.
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Sign error = %v, want one containing %q", err, tc.wantErr)
			}

			if sig != nil {
				t.Errorf("Sign returned a signature with an error: %x", sig)
			}
		})
	}
}

// TestPrivateKey_Sign_RandError checks that a failing nonce source fails Sign.
func TestPrivateKey_Sign_RandError(t *testing.T) {
	t.Parallel()

	// Arrange.
	priv := mustParseKeyFixture(t, "gost2012_256_a.key")

	// Act.
	_, err := priv.Sign(bytes.NewReader(nil), make([]byte, 32), nil)

	// Assert.
	if err == nil {
		t.Fatal("Sign succeeded with an empty nonce source")
	}
}

// TestParsePKCS8PrivateKey_LegacyFormats parses the same keys re-encoded in
// the formats older gost-engine versions wrote (an OCTET STRING or an INTEGER
// inside the privateKey OCTET STRING), which gost-engine v3.0.3 reads back as
// the original key (generate.sh, step 3).
func TestParsePKCS8PrivateKey_LegacyFormats(t *testing.T) {
	t.Parallel()

	for _, name := range legacyKeyFixtures {
		for _, form := range []string{"octet", "integer"} {
			t.Run(name+"/"+form, func(t *testing.T) {
				t.Parallel()

				// Arrange.
				want := mustParseKeyFixture(t, name+".key")
				der := readKeyFixture(t, name+"."+form+".der")

				// Act.
				got, err := x509gost.ParsePKCS8PrivateKey(der)

				// Assert.
				if err != nil {
					t.Fatalf("ParsePKCS8PrivateKey: %v", err)
				}

				if !got.Equal(want) {
					t.Fatal("re-encoded key differs from the original")
				}
			})
		}
	}
}

// TestParsePKCS8PrivateKey_ShortLegacyScalar checks that the legacy forms
// accept a scalar shorter than the curve size, as gost-engine does.
func TestParsePKCS8PrivateKey_ShortLegacyScalar(t *testing.T) {
	t.Parallel()

	d := append([]byte{0x2a}, make([]byte, 31)...)

	want, err := x509gost.NewPrivateKey(x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProA, d)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}

	cases := []struct {
		name    string
		content []byte
	}{
		{"octet", []byte{asn1.TagOctetString, 1, 0x2a}},
		{"integer", []byte{asn1.TagInteger, 1, 0x2a}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			der := marshalFixturePKCS8(t, x509gost.OIDPublicKeyGOSTR341012_256, x509gost.OIDParamCryptoProA, tc.content)

			// Act.
			got, err := x509gost.ParsePKCS8PrivateKey(der)

			// Assert.
			if err != nil {
				t.Fatalf("ParsePKCS8PrivateKey: %v", err)
			}

			if !got.Equal(want) {
				t.Fatal("parsed key differs from the expected one")
			}
		})
	}
}

// TestParsePKCS8PrivateKey_MaskedRejected checks that keys in the CryptoPro
// masked format, which gost-engine reads (generate.sh, step 3), are rejected
// with an error that names the format.
func TestParsePKCS8PrivateKey_MaskedRejected(t *testing.T) {
	t.Parallel()

	for _, name := range legacyKeyFixtures {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			der := readKeyFixture(t, name+".masked.der")

			// Act.
			priv, err := x509gost.ParsePKCS8PrivateKey(der)

			// Assert.
			if err == nil || !strings.Contains(err.Error(), "masked") {
				t.Fatalf("ParsePKCS8PrivateKey error = %v, want one about the masked format", err)
			}

			if priv != nil {
				t.Error("ParsePKCS8PrivateKey returned a key with an error")
			}
		})
	}
}

// TestParsePKCS8PrivateKey_Version1 checks that a OneAsymmetricKey (RFC 5958)
// with attributes and a public key parses.
func TestParsePKCS8PrivateKey_Version1(t *testing.T) {
	t.Parallel()

	// Arrange.
	want := mustParseKeyFixture(t, "gost2012_256_a.key")

	var info fixturePKCS8

	if _, err := asn1.Unmarshal(readPEMKeyFixture(t, "gost2012_256_a.key"), &info); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}

	// RFC 5958 wraps the algorithm-specific public key in an implicit [1]
	// BIT STRING. For GOST the bits contain a DER OCTET STRING (RFC 9215).
	pubDER, err := asn1.Marshal(publicKeyOf(t, want).Raw)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}

	der, err := asn1.Marshal(struct {
		Version    int
		Algo       fixtureAlgorithmIdentifier
		PrivateKey []byte
		Attributes asn1.RawValue  `asn1:"tag:0"`
		PublicKey  asn1.BitString `asn1:"tag:1"`
	}{
		Version:    1,
		Algo:       info.Algo,
		PrivateKey: info.PrivateKey,
		Attributes: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true},
		PublicKey:  asn1.BitString{Bytes: pubDER, BitLength: 8 * len(pubDER)},
	})
	if err != nil {
		t.Fatalf("marshal OneAsymmetricKey: %v", err)
	}

	// Act.
	got, err := x509gost.ParsePKCS8PrivateKey(der)

	// Assert.
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}

	if !got.Equal(want) {
		t.Fatal("parsed key differs from the original")
	}
}

// TestParsePKCS8PrivateKey_Rejects checks that malformed and unsupported keys
// are rejected with an error.
func TestParsePKCS8PrivateKey_Rejects(t *testing.T) {
	t.Parallel()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}

	engineDER := readPEMKeyFixture(t, "gost2012_256_a.key")
	key256 := bytes.Repeat([]byte{0x11}, 32)
	oid256 := x509gost.OIDPublicKeyGOSTR341012_256
	oid512 := x509gost.OIDPublicKeyGOSTR341012_512
	cpA := x509gost.OIDParamCryptoProA

	// gost256 builds a 2012-256 key on CryptoPro-A with the given privateKey
	// content.
	gost256 := func(content []byte) []byte {
		return marshalFixturePKCS8(t, oid256, cpA, content)
	}

	noParams, err := asn1.Marshal(fixturePKCS8{
		Algo:       fixtureAlgorithmIdentifier{Algorithm: oid256},
		PrivateKey: key256,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	version2, err := asn1.Marshal(fixturePKCS8{
		Version:    2,
		Algo:       fixtureAlgorithmIdentifier{Algorithm: oid256},
		PrivateKey: key256,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	cases := []struct {
		name    string
		der     []byte
		wantErr string
	}{
		{"empty", nil, "empty"},
		{"garbage", []byte{0xff, 0x01, 0x02}, "PKCS#8"},
		{"trailing data", append(bytes.Clone(engineDER), 0), "trailing"},
		{"version 2", version2, "version"},
		{"ECDSA key", ecDER, "not a GOST"},
		{"no parameters", noParams, "curve OID"},
		{"unsupported curve", marshalFixturePKCS8(t, oid256, asn1.ObjectIdentifier{1, 2, 3}, key256), "curve OID"},
		{"512-bit algorithm on 256-bit curve", marshalFixturePKCS8(t, oid512, cpA, key256), "curve size"},
		{"zero key", gost256(make([]byte, 32)), "degenerate"},
		{"empty key", gost256(nil), "empty private key"},
		{"two masks", gost256(make([]byte, 96)), "masked"},
		{"masked SEQUENCE", gost256([]byte{0x30, 0x00}), "masked"},
		{"unknown tag", gost256([]byte{0x05, 0x00}), "tag 0x05"},
		{"bad OCTET STRING", gost256([]byte{0x04, 0x05, 0x01}), "OCTET STRING"},
		{"OCTET STRING with trailing data", gost256([]byte{0x04, 0x01, 0x01, 0x00}), "trailing"},
		{"empty OCTET STRING", gost256([]byte{0x04, 0x00}), "wrong length"},
		{"long OCTET STRING", gost256(append([]byte{0x04, 33}, make([]byte, 33)...)), "wrong length"},
		{"bad INTEGER", gost256([]byte{0x02, 0x05, 0x01}), "INTEGER"},
		{"zero INTEGER", gost256([]byte{0x02, 0x01, 0x00}), "out of range"},
		{"negative INTEGER", gost256([]byte{0x02, 0x01, 0xff}), "out of range"},
		{"long INTEGER", gost256(append([]byte{0x02, 33, 0x01}, make([]byte, 32)...)), "out of range"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			priv, err := x509gost.ParsePKCS8PrivateKey(tc.der)

			// Assert.
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParsePKCS8PrivateKey error = %v, want one containing %q", err, tc.wantErr)
			}

			if priv != nil {
				t.Error("ParsePKCS8PrivateKey returned a key with an error")
			}
		})
	}
}

// TestNewPrivateKey checks that NewPrivateKey builds the same key as the
// engine fixture from its scalar.
func TestNewPrivateKey(t *testing.T) {
	t.Parallel()

	// Arrange.
	want := mustParseKeyFixture(t, "gost2012_512_a.key")

	var info fixturePKCS8

	if _, err := asn1.Unmarshal(readPEMKeyFixture(t, "gost2012_512_a.key"), &info); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}

	// Act.
	got, err := x509gost.NewPrivateKey(x509gost.AlgoR341012_512, x509gost.OIDParamTC26_512A, info.PrivateKey)

	// Assert.
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}

	if !got.Equal(want) {
		t.Fatal("NewPrivateKey built another key than the engine fixture")
	}
}

// TestNewPrivateKey_Rejects checks the arguments NewPrivateKey refuses.
func TestNewPrivateKey_Rejects(t *testing.T) {
	t.Parallel()

	key32 := bytes.Repeat([]byte{0x11}, 32)
	key64 := bytes.Repeat([]byte{0x11}, 64)

	cases := []struct {
		name    string
		algo    x509gost.GOSTAlgorithm
		curve   asn1.ObjectIdentifier
		d       []byte
		wantErr string
	}{
		{
			"unknown algorithm", x509gost.GOSTAlgorithm(42), x509gost.OIDParamCryptoProA, key32,
			"unknown GOST key algorithm",
		},
		{"unsupported curve", x509gost.AlgoR341012_256, asn1.ObjectIdentifier{1, 2, 3}, key32, "curve OID"},
		{"2001 on 512-bit curve", x509gost.AlgoR341001, x509gost.OIDParamTC26_512A, key64, "curve size"},
		{"512 on 256-bit curve", x509gost.AlgoR341012_512, x509gost.OIDParamTC26_256A, key32, "curve size"},
		{"short scalar", x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProA, key32[:31], "wrong length"},
		{"long scalar", x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProA, key64, "wrong length"},
		{"zero scalar", x509gost.AlgoR341012_256, x509gost.OIDParamCryptoProA, make([]byte, 32), "degenerate"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			priv, err := x509gost.NewPrivateKey(tc.algo, tc.curve, tc.d)

			// Assert.
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("NewPrivateKey error = %v, want one containing %q", err, tc.wantErr)
			}

			if priv != nil {
				t.Error("NewPrivateKey returned a key with an error")
			}
		})
	}
}

func TestPublicKey_ReturnsCopy(t *testing.T) {
	t.Parallel()

	priv := mustParseKeyFixture(t, "gost2012_256_a.key")
	cert := mustParseCertFixture(t, "gost2012_256_a.crt")

	check := func(get func() *x509gost.PublicKey) {
		t.Helper()

		pub := get()
		wantRaw := bytes.Clone(pub.Raw)
		wantOID := pub.CurveOID.String()

		pub.Raw[0] ^= 0xff
		if !bytes.Equal(get().Raw, wantRaw) {
			t.Error("modifying Raw changed the original public key")
		}

		pub.CurveOID[0] = 7
		if get().CurveOID.String() != wantOID {
			t.Error("modifying CurveOID changed the original public key")
		}
	}

	check(func() *x509gost.PublicKey { return publicKeyOf(t, priv) })
	check(cert.GOSTPublicKey)
}

// TestEqual_OtherTypes checks Equal with nil and foreign values.
func TestEqual_OtherTypes(t *testing.T) {
	t.Parallel()

	// Arrange.
	priv := mustParseKeyFixture(t, "gost2012_256_a.key")
	other := mustParseKeyFixture(t, "gost2012_256_b.key")
	pub := publicKeyOf(t, priv)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	// Act and assert.
	if !priv.Equal(priv) || !pub.Equal(pub) {
		t.Error("a key is not equal to itself")
	}

	if priv.Equal(other) {
		t.Error("different private keys are equal")
	}

	if priv.Equal(ecKey) || priv.Equal((*x509gost.PrivateKey)(nil)) || priv.Equal(nil) {
		t.Error("private key is equal to a foreign or nil key")
	}

	if pub.Equal(&ecKey.PublicKey) || pub.Equal((*x509gost.PublicKey)(nil)) || pub.Equal(nil) {
		t.Error("public key is equal to a foreign or nil key")
	}
}

// TestCertificate_GOSTPublicKey_NonGOST checks that a certificate without a
// GOST public key has no GOSTPublicKey.
func TestCertificate_GOSTPublicKey_NonGOST(t *testing.T) {
	t.Parallel()

	// Arrange.
	cert, err := x509gost.ParseCertificate(mustReadPEMCert(t, "testdata/certs/ca.crt"))
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	// Act.
	pub := cert.GOSTPublicKey()

	// Assert.
	if pub != nil {
		t.Fatalf("GOSTPublicKey() = %+v, want nil", pub)
	}
}

// TestVerifyDigest_Rejects checks that VerifyDigest returns false for
// malformed input.
func TestVerifyDigest_Rejects(t *testing.T) {
	t.Parallel()

	msg := readKeyFixture(t, "message.txt")
	pub := mustParseCertFixture(t, "gost2012_256_a.crt").GOSTPublicKey()
	sig := readKeyFixture(t, "gost2012_256_a.engine.sig")
	digest := gost.Streebog256(msg)

	badCurve := &x509gost.PublicKey{Algorithm: pub.Algorithm, CurveOID: asn1.ObjectIdentifier{1, 2, 3}, Raw: pub.Raw}
	badAlgo := &x509gost.PublicKey{Algorithm: x509gost.AlgoR341012_512, CurveOID: pub.CurveOID, Raw: pub.Raw}

	cases := []struct {
		name   string
		pub    *x509gost.PublicKey
		digest []byte
		sig    []byte
	}{
		{"nil key", nil, digest, sig},
		{"short digest", pub, digest[1:], sig},
		{"unsupported curve", badCurve, digest, sig},
		{"algorithm and curve mismatch", badAlgo, gost.Streebog512(msg), sig},
		{"short signature", pub, digest, sig[1:]},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			ok := x509gost.VerifyDigest(tc.pub, tc.digest, tc.sig)

			// Assert.
			if ok {
				t.Fatal("VerifyDigest accepted malformed input")
			}
		})
	}
}

// FuzzParsePKCS8PrivateKey checks that ParsePKCS8PrivateKey never panics and
// that every key it returns signs a digest its own public key verifies.
func FuzzParsePKCS8PrivateKey(f *testing.F) {
	for _, fx := range keyFixtures {
		f.Add(readPEMKeyFixture(f, fx.name+".key"))
	}

	for _, name := range legacyKeyFixtures {
		for _, form := range []string{"octet", "integer", "masked"} {
			f.Add(readKeyFixture(f, name+"."+form+".der"))
		}
	}

	f.Add([]byte{})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})

	f.Fuzz(func(t *testing.T, der []byte) {
		priv, err := x509gost.ParsePKCS8PrivateKey(der)
		if err != nil {
			return
		}

		pub := publicKeyOf(t, priv)
		digest := make([]byte, 64)

		if pub.Algorithm != x509gost.AlgoR341012_512 {
			digest = digest[:32]
		}

		sig, err := priv.Sign(rand.Reader, digest, nil)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}

		if !x509gost.VerifyDigest(pub, digest, sig) {
			t.Fatal("signature of a parsed key does not verify")
		}
	})
}
