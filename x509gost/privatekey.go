package x509gost

import (
	"bytes"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"

	gost "github.com/tarantool/go-gostcrypto"
)

const (
	// pointSize256 is the coordinate and scalar size, in bytes, of the curves
	// used by GOST R 34.10-2001 and GOST R 34.10-2012 with a 256-bit key.
	pointSize256 = 32
	// pointSize512 is the coordinate and scalar size, in bytes, of the curves
	// used by GOST R 34.10-2012 with a 512-bit key.
	pointSize512 = 64
)

var (
	errUnknownKeyAlgorithm = errors.New("x509gost: unknown GOST key algorithm")
	errCurveSizeMismatch   = errors.New("x509gost: curve size does not match the GOST key algorithm")
	errPrivateKeyLength    = errors.New("x509gost: GOST private key has wrong length for its curve")
	errSignHashFunc        = errors.New(
		"x509gost: GOST signing takes a precomputed GOST digest; opts.HashFunc() must be zero",
	)
	errSignDigestLength = errors.New("x509gost: digest length does not match the GOST key algorithm")
)

// PublicKey is a GOST R 34.10-2001 or GOST R 34.10-2012 public key.
//
// It is the type returned by (*PrivateKey).Public and
// (*Certificate).GOSTPublicKey.
type PublicKey struct {
	// Algorithm is the key family. It fixes the signature size and the digest:
	// GOST R 34.11-94 for AlgoR341001, Streebog-256 for AlgoR341012_256 and
	// Streebog-512 for AlgoR341012_512.
	Algorithm GOSTAlgorithm

	// CurveOID is the curve parameter set OID. gost.CurveByOID resolves it to
	// a *gost.Curve.
	CurveOID asn1.ObjectIdentifier

	// Raw is the public key point encoded as LE(X)||LE(Y), the same encoding
	// as Certificate.PubKeyRaw: 64 bytes for a 256-bit key, 128 bytes for a
	// 512-bit key.
	Raw []byte
}

// Equal reports whether pub and x are the same public key: x must be a
// *PublicKey with the same algorithm, the same curve parameter set OID and
// the same point. Two OIDs naming the same curve (for example CryptoPro-A and
// TC26 256-bit paramSetB) are not considered equal.
func (pub *PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(*PublicKey)
	if !ok || pub == nil || other == nil {
		return false
	}

	return pub.Algorithm == other.Algorithm &&
		pub.CurveOID.Equal(other.CurveOID) &&
		bytes.Equal(pub.Raw, other.Raw)
}

// PrivateKey is a GOST R 34.10-2001 or GOST R 34.10-2012 private key. It
// implements crypto.Signer.
//
// Obtain one with ParsePKCS8PrivateKey or NewPrivateKey. The zero value is
// not usable.
type PrivateKey struct {
	pub   PublicKey
	curve *gost.Curve
	// d is the private scalar, little-endian, exactly curve.PointSize() bytes.
	d []byte
}

// NewPrivateKey returns the private key with the little-endian scalar d on
// the curve named by curveOID, for the key family algo. d must be exactly as
// long as a curve coordinate (32 bytes for a 256-bit curve, 64 bytes for a
// 512-bit curve). algo must match the curve size: AlgoR341001 and
// AlgoR341012_256 take a 256-bit curve, AlgoR341012_512 a 512-bit one.
//
// NewPrivateKey derives the public key, and fails if d is zero modulo the
// order of the curve's base point.
func NewPrivateKey(algo GOSTAlgorithm, curveOID asn1.ObjectIdentifier, d []byte) (*PrivateKey, error) {
	curve, err := curveForAlgorithm(algo, curveOID)
	if err != nil {
		return nil, err
	}

	if len(d) != curve.PointSize() {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", errPrivateKeyLength, len(d), curve.PointSize())
	}

	pubRaw, err := gost.PublicKeyRawFromPrivate(curve, d)
	if err != nil {
		return nil, fmt.Errorf("x509gost: derive GOST public key: %w", err)
	}

	return &PrivateKey{
		pub: PublicKey{
			Algorithm: algo,
			CurveOID:  append(asn1.ObjectIdentifier(nil), curveOID...),
			Raw:       pubRaw,
		},
		curve: curve,
		d:     bytes.Clone(d),
	}, nil
}

// curveForAlgorithm resolves curveOID and checks that its size suits algo.
func curveForAlgorithm(algo GOSTAlgorithm, curveOID asn1.ObjectIdentifier) (*gost.Curve, error) {
	var wantSize int

	switch algo {
	case AlgoR341001, AlgoR341012_256:
		wantSize = pointSize256
	case AlgoR341012_512:
		wantSize = pointSize512
	default:
		return nil, fmt.Errorf("%w: %v", errUnknownKeyAlgorithm, algo)
	}

	curve, err := gost.CurveByOID(curveOID)
	if err != nil {
		return nil, fmt.Errorf("x509gost: resolve curve OID %v: %w", curveOID, err)
	}

	if curve.PointSize() != wantSize {
		return nil, fmt.Errorf("%w: %v on curve %v", errCurveSizeMismatch, algo, curveOID)
	}

	return curve, nil
}

// Public returns the public key of priv as a *PublicKey. Every call returns a
// new copy, so the caller may modify it.
func (priv *PrivateKey) Public() crypto.PublicKey {
	return &PublicKey{
		Algorithm: priv.pub.Algorithm,
		CurveOID:  append(asn1.ObjectIdentifier(nil), priv.pub.CurveOID...),
		Raw:       bytes.Clone(priv.pub.Raw),
	}
}

// Equal reports whether priv and x are the same private key: x must be a
// *PrivateKey with the same public key and the same scalar.
func (priv *PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(*PrivateKey)
	if !ok || priv == nil || other == nil {
		return false
	}

	return priv.pub.Equal(&other.pub) && subtle.ConstantTimeCompare(priv.d, other.d) == 1
}

// Sign signs digest with priv and returns the signature. It implements
// crypto.Signer.
//
// digest is the hash of the message computed by the caller with the hash of
// the key family (GOST R 34.11-94 with the CryptoPro parameter set for
// AlgoR341001, Streebog-256 for AlgoR341012_256, Streebog-512 for
// AlgoR341012_512), in the byte order hash.Hash.Sum returns it. Do not reverse
// it: Sign reads it as a little-endian integer, the GOST R 34.10 "alpha", as
// gost-engine does and as (*Certificate).Verify does on the verifying side.
// Its length must be the digest size of the family: 32 bytes, or 64 bytes for
// AlgoR341012_512.
//
// The signature is s||r, each half big-endian and as long as a curve
// coordinate: 64 bytes for a 256-bit key, 128 bytes for a 512-bit key. This is
// the encoding of the signature value in a GOST X.509 certificate (RFC 9215
// §2) and of the output of OpenSSL's EVP_PKEY_sign with gost-engine.
// Protocols that use another order must convert it themselves.
//
// opts may be nil; otherwise opts.HashFunc() must be zero, since no
// crypto.Hash value names a GOST hash and the key family already fixes it.
// rand is the source of the per-signature nonce; crypto/rand.Reader is used
// if rand is nil.
func (priv *PrivateKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, fmt.Errorf("%w: got %v", errSignHashFunc, opts.HashFunc())
	}

	if want := digestSize(priv.pub.Algorithm); len(digest) != want {
		return nil, fmt.Errorf("%w: got %d bytes, want %d for %v",
			errSignDigestLength, len(digest), want, priv.pub.Algorithm)
	}

	if rand == nil {
		rand = cryptorand.Reader
	}

	sig, err := gost.SignDigestOnCurve(priv.curve, priv.d, reversed(digest), rand)
	if err != nil {
		return nil, fmt.Errorf("x509gost: GOST sign: %w", err)
	}

	return sig, nil
}

// VerifyDigest reports whether sig is a valid signature of digest by pub. It
// uses the conventions of (*PrivateKey).Sign: digest is the hash as
// hash.Hash.Sum returns it and sig is s||r with big-endian halves. It returns
// false for malformed input, including a digest of the wrong length for the
// key family.
func VerifyDigest(pub *PublicKey, digest, sig []byte) bool {
	if pub == nil || len(digest) != digestSize(pub.Algorithm) {
		return false
	}

	curve, err := curveForAlgorithm(pub.Algorithm, pub.CurveOID)
	if err != nil {
		return false
	}

	ok, err := gost.VerifyDigestOnCurve(curve, pub.Raw, reversed(digest), sig)

	return err == nil && ok
}

// GOSTPublicKey returns the GOST public key carried by the certificate, or
// nil if the certificate does not carry one (HasGOSTPubKey is false). Use it
// to check that a private key belongs to the certificate:
//
//	priv.Public().(*x509gost.PublicKey).Equal(cert.GOSTPublicKey())
func (c *Certificate) GOSTPublicKey() *PublicKey {
	if !c.HasGOSTPubKey {
		return nil
	}

	return &PublicKey{
		Algorithm: c.GOSTAlgo,
		CurveOID:  append(asn1.ObjectIdentifier(nil), c.CurveOID...),
		Raw:       bytes.Clone(c.PubKeyRaw),
	}
}

// digestSize returns the size in bytes of the digest used by the key family,
// or 0 for an unknown family.
func digestSize(algo GOSTAlgorithm) int {
	switch algo {
	case AlgoR341001, AlgoR341012_256:
		return pointSize256
	case AlgoR341012_512:
		return pointSize512
	default:
		return 0
	}
}

// reversed returns a byte-reversed copy of b.
func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i, v := range b {
		out[len(b)-1-i] = v
	}

	return out
}
