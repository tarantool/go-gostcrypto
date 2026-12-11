package x509gost

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

var (
	errPKCS8Version     = errors.New("x509gost: unsupported PKCS#8 version")
	errPKCS8NotGOST     = errors.New("x509gost: PKCS#8 key algorithm is not a GOST R 34.10 key OID")
	errPKCS8MaskedKey   = errors.New("x509gost: the CryptoPro masked GOST private key format is not supported")
	errPKCS8KeyEncoding = errors.New("x509gost: unrecognized GOST private key encoding")
	errPKCS8Trailing    = errors.New("x509gost: trailing data after PKCS#8 key")
)

// tagConstructedSequence is the DER identifier octet of a SEQUENCE.
const tagConstructedSequence = 0x30

// pkcs8 mirrors the PKCS#8 PrivateKeyInfo / RFC 5958 OneAsymmetricKey
// structure. The optional attributes and public key that may follow the
// private key are not needed and are skipped by encoding/asn1.
type pkcs8 struct {
	Version    int
	Algo       pkixAlgorithmIdentifier
	PrivateKey []byte
}

// ParsePKCS8PrivateKey parses a GOST R 34.10-2001 or GOST R 34.10-2012 private
// key in PKCS#8 (RFC 5958) DER form, as written by OpenSSL with gost-engine
// (`openssl genpkey -engine gost -algorithm gost2012_256 -pkeyopt
// paramset:A`).
//
// The key algorithm OID must be OIDPublicKeyGOSTR341001,
// OIDPublicKeyGOSTR341012_256 or OIDPublicKeyGOSTR341012_512; the curve is
// the first OID of the algorithm parameters. The private key may be encoded
// in any of the forms gost-engine reads:
//
//   - the little-endian scalar itself, as long as a curve coordinate (what
//     gost-engine 3.0 writes);
//   - a DER OCTET STRING holding the little-endian scalar;
//   - a DER INTEGER holding the scalar.
//
// The CryptoPro masked format (the scalar followed by one or more masks, bare
// or in a SEQUENCE) is not supported and is rejected with an error.
// ParsePKCS8PrivateKey fails on any other key, including non-GOST PKCS#8 keys,
// which crypto/x509.ParsePKCS8PrivateKey handles. It does not decrypt
// encrypted PKCS#8 keys.
func ParsePKCS8PrivateKey(der []byte) (*PrivateKey, error) {
	if len(der) == 0 {
		return nil, errEmptyDERInput
	}

	var info pkcs8

	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return nil, fmt.Errorf("x509gost: parse PKCS#8: %w", err)
	}

	if len(rest) != 0 {
		return nil, fmt.Errorf("%w (%d bytes)", errPKCS8Trailing, len(rest))
	}

	// Version 0 is PKCS#8 v1 (RFC 5208), version 1 is OneAsymmetricKey v2
	// (RFC 5958), which only adds an optional public key.
	if info.Version != 0 && info.Version != 1 {
		return nil, fmt.Errorf("%w: %d", errPKCS8Version, info.Version)
	}

	algo, ok := gostAlgoFromPubKeyOID(info.Algo.Algorithm)
	if !ok {
		return nil, fmt.Errorf("%w: %v", errPKCS8NotGOST, info.Algo.Algorithm)
	}

	curveOID, err := parseCurveOID(info.Algo.Parameters)
	if err != nil {
		return nil, fmt.Errorf("x509gost: parse curve OID from PKCS#8 parameters: %w", err)
	}

	curve, err := curveForAlgorithm(algo, curveOID)
	if err != nil {
		return nil, err
	}

	d, err := decodeGOSTPrivateScalar(info.PrivateKey, curve.PointSize())
	if err != nil {
		return nil, err
	}

	return NewPrivateKey(algo, curveOID, d)
}

// decodeGOSTPrivateScalar decodes the content of the PKCS#8 privateKey OCTET
// STRING of a GOST key and returns the little-endian scalar, size bytes long.
//
// The checks follow the order of priv_decode_gost in gost-engine, so that a
// key is read here the way the engine reads it: a length that is a multiple of
// size means raw bytes (one scalar, or a masked scalar followed by masks),
// otherwise the first byte selects a DER OCTET STRING, a DER INTEGER, or the
// MASKED_GOST_KEY SEQUENCE.
func decodeGOSTPrivateScalar(content []byte, size int) ([]byte, error) {
	switch {
	case len(content) == size:
		return content, nil
	case len(content) > 0 && len(content)%size == 0:
		return nil, fmt.Errorf("%w (%d masks)", errPKCS8MaskedKey, len(content)/size-1)
	case len(content) == 0:
		return nil, fmt.Errorf("%w: empty private key", errPKCS8KeyEncoding)
	}

	switch content[0] {
	case asn1.TagOctetString:
		var le []byte

		if err := unmarshalExact(content, &le); err != nil {
			return nil, fmt.Errorf("%w: OCTET STRING: %w", errPKCS8KeyEncoding, err)
		}

		if len(le) == 0 || len(le) > size {
			return nil, fmt.Errorf("%w: got %d bytes, want at most %d", errPrivateKeyLength, len(le), size)
		}

		out := make([]byte, size)
		copy(out, le)

		return out, nil
	case asn1.TagInteger:
		var n *big.Int

		if err := unmarshalExact(content, &n); err != nil {
			return nil, fmt.Errorf("%w: INTEGER: %w", errPKCS8KeyEncoding, err)
		}

		if n.Sign() <= 0 || len(n.Bytes()) > size {
			return nil, fmt.Errorf("%w: INTEGER out of range for a %d-byte key", errPKCS8KeyEncoding, size)
		}

		return reversed(n.FillBytes(make([]byte, size))), nil
	case tagConstructedSequence: // MASKED_GOST_KEY.
		return nil, errPKCS8MaskedKey
	default:
		return nil, fmt.Errorf("%w: %d bytes starting with tag 0x%02x", errPKCS8KeyEncoding, len(content), content[0])
	}
}

// unmarshalExact unmarshals the DER value in b into v and fails if any bytes
// follow it.
func unmarshalExact(b []byte, v any) error {
	rest, err := asn1.Unmarshal(b, v)
	if err != nil {
		return err
	}

	if len(rest) != 0 {
		return fmt.Errorf("%w (%d bytes)", errPKCS8Trailing, len(rest))
	}

	return nil
}
