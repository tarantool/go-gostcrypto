# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

### Changed

### Fixed

## [v0.2.0] - 2026-12-13

This release fixes a bias in GOST signature nonce generation. It adds PKCS#8
private key parsing, `crypto.Signer` support and the CryptoPro-XchA and
CryptoPro-XchB parameter sets. Streebog now initializes on first use and hashes
8 KiB inputs about seven times faster on an AMD EPYC 7R43.

### Added

- `gost3410curves.CurveByOID` and `x509gost` now recognize the CryptoPro-XchA
  (`1.2.643.2.2.36.0`) and CryptoPro-XchB (`1.2.643.2.2.36.1`) key exchange
  parameter sets from RFC 4357 (#6).
- `x509gost.PrivateKey`, a GOST R 34.10-2001 / 2012 (256 and 512 bits)
  private key that implements `crypto.Signer`, and `x509gost.PublicKey`, its
  public key. `ParsePKCS8PrivateKey` reads the PKCS#8 keys written by OpenSSL
  with gost-engine, in the current and the older encodings of the scalar (the
  CryptoPro masked format is rejected); `NewPrivateKey` builds a key from a
  raw scalar. `Sign` takes the digest as the hash returns it and returns
  `s||r`, the X.509 encoding; `VerifyDigest` checks such a signature, and
  `Certificate.GOSTPublicKey` returns the key of a certificate, to check that a
  private key matches it. Tested against keys and signatures of gost-engine
  v3.0.3 for every supported parameter set (#11).

### Changed

- `streebog` no longer builds its lookup table in `init()`. The table is
  built on the first `New256`, `New512`, `Sum256` or `Sum512` call, and by
  linearity from a few basis entries instead of a full evaluation of each, so
  it takes about 15 µs instead of 13 ms. Programs that link `streebog` (for
  example through `x509gost`) but never hash no longer pay 12-20 ms at every
  start (#7).
- `streebog` hashes about 7 times faster: about 35 MB/s instead of 5 MB/s on
  8 KiB inputs, and 7 µs instead of 48 µs for a 64-byte one-shot `Sum256`, on
  an AMD EPYC 7R43. The lookup table shrank from 1 MiB to 16 KiB because
  each 64-byte entry in the old table held at most one non-zero word (#10).

### Security

- `SignDigestOnCurve` and `R341012Sign` now preserve the sampled nonce.
  In v0.1.0, reversing its bytes before reduction modulo the curve order
  biased the distribution for some parameter sets. Users of these signing
  functions should upgrade to v0.2.0 (#13).

## [v0.1.0] - 2026-07-23

First public release of go-gostcrypto: a pure-Go, BSD-2-Clause,
zero-dependency clean-room implementation of the GOST cryptographic
primitives and GOST-signed X.509, behind a stable `[]byte` facade plus
directly importable primitive subpackages.

### Added

- Initial public release of `go-gostcrypto`: pure-Go, BSD-2-Clause,
  clean-room GOST cryptographic primitives with zero third-party dependencies.
- Hashes: Streebog (GOST R 34.11-2012, 256/512-bit) and legacy GOST R 34.11-94.
- Block ciphers: Kuznyechik and Magma (GOST R 34.12-2015) and GOST 28147-89.
- Signatures and key agreement: GOST R 34.10 sign/verify and VKO over the
  standard curves.
- Modes and MACs: CTR, CTR-ACPKM, OMAC, MGM, IMIT, KDFTree, TLSTree, KEG,
  KExp15 and CryptoPro key wrap.
- GOST-signed X.509 parsing and verification (`x509gost`).
- Stable `[]byte`-in/`[]byte`-out facade in the root `gostcrypto` package,
  delegating to the directly importable primitive subpackages.
