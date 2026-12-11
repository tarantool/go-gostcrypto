#!/bin/sh
# generate.sh — regenerate the GOST private key fixtures used by the
# ParsePKCS8PrivateKey and (*PrivateKey).Sign tests (x509gost/pkcs8_test.go).
#
# This script is DOCUMENTATION of how the committed files were produced and
# cross-checked; the tests read the committed files and never run openssl.
# It needs OpenSSL 3 with gost-engine and Go, and runs from this directory:
#
#   docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
#     -e GOCACHE=/tmp/gocache -e GOFLAGS=-buildvcs=false \
#     -v "$(git rev-parse --show-toplevel):/work" \
#     -w /work/x509gost/testdata/keys gostls-gost-engine:v3.0.3 ./generate.sh
#
# Generated with OpenSSL 3 (3.0.22 and 3.5.9) + gost-engine v3.0.3.
#
# 1. gost-engine generates a key for every parameter set this module supports
#    (*.key, PKCS#8 PEM), a self-signed certificate for it (*.crt) and a
#    signature of message.txt (*.engine.sig, s||r as written by
#    `openssl dgst -sign`).
# 2. TestGenerateKeyFixtures (build tag gostfixtures) signs message.txt with
#    every key through x509gost (*.go.sig) and re-encodes three keys in the
#    older formats gost-engine still reads (*.octet.der, *.integer.der) and in
#    the CryptoPro masked format (*.masked.der).
# 3. gost-engine verifies every *.go.sig against the public key of the
#    certificate and reads every re-encoded key, which must yield the public
#    key of the original one. Any mismatch aborts the script.
set -eu

ENGINE="-engine gost"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# name algorithm paramset digest
keys='gost2001_a gost2001 A md_gost94
gost2001_b gost2001 B md_gost94
gost2001_c gost2001 C md_gost94
gost2001_xa gost2001 XA md_gost94
gost2001_xb gost2001 XB md_gost94
gost2012_256_a gost2012_256 A md_gost12_256
gost2012_256_b gost2012_256 B md_gost12_256
gost2012_256_c gost2012_256 C md_gost12_256
gost2012_256_xa gost2012_256 XA md_gost12_256
gost2012_256_xb gost2012_256 XB md_gost12_256
gost2012_256_tca gost2012_256 TCA md_gost12_256
gost2012_256_tcb gost2012_256 TCB md_gost12_256
gost2012_256_tcc gost2012_256 TCC md_gost12_256
gost2012_256_tcd gost2012_256 TCD md_gost12_256
gost2012_512_a gost2012_512 A md_gost12_512
gost2012_512_b gost2012_512 B md_gost12_512
gost2012_512_c gost2012_512 C md_gost12_512'

legacy='gost2001_a gost2012_256_a gost2012_512_a'

# Step 1.
printf 'go-gostcrypto x509gost private key fixture\n' > message.txt

echo "$keys" | while read -r name alg ps md; do
  openssl genpkey $ENGINE -algorithm "$alg" -pkeyopt "paramset:$ps" -out "$name.key"
  openssl req $ENGINE -x509 -new -key "$name.key" -subj "/CN=$name" \
    -days 3650 -out "$name.crt"
  openssl dgst $ENGINE "-$md" -sign "$name.key" -out "$name.engine.sig" message.txt
done

# Step 2.
(cd ../.. && go test -tags gostfixtures -run '^TestGenerateKeyFixtures$' -count=1 .)

# Step 3.
echo "$keys" | while read -r name alg ps md; do
  openssl x509 $ENGINE -in "$name.crt" -pubkey -noout > "$work/$name.pub"
  openssl dgst $ENGINE "-$md" -verify "$work/$name.pub" \
    -signature "$name.go.sig" message.txt
done

for name in $legacy; do
  openssl pkey $ENGINE -in "$name.key" -pubout -out "$work/$name.want.pub"
  for form in octet integer masked; do
    openssl pkey $ENGINE -inform DER -in "$name.$form.der" -pubout \
      -out "$work/$name.$form.pub"
    cmp "$work/$name.want.pub" "$work/$name.$form.pub"
    echo "$name.$form.der: gost-engine reads the same key"
  done
done
