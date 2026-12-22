#!/usr/bin/env bash
# Makes the post-quantum test PKI in this directory: an ML-DSA-65 CA and timestamp authorities with
# ML-DSA-65, SLH-DSA-SHA2-128f and SLH-DSA-SHAKE-128f keys, each certificate with RFC 3161's
# profile (one extended key usage extension, critical, id-kp-timeStamping alone). The tests sign
# tokens with the authorities' keys at run time. Needs OpenSSL 3.5 or later. Valid for 20 years.
#
#   tests/examples/pq/make.sh [OPENSSL]

set -euo pipefail
cd "$(dirname "$0")"
OPENSSL=${1:-openssl}
DAYS=7300
# Intermediate files (the CA key, requests) go in .work beside the script and are removed after.
WORK=$PWD/.work
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT

printf '[req]\ndistinguished_name = dn\n[dn]\n' > "$WORK/openssl.cnf"
export OPENSSL_CONF=$WORK/openssl.cnf

"$OPENSSL" req -x509 -newkey ML-DSA-65 -nodes -keyout "$WORK/ca.key" -outform DER -out ca.der \
    -subj "/CN=certval-tsp PQ test CA" -days "$DAYS" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null

printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$WORK/tsa.ext"

for alg in ML-DSA-65 SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f; do
    name=tsa-$(printf '%s' "$alg" | tr 'A-Z' 'a-z')
    "$OPENSSL" genpkey -algorithm "$alg" -outform DER -out "$name.key"
    "$OPENSSL" req -new -key "$name.key" -keyform DER -subj "/CN=certval-tsp $alg TSA" -out "$WORK/$name.csr"
    "$OPENSSL" x509 -req -in "$WORK/$name.csr" -CA ca.der -CAform DER -CAkey "$WORK/ca.key" \
        -set_serial "0x$("$OPENSSL" rand -hex 8)" -days "$DAYS" -extfile "$WORK/tsa.ext" \
        -outform DER -out "$name.der" 2>/dev/null
done
ls -l
