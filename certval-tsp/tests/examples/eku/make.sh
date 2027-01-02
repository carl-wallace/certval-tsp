#!/usr/bin/env bash
# Makes the test PKI in this directory: a root, a CA whose certificate has id-kp-serverAuth as its
# only extended key usage, and a timestamp authority beneath it with RFC 3161's profile (one
# extended key usage extension, critical, id-kp-timeStamping alone). The keys are P-384. The tests
# sign a token with the authority's key at run time. Valid for 20 years.
#
#   tests/examples/eku/make.sh [OPENSSL]

set -euo pipefail
cd "$(dirname "$0")"
OPENSSL=${1:-openssl}
DAYS=7300
# Intermediate files (the CA keys, requests) go in .work beside the script and are removed after.
WORK=$PWD/.work
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT

printf '[req]\ndistinguished_name = dn\n[dn]\n' > "$WORK/openssl.cnf"
export OPENSSL_CONF=$WORK/openssl.cnf

for name in root ca; do
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/$name.key"
done
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -outform DER -out tsa.key

"$OPENSSL" req -x509 -new -key "$WORK/root.key" -sha384 -outform DER -out root.der \
    -subj "/CN=certval-tsp EKU test root" -days "$DAYS" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign

printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$WORK/ca.ext"
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$WORK/tsa.ext"

# issue NAME SUBJECT KEY KEYFORM ISSUER
issue() {
    "$OPENSSL" req -new -key "$3" -keyform "$4" -subj "/CN=$2" -out "$WORK/$1.csr"
    "$OPENSSL" x509 -req -in "$WORK/$1.csr" -CA "$5.der" -CAform DER -CAkey "$WORK/$5.key" -sha384 \
        -set_serial "0x$("$OPENSSL" rand -hex 8)" -days "$DAYS" -extfile "$WORK/$1.ext" \
        -outform DER -out "$1.der"
}
issue ca "certval-tsp EKU test CA" "$WORK/ca.key" PEM root
issue tsa "certval-tsp EKU test TSA" tsa.key DER ca
ls -l
