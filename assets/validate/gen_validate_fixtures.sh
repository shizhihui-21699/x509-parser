#!/bin/sh
# Regenerate the validation fixtures in this directory.
# Requires the `openssl` CLI. The generated files are deterministic in content
# (apart from the random key material), and only the subject/SAN combination
# matters for the tests.
set -eu

cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Root CA
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$work/ca.key" -out "$work/ca.pem" -days 3650 \
    -subj "/CN=Probe CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# Leaf key + CSR with an empty subject
openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$work/leaf.key" -out "$work/leaf.csr" -subj "/" 2>/dev/null

make_leaf() (
    name=$1
    extensions=$2
    printf '%s\n' "$extensions" > "$work/ext.cnf"
    openssl x509 -req -in "$work/leaf.csr" \
        -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 365 \
        -extfile "$work/ext.cnf" -out "$work/$name.pem" 2>/dev/null
    openssl x509 -in "$work/$name.pem" -outform DER -out "$name.der"
)

make_leaf leaf_nosan 'basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature'

make_leaf leaf_san_crit 'basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
subjectAltName=critical,DNS:example.com'

make_leaf leaf_san_nocrit 'basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
subjectAltName=DNS:example.com'
