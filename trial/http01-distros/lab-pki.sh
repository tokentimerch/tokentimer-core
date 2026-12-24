#!/bin/bash
# Gives the test CA server its own TLS certificate. Python 3.13 and later refuse
# the one shipped with Pebble, which has no Authority Key Identifier.
set -euo pipefail
cd "$1"
mkdir pki && cd pki
openssl ecparam -genkey -name prime256v1 -noout -out ca.key
openssl req -new -key ca.key -subj "/CN=Lab root" -out ca.csr
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n' > ca.ext
openssl x509 -req -in ca.csr -signkey ca.key -days 30 -extfile ca.ext -out ca.pem
openssl ecparam -genkey -name prime256v1 -noout -out key.pem
openssl req -new -key key.pem -subj "/CN=localhost" -out server.csr
printf 'subjectAltName=DNS:localhost\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile server.ext -out cert.pem
chmod 0644 cert.pem key.pem ca.pem
