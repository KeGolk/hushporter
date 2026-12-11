#!/bin/sh
# Creates a self-signed code-signing identity in your login keychain (or KEYCHAIN), for signing your own Hushporter
# build. No Apple account involved. The keychain ties vault items to the build's code hash; this identity is what lets
# one build recognise the next as its successor.
set -eu
name=${1:-Hushporter local signing}
keychain=${KEYCHAIN:-$HOME/Library/Keychains/login.keychain-db}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
pass=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)
# The system LibreSSL: its PKCS#12 is one macOS can import (OpenSSL 3's default cipher is not).
ssl=/usr/bin/openssl
$ssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$name" \
  -addext "basicConstraints=critical,CA:false" -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=critical,codeSigning" -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
$ssl pkcs12 -export -inkey "$dir/key.pem" -in "$dir/cert.pem" -name "$name" -passout "pass:$pass" -out "$dir/id.p12"
security import "$dir/id.p12" -k "$keychain" -P "$pass" -T /usr/bin/codesign >/dev/null
echo "created signing identity: $name"
