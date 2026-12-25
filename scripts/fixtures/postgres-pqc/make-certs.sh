#!/usr/bin/env bash
# Only generates throwaway test credentials; no production CA/key is accepted.
set -euo pipefail
umask 077
cd "${1:?temporary certificate directory required}"

make_ca() {
  local prefix="$1"; shift
  openssl req -x509 -newkey "$@" -noenc -days 1 -subj "/CN=npd-fixture-$prefix-ca" \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$prefix-ca.key" -out "$prefix-ca.crt"
}

make_leaf() {
  local prefix="$1" ca="$2" name="$3"; shift 3
  openssl req -newkey "$@" -noenc -subj "/CN=$name" -keyout "$prefix.key" -out "$prefix.csr"
  printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$name" > "$prefix.ext"
  openssl x509 -req -in "$prefix.csr" -CA "$ca-ca.crt" -CAkey "$ca-ca.key" -CAcreateserial \
    -days 1 -extfile "$prefix.ext" -out "$prefix.crt"
}
make_ca classical ec -pkeyopt ec_paramgen_curve:P-384
make_leaf classical classical npd-pg18-fixture ec -pkeyopt ec_paramgen_curve:P-384
make_leaf wrongname classical wrong-fixture-name ec -pkeyopt ec_paramgen_curve:P-384
make_ca pqc ML-DSA-65
make_leaf pqc pqc npd-pg18-fixture ML-DSA-65
