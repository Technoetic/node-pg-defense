#!/usr/bin/env bash
# Reproducible GitHub-hosted disposable integration. No Docker socket is used
# by the verifier itself; no credential or DB persists after this fixture job.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
temp="$(mktemp -d)"
container=''
port=''
# Official postgres:18.7-trixie multiarch OCI index, inspected Dec 25 2026.
image='docker.io/library/postgres:18.7-trixie@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579'
export NPD_FIXTURE_PASSWORD='example-for-ephemeral-pqc-ci'
stop() {
  if [[ -n "$container" ]]; then
    docker rm -f -v "$container" >/dev/null
    container=''
  fi
}
cleanup() { stop; rm -rf "$temp"; }
trap cleanup EXIT

mkdir "$temp/certs" "$temp/driver"
cp "$here/package.json" "$here/package-lock.json" "$temp/driver/"
# Repository runtime dependencies are unchanged; the exact test-only tree is
# confined to the temporary directory and integrity-checked by npm ci.
npm ci --prefix "$temp/driver" --ignore-scripts --no-audit --no-fund
docker pull "$image"
docker run --rm --network none --entrypoint openssl "$image" version
# Use the pinned image's OpenSSL CLI for ML-DSA cert generation, not the
# runner's potentially older openssl. Container runs as the runner's UID.
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$temp/certs,dst=/fixture" \
  --mount "type=bind,src=$here/make-certs.sh,dst=/make-certs.sh,readonly" \
  --entrypoint bash "$image" /make-certs.sh /fixture

start() {
  local group="$1" certificate="$2"
  container="$(docker run -d --rm -p 127.0.0.1::5432 \
    --mount "type=bind,src=$temp/certs,dst=/fixture,readonly" \
    -e POSTGRES_USER=fixture -e POSTGRES_DB=fixture -e POSTGRES_PASSWORD="$NPD_FIXTURE_PASSWORD" \
    -e NPD_CERTIFICATE="$certificate" -e NPD_SSL_GROUP="$group" \
    --entrypoint bash "$image" -ceu '
      install -o postgres -g postgres -m 644 "/fixture/$NPD_CERTIFICATE.crt" /tmp/npd-server.crt
      install -o postgres -g postgres -m 600 "/fixture/$NPD_CERTIFICATE.key" /tmp/npd-server.key
      exec docker-entrypoint.sh postgres -c listen_addresses="*" -c ssl=on \
        -c ssl_min_protocol_version=TLSv1.3 -c "ssl_groups=$NPD_SSL_GROUP" \
        -c ssl_cert_file=/tmp/npd-server.crt -c ssl_key_file=/tmp/npd-server.key
    ')"
  local endpoint
  endpoint="$(docker port "$container" 5432/tcp)"
  [[ "$endpoint" =~ ^127\.0\.0\.1:([0-9]+)$ ]]
  port="${BASH_REMATCH[1]}"
  # The initialization server listens only on a Unix socket. A TCP probe
  # waits until the final server starts. Request sslmode=disable for readiness
  # only; it is not evidence of a PQC handshake.
  for ((i=0; i<45; i++)); do
    if docker exec -e PGSSLMODE=disable "$container" pg_isready -U fixture -d fixture -h 127.0.0.1 >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  docker logs "$container" >&2
  return 1
}

probe() {
  node "$here/assert-case.cjs" "$1" "$port" "$temp/certs/$2-ca.crt" "$temp/driver/node_modules/pg"
}

start X25519MLKEM768 classical
probe classical-auth-hybrid classical
probe trust-rejected pqc
stop

start X25519MLKEM768 pqc
probe pqc-auth-hybrid pqc
stop

start X25519 classical
before="$(docker logs "$container" 2>&1 | grep -cF 'no suitable key share' || true)"
probe hybrid-rejected classical
after="$(docker logs "$container" 2>&1 | grep -cF 'no suitable key share' || true)"
# PG can close the socket without an explicit TLS alert surfaced by Node.
# Do not infer the cause in the public CLI; corroborate it in this controlled
# fixture using the separate server log, then show the same server negotiates
# a classical session that the evidence policy rejects.
[[ "$after" =~ ^[0-9]+$ && "$before" =~ ^[0-9]+$ && "$after" -gt "$before" ]]
probe classical-observed classical
stop

start X25519MLKEM768 wrongname
probe hostname-rejected classical
stop
probe unreachable classical
