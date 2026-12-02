#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
keycloak=ist-keycloak-sso-$$
tls=$(mktemp -d)
cleanup() {
    docker rm -f "$keycloak" >/dev/null 2>&1 || true
    rm -f "$tls/key.pem" "$tls/cert.pem"
    rmdir "$tls"
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1,DNS:localhost -keyout "$tls/key.pem" -out "$tls/cert.pem" >/dev/null 2>&1
chmod 755 "$tls"
chown 1000:0 "$tls/key.pem"
chmod 600 "$tls/key.pem"
chmod 644 "$tls/cert.pem"
export KC_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 24)
export IST_KEYCLOAK_TEST_ADMIN_PASSWORD="$KC_BOOTSTRAP_ADMIN_PASSWORD"
docker run -d --name "$keycloak" --network none -e KC_BOOTSTRAP_ADMIN_USERNAME=ist-admin \
    -e KC_BOOTSTRAP_ADMIN_PASSWORD -v "$tls:/tls:ro" quay.io/keycloak/keycloak:26.8.2 start-dev \
    --https-certificate-file=/tls/cert.pem --https-certificate-key-file=/tls/key.pem --http-enabled=false >/dev/null
docker run --rm --network "container:$keycloak" -e IST_KEYCLOAK_TEST_ADMIN_PASSWORD \
    -e IST_KEYCLOAK_TEST_URL=https://127.0.0.1:8443 -e IST_KEYCLOAK_TEST_CA=/tmp/cert.pem \
    -e IST_KEYCLOAK_CREATE_REALM=1 -e IST_KEYCLOAK_TEST_BROWSER=1 -e PYTHONPATH=/local-src \
    -v "$root/src:/local-src:ro" -v "$root/scripts/verify-local-keycloak-api.py:/tmp/smoke.py:ro" \
    -v "$tls/cert.pem:/tmp/cert.pem:ro" --entrypoint python ist-lab/aegis-api:audit-verified /tmp/smoke.py