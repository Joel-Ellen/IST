#!/usr/bin/env bash
set -euo pipefail
lab=/root/.config/ist-lab/indexer-tls
mkdir -p "$lab"
chmod 700 "$lab"
if [ -e "$lab/root-ca.key" ]; then
    echo 'Existing TLS material requires reuse, refusing overwrite' >&2
    exit 1
fi
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=IST-Local-Indexer-CA \
    -keyout "$lab/root-ca.key" -out "$lab/root-ca.pem" >/dev/null 2>&1
for identity in indexer admin; do
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$identity" \
        -keyout "$lab/$identity-key.pem" -out "$lab/$identity.csr" >/dev/null 2>&1
    printf 'subjectAltName=DNS:localhost,DNS:ist-indexer,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' > "$lab/extensions.cnf"
    openssl x509 -req -in "$lab/$identity.csr" -CA "$lab/root-ca.pem" -CAkey "$lab/root-ca.key" \
        -CAcreateserial -days 7 -extfile "$lab/extensions.cnf" -out "$lab/$identity.pem" >/dev/null 2>&1
done
cat > "$lab/opensearch.yml" <<'YAML'
network.host: 127.0.0.1
node.name: ist-indexer
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
discovery.type: single-node
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: certs/indexer.pem
plugins.security.ssl.http.pemkey_filepath: certs/indexer-key.pem
plugins.security.ssl.http.pemtrustedcas_filepath: certs/root-ca.pem
plugins.security.ssl.transport.pemcert_filepath: certs/indexer.pem
plugins.security.ssl.transport.pemkey_filepath: certs/indexer-key.pem
plugins.security.ssl.transport.pemtrustedcas_filepath: certs/root-ca.pem
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.nodes_dn: ["CN=indexer"]
plugins.security.authcz.admin_dn: ["CN=admin"]
YAML
openssl verify -CAfile "$lab/root-ca.pem" "$lab/indexer.pem" "$lab/admin.pem"
echo 'Prepared isolated Indexer TLS material'
