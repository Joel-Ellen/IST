#!/usr/bin/env bash
set -euo pipefail
lab=/root/.config/ist-lab/indexer-tls
chown 1000:1000 "$lab/indexer-key.pem" "$lab/admin-key.pem"
chmod 644 "$lab/indexer.pem" "$lab/admin.pem" "$lab/root-ca.pem" "$lab/opensearch.yml"
docker run -d --name ist-wazuh-indexer-secure --hostname localhost --network none --memory 2g \
    -e OPENSEARCH_JAVA_OPTS='-Xms512m -Xmx512m -XX:MaxDirectMemorySize=512m' \
    -v "$lab/opensearch.yml:/usr/share/wazuh-indexer/opensearch.yml:ro" \
    -v "$lab/indexer.pem:/usr/share/wazuh-indexer/certs/indexer.pem:ro" \
    -v "$lab/indexer-key.pem:/usr/share/wazuh-indexer/certs/indexer-key.pem:ro" \
    -v "$lab/root-ca.pem:/usr/share/wazuh-indexer/certs/root-ca.pem:ro" \
    -v "$lab/admin.pem:/usr/share/wazuh-indexer/certs/admin.pem:ro" \
    -v "$lab/admin-key.pem:/usr/share/wazuh-indexer/certs/admin-key.pem:ro" \
    wazuh/wazuh-indexer:4.9.2
