#!/usr/bin/env bash
set -euo pipefail
docker inspect ist-wazuh-indexer-secure --format '{{.State.ExitCode}} {{.State.OOMKilled}}'
docker start ist-wazuh-indexer-secure >/dev/null
for attempt in $(seq 1 60); do
    if docker exec ist-wazuh-indexer-secure curl --silent --cacert /usr/share/wazuh-indexer/certs/root-ca.pem https://127.0.0.1:9200 >/dev/null; then break; fi
    sleep 1
done
docker run --rm --user 0 --network container:ist-wazuh-indexer-secure \
    -v /mnt/c/Users/17873/Desktop/IST:/work:ro \
    -v /root/.config/ist-lab/indexer-tls:/certs:ro \
    -e PYTHONPATH=/work/src --entrypoint python ist-lab/aegis-api:audit-verified \
    /work/scripts/verify-local-wazuh-indexer-tls.py
