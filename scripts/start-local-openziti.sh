#!/usr/bin/env bash
set -euo pipefail
umask 077
lab=/root/.config/ist-lab/openziti
mkdir -p "$lab"
if [ ! -f "$lab/password" ]; then openssl rand -hex 24 > "$lab/password"; fi
exec docker run --rm --name ist-openziti --network none --user 0 \
    -v /usr/local/bin/ziti:/usr/local/bin/ziti:ro -v "$lab:$lab" \
    --entrypoint /usr/local/bin/ziti ist-lab/aegis-api:audit-verified \
    edge quickstart --home "$lab/network" --ctrl-address 127.0.0.1 \
    --ctrl-port 18280 --router-address 127.0.0.1 --router-port 18322 \
    --username ist-admin --password "$(cat "$lab/password")" > "$lab/quickstart.log" 2>&1
