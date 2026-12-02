#!/usr/bin/env bash
set -euo pipefail
umask 077
lab=/root/.config/ist-lab/netbox
mkdir -p "$lab"
if [ ! -f "$lab/db.env" ]; then
    password=$(openssl rand -hex 24)
    printf 'POSTGRES_USER=netbox\nPOSTGRES_DB=netbox\nPOSTGRES_PASSWORD=%s\n' "$password" > "$lab/db.env"
    printf 'DB_USER=netbox\nDB_NAME=netbox\nDB_PASSWORD=%s\nDB_HOST=127.0.0.1\nREDIS_HOST=127.0.0.1\nREDIS_CACHE_HOST=127.0.0.1\nALLOWED_HOSTS=localhost 127.0.0.1\nSECRET_KEY=%s\nCENSUS_REPORTING_ENABLED=false\nSKIP_SUPERUSER=true\n' "$password" "$(openssl rand -hex 40)" > "$lab/netbox.env"
fi
if docker container inspect ist-netbox-db >/dev/null 2>&1; then
    docker start ist-netbox-db
else
    docker run -d --name ist-netbox-db --network none --env-file "$lab/db.env" postgres:16-alpine
fi
if docker container inspect ist-netbox-redis >/dev/null 2>&1; then
    docker start ist-netbox-redis
else
    docker run -d --name ist-netbox-redis --network container:ist-netbox-db redis:7-alpine
fi
if docker container inspect ist-netbox >/dev/null 2>&1; then
    docker start ist-netbox
else
    docker run -d --name ist-netbox --network container:ist-netbox-db --env-file "$lab/netbox.env" \
        netboxcommunity/netbox:v4.4.6
fi
# Keep WSL active while the owned lab initializes.
exec docker logs -f ist-netbox
