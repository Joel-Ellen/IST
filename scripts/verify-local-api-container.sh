#!/usr/bin/env bash
# Run each API mode in a disposable local container, then check real HTTP endpoints.
set -euo pipefail
image=${1:-ist-lab/aegis-api:local}
output=${2:?Supply a directory for startup evidence}
mkdir -p "$output"
id=
cleanup() {
    if [[ -n "$id" ]]; then
        docker logs "$id" > "$output/$mode.log" 2>&1 || true
        docker rm -f "$id" >/dev/null || true
    fi
}
trap cleanup EXIT
for mode in d1_center_private_cloud d2_center_with_edge d3_hybrid_cloud d4_airgap; do
    id=$(docker run -d --publish 127.0.0.1::8080         --env AEGIS_DEPLOYMENT_MODE="$mode" --env AEGIS__APP__RUNTIME_PROFILE=local "$image")
    address=$(docker port "$id" 8080/tcp)
    ready=false
    for attempt in {1..30}; do
        if curl --noproxy '*' --max-time 2 -fsS "http://$address/ready" > "$output/$mode-ready.json" 2>/dev/null; then
            ready=true
            break
        fi
        [[ $(docker inspect --format '{{.State.Running}}' "$id") == true ]] || break
        sleep 1
    done
    [[ "$ready" == true ]]
    curl --noproxy '*' --max-time 3 -fsS "http://$address/health" > "$output/$mode-health.json"
    python3 - "$output" "$mode" <<'PY'
import json
import sys
from pathlib import Path
root, mode = Path(sys.argv[1]), sys.argv[2]
ready = json.loads((root / f"{mode}-ready.json").read_text())
health = json.loads((root / f"{mode}-health.json").read_text())
assert ready["ready"] is True and health["started"] is True and health["deployment_mode"] == mode
print(mode, "container ready")
PY
    cleanup
    id=
done