#!/usr/bin/env bash
# Run in IST-Lab against the isolated acceptance cluster.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
image=${1:-ist-lab/aegis-api:presidio-fix}
namespace=ist-presidio-smoke
node=ist-acceptance-control-plane
probe=ingestion-packaged-$(date +%s)

kubectl_lab() {
    docker exec "$node" kubectl --kubeconfig=/etc/kubernetes/admin.conf -n "$namespace" "$@"
}

docker save --platform linux/amd64 "$image" |
    docker exec -i "$node" ctr -n k8s.io images import --platform linux/amd64 - >/dev/null
kubectl_lab run "$probe" --image="$image" --image-pull-policy=Never --restart=Never --command -- sleep 120 >&2
trap 'kubectl_lab delete pod "$probe" --wait=false >&2' EXIT
kubectl_lab wait --for=condition=Ready "pod/$probe" --timeout=60s >&2
docker exec -i "$node" kubectl --kubeconfig=/etc/kubernetes/admin.conf -n "$namespace" exec -i "$probe" -- python - \
    < "$root/scripts/verify-local-presidio-ingestion.py"