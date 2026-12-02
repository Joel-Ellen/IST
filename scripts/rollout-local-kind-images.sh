#!/usr/bin/env bash
# Update only the four namespaces created for the local deployment lab.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
node=ist-acceptance-control-plane
tag=${1:?Supply an existing local image tag}
evidence="$root/var/local-lab/kind-startup/image-rollout-$tag.log"
for component in api worker; do
    docker save --platform linux/amd64 "ist-lab/aegis-$component:$tag" |
        docker exec -i "$node" ctr -n k8s.io images import --platform linux/amd64 - >/dev/null
done
kubectl_lab() {
    docker exec "$node" kubectl --kubeconfig=/etc/kubernetes/admin.conf "$@"
}
{
    for spec in d1-center:d1 d2-edge:d2-edge d3-hybrid:d3 d4-airgap:d4; do
        namespace=ist-smoke-${spec%:*}
        prefix=${spec#*:}
        for component in api worker; do
            deployment="$prefix-aegis-$component"
            kubectl_lab -n "$namespace" set image "deployment/$deployment" "$component=ist-lab/aegis-$component:$tag"
            kubectl_lab -n "$namespace" rollout status "deployment/$deployment" --timeout=90s
            kubectl_lab -n "$namespace" get deployment "$deployment" -o wide
        done
        kubectl_lab -n "$namespace" exec "deployment/$prefix-aegis-worker" -- python -c \
            "import json, urllib.request; url='http://$prefix-aegis-api/'; ready=json.load(urllib.request.urlopen(url+'ready',timeout=5)); health=json.load(urllib.request.urlopen(url+'health',timeout=5)); assert ready['ready'] and health['started']; print(health['deployment_mode'])"
    done
} | tee "$evidence"