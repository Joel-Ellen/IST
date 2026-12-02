"""Deploy the four rendered overlays to an isolated kind lab with local runtime settings."""
import json
import subprocess
from pathlib import Path
import yaml

root = Path(__file__).resolve().parents[1]
out = root / "var/local-lab/kind-startup"
out.mkdir(parents=True, exist_ok=True)
modes = {
    "d1-center": "d1_center_private_cloud", "d2-edge": "d2_center_with_edge",
    "d3-hybrid": "d3_hybrid_cloud", "d4-airgap": "d4_airgap",
}
base = ["wsl", "-d", "IST-Lab", "-u", "root", "--", "kubectl",
        "--kubeconfig", "/root/.config/ist-lab/kind-kubeconfig", "--context", "kind-ist-acceptance"]

def kubectl(*args, body=None):
    result = subprocess.run([*base, *args], input=body, text=True, encoding="utf-8",
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=150)
    if result.returncode:
        raise RuntimeError(f"kubectl {args[0]} failed: {result.stderr.strip()}")
    return result.stdout

for overlay, mode in modes.items():
    namespace = f"ist-smoke-{overlay}"
    rendered = kubectl("kustomize", f"/mnt/c/Users/17873/Desktop/IST/deploy/k8s/overlays/{overlay}")
    objects = list(yaml.safe_load_all(rendered))
    for item in objects:
        kind = item["kind"]
        if kind == "Namespace":
            item["metadata"]["name"] = namespace
            continue
        item["metadata"]["namespace"] = namespace
        if kind == "ConfigMap":
            assert item["data"]["AEGIS_DEPLOYMENT_MODE"] == mode
            item["data"] = {"AEGIS_CONFIG_DIR": "/app/config", "AEGIS_DEPLOYMENT_MODE": mode,
                            "AEGIS__APP__RUNTIME_PROFILE": "local", "AEGIS__GRAPH__BACKEND": "sqlite"}
        elif kind == "Deployment":
            item["spec"]["replicas"] = 1
            container = item["spec"]["template"]["spec"]["containers"][0]
            container.update(image="ist-lab/aegis-api:local", imagePullPolicy="Never",
                             resources={"requests": {"cpu": "100m", "memory": "128Mi"}})
            if container["name"] == "worker":
                container["image"] = "ist-lab/aegis-worker:local"
    manifest = yaml.safe_dump_all(objects, sort_keys=False)
    (out / f"{overlay}-manifest.yaml").write_text(manifest, encoding="utf-8")
    kubectl("apply", "-f", "-", body=manifest)
    deployments = [item["metadata"]["name"] for item in objects if item["kind"] == "Deployment"]
    for deployment in deployments:
        kubectl("-n", namespace, "rollout", "status", f"deployment/{deployment}", "--timeout=95s")
    api = next(item["metadata"]["name"] for item in objects if item["kind"] == "Service")
    body = kubectl("-n", namespace, "exec", f"deployment/{api}", "--", "python", "-c",
                   f"import json,urllib.request; print(json.dumps([json.load(urllib.request.urlopen('http://{api}/'+p)) for p in ('ready','health')]))")
    ready, health = json.loads(body)
    assert ready["ready"] and health["deployment_mode"] == mode
    pods = json.loads(kubectl("-n", namespace, "get", "pods", "-o", "json"))
    (out / f"{overlay}-result.json").write_text(json.dumps({"mode": mode, "ready": ready,
        "health": health, "pods": [{"name": p["metadata"]["name"], "status": p["status"]["phase"]}
                                  for p in pods["items"]]}, indent=2), encoding="utf-8")
    print(mode, "API and Worker deployed", flush=True)
