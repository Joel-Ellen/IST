"""Verify replacement and Service recovery after removing one lab API Pod per mode."""
import argparse
import json
import subprocess
import time
from pathlib import Path

root = Path(__file__).resolve().parents[1]
out = root / "var/local-lab/kind-startup"
base = ["wsl", "-d", "IST-Lab", "-u", "root", "--", "kubectl",
        "--kubeconfig", "/root/.config/ist-lab/kind-kubeconfig", "--context", "kind-ist-acceptance"]
modes = {
    "d1-center": ("d1-aegis-api", "d1_center_private_cloud"),
    "d2-edge": ("d2-edge-aegis-api", "d2_center_with_edge"),
    "d3-hybrid": ("d3-aegis-api", "d3_hybrid_cloud"),
    "d4-airgap": ("d4-aegis-api", "d4_airgap"),
}

def kubectl(*args):
    return subprocess.run([*base, *args], capture_output=True, text=True, encoding="utf-8",
                          check=True, timeout=35).stdout

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--overlay", choices=modes)
parser.add_argument("--replicas", type=int, choices=(1, 2, 3), default=1)
args = parser.parse_args()

for overlay, (service, mode) in modes.items():
    if args.overlay and overlay != args.overlay:
        continue
    namespace = "ist-smoke-" + overlay
    worker = service.removesuffix("-api") + "-worker"
    def pods():
        return json.loads(kubectl("-n", namespace, "get", "pods", "-l", "app=aegis-api", "-o", "json"))["items"]
    def service_health():
        return json.loads(kubectl("-n", namespace, "exec", f"deployment/{worker}", "--", "python", "-c",
            f"import json,urllib.request; print(json.dumps([json.load(urllib.request.urlopen('http://{service}/'+p,timeout=1)) for p in ('ready','health')]))"))

    kubectl("-n", namespace, "scale", f"deployment/{service}", f"--replicas={args.replicas}")
    kubectl("-n", namespace, "rollout", "status", f"deployment/{service}", "--timeout=30s")
    originals = [p for p in pods() if not p["metadata"].get("deletionTimestamp")]
    assert len(originals) == args.replicas
    original_uids = {p["metadata"]["uid"] for p in originals}
    old = originals[0]
    for attempt in range(15):
        try:
            ready, health = service_health()
            break
        except subprocess.CalledProcessError as error:
            if attempt == 14:
                raise RuntimeError(error.stderr) from error
            time.sleep(1)
    assert ready["ready"] and health["deployment_mode"] == mode
    started = time.monotonic()
    kubectl("-n", namespace, "delete", "pod", old["metadata"]["name"], "--wait=false")
    failures = 0
    deadline = started + 55
    while time.monotonic() < deadline:
        try:
            ready, health = service_health()
        except subprocess.CalledProcessError:
            failures += 1
        else:
            replacements = [p for p in pods() if p["metadata"]["uid"] not in original_uids
                            and not p["metadata"].get("deletionTimestamp")
                            and any(c["type"] == "Ready" and c["status"] == "True"
                                    for c in p["status"].get("conditions", []))]
            if ready["ready"] and health["deployment_mode"] == mode and len(replacements) == 1:
                break
        time.sleep(0.5)
    else:
        raise RuntimeError(f"{mode} failed to recover")
    result = {"mode": mode, "api_replicas": args.replicas, "old_pod_uid": old["metadata"]["uid"],
              "replacement_pod_uid": replacements[0]["metadata"]["uid"],
              "service_recovery_observed_s": round(time.monotonic() - started, 3),
              "failed_service_samples": failures, "service_ready": True}
    suffix = "" if args.replicas == 1 else f"-{args.replicas}-replicas"
    (out / f"{overlay}-pod-recovery{suffix}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result), flush=True)
