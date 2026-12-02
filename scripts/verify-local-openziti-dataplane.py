"""Measure real SDK traffic before/after service-session deletion in isolated lab."""
import json
import os
import queue
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import httpx

from campus_aegis.core.config import load_settings
from campus_aegis.zerotrust.pep.base import PepAction
from campus_aegis.zerotrust.pep.openziti import OpenZitiSessionRevoker

lab = Path("/root/.config/ist-lab/openziti")
base = "https://127.0.0.1:18280"
ca = str(lab / "network/pki/root-ca/certs/root-ca.cert")
ziti = "/usr/local/bin/ziti"
created = []
processes = []


def create(http, resource, body):
    response = http.post("/edge/management/v1/" + resource, json=body)
    response.raise_for_status()
    entity_id = response.json()["data"]["id"]
    created.append((resource, entity_id))
    return entity_id


def request_echo(process, output, marker, timeout=5):
    try:
        process.stdin.write(f"GET /?input={marker} HTTP/1.1\r\nHost: echo\r\n\r\n".encode())
        process.stdin.flush()
    except BrokenPipeError:
        return False
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            line = output.get(timeout=max(0.01, end - time.monotonic()))
        except queue.Empty:
            return False
        if marker.encode() in line:
            return True
    return False


with tempfile.TemporaryDirectory(prefix="dataplane-", dir=lab) as directory, httpx.Client(
    base_url=base, verify=ca, trust_env=False, timeout=20,
) as http:
    response = http.post("/edge/management/v1/authenticate?method=password", json={
        "username": "ist-admin", "password": (lab / "password").read_text().strip()})
    response.raise_for_status()
    token = response.json()["data"]["token"]
    http.headers["zt-session"] = token
    try:
        identities = {}
        for role in ("server", "client"):
            name = "ist-dataplane-" + role
            entity_id = create(http, "identities", {"name": name, "type": "Default",
                "isAdmin": False, "enrollment": {"ott": True}})
            identities[role] = entity_id
            detail = http.get("/edge/management/v1/identities/" + entity_id)
            detail.raise_for_status()
            jwt = Path(directory) / (role + ".jwt")
            jwt.write_text(detail.json()["data"]["enrollment"]["ott"]["jwt"])
            os.chmod(jwt, 0o600)
            subprocess.run([ziti, "edge", "enroll", str(jwt), "--ca", ca, "--out",
                            str(Path(directory) / (role + ".json"))],
                           check=True, capture_output=True, timeout=30)
        service_id = create(http, "services", {"name": "echo", "encryptionRequired": True})
        for role, kind in (("client", "Dial"), ("server", "Bind")):
            create(http, "service-policies", {"name": "ist-dataplane-" + role, "type": kind,
                "semantic": "AnyOf", "identityRoles": ["@" + identities[role]],
                "serviceRoles": ["@" + service_id]})
        create(http, "edge-router-policies", {"name": "ist-dataplane-router", "semantic": "AnyOf",
            "identityRoles": ["@" + value for value in identities.values()], "edgeRouterRoles": ["#all"]})
        create(http, "service-edge-router-policies", {"name": "ist-dataplane-service-router",
            "semantic": "AnyOf", "serviceRoles": ["@" + service_id], "edgeRouterRoles": ["#all"]})
        with (Path(directory) / "server.log").open("wb") as log:
            server = subprocess.Popen([ziti, "demo", "ziti-echo-server", "--identity",
                                       str(Path(directory) / "server.json")], stdout=log, stderr=log)
            processes.append(server)
            for _ in range(40):
                response = http.get("/edge/management/v1/terminators", params={"filter": "service=" + json.dumps(service_id)})
                response.raise_for_status()
                if response.json()["data"]:
                    break
                assert server.poll() is None, "SDK server exited before readiness"
                time.sleep(0.5)
            else:
                raise RuntimeError("No SDK service terminator became ready")
            with (Path(directory) / "client.log").open("wb") as client_log:
                client = subprocess.Popen([ziti, "demo", "zcat", "--identity",
                    str(Path(directory) / "client.json"), "ziti:echo"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=client_log)
                processes.append(client)
                output = queue.Queue()

                def collect():
                    for line in iter(client.stdout.readline, b""):
                        output.put(line)

                threading.Thread(target=collect, daemon=True).start()
                assert request_echo(client, output, "before-revoke", timeout=15), "Baseline traffic failed"
                settings = load_settings(use_env=False)
                settings.zerotrust.pep.openziti_api_url = base
                settings.zerotrust.pep.openziti_token = token
                settings.zerotrust.pep.ca_cert = ca
                settings.zerotrust.pep.timeout_s = 10
                pep = OpenZitiSessionRevoker(stub=False, settings=settings)
                action = PepAction(action_id="ist-dataplane-revoke", tool="openziti.revoke_token",
                                   target="ist-dataplane-client", params={"revocation_type": "IDENTITY",
                                       "revocation_target": identities["client"]})
                result = pep.enforce(action)
                assert result.status == "applied", result.detail
                assert pep.verify(action).status == "applied"
                revoked_at = time.monotonic()
                probes = []
                for delay in (0, 1, 3, 10, 20):
                    time.sleep(delay)
                    elapsed = round(time.monotonic() - revoked_at, 3)
                    succeeded = request_echo(client, output, "after-" + str(delay), timeout=2)
                    probes.append({"probe_started_after_revocation_s": elapsed, "echo_succeeded": succeeded})
                fresh = subprocess.run([ziti, "demo", "ziti-echo-client", "--identity",
                    str(Path(directory) / "client.json"), "fresh-after-revoke"],
                    capture_output=True, timeout=20)
                fresh_success = b"fresh-after-revoke" in fresh.stdout and fresh.returncode == 0
                print(json.dumps({"service": "OpenZiti 2.0.8", "real_sdk_traffic": True,
                    "baseline_echo": True, "controller_revocation_created": True,
                    "enforce_latency_ms": result.latency_ms, "existing_connection_probes": probes,
                    "fresh_authenticated_connection_succeeded": fresh_success,
                    "synthetic_workload": True, "campus_acceptance_eligible": False}))
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        for resource, entity_id in reversed(created):
            http.delete("/edge/management/v1/" + resource + "/" + entity_id).raise_for_status()
        http.delete("/edge/management/v1/current-api-session").raise_for_status()
