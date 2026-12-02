"""Record actual loopback API startup for each deployment mode."""
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "var/local-lab/deployment-startup"
OUTPUT.mkdir(parents=True, exist_ok=True)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
report = []
for config in sorted((ROOT / "config/deployment").glob("*.yaml")):
    for profile in ("local", "production"):
        label = f"{config.stem}-{profile}"
        log_path = OUTPUT / f"{label}.log"
        check = {"mode": config.stem, "profile": profile, "ready": False, "log": log_path.name}
        with tempfile.TemporaryDirectory() as state, log_path.open("wb") as log:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            env = {key: value for key, value in os.environ.items() if not key.upper().startswith("AEGIS")}
            env.update(PYTHONPATH=str(ROOT / "src"), AEGIS_DEPLOYMENT_MODE=config.stem,
                       AEGIS__APP__RUNTIME_PROFILE=profile,
                       AEGIS__EVIDENCE__DATABASE_PATH=str(Path(state)/"evidence.sqlite3"))
            if profile == "production":
                # Ephemeral lab key. Never store it in the evidence directory.
                env["AEGIS__COMPLIANCE__PSEUDONYMIZATION_KEY"] = secrets.token_hex(32)
            with subprocess.Popen(
                [sys.executable, "-m", "campus_aegis.cli", "serve", "--host", "127.0.0.1", "--port", str(port)],
                cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0),
            ) as proc:
                try:
                    deadline = time.monotonic() + 12
                    while time.monotonic() < deadline and proc.poll() is None:
                        try:
                            with opener.open(f"http://127.0.0.1:{port}/ready", timeout=1) as response:
                                check["readiness"] = json.load(response)
                            with opener.open(f"http://127.0.0.1:{port}/health", timeout=1) as response:
                                check["health"] = json.load(response)
                            if check["health"].get("deployment_mode") != config.stem:
                                raise RuntimeError(f"Unexpected mode in {label}")
                            check["ready"] = True
                            break
                        except OSError:
                            time.sleep(.2)
                    check["startup_exit_code"] = proc.poll()
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=10)
        report.append(check)
        print(label, check["ready"], check["startup_exit_code"], flush=True)
(OUTPUT / "results.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
if not all(item["ready"] for item in report if item["profile"] == "local"):
    raise SystemExit(1)
