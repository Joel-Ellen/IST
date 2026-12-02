"""Exercise application request/reply on an isolated authenticated NATS TLS server."""
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

root = Path(__file__).resolve().parents[1]
server = next((root / "var/tmp/verify/nats").rglob("nats-server.exe"))
out = root / "var/local-lab/nats-tls"
out.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    cert, key, config = [directory / name for name in ("cert.pem", "key.pem", "nats.conf")]
    subprocess.run(
        ["openssl", "req", "-config", "NUL", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
        check=True, capture_output=True, timeout=30,
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    token = secrets.token_hex(32)
    config.write_text(f'host: "127.0.0.1"\nport: {port}\nauthorization {{ token: "{token}" }}\n'
                      f'tls {{ cert_file: "{cert.as_posix()}", key_file: "{key.as_posix()}" }}\n')
    with (out / "server.log").open("wb") as log, subprocess.Popen(
        [str(server), "-c", str(config)], stdout=log, stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ) as proc:
        try:
            deadline = time.monotonic() + 10
            while True:
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("NATS TLS server failed to start")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.15)
            env = dict(os.environ, PYTHONPATH=str(root / "src"),
                       AEGIS_TEST_NATS_SERVER=f"tls://127.0.0.1:{port}", AEGIS_REQUIRE_NATS_TESTS="1",
                       AEGIS__APP__RUNTIME_PROFILE="production", AEGIS__BUS__NATS_TLS_ENABLED="true",
                       AEGIS__BUS__NATS_TOKEN=token, AEGIS__BUS__NATS_SSL_CA_LOCATION=str(cert))
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "tests/test_nats_integration.py",
                 "-k", "publish_is_server_acknowledged or request_reply_round_trip or dispatch_without_responder or headers_are_preserved", "-q"],
                cwd=root, env=env, capture_output=True, timeout=60,
            )
            (out / "pytest.log").write_bytes(result.stdout + result.stderr)
            print(result.stdout.decode(errors="replace"))
            result.check_returncode()
            evidence = {"production_settings": True, "loopback": True, "tls": True,
                        "token_auth": True, "project_wire_tests": 4}
            (out / "result.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)

