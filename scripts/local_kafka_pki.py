"""Two-day CA and distinct Kafka lab node identities, all restricted to loopback."""
import socket
import ssl
import subprocess
from pathlib import Path


def create_pki(run: Path, openssl: str, client_names: tuple[str, ...] = ()) -> Path:
    def command(*args):
        subprocess.run([openssl, *map(str, args)], check=True, capture_output=True, timeout=30)

    ca = run / "ca.pem"
    command("req", "-config", "NUL", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", run / "ca.key", "-out", ca, "-days", "2", "-subj", "/CN=IST-Kafka-Lab-CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    extensions = run / "node-extensions.cnf"
    extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                          "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
    identities = [(str(number), f"ist-kafka-node-{number}") for number in range(1, 4)]
    identities.extend((name, f"ist-kafka-{name}") for name in client_names)
    for directory, common_name in identities:
        node = run / directory
        node.mkdir()
        command("req", "-config", "NUL", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", node / "node.key", "-out", node / "node.csr", "-subj", f"/CN={common_name}")
        command("x509", "-req", "-in", node / "node.csr", "-CA", ca, "-CAkey", run / "ca.key",
                "-CAcreateserial", "-out", node / "node.pem", "-days", "2", "-extfile", extensions)
    command("req", "-config", "NUL", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", run / "untrusted.key", "-out", run / "untrusted.pem", "-days", "2",
            "-subj", "/CN=IST-Untrusted-Test-Client")
    return ca


def verify_controllers(run: Path, ports: list[int], *, listener_label="controllers") -> dict:
    results = []
    for port in ports:
        trusted = ssl.create_default_context(cafile=str(run / "ca.pem"))
        trusted.maximum_version = ssl.TLSVersion.TLSv1_2
        trusted.load_cert_chain(run / "1/node.pem", run / "1/node.key")
        with trusted.wrap_socket(socket.socket(), server_hostname="127.0.0.1") as connection:
            connection.settimeout(5)
            connection.connect(("127.0.0.1", port))
            protocol = connection.version()
        rejected = {}
        for mode in ("no_certificate", "untrusted_certificate"):
            context = ssl.create_default_context(cafile=str(run / "ca.pem"))
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            if mode == "untrusted_certificate":
                context.load_cert_chain(run / "untrusted.pem", run / "untrusted.key")
            try:
                with context.wrap_socket(socket.socket(), server_hostname="127.0.0.1") as connection:
                    connection.settimeout(5)
                    connection.connect(("127.0.0.1", port))
            except ssl.SSLError:
                rejected[mode] = True
            else:
                raise AssertionError(f"Controller accepted {mode}")
        results.append({"trusted_client_handshake": True, "probe_tls_version": protocol, **rejected})
    return {"protocol": "SSL", "client_auth": "required", "distinct_node_certificates": 3,
            listener_label: results, "certificate_validity_days": 2}


def remove_private_keys(run: Path) -> None:
    for key in run.rglob("*.key"):
        key.unlink()
    for config in run.glob("*/server.properties"):
        lines = config.read_text().splitlines()
        config.write_text("\n".join("ssl.keystore.key=REMOVED_AFTER_TEST" if line.startswith("ssl.keystore.key=")
                                    else line for line in lines))
