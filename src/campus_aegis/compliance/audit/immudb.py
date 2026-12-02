"""External anchoring of application audit digests using the verified immudb CLI."""
from __future__ import annotations

import base64
import os
import re
import subprocess
import threading
from urllib.parse import urlsplit

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import AuditChainError, ConfigurationError, NotImplementedCapabilityError


class ImmudbAuditClient:
    """Write and verify record digests, keeping record contents in the application database."""

    def __init__(self, settings: Settings) -> None:
        config = settings.compliance
        self.addr = config.immudb_addr
        self.binary = config.immudb_client_path
        self.state = config.immudb_state_dir
        self._lock = threading.Lock()
        address = urlsplit("tcp://" + self.addr)
        if (not address.hostname or address.port is None or address.username or address.password
                or address.path or address.query or address.fragment):
            raise ConfigurationError("immudb_addr must be a host and port")
        if (self.binary is None or not self.binary.is_absolute() or not self.binary.is_file()
                or self.state is None or not self.state.is_absolute()
                or not config.immudb_username or not config.immudb_password):
            raise ConfigurationError("immudb requires the CLI path, state directory and credentials")
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.env = {key: val for key, val in os.environ.items() if not key.upper().startswith("IMMUCLIENT_")}
        self.env.update(HOME=str(self.state), IMMUCLIENT_IMMUDB_ADDRESS=address.hostname,
                        IMMUCLIENT_IMMUDB_PORT=str(address.port), IMMUCLIENT_USERNAME=config.immudb_username,
                        IMMUCLIENT_PASSWORD=config.immudb_password.get_secret_value(),
                        IMMUCLIENT_DATABASE=config.immudb_database)

    def _run(self, operation: str, *args: str) -> dict[str, str]:
        with self._lock:
            try:
                result = subprocess.run(
                    [str(self.binary), "--tokenfile", str(self.state / "session"), operation, *args],
                    cwd=self.state, env=self.env, capture_output=True, text=True, check=True, timeout=15,
                )
            except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
                raise AuditChainError("immudb verified operation failed") from exc
        return {key.strip(): value.strip() for key, value in
                (line.split(":", 1) for line in result.stdout.splitlines() if ":" in line)}

    def connect(self) -> None:
        self._run("health")

    @staticmethod
    def _encode(key: str, value: bytes) -> tuple[str, str]:
        if not re.fullmatch(r"aud-[0-9a-f]+", key) or not re.fullmatch(rb"[0-9a-f]{64}", value):
            raise AuditChainError("immudb audit anchors require a record ID and SHA-256 digest")
        return base64.b64encode(("aegis-audit:" + key).encode()).decode(), base64.b64encode(value).decode()

    def _verified(self, operation: str, key: str, value: bytes) -> dict:
        encoded_key, encoded_value = self._encode(key, value)
        args = (encoded_key, encoded_value) if operation == "safeset" else (encoded_key,)
        result = self._run(operation, *args)
        if (result.get("verified") != "true" or result.get("key") != encoded_key
                or result.get("value") != encoded_value or not result.get("tx", "").isdigit()):
            raise AuditChainError("immudb did not verify the expected audit digest")
        return {"transaction": int(result["tx"]), "verified": True}

    def set(self, key: str, value: bytes) -> dict:
        return self._verified("safeset", key, value)

    def check(self, key: str, value: bytes) -> dict:
        return self._verified("safeget", key, value)

    def verify(self, index: int) -> dict:
        raise NotImplementedCapabilityError("ImmudbAuditClient.verify", "§5.9 transaction proof export")

    def health(self) -> dict:
        self.connect()
        return {"backend": "immudb", "status": "ok", "addr": self.addr}
