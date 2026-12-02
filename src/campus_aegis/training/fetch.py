"""Re-fetch pinned public source files and verify recorded SHA-256 values."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import httpx

from campus_aegis.core.errors import ValidationError


def fetch(manifest: Path, root: Path, budget_mb: int = 256):
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if sum(item["bytes"] for item in data["files"]) > budget_mb * 1024**2:
        raise ValidationError("Download manifest exceeds storage budget")
    root.mkdir(parents=True, exist_ok=True)
    with httpx.Client(follow_redirects=True, timeout=90) as client:
        for item in data["files"]:
            if Path(item["name"]).name != item["name"] or not item["url"].startswith("https://"):
                raise ValidationError("Invalid source name or non-HTTPS URL")
            path = root / item["name"]
            if path.exists():
                with path.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if digest != item["sha256"]:
                    raise ValidationError(f"Existing source checksum mismatch: {path.name}")
                continue
            part = path.with_suffix(path.suffix + ".part")
            digest = hashlib.sha256()
            size = 0
            with client.stream("GET", item["url"]) as response:
                response.raise_for_status()
                with part.open("wb") as stream:
                    for chunk in response.iter_bytes():
                        size += len(chunk)
                        if size > item["bytes"]:
                            raise ValidationError("Download exceeds pinned source size")
                        digest.update(chunk)
                        stream.write(chunk)
            if size != item["bytes"] or digest.hexdigest() != item["sha256"]:
                raise ValidationError(f"Downloaded source checksum mismatch: {path.name}")
            part.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--budget-mb", type=int, default=256)
    args = parser.parse_args()
    fetch(args.manifest, args.root, args.budget_mb)
    print("Pinned source files verified")


if __name__ == "__main__":
    main()
