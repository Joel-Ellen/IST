"""Install the pinned linux/amd64 immudb client when the image opts in."""
import hashlib
import platform
import shutil
import tempfile
import urllib.request
from pathlib import Path

VERSION = "1.9.7"
DIGEST = "c336220372f95282c1325e25ee789e7c565124f633c369598c335e1e42c2bb78"
if platform.machine() != "x86_64":
    raise SystemExit("Pinned immuclient asset requires linux/amd64")
url = f"https://github.com/codenotary/immudb/releases/download/v{VERSION}/immuclient-v{VERSION}-linux-amd64"
with tempfile.TemporaryDirectory() as directory:
    binary = Path(directory) / "immuclient"
    with urllib.request.urlopen(url, timeout=90) as response, binary.open("wb") as output:
        shutil.copyfileobj(response, output)
    with binary.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != DIGEST:
            raise SystemExit("immuclient checksum mismatch")
    target = Path("/usr/local/bin/immuclient")
    shutil.copyfile(binary, target)
    target.chmod(0o755)
