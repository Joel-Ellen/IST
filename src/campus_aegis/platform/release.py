"""发布包构建与校验（设计方案 §8/§9 交付物；§7.5 运维）。

发布包内容（全部来自当前仓库，不含构建机私有配置）：
- ``dist/*.whl``：``pip wheel`` 离线构建的应用 wheel（无依赖下载）；
- ``frontend/dist``：已构建的前端静态资源（存在时）；
- ``config/``：settings、部署模式、策略、报表模板、剧本、任务契约；
- ``deploy/``：Docker/K8s 清单（本机无 Docker/K8s，未实际部署验证）；
- ``docs/``、``README.md``、``requirements*.txt``（含 ML/流式等可选依赖说明）。

清单：``RELEASE.json``（版本、Python 要求、逐文件 SHA-256/大小、安装与校验命令）；
``SHA256SUMS``（``<hash>  <path>``，供传输后核验）。目录原子生成，另打 zip 并给出其 SHA-256。
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from campus_aegis.core.errors import ConfigurationError, ConflictError, ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.version import SCHEMA_REVISION, __version__

logger = get_logger(__name__)

RELEASE_SCHEMA = "campus_aegis.release.v1"
MANIFEST = "RELEASE.json"
SUMS = "SHA256SUMS"

#: 随包分发的目录（相对仓库根）
PAYLOAD_DIRS: tuple[tuple[str, str], ...] = (
    ("config", "config"),
    ("deploy", "deploy"),
    ("docs", "docs"),
)
PAYLOAD_FILES: tuple[str, ...] = ("README.md", "pyproject.toml", "requirements.txt", "requirements-dev.txt")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_tree(source: Path, destination: Path, *, skip_pycache: bool = True) -> None:
    for file in sorted(source.rglob("*")):
        if not file.is_file():
            continue
        parts = file.relative_to(source).parts
        if skip_pycache and "__pycache__" in parts:
            continue
        target = destination / file.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, target)


def _build_wheel(source_root: Path, destination: Path) -> Path:
    staging = Path(tempfile.mkdtemp(prefix="aegis-wheel-"))
    try:
        command = [sys.executable, "-m", "pip", "wheel", str(source_root), "--no-deps",
                   "--no-build-isolation", "-w", str(staging)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=600)
        if result.returncode != 0:
            raise ConfigurationError(
                "wheel 构建失败（需要 wheel 包与可用构建环境）："
                + (result.stderr or result.stdout or "")[-400:]
            )
        wheels = sorted(staging.glob("*.whl"))
        if not wheels:
            raise ConfigurationError("wheel 构建未产出文件")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(wheels[0], destination)
        return destination
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def build_release(
    out_dir: str | Path,
    *,
    source_root: str | Path | None = None,
    include_wheel: bool = True,
    include_frontend: bool = True,
) -> dict[str, Any]:
    """构建发布目录与 zip，返回摘要（含清单与校验结果）。"""

    root = Path(source_root).expanduser().resolve() if source_root else Path(__file__).resolve().parents[3]
    target = Path(out_dir).expanduser().resolve()
    if target.exists() and any(target.iterdir()):
        raise ConflictError(f"发布目标目录非空: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="aegis-release-", dir=str(target.parent)))
    warnings: list[str] = []
    try:
        for name, sub in PAYLOAD_DIRS:
            source = root / name
            if source.exists():
                _copy_tree(source, staging / sub)
            else:
                warnings.append(f"缺少目录: {name}")
        for name in PAYLOAD_FILES:
            source = root / name
            if source.exists():
                shutil.copyfile(source, staging / name)
            else:
                warnings.append(f"缺少文件: {name}")

        if include_frontend:
            frontend = root / "frontend" / "dist"
            if frontend.exists():
                _copy_tree(frontend, staging / "frontend" / "dist")
            else:
                warnings.append("frontend/dist 不存在（未构建前端或未包含）")

        wheel_path = staging / "dist" / f"campus_aegis-{__version__}-py3-none-any.whl"
        if include_wheel:
            if (staging / "dist").exists():
                shutil.rmtree(staging / "dist")
            try:
                wheel_path = _build_wheel(root, wheel_path)
            except ConfigurationError as exc:
                warnings.append(str(exc))
        else:
            warnings.append("按参数跳过 wheel 构建")

        artifacts: list[dict[str, Any]] = []
        for file in sorted(staging.rglob("*")):
            if not file.is_file() or file.name in {MANIFEST, SUMS}:
                continue
            artifacts.append({
                "path": file.relative_to(staging).as_posix(),
                "sha256": _sha256(file),
                "bytes": file.stat().st_size,
            })

        manifest = {
            "schema": RELEASE_SCHEMA,
            "version": __version__,
            "schema_revision": SCHEMA_REVISION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "python_requires": ">=3.10",
            "artifacts": artifacts,
            "warnings": warnings,
            "install": {
                "wheel": "python -m pip install --no-index --find-links dist campus_aegis",
                "extras": "pip install 'campus_aegis[kafka,postgres,graph,policy]'（内网镜像/离线轮子需自备）",
                "start": "aegis serve / aegis worker（见 docs/operations-manual.md）",
                "verify": "aegis release verify --path <release-dir>",
            },
        }
        (staging / MANIFEST).write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
        sums = [f"{item['sha256']}  {item['path']}" for item in artifacts]
        sums += [f"{_sha256(staging / MANIFEST)}  {MANIFEST}"]
        (staging / SUMS).write_text("\n".join(sorted(sums)) + "\n", encoding="utf-8")

        if target.exists():
            target.rmdir()
        staging.rename(target)
        zip_path = shutil.make_archive(str(target), "zip", root_dir=target)
        result = {
            "release_dir": str(target),
            "zip": zip_path,
            "zip_sha256": _sha256(Path(zip_path)),
            "version": __version__,
            "files": len(artifacts),
            "warnings": warnings,
        }
        logger.info("发布包构建完成: %s（%d 文件）", target, len(artifacts))
        return result
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def verify_release(directory: str | Path) -> dict[str, Any]:
    """按 SHA256SUMS 逐文件校验发布目录（zip 需先解压）。"""

    root = Path(directory).expanduser().resolve()
    sums_path = root / SUMS
    if not sums_path.exists():
        raise ValidationError(f"发布目录缺少 {SUMS}: {root}")
    problems: list[dict[str, str]] = []
    checked = 0
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            problems.append({"path": line, "problem": "malformed_line"})
            continue
        digest, relative = parts
        path = root / relative
        if not path.exists():
            problems.append({"path": relative, "problem": "missing"})
            continue
        checked += 1
        if _sha256(path) != digest:
            problems.append({"path": relative, "problem": "hash_mismatch"})
    manifest_path = root / MANIFEST
    manifest: dict[str, Any] = {}
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    return {"ok": not problems, "checked": checked, "problems": problems,
            "version": manifest.get("version"), "schema": manifest.get("schema")}
