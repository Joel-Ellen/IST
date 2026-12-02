"""发布包：清单、SHA256 校验、篡改检测与非空目标拒绝（§8/§9）。"""

from __future__ import annotations

import json

import pytest

from campus_aegis.core.errors import ConflictError, ValidationError
from campus_aegis.platform.release import build_release, verify_release


def test_release_build_and_verify(tmp_path):
    out = tmp_path / "release"
    result = build_release(out, include_wheel=False, include_frontend=False)
    assert result["version"] and result["files"] > 0
    manifest = json.loads((out / "RELEASE.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "campus_aegis.release.v1"
    assert manifest["artifacts"]
    sums = (out / "SHA256SUMS").read_text(encoding="utf-8").strip().splitlines()
    assert len(sums) == len(manifest["artifacts"]) + 1  # + RELEASE.json 自身

    verified = verify_release(out)
    assert verified["ok"] is True and verified["checked"] == len(sums)
    assert result["zip_sha256"]


def test_release_tamper_detected(tmp_path):
    out = tmp_path / "release-tamper"
    build_release(out, include_wheel=False, include_frontend=False)
    target = out / "README.md"
    target.write_text("tampered\n", encoding="utf-8")
    verified = verify_release(out)
    assert verified["ok"] is False
    assert any(problem["problem"] == "hash_mismatch" for problem in verified["problems"])


def test_release_rejects_non_empty_target(tmp_path):
    out = tmp_path / "release-busy"
    out.mkdir()
    (out / "leftover.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ConflictError, match="非空"):
        build_release(out, include_wheel=False, include_frontend=False)


def test_release_verify_requires_sums(tmp_path):
    empty = tmp_path / "empty-release"
    empty.mkdir()
    with pytest.raises(ValidationError, match="SHA256SUMS"):
        verify_release(empty)
