"""Echo 桩提供方（框架默认；无需 GPU 即可跑通全链路）。

行为：解析 prompt 中的结构化任务描述，返回确定性的"低置信 + 明确标注为桩"的输出，
以便上层护栏（引用校验、置信度校准、审批矩阵）在框架阶段即可被测试覆盖。
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from campus_aegis.core.logging import get_logger
from campus_aegis.llm.providers.base import LlmProvider, ProviderCapability

logger = get_logger(__name__)


class EchoStubProvider(LlmProvider):
    name = "echo"

    def __init__(self, *, model: str = "echo-stub", confidence: float = 0.42) -> None:
        self.model = model
        self.confidence = confidence

    def complete(self, prompt: str, *, schema: dict[str, Any] | None = None, temperature: float = 0.1, purpose: str = "generic") -> dict[str, Any]:
        digest = hashlib.sha256(prompt.encode("utf-8", "ignore")).hexdigest()[:12]
        task = _extract_task(prompt)
        base: dict[str, Any] = {
            "provider": self.name,
            "task": task,
            "purpose": purpose,
            "prompt_digest": digest,
            "confidence": self.confidence,
            "stub": True,
            "reasoning": "echo 桩输出：未接真实模型（设计方案 §5.7.3 vLLM 私有化部署）",
            "citations": [],
        }
        if schema:
            base.update(_fill_schema(schema, task, self.confidence, digest))
        logger.debug("EchoStubProvider.complete purpose=%s task=%s", purpose, task)
        return base

    def capability(self) -> ProviderCapability:
        return ProviderCapability(name=self.name, model=self.model, supports_json_schema=True, local=True, max_output_tokens=4096)

    def health(self) -> dict[str, Any]:
        return {"provider": self.name, "status": "ok", "model": self.model, "stub": True}


def _extract_task(prompt: str) -> str:
    """从 JSON 化 prompt 中提取 task 字段（容错）。"""

    try:
        data = json.loads(prompt)
        if isinstance(data, dict):
            return str(data.get("task") or data.get("purpose") or "generic")
    except (json.JSONDecodeError, TypeError):
        pass
    for line in prompt.splitlines():
        if line.strip().startswith("task:"):
            return line.split(":", 1)[1].strip()
    return "generic"


def _fill_schema(schema: dict[str, Any], task: str, confidence: float, digest: str) -> dict[str, Any]:
    """按输出 schema 填充占位值（Guided Decoding 的桩实现，§5.7.2）。"""

    filled: dict[str, Any] = {}
    for key, spec in schema.items():
        kind = spec.get("type") if isinstance(spec, dict) else str(spec)
        if key in {"label", "conclusion"}:
            filled[key] = None
        elif key in {"confidence"}:
            filled[key] = confidence
        elif key in {"reasoning", "uncertainty"}:
            filled[key] = f"echo stub for {task} ({digest})"
        elif kind in {"array", "list"}:
            filled[key] = []
        elif kind in {"object", "dict"}:
            filled[key] = {}
        elif kind in {"number", "float"}:
            filled[key] = confidence
        elif kind in {"integer", "int"}:
            filled[key] = 0
        elif kind in {"boolean", "bool"}:
            filled[key] = False
        else:
            filled[key] = None
    return filled