"""输出 JSON Schema 强约束（设计方案 §5.7.3 Guided Decoding）。"""

from __future__ import annotations

import json
from typing import Any

from campus_aegis.core.errors import LlmGatewayError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)

_TYPE_MAP = {
    "string": str,
    "str": str,
    "number": (int, float),
    "float": (int, float),
    "integer": int,
    "int": int,
    "boolean": bool,
    "bool": bool,
    "array": list,
    "list": list,
    "object": dict,
    "dict": dict,
}


class OutputSchemaGuard:
    """轻量 Schema 校验与修复（生产接 guided_json / outlines / xgrammar）。"""

    def validate(self, output: Any, schema: dict[str, Any], *, strict: bool = False) -> dict[str, Any]:
        if not isinstance(output, dict):
            if strict:
                raise LlmGatewayError("模型输出不是 JSON 对象", detail={"schema": list(schema)})
            return {"_raw": output, "_schema_valid": False}
        report: dict[str, Any] = {"missing": [], "type_mismatch": [], "extra": []}
        for key, spec in schema.items():
            if key not in output:
                report["missing"].append(key)
                continue
            expected = spec.get("type") if isinstance(spec, dict) else str(spec)
            py_types = _TYPE_MAP.get(str(expected).lower())
            if py_types and not isinstance(output[key], py_types):
                report["type_mismatch"].append({"key": key, "expected": expected, "actual": type(output[key]).__name__})
        for key in output:
            if schema and key not in schema:
                report["extra"].append(key)
        report["valid"] = not report["missing"] and not report["type_mismatch"]
        if strict and not report["valid"]:
            raise LlmGatewayError("模型输出违反 JSON Schema 约束", detail=report)
        return report

    def coerce(self, output: str, schema: dict[str, Any]) -> dict[str, Any]:
        """尽力把文本输出解析为 JSON（Guided Decoding 失败时的兜底）。"""

        try:
            return json.loads(output)
        except json.JSONDecodeError:
            start, end = output.find("{"), output.rfind("}")
            if start >= 0 and end > start:
                try:
                    return json.loads(output[start : end + 1])
                except json.JSONDecodeError:
                    pass
        logger.warning("输出无法解析为 JSON，返回空结构（schema=%s）", list(schema))
        return {key: None for key in schema}