"""通用类型别名与轻量值对象。"""

from __future__ import annotations

from typing import Annotated, Any, TypeAlias

from pydantic import Field

Json: TypeAlias = dict[str, Any]
JsonList: TypeAlias = list[dict[str, Any]]

# 证据链元素：子图ID + 日志ID + 规则ID + 检索片段ID（§5.7.2 六元组）
EvidenceId: TypeAlias = str
Confidence: TypeAlias = Annotated[float, Field(ge=0.0, le=1.0)]
Criticality: TypeAlias = Annotated[int, Field(ge=1, le=5)]

# 污点标记：外部内容（网页/告警原文/邮件）为 untrusted（§6.3）
TRUSTED = "trusted"
UNTRUSTED = "untrusted"
TaintTag: TypeAlias = str


class Tainted(str):
    """被标记为 untrusted 的字符串包装（入提示需加隔离围栏，§6.3）。"""

    __slots__ = ()

    @property
    def taint(self) -> TaintTag:
        return UNTRUSTED


def fence_untrusted(text: str) -> str:
    """把外部内容包裹进隔离围栏，供提示词使用（§6.4 提示注入防护）。"""

    return "<untrusted_content>\n" + text.replace("</untrusted_content>", "") + "\n</untrusted_content>"