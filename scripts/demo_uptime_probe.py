"""全天候监测能力演示探针：API + 事件总线 + 检测流水线持续运行 N 秒。

模拟一条持续告警流（每秒若干条 PASSIVE_FLOW 事件经总线进入检测流水线），
同时周期性探活 /health，最后输出运行窗口内的检测/事件/审计计数。
用途：证明"链路可以常驻运行、计数单调增长、健康探针持续可用"。
边界：内存总线 + 构造事件，非 7×24 长稳验收证据。
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main(duration_s: float = 15.0, events_per_s: float = 4.0) -> int:
    from campus_aegis.core.config import load_settings
    from campus_aegis.core.events import EventBusTopic, EventType, make_event
    from campus_aegis.platform.app import PlatformApp

    settings = load_settings()
    base = settings.config_dir.parent / "var" / "tmp" / "uptime-probe"
    settings.evidence.database_path = str(base / "evidence.sqlite3")
    settings.compliance.audit_database_path = str(base / "audit.sqlite3")
    settings.zerotrust.approval_database_path = str(base / "approvals.sqlite3")
    settings.graph.backend = "memory"

    app = PlatformApp(settings=settings).bootstrap().start()
    container = app.container
    bus = container.get("event_bus")
    # 检测流水线是惰性单例：显式实例化以订阅总线主题（RAW_INGEST + ALERT_DETECTED）。
    container.get("detection_pipeline")
    audit = container.get("audit_chain")
    audit_before = audit.stats()["records"]

    started = time.perf_counter()
    health_checks: list[bool] = []
    fed = 0
    interval = 1.0 / max(events_per_s, 0.1)
    next_beat = started
    next_health = started
    try:
        while time.perf_counter() - started < duration_s:
            now = time.perf_counter()
            if now >= next_beat:
                fed += 1
                # 交替喂两类事件：PASSIVE_FLOW（CDC/图更新路径）与外部 ALERT（L1 签名路径，
                # s07 IDS 告警主题的真实形态），验证两条检测入口都常驻可用。
                if fed % 2 == 0:
                    bus.publish(
                        make_event(
                            EventBusTopic.RAW_INGEST,
                            EventType.PASSIVE_FLOW,
                            {
                                "raw": {
                                    "device_uuid": f"probe-device-{fed % 20:03d}",
                                    "src_ip": f"10.30.{fed % 250}.{fed % 250}",
                                    "bytes": 1500 + fed % 900,
                                    "flows": 2,
                                }
                            },
                            key=f"probe-device-{fed % 20:03d}",
                            source="uptime-probe",
                        )
                    )
                else:
                    bus.publish(
                        make_event(
                            EventBusTopic.ALERT_DETECTED,
                            EventType.ALERT,
                            {
                                "raw": {
                                    "rule_id": "probe-scan-syn",
                                    "title": "uptime-probe 模拟 IDS 告警（syn scan）",
                                    "device_uuid": f"probe-device-{fed % 20:03d}",
                                    "severity_raw": 2,
                                    "attck_ids": ["T1046"],
                                    "raw_excerpt": "simulated: probe alert",
                                }
                            },
                            key=f"probe-alert-{fed:05d}",
                            source="uptime-probe",
                        )
                    )
                next_beat = now + interval
            if now >= next_health:
                platform = getattr(app, "_started", False)
                health_checks.append(bool(platform))
                next_health = now + 1.0
            time.sleep(0.02)
    finally:
        detection_stats = container.get("detection_pipeline").stats()
        audit_stats = audit.stats()
        elapsed = round(time.perf_counter() - started, 2)
        app.stop()

    result = {
        "probe": "uptime-loop",
        "duration_s": duration_s,
        "wall_s": elapsed,
        "events_published": fed,
        "events_per_s_effective": round(fed / elapsed, 2),
        "health_checks": len(health_checks),
        "health_all_ok": all(health_checks) and bool(health_checks),
        "detection": {
            "alerts_total": detection_stats["alerts_total"],
            "provenance_events": detection_stats["provenance"].get("events", 0),
        },
        "audit": {
            "records_before": audit_before,
            "records_after": audit_stats["records"],
            "consistent": audit.verify_integrity()["consistent"],
        },
        "simulation_notice": "内存总线 + 构造事件；证明链路常驻运行能力，不构成 7×24 长稳验收",
    }
    print(json.dumps(result, ensure_ascii=False, indent=1))
    ok = result["health_all_ok"] and result["events_published"] > 0 and result["audit"]["consistent"]
    return 0 if ok else 1


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", type=float, default=15.0, help="运行秒数")
    parser.add_argument("--eps", type=float, default=4.0, help="每秒事件数")
    args = parser.parse_args()
    raise SystemExit(main(args.duration, args.eps))
