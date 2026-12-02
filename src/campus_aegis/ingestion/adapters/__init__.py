"""12 类数据源适配器（设计方案 §4.4，满足 M14 ≥10）。

导入本包即完成注册（见 `campus_aegis.ingestion.registry.ADAPTERS`）。
"""

from campus_aegis.ingestion.adapters import (  # noqa: F401  导入即注册
    s01_mirror_traffic,
    s02_switch_topology,
    s03_wireless_wlc,
    s04_dhcp_dns_ndp,
    s05_nac_radius,
    s06_host_telemetry,
    s07_ids_alerts,
    s08_video_surveillance,
    s09_access_control,
    s10_lab_iot_ics,
    s11_active_scan_results,
    s12_cmdb_intel,
)

__all__ = [
    "s01_mirror_traffic",
    "s02_switch_topology",
    "s03_wireless_wlc",
    "s04_dhcp_dns_ndp",
    "s05_nac_radius",
    "s06_host_telemetry",
    "s07_ids_alerts",
    "s08_video_surveillance",
    "s09_access_control",
    "s10_lab_iot_ics",
    "s11_active_scan_results",
    "s12_cmdb_intel",
]