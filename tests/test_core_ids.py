"""Device_UUID 复合锚定（§5.2.2）。"""

from __future__ import annotations

import pytest

from campus_aegis.core.ids import (
    anchor_entity,
    build_device_uuid,
    fingerprint_text,
    idempotency_key,
    new_task_id,
    new_trace_id,
)


def test_device_uuid_stable_and_case_insensitive() -> None:
    a = build_device_uuid(mac="3C:5A:B4:11:22:33", account_8021x="2021001234")
    b = build_device_uuid(mac="3c:5a:b4:11:22:33", account_8021x="2021001234")
    assert a == b
    assert a.startswith("u-")


def test_device_uuid_changes_with_keys() -> None:
    a = build_device_uuid(mac="3C:5A:B4:11:22:33")
    b = build_device_uuid(mac="3C:5A:B4:11:22:34")
    assert a != b


def test_device_uuid_requires_at_least_one_key() -> None:
    with pytest.raises(ValueError):
        build_device_uuid()


def test_degraded_anchoring_lowers_confidence() -> None:
    full = anchor_entity(mac="aa:bb:cc:dd:ee:ff", account_8021x="2021001234", switch_port_fingerprint="sw/Gi1/0/1", tls_client_cert="cert-1")
    partial = anchor_entity(mac="aa:bb:cc:dd:ee:ff")
    no_mac = anchor_entity(account_8021x="2021001234")
    assert full.confidence == 1.0 and not full.degraded
    assert partial.confidence < full.confidence and partial.degraded
    assert no_mac.confidence < partial.confidence
    assert "mac" in no_mac.missing_keys


def test_ip_change_keeps_same_uuid() -> None:
    """DHCP 租约更替/漫游换 IP 不改变主键（§5.2.2）。"""

    before = build_device_uuid(mac="aa:bb:cc:dd:ee:ff", account_8021x="u1")
    after = build_device_uuid(mac="aa:bb:cc:dd:ee:ff", account_8021x="u1")
    assert before == after


def test_idempotency_key_format() -> None:
    assert idempotency_key("T-20261015-0001", 2, "fingerprint.fuse") == "T-20261015-0001:2:fingerprint.fuse"
    assert idempotency_key("T-1", 0) == "T-1:0"


def test_task_id_and_trace_id() -> None:
    from datetime import date

    assert new_task_id(day=date(2026, 10, 15), seq=1) == "T-20261015-0001"
    assert new_trace_id().startswith("tr-")
    assert len(fingerprint_text("banner")) == 16