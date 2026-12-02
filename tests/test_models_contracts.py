"""领域模型与附录 B/C 契约。"""

from __future__ import annotations

from pathlib import Path

import pytest

from campus_aegis.core.constants import ActionLevel, Priority, ResponsePath
from campus_aegis.core.errors import ValidationError
from campus_aegis.models.response import Playbook
from campus_aegis.models.task import AgentTaskContract, TaskState
from conftest import CONFIG_DIR


@pytest.mark.parametrize("path", sorted((CONFIG_DIR / "tasks").glob("*.yaml")), ids=lambda p: p.name)
def test_task_contract_parses(path: Path) -> None:
    contract = AgentTaskContract.from_yaml(path)
    assert contract.task_id.startswith("T-")
    assert isinstance(contract.priority, Priority)
    assert contract.steps, "契约必须包含 steps"
    assert all(step.index == i for i, step in enumerate(contract.steps))
    assert contract.constraints.resolved_scan_profile.value in {"L0", "L1", "L2", "L3"}
    assert contract.checkpoint is not None and contract.checkpoint.backend == "kafka"


def test_appendix_b_example_contract() -> None:
    contract = AgentTaskContract.from_yaml(CONFIG_DIR / "tasks" / "shadow_asset_handling.yaml")
    assert contract.type == "shadow_asset_handling"
    assert contract.assignee == "scout"
    assert contract.review.critic == "assessor"
    assert contract.review.on_disagree == "escalate_human"
    assert contract.outputs.schema_ == "asset_record_v2"
    assert contract.sla.success_rate == 0.98
    assert contract.sla.backup_worker_switch_s == 3
    tools = [s.tool for s in contract.steps]
    assert tools[0] == "passive_features.pull"
    assert "llm.zeroshot_classify" in tools
    assert contract.steps[2].compute_idempotency_key(contract.task_id).endswith("fingerprint.fuse")


def test_invalid_task_type_rejected() -> None:
    with pytest.raises(ValidationError):
        AgentTaskContract.model_validate({"task_id": "T-1", "type": "Bad-Type!", "steps": []})


@pytest.mark.parametrize("path", sorted((CONFIG_DIR / "playbooks").glob("*.yaml")), ids=lambda p: p.name)
def test_playbook_parses(path: Path) -> None:
    playbook = Playbook.from_yaml(path)
    assert playbook.name.startswith("pb_")
    assert playbook.parallel_actions
    assert playbook.metrics_hook == ["t_detect", "t_decide", "t_dispatch", "t_effect", "t_verify"]
    assert playbook.audit == "always"


def test_appendix_c_fastpath_playbook() -> None:
    playbook = Playbook.from_yaml(CONFIG_DIR / "playbooks" / "pb_fastpath_contain_compromised_host.yaml")
    assert playbook.mode == "fastpath_precompiled" and playbook.is_fastpath
    assert playbook.version == 4
    assert playbook.trigger.tscore_below == 40
    assert playbook.trigger.matches(tscore=29.0, confidence=0.93)
    assert not playbook.trigger.matches(tscore=80.0, confidence=0.93)
    assert playbook.approval.level == ActionLevel.L2_BLOCK
    assert playbook.approval.else_approver == "soc_leader_on_duty"
    assert playbook.approval.guardrail["core_academic_research"] == "block_attack_source_session_only"
    ids = [a.id for a in playbook.parallel_actions]
    assert ids == ["nac_isolate", "host_block", "session_revoke"]
    nac = playbook.action("nac_isolate")
    assert nac is not None and nac.budget_ms == 800 and nac.verify is not None and nac.verify.expect == "denied"
    assert nac.rollback is not None and nac.rollback.tool == "packetfence.coa_restore"
    assert [s.tool for s in playbook.slowpath_async] == ["graphrag.investigation_card", "immudb.append_trajectory"]
    assert playbook.on_failure.retry == 2 and playbook.on_failure.then == "escalate_human"


def test_l3_playbook_requires_dual_human_sign() -> None:
    playbook = Playbook.from_yaml(CONFIG_DIR / "playbooks" / "pb_l3_major_campus_wide.yaml")
    assert playbook.approval.level == ActionLevel.L3_MAJOR
    assert playbook.approval.dual_human_sign is True
    assert playbook.approval.dual_machine_sign is True


def test_task_state_and_response_path_enums() -> None:
    assert TaskState.SUCCEEDED.value == "succeeded"
    assert ResponsePath.FAST.value == "fastpath"