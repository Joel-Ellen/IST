"""M2 evidence import, inference, and label isolation regressions."""
from pathlib import Path

import pytest

from campus_aegis.core.errors import ValidationError
from campus_aegis.eval.attribution_import import import_attribution_evidence
from campus_aegis.eval.dataset import (
    Dataset,
    DatasetManifest,
    GroundTruth,
    SampleRecord,
    load_dataset,
    save_dataset,
)
from campus_aegis.eval.runner import EvaluationRunner
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.models.graph import GraphEdge, NodeLabel, RelationType
from campus_aegis.profiling.han_metapaths import HanMetapathReasoner


def observed_dataset(tmp_path: Path) -> Dataset:
    identity = tmp_path / "identity.csv"
    identity.write_text("device_uuid,account_id,person_id,org_id\nu-target,acct-a,person-a,org-a\n", encoding="utf-8-sig")
    topology = tmp_path / "topology.csv"
    topology.write_text("device_uuid,port_id,space_id,building_id\nu-target,port-a,room-a,building-a\n", encoding="utf-8")
    business = tmp_path / "business.csv"
    business.write_text("device_uuid,peer_uuid,peer_org_id,window,bytes\n" + "".join(f"u-target,peer-{i},org-b,24h,1024\n" for i in range(6)), encoding="utf-8")
    evidence = import_attribution_evidence(identity=identity, topology=topology, business=business)
    sample = SampleRecord(device_uuid="u-target", observation=Observation(),
                          truth=GroundTruth(device_uuid="u-target", true_type="test", owner_org_id="org-a", space_id="room-a"))
    return Dataset(manifest=DatasetManifest(name="observed"), samples=[sample], attribution_evidence=evidence)


def test_authenticated_owner_beats_many_business_peers(tmp_path: Path) -> None:
    dataset = observed_dataset(tmp_path)
    outcome = EvaluationRunner().evaluate_m2(dataset)
    assert outcome.primary_value == 100
    assert outcome.detail["location_top1_accuracy"] == 1
    assert outcome.detail["graph_seed"]["source"] == "observed_evidence"


def test_evidence_roundtrip_and_truth_poisoning(tmp_path: Path) -> None:
    dataset = observed_dataset(tmp_path)
    root = save_dataset(dataset, tmp_path / "dataset")
    loaded = load_dataset(root)
    runner = EvaluationRunner()
    def predictions(data):
        store = runner.seed_graph(data, hide_owner_for={"u-target"})["store"]
        result = HanMetapathReasoner(store=store).infer("u-target")
        return ([c.target_id for c in result.owner_candidates], [c.target_id for c in result.location_candidates])
    before = predictions(loaded)
    loaded.samples[0].truth.owner_org_id = "poisoned-owner"
    loaded.samples[0].truth.space_id = "poisoned-space"
    loaded.samples[0].truth.account_8021x = "poisoned-account"
    assert predictions(loaded) == before
    assert runner.evaluate_m2(loaded).primary_value == 0
    assert before[0][0] == "org-a" and before[1][0] == "room-a"


def test_direct_target_conclusions_are_hidden(tmp_path: Path) -> None:
    dataset = observed_dataset(tmp_path)
    dataset.attribution_evidence.edges.append(GraphEdge(
        edge_id="leak", rel_type=RelationType.OWNED_BY, src_label=NodeLabel.ASSET,
        src_id="u-target", dst_label=NodeLabel.ORGANIZATION, dst_id="org-a"))
    seeded = EvaluationRunner().seed_graph(dataset, hide_owner_for={"u-target"})
    assert seeded["hidden_conclusions"] == 1
    assert not seeded["store"].neighbors("u-target", rel_types=[RelationType.OWNED_BY], direction="out")


def test_empty_explicit_evidence_never_falls_back_to_truth(tmp_path: Path) -> None:
    dataset = observed_dataset(tmp_path)
    dataset.attribution_evidence.nodes.clear()
    dataset.attribution_evidence.edges.clear()
    outcome = EvaluationRunner().evaluate_m2(dataset)
    assert outcome.primary_value == 0
    assert outcome.detail["unresolved"] == 1


def test_import_rejects_incomplete_export(tmp_path: Path) -> None:
    path = tmp_path / "identity.csv"
    path.write_text("device_uuid,org_id\nu-a,org-a\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="required columns"):
        import_attribution_evidence(identity=path)


def test_legacy_person_memberships_keep_conflicts() -> None:
    from campus_aegis.eval.synthetic import generate_synthetic_dataset
    dataset = generate_synthetic_dataset(devices=40, seed=42)
    first, second = dataset.samples[:2]
    for sample, org in ((first, "org-a"), (second, "org-b")):
        sample.truth.responsible_person_id = "shared-person"
        sample.truth.owner_org_id = org
        sample.truth.account_8021x = "shared-account"
    seeded = EvaluationRunner().seed_graph(dataset)
    edges = seeded["store"].neighbors("shared-person", rel_types=[RelationType.MEMBER_OF], direction="out")
    assert {edge.dst_id for edge in edges} == {"org-a", "org-b"}

def test_more_peer_support_breaks_saturated_score_tie(tmp_path: Path) -> None:
    dataset = observed_dataset(tmp_path)
    business = tmp_path / "peers.csv"
    owners = ["org-a"] * 4 + ["org-b"] * 8
    business.write_text(
        "device_uuid,peer_uuid,peer_org_id,window,bytes\n"
        + "".join(f"u-target,peer-{i},{org},24h,100\n" for i, org in enumerate(owners)),
        encoding="utf-8",
    )
    dataset.attribution_evidence = import_attribution_evidence(business=business)
    store = EvaluationRunner().seed_graph(dataset, hide_owner_for={"u-target"})["store"]
    candidates = HanMetapathReasoner(store=store).infer("u-target").owner_candidates
    assert [candidate.target_id for candidate in candidates] == ["org-b", "org-a"]
    # v2 使用 noisy-OR 聚合而非饱和累加：更多独立对端支持 → 分数更高但 <1
    assert candidates[0].score > candidates[1].score
    assert all(0.0 < candidate.score < 1.0 for candidate in candidates)
    assert candidates[0].support == 8 and candidates[1].support == 4
