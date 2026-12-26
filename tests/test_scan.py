"""Step 4 real-tool tests: one-command unified scan."""

import json
from pathlib import Path

from agent_identity_guard.aws_live import collect_aws
from agent_identity_guard.k8s_live import collect_kubernetes
from agent_identity_guard.scan import format_report, merge_graphs, run_scan
from tests.test_aws_live import PAYLOADS as AWS_PAYLOADS
from tests.test_k8s_live import PAYLOADS as K8S_PAYLOADS


def test_merge_dedupes_shared_nodes() -> None:
    merged = merge_graphs([collect_kubernetes(K8S_PAYLOADS),
                           collect_aws(AWS_PAYLOADS)])
    ids = [n.id for n in merged.nodes]
    assert len(ids) == len(set(ids))
    assert ids.count("resource:prod-data") == 1


def test_unified_scan_finds_cross_system_paths(tmp_path: Path) -> None:
    graph, report = run_scan(
        [collect_kubernetes(K8S_PAYLOADS), collect_aws(AWS_PAYLOADS)],
        ["kubernetes", "aws"], out_dir=tmp_path)
    assert report["dangerous_paths"] > 0
    agents = {f["path"][0] for f in report["findings"]}
    assert "agent:sales" in agents and "agent:data" in agents
    for name in ["findings.json", "findings.sarif", "map.html", "scan.json"]:
        assert (tmp_path / name).exists()
    sarif = json.loads((tmp_path / "findings.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    assert "vis-network" in (tmp_path / "map.html").read_text()
    assert "Dangerous paths" in format_report(report)
    assert graph.number_of_nodes() == report["nodes"]
