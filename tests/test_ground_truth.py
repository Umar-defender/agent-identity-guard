"""Ground truth tests: six planted chains and safe controls exist."""

from pathlib import Path
from typing import Any

import yaml

LAB = Path(__file__).resolve().parents[1] / "lab"


def load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((LAB / name).read_text())
    return data


def test_six_chains_planted() -> None:
    truth = load("ground_truth.yaml")
    assert [c["id"] for c in truth["chains"]] == ["A", "B", "C", "D", "E", "F"]
    for chain in truth["chains"]:
        assert len(chain["path"]) >= 3
        assert chain["path"][0].startswith("agent:")


def test_safe_controls_exist() -> None:
    truth = load("ground_truth.yaml")
    assert len(truth["safe_controls"]) >= 3


def test_config_files_load() -> None:
    for name in ["config/aws.yaml", "config/kubernetes.yaml", "config/agents.yaml"]:
        assert load(name)
