"""Lab tests: five manifests load and every required task is allowed."""

from pathlib import Path

from agent_identity_guard.lab import load_manifests

LAB = Path(__file__).resolve().parents[1] / "lab" / "manifests"


def test_five_agents_load() -> None:
    manifests = load_manifests(LAB)
    assert [m.agent_id for m in manifests] == [
        "agent:data",
        "agent:devops",
        "agent:report",
        "agent:sales",
        "agent:support",
    ]


def test_every_required_task_is_allowed() -> None:
    for manifest in load_manifests(LAB):
        assert manifest.required_tasks
        for task in manifest.required_tasks:
            assert task.tool in manifest.allowed_tools
            assert task.resource in manifest.allowed_resources
