"""Load and validate lab purpose manifests."""

from pathlib import Path

import yaml

from agent_identity_guard.schema import AgentPurposeManifest


def load_manifests(directory: Path) -> list[AgentPurposeManifest]:
    manifests: list[AgentPurposeManifest] = []
    for path in sorted(directory.glob("*.yaml")):
        data = yaml.safe_load(path.read_text())
        manifest = AgentPurposeManifest.model_validate(data)
        for task in manifest.required_tasks:
            if task.tool not in manifest.allowed_tools:
                raise ValueError(
                    f"{manifest.agent_id}: required task {task.name!r} uses "
                    f"tool {task.tool!r} which is not in allowed_tools"
                )
            if task.resource not in manifest.allowed_resources:
                raise ValueError(
                    f"{manifest.agent_id}: required task {task.name!r} uses "
                    f"resource {task.resource!r} which is not in allowed_resources"
                )
        manifests.append(manifest)
    return manifests
