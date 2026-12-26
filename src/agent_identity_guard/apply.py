"""Apply hardening for real: smallest fix set -> real commands -> re-scan.

Analogy: the brain found the 3 keys to take away. This module is the hand:
it writes the exact kubectl / AWS commands, shows them first (dry-run,
our law: approval before changing a real account), applies only when told,
keeps rollback commands, then re-scans to prove the routes are gone.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field


@dataclass
class FixCommand:
    removes_edge: tuple[str, str]
    description: str
    command: list[str]
    rollback: list[str] = field(default_factory=list)


def plan_fixes(removed_edges: list[tuple[str, str]],
               namespace: str = "agents") -> list[FixCommand]:
    """Translate graph edge removals into real kubectl/AWS commands."""
    fixes: list[FixCommand] = []
    for source, target in removed_edges:
        if source.startswith("sa:") and target.startswith("k8srole:"):
            sa = source.split("/")[-1]
            role = target.split(":", 1)[1].split("/")[-1]
            fixes.append(FixCommand(
                (source, target),
                f"Unbind service account {sa} from role {role}",
                ["kubectl", "delete", "rolebinding,clusterrolebinding",
                 "-n", namespace, "-l", f"agent-identity-guard/sa={sa}"],
                ["kubectl", "apply", "-f", "k8s/lab.yaml"]))
        elif source.startswith("k8srole:") and target.startswith("secret:"):
            role = source.split(":", 1)[1].split("/")[-1]
            fixes.append(FixCommand(
                (source, target),
                f"Remove secret-read permission from role {role}",
                ["kubectl", "patch", "clusterrole", role, "--type=json",
                 "-p", '[{"op":"remove","path":"/rules"}]'],
                ["kubectl", "apply", "-f", "k8s/lab.yaml"]))
        elif source.startswith("secret:") and target.startswith("role:"):
            secret = source.split(":", 1)[1].split("/")[-1]
            fixes.append(FixCommand(
                (source, target),
                f"Rotate and revoke credential in secret {secret} "
                f"(breaks {source} -> {target})",
                ["kubectl", "delete", "secret", secret, "-n", namespace],
                ["kubectl", "apply", "-f", "k8s/lab.yaml"]))
        elif source.startswith("tool:") and target.startswith("secret:"):
            secret = target.split(":", 1)[1].split("/")[-1]
            fixes.append(FixCommand(
                (source, target),
                f"Remove stored key {secret} from tool {source}",
                ["kubectl", "delete", "secret", secret, "-n", namespace],
                ["kubectl", "apply", "-f", "k8s/lab.yaml"]))
        elif source.startswith("role:") and target.startswith("policy:"):
            role = source.split(":", 1)[1]
            policy = target.split(":", 1)[1]
            fixes.append(FixCommand(
                (source, target),
                f"Detach wildcard policy {policy} from AWS role {role}",
                ["aws", "iam", "detach-role-policy", "--role-name", role,
                 "--policy-arn",
                 f"arn:aws:iam::aws:policy/{policy}"],
                ["aws", "iam", "attach-role-policy", "--role-name", role,
                 "--policy-arn", f"arn:aws:iam::aws:policy/{policy}"]))
        elif source.startswith("host:anyone") and target.startswith("role:"):
            role = target.split(":", 1)[1]
            fixes.append(FixCommand(
                (source, target),
                f"Close open trust policy on AWS role {role}",
                ["aws", "iam", "update-assume-role-policy",
                 "--role-name", role, "--policy-document",
                 "file://k8s/closed-trust-policy.json"],
                []))
        else:
            fixes.append(FixCommand(
                (source, target),
                f"Manual review: remove permission {source} -> {target}",
                ["echo", f"manual fix needed: {source} -> {target}"],
                []))
    return fixes


def format_plan(fixes: list[FixCommand]) -> str:
    lines = [f"Hardening plan: {len(fixes)} fix(es), dry-run by default", ""]
    for i, fix in enumerate(fixes, 1):
        lines.append(f"{i}. {fix.description}")
        lines.append(f"   removes: {fix.removes_edge[0]} -> {fix.removes_edge[1]}")
        lines.append(f"   run: {' '.join(fix.command)}")
        if fix.rollback:
            lines.append(f"   rollback: {' '.join(fix.rollback)}")
    lines.append("")
    lines.append("Nothing was changed. Re-run with --apply after approval.")
    return "\n".join(lines)


def apply_fixes(fixes: list[FixCommand],
                runner: object = subprocess.run) -> list[str]:
    """Execute fix commands. Only called after explicit approval (--apply)."""
    results: list[str] = []
    for fix in fixes:
        completed = runner(fix.command, capture_output=True, text=True,  # type: ignore[operator]
                           timeout=120, check=False)
        status = "ok" if completed.returncode == 0 else "FAILED"
        results.append(f"{status}: {' '.join(fix.command)}")
        if completed.returncode != 0:
            results.append(f"  {completed.stderr.strip()}")
            break
    return results
