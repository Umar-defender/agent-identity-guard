"""Command line: map, attack, harden, detect, export (lab simulation only)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from agent_identity_guard.collectors import collect_all
from agent_identity_guard.detector import PurposeDetector, evaluate
from agent_identity_guard.export import findings_json, findings_sarif
from agent_identity_guard.graph import build_graph, rank_agent_paths
from agent_identity_guard.hardening import (
    apply_removals,
    exact_harden,
    fix_preview,
    greedy_harden,
)
from agent_identity_guard.lab import load_manifests
from agent_identity_guard.policy import network_policy, opa_policy, terraform_notes
from agent_identity_guard.simulator import run_attackers

ROOT = Path(__file__).resolve().parents[2]
AGENTS = [f"agent:{n}" for n in ["sales", "devops", "report", "support", "data"]]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-identity-guard")
    parser.add_argument("command", choices=[
        "map", "attack", "harden", "detect", "export", "policy",
        "scan-k8s", "scan-aws", "scan", "harden-apply", "guard"])
    parser.add_argument("--format", choices=["json", "sarif"], default="json")
    parser.add_argument("--namespace", default=None,
                        help="scan-k8s: namespace to scan (default: all)")
    parser.add_argument("--kubeconfig", default=None)
    parser.add_argument("--context", default=None)
    parser.add_argument("--endpoint-url", default=None,
                        help="scan-aws: LocalStack endpoint, e.g. http://localhost:4566")
    parser.add_argument("--k8s", action="store_true", help="scan: include Kubernetes")
    parser.add_argument("--aws", action="store_true", help="scan: include AWS")
    parser.add_argument("--out", default="scan-output", help="scan: output folder")
    parser.add_argument("--audit-log", default=None,
                        help="guard: JSONL audit log file, or - for stdin")
    parser.add_argument("--apply", action="store_true",
                        help="harden-apply: really run fix commands (default dry-run)")
    args = parser.parse_args(argv)
    if args.command == "scan-k8s":
        from agent_identity_guard.k8s_live import collect_live
        live = build_graph(collect_live(args.namespace, args.kubeconfig,
                                        args.context))
        print(f"LIVE cluster: {live.number_of_nodes()} nodes, "
              f"{live.number_of_edges()} edges")
        for score, path in rank_agent_paths(live, top_k=10):
            print(f"{score:.3f}  " + " -> ".join(path))
        return 0
    if args.command == "scan-aws":
        from agent_identity_guard.aws_live import collect_live as aws_collect
        live = build_graph(aws_collect(args.endpoint_url))
        print(f"LIVE AWS: {live.number_of_nodes()} nodes, "
              f"{live.number_of_edges()} edges")
        for score, path in rank_agent_paths(live, top_k=10):
            print(f"{score:.3f}  " + " -> ".join(path))
        return 0
    if args.command == "scan":
        from agent_identity_guard.scan import format_report, run_scan
        parts, sources = [], []
        if args.k8s:
            from agent_identity_guard.k8s_live import collect_live as k8s_collect
            parts.append(k8s_collect(args.namespace, args.kubeconfig, args.context))
            sources.append("kubernetes")
        if args.aws:
            from agent_identity_guard.aws_live import collect_live as aws_collect2
            parts.append(aws_collect2(args.endpoint_url))
            sources.append("aws")
        if not parts:
            parts.append(collect_all(ROOT / "lab" / "config"))
            sources.append("lab-config")
        _, report = run_scan(parts, sources, out_dir=Path(args.out))
        print(format_report(report))
        print(f"\nWrote {args.out}/findings.json, findings.sarif, map.html")
        return 1 if report["dangerous_paths"] else 0
    if args.command == "harden-apply":
        from agent_identity_guard.apply import apply_fixes, format_plan, plan_fixes
        lab_graph = build_graph(collect_all(ROOT / "lab" / "config"))
        lab_manifests = load_manifests(ROOT / "lab" / "manifests")
        result = greedy_harden(lab_graph, lab_manifests)
        fixes = plan_fixes(result.removed_edges)
        print(format_plan(fixes))
        if not args.apply:
            return 0
        print("\nApplying (approved)...")
        for line in apply_fixes(fixes):
            print(line)
        hardened = apply_removals(lab_graph, result.removed_edges)
        print(f"Re-scan: dangerous paths "
              f"{result.dangerous_paths_before} -> "
              f"{len(rank_agent_paths(hardened, top_k=100))}, "
              f"agent task success {result.task_success_rate:.0%}")
        return 0
    if args.command == "guard":
        import sys as _sys

        from agent_identity_guard.guard import format_decisions, guard_stream
        lab_graph = build_graph(collect_all(ROOT / "lab" / "config"))
        detector = PurposeDetector(lab_graph,
                                   load_manifests(ROOT / "lab" / "manifests"))
        if args.audit_log and args.audit_log != "-":
            lines = Path(args.audit_log).read_text().splitlines()
        else:
            lines = _sys.stdin.read().splitlines()
        results = guard_stream(lines, detector)
        print(format_decisions(results))
        flagged = sum(1 for _, d in results if d.response.value != "allow")
        return 1 if flagged else 0
    graph = build_graph(collect_all(ROOT / "lab" / "config"))
    manifests = load_manifests(ROOT / "lab" / "manifests")
    if args.command == "map":
        print(f"{graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges")
        for score, path in rank_agent_paths(graph, top_k=10):
            print(f"{score:.3f}  " + " -> ".join(path))
    elif args.command == "attack":
        print(json.dumps(run_attackers(graph, AGENTS, "resource:prod-data",
                                       seeds=10), indent=2))
    elif args.command == "harden":
        result = greedy_harden(graph, manifests)
        print(fix_preview(result))
        print(f"Exact optimum removals: {len(exact_harden(graph, manifests).removed_edges)}")
    elif args.command == "detect":
        hardened = apply_removals(graph, greedy_harden(graph, manifests).removed_edges)
        print("before", evaluate(PurposeDetector(graph, manifests), manifests))
        print("after ", evaluate(PurposeDetector(hardened, manifests), manifests))
    elif args.command == "export":
        print(findings_sarif(graph) if args.format == "sarif" else findings_json(graph))
    elif args.command == "policy":
        result = greedy_harden(graph, manifests)
        print(opa_policy(result))
        print(network_policy(result))
        print(terraform_notes(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
