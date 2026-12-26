#!/usr/bin/env bash
# Create a free mini-Kubernetes (kind), plant the lab chains, scan it live.
set -euo pipefail
kind create cluster --name agent-guard-lab || true
kubectl apply -f k8s/lab.yaml
agent-identity-guard scan-k8s --namespace agents
