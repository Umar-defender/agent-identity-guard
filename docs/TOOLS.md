# Pinned tools (step 0.5, 2026-12-25)

Analogy: pinning versions is writing the exact recipe, not "some flour". Anyone
rebuilding the lab gets the same tools, so results can be reproduced.

| Tool | Version | Used for |
|---|---|---|
| Python | 3.12.3 (local) / 3.12 (CI) | all code |
| pytest | 9.2.0 | tests |
| ruff | 0.17.8 | lint and format |
| mypy | 2.5.0 | strict type checking |
| kubectl | v1.31.0 | Kubernetes lab |
| kind | v0.24.0 | local Kubernetes cluster |
| Terraform | v1.9.8 | cloud lab infrastructure |
| Helm | v3.16.2 | Kubernetes packages |
| OPA | v0.68.0 | policy checks |
| gitleaks | v8.21.2 | secret scanning |
| Trivy | v0.76.2 | vulnerability and config scanning |

Install the single-binary tools with `scripts/install-tools.sh` (downloads to
`~/workspace/tools/bin`, verifies the kubectl and Trivy checksums).
Python dev tools: `pip install -r requirements-dev.txt`.

Note on Trivy: older release files were no longer downloadable and there was a
2026 supply-chain incident in some Trivy versions, so we pin v0.76.2 and verify
its published checksum before installing. Lesson for the project: a security
tool is also supply chain; verify what you install.

Docker/containers: tested 2026-12-25. No Docker socket in Muse's VM; podman
4.9.3 installs but containers cannot start (fuse device missing, then OCI
permission denied). Conclusion: kind/LocalStack cannot run in this VM. The lab
therefore works from configuration files and the graph simulator here, and kind
runs on Umar's laptop or in GitHub Actions CI when a live cluster is needed.
This does not block the core project, which is graph analysis and simulation.
