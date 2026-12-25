# Lab

Fake agents, mock tools and purpose manifests. All data is invented; no real
accounts, secrets or customer data. Containers cannot run in Muse's VM, so the
lab is configuration-first: manifests and config files here, kind/LocalStack on
Umar's laptop or CI when a live cluster is needed.

Agents: sales, devops, report, support, data. Each manifest declares the job,
allowed tools/resources, normal volume and required tasks. Hardening must keep
every required task working; the detector judges actions against the manifest.
