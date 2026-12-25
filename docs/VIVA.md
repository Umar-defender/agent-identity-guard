# Viva questions and honest answers
- Is this the first agent identity graph? No. BloodHound Entra Agents and
  Zscaler exist commercially. Ours is open, unified AWS+K8s+purpose, closed loop.
- Why graph? Chains cross systems; single views found 0 of 6 planted chains.
- How do you know hardening is smallest? Exact branch-and-bound proves 3 minimal.
- Did ML beat rules? No, tie at precision@10 0.64 on unseen environments.
- Are results real-world? No, simulated lab with assumed probabilities;
  sensitivity analysis shows dependence. Prototype, not certified product.
- Secret safety? Metadata only; schema rejects secret values; gitleaks in CI.
- What breaks first at scale? Path enumeration and exact search; greedy and
  sampling are the scaling path.
- Why purpose manifests? Hardening and detection need to know the job, or
  security breaks usability. Task success is always reported with attack success.
- Adaptive attacker? In-purpose mimicry flagged less after hardening because
  critical unlocks are gone; detector plus hardening together, not alone.
- Next step? Real collectors (boto3, K8s API), full paper reads, GNN/RL stretch.
