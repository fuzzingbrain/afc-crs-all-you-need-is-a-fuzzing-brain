"""Derive cited Security Proxy proposals from an unchanged source snapshot."""

from __future__ import annotations

import json
from pathlib import Path

from fbv3 import policy, prompts


def run(task, store, pool, workspace, *, run_id: str, run_dir: Path) -> dict:
    source = workspace.path("src")
    proxy = policy.proxy_path(task.project, task.triage)
    contract = policy.load_policy(proxy, source, task.project)
    repository = contract.get("repository") or policy.repository_name(source)
    evidence = {"repository": repository, "existing_rule_ids": [r.get("id", "") for r in contract["rules"] if isinstance(r, dict)],
                "active_rules": contract["active_rules"], "inactive_rules": contract["inactive_rules"],
                "recent_feedback": policy.feedback_for(proxy)[-20:]}
    system, prompt = prompts.policy_analyst(project=task.project, evidence=evidence)
    result = pool.run("policy_analyst", scope="policy", system=system, task=prompt,
        tools=prompts.ROLE_TOOLS["policy_analyst"], session_root=workspace.path("sessions"), subject=task.project,
        ctx={"container": workspace.container, "ws_root": str(workspace.root), "run_id": run_id,
             "security_proxy": str(proxy), "repository": repository,
             "existing_policy_rule_ids": evidence["existing_rule_ids"]})
    submitted = {}
    if result.session_id:
        try:
            submitted = json.loads((result.out_dir / "policy_candidates.json").read_text())
        except (OSError, ValueError):
            pass
    rules = submitted.get("rules")
    outcomes = policy.propose_rules(proxy, task.project, source, rules) if isinstance(rules, list) else []
    from fbv3.source import git_metadata
    summary = {"status": "completed" if isinstance(rules, list) and not any(r["status"] == "rejected" for r in outcomes) else "incomplete",
               "session_id": result.session_id, "session_status": result.status,
               "proxy": str(proxy), "repository": repository, "notes": submitted.get("notes", ""),
               "proposals": outcomes, "source": "shared/src", "source_version": git_metadata(source)}
    destination = Path(run_dir) / "results/policy/derivation.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    store.emit("policy_derived", **summary)
    return summary
