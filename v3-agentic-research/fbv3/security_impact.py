"""Evidence required to turn a real software defect into a security report."""

from __future__ import annotations

CHECKS = frozenset(("attacker_control", "production_path", "security_consequence", "feasibility"))
IMPACTS = frozenset(("memory_corruption", "information_disclosure", "denial_of_service",
                    "code_execution", "authorization_bypass", "integrity_violation"))
FIELDS = ("attacker_input", "entry_point", "trust_boundary", "preconditions", "observed_effect", "limitations")


def validate(value: dict) -> dict:
    """Validate the review's meaning independently of the model's verdict."""
    if not isinstance(value, dict):
        raise ValueError("security impact review must be an object")
    if value.get("decision") not in ("demonstrated", "credible", "needs_review", "not_security"):
        raise ValueError("decision must be demonstrated, credible, needs_review, or not_security")
    for field in FIELDS:
        if not isinstance(value.get(field), str) or not value[field].strip():
            raise ValueError(field + " needs a concrete explanation")
    impacts = value.get("impact_types")
    if not isinstance(impacts, list) or any(not isinstance(item, str) or item not in IMPACTS for item in impacts):
        raise ValueError("impact_types contains an unknown security consequence")
    checks = value.get("checks")
    if not isinstance(checks, dict) or set(checks) != CHECKS:
        raise ValueError("attacker_control, production_path, security_consequence, and feasibility are required")
    for name, item in checks.items():
        if (not isinstance(item, dict) or item.get("verdict") not in ("pass", "fail", "unknown")
                or not isinstance(item.get("evidence"), str) or not item["evidence"].strip()):
            raise ValueError(name + " needs a verdict and evidence")
        citations = item.get("citations")
        if (not isinstance(citations, list) or any(not isinstance(c, str) or not c.strip() for c in citations)
                or item["verdict"] != "unknown" and not citations):
            raise ValueError(name + " needs source citations")
    if value["decision"] in ("demonstrated", "credible") and (not impacts or
            any(item["verdict"] != "pass" for item in checks.values())):
        raise ValueError("a positive security decision needs an impact type and four passing checks")
    if value["decision"] == "not_security" and not any(item["verdict"] == "fail" for item in checks.values()):
        raise ValueError("not_security needs an evidenced failed check")
    return value


def passed(value) -> bool:
    try:
        validate(value)
    except (ValueError, TypeError):
        return False
    return value["decision"] in ("demonstrated", "credible")
