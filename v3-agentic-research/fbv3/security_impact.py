"""Evidence required to turn a real software defect into a security report."""

from __future__ import annotations

import re

CHECKS = frozenset(("attacker_control", "production_path", "security_consequence", "feasibility"))
IMPACTS = frozenset(("memory_corruption", "invalid_memory_read", "information_disclosure", "denial_of_service",
                    "code_execution", "authorization_bypass", "integrity_violation"))
FIELDS = ("attacker_input", "entry_point", "trust_boundary", "preconditions", "observed_effect", "limitations")
IMPACT_LABELS = {"memory_corruption": "memory corruption", "invalid_memory_read": "invalid memory read",
                "information_disclosure": "information disclosure",
                "denial_of_service": "denial of service", "code_execution": "code execution",
                "authorization_bypass": "authorization bypass", "integrity_violation": "integrity violation"}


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


def not_security(value) -> bool:
    try:
        validate(value)
    except (ValueError, TypeError):
        return False
    return value["decision"] == "not_security"


def bound_to(value, *, input_sha256, bundle_sha256) -> bool:
    """The assessment must describe this exact input and reviewed application."""
    return (isinstance(value, dict) and isinstance(input_sha256, str) and
            isinstance(bundle_sha256, str) and bool(re.fullmatch(r"[0-9a-f]{64}", input_sha256)) and
            bool(re.fullmatch(r"[0-9a-f]{64}", bundle_sha256)) and
            value.get("input_sha256") == input_sha256 and value.get("bundle_sha256") == bundle_sha256)


def narrative(value) -> str:
    """Use the independent assessment as the report's authoritative impact."""
    try:
        validate(value)
    except (ValueError, TypeError):
        return "Independent security impact has not been established. The observed fault and original analysis are preserved in the evidence."
    lines = ["Independent assessment: " + value["decision"].replace("_", " ") + "."]
    if passed(value):
        lines.append("Supported consequences: " + ", ".join(IMPACT_LABELS[item] for item in dict.fromkeys(value["impact_types"])) + ".")
    lines.extend(label + ": " + value[key] for key, label in (
        ("observed_effect", "Observed effect"), ("attacker_input", "Attacker control"),
        ("entry_point", "Production entry"), ("trust_boundary", "Trust boundary"),
        ("preconditions", "Preconditions"), ("limitations", "Limitations")))
    return "\n\n".join(lines)


def record_narrative(record: dict) -> str:
    review = record.get("security_impact")
    production = record.get("production_review") or {}
    bound = bound_to(review, input_sha256=record.get("input_sha256"),
                     bundle_sha256=production.get("bundle_sha256") if isinstance(production, dict) else None)
    return narrative(review if bound else None)


def record_summary(record: dict, *, verified: bool) -> dict:
    value = record.get("security_impact")
    production = record.get("production_review") or {}
    bound = bound_to(value, input_sha256=record.get("input_sha256"),
                     bundle_sha256=production.get("bundle_sha256") if isinstance(production, dict) else None)
    return summary(value, verified=verified and bound, assessment_bound=bound)


def summary(value, *, verified: bool, assessment_bound: bool = False) -> dict:
    """Present the saved assessment without upgrading an unverified claim."""
    value = value if isinstance(value, dict) else {}
    decision = value.get("decision") if value.get("decision") in (
        "demonstrated", "credible", "needs_review", "not_security") else "needs_review"
    if decision == "not_security":
        try:
            validate(value)
        except (ValueError, TypeError):
            assessment_bound = False
        if not assessment_bound:
            decision = "needs_review"
    types = list(dict.fromkeys(item for item in value.get("impact_types", [])
                              if isinstance(item, str) and item in IMPACTS)) if isinstance(value.get("impact_types"), list) else []
    verified = bool(verified and passed(value))
    label = (decision.capitalize() + ": " + ", ".join(IMPACT_LABELS[item] for item in types) if verified else
             "Assessed as not security" if decision == "not_security" else "Needs independent review")
    return {"decision": decision, "types": types, "verified": verified, "label": label,
            **{key: value[key] if isinstance(value.get(key), str) else ""
               for key in ("observed_effect", "limitations")}}
