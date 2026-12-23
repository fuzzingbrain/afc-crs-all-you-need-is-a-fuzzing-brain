"""Versioned report examples derived from the published verification policy.

These names intentionally do not come from implementation constants. Removing
a required check in the product must not silently change the test's premise.
"""


def security_review():
    return {"decision": "credible", "impact_types": ["memory_corruption"],
        "attacker_input": "The serialized record bytes supplied by a caller.",
        "entry_point": "The documented record parser.", "trust_boundary": "Untrusted bytes enter the library.",
        "preconditions": "Normal parser initialization and a crafted record.",
        "observed_effect": "The retained replay identifies an out-of-bounds memory access.",
        "limitations": "Code execution has not been demonstrated.",
        "checks": {name: {"verdict": "pass", "evidence": "The public parser consumes the retained input.",
            "citations": ["/src/parser.c:7", "/ws/state/reproducer/reproduce.sh:1"]} for name in
            ("attacker_control", "production_path", "security_consequence", "feasibility")}}


def verification_evidence():
    def checked():
        return {"verdict": "pass", "evidence": "Reviewed the original source and calling contract.",
                "citations": ["parser.c:7"]}
    return {"verification_version": 5, "basic_verified": True, "production_verified": True, "input_sha256": "b" * 64,
            "evidence_packaging": {"complete": True},
        "path_audit": {"principles": {name: checked() for name in ("P1", "P2", "P3", "P4")}},
        "production_review": {"bundle_sha256": "a" * 64, "checks": {name: checked() for name in
            ("public_entry", "api_contract", "unchanged_target", "authentic_fault")}},
        "stable_replay": {"passed": True}, "security_gate": {"decision": "in_scope"},
        "security_impact": {**security_review(), "bundle_sha256": "a" * 64, "input_sha256": "b" * 64},
        "upstream_lookup": {"repository": "example/project", "queries": [
            'repo:example/project is:issue "parse"', 'repo:example/project is:pr "parse"'],
            "candidates": [], "error": ""}}
