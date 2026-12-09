"""Versioned report examples derived from the published verification policy.

These names intentionally do not come from implementation constants. Removing
a required check in the product must not silently change the test's premise.
"""


def verification_evidence():
    def checked():
        return {"verdict": "pass", "evidence": "Reviewed the original source and calling contract.",
                "citations": ["parser.c:7"]}
    return {"verification_version": 3, "basic_verified": True, "production_verified": True,
        "path_audit": {"principles": {name: checked() for name in ("P1", "P2", "P3", "P4")}},
        "production_review": {"checks": {name: checked() for name in
            ("public_entry", "api_contract", "unchanged_target", "authentic_fault")}},
        "stable_replay": {"passed": True}, "security_gate": {"decision": "in_scope"},
        "upstream_lookup": {"repository": "example/project", "queries": [
            'repo:example/project is:issue "parse"', 'repo:example/project is:pr "parse"'],
            "candidates": [], "error": ""}}
