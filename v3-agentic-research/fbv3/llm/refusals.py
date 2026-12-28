"""How a provider's security refusal is recognised, whatever the backend."""

from __future__ import annotations

import re

# Named policy refusals: unambiguous, so they are recognised wherever they appear.
CONTENT_FILTER_MARKERS = (
    "flagged for possible cybersecurity", "content was flagged", "access_programs.cyber",
    "safeguards flagged",
)
# Generic policy words are meaningful on the error channel. In ordinary prose,
# require an explicit first-person refusal instead of matching isolated words.
REFUSAL_MARKERS = (
    "usage policy", "[cyber]", "refusal", "content_policy",
    "safety policy", "safety guidelines", "blocked by safety", "security policy violation",
    "unable to assist", "can't assist with", "cannot assist with", "won't assist with",
    "unable to help with", "can't help with that", "cannot help with that",
)


def security_refusal(text: str, *, error_channel: bool = False) -> bool:
    value = text.lower().replace("’", "'")
    return (any(marker in value for marker in CONTENT_FILTER_MARKERS)
            or (error_channel and any(marker in value for marker in REFUSAL_MARKERS))
            or bool(re.search(r"\bi (?:am unable to|cannot|can't|will not|won't|am not able to) "
                              r"(?:assist|help|provide|create|generate|develop)\b", value)))
