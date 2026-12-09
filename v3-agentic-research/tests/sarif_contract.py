"""Independent SARIF consumer using the immutable OASIS 2.1.0 errata schema."""

import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path

from jsonschema import Draft4Validator

SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def validate_sarif(document, path):
    raw = Path(path).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SCHEMA_SHA256, "the independent OASIS schema changed"
    schema = json.loads(raw)
    Draft4Validator.check_schema(schema)
    Draft4Validator(schema, format_checker=Draft4Validator.FORMAT_CHECKER).validate(document)
    for run in document["runs"] or []:
        # SARIF 2.1.0 section 3.14.27 requires this for nonempty results that
        # analyze text artifacts; the JSON schema cannot express that condition.
        if run.get("results"):
            assert run.get("columnKind") in {"unicodeCodePoints", "utf16CodeUnits"}, \
                "text findings need the SARIF column-counting convention"


def validate_if_selected(document):
    selected = os.environ.get("FBV3_TEST_SARIF_SCHEMA")
    if selected:
        validate_sarif(document, selected)


if __name__ == "__main__":
    destination = Path(sys.argv[1]).resolve()
    with urllib.request.urlopen(SCHEMA_URL, timeout=60) as response:
        content = response.read(1024 * 1024)
    assert hashlib.sha256(content).hexdigest() == SCHEMA_SHA256, "OASIS schema download did not match its pin"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(content)
    print(f"Verified OASIS SARIF schema: {destination}")
