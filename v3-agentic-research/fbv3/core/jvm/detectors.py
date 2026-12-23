"""Report the hooks observed in the actual, retained Jazzer execution."""
from __future__ import annotations

import hashlib
import json
import re

FORMAT = "fbv3-jvm-detectors-v1"
PREFIX = "com.code_intelligence.jazzer.sanitizers."
_LOADED = re.compile(r"^INFO: Loaded ([0-9]{1,7}) hooks from ([A-Za-z_$][\w.$]{0,255})\s*$", re.MULTILINE)


def observe(output: bytes, *, image: str, runtime_sha256: str = "") -> dict:
    hooks = {}
    for count, name in _LOADED.findall(output.decode(errors="replace")):
        if int(count) > 0:
            hooks[name] = max(hooks.get(name, 0), int(count))
    return {"format": FORMAT, "status": "observed" if hooks else "unknown", "image": image,
            "runtime_sha256": runtime_sha256, "log_sha256": hashlib.sha256(output).hexdigest(),
            "loaded_hooks": [{"class": name, "count": count} for name, count in sorted(hooks.items())],
            "security_detectors": [name.removeprefix(PREFIX) for name in sorted(hooks) if name.startswith(PREFIX)],
            "limitation": "Hook loading does not establish target reachability or a production vulnerability."}


def guidance(value: dict) -> str:
    if value.get("format") != FORMAT or value.get("status") != "observed":
        return ""
    names = value.get("security_detectors", [])
    text = ("Actual Jazzer startup receipt: " + json.dumps({k: value[k] for k in
            ("image", "runtime_sha256", "log_sha256", "security_detectors")}) + ". "
            "These hooks were loaded in this runtime; loading is not proof that your input reached a sink. "
            "Jazzer can report security defects beyond memory errors. Use jvm_probe and inspect its actual fault and detector receipt. ")
    if "ReflectiveCall" in names or "Deserialization" in names:
        text += ("For attacker-controlled reflective loading or deserialization, the engine's existing jaz.Zer "
                 "honeypot can provide a fuzzing witness when the public API actually reaches it. "
                 "Inspect its real class hierarchy and constructors with inspect_jvm_class; select an input shape "
                 "that makes the target instantiate or use that type. A class-name lookup or a successfully parsed "
                 "container alone may never execute the canary. "
                 "Do not add that class to the project or production reproducer. ")
    if "ServerSideRequestForgery" in names:
        text += "A correctly typed, source-reachable network operation may produce a Jazzer SSRF finding. "
    return text + ("A detector canary alone does not prove real-world exploitability; production confirmation must "
                   "use ordinary project/JDK classes and an independently observed consequence.\n")
