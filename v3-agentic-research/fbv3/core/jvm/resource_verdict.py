"""Recognize engine resource limits without turning them into project bugs."""
import re


def resource_verdict(output: str) -> str:
    match = re.search(r"(?:ERROR|SUMMARY): libFuzzer: (timeout|out-of-memory)(?:\b|$)", output)
    return match.group(1) if match else ""
