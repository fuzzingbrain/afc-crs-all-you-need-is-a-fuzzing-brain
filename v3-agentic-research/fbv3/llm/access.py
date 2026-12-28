"""Which credentials an agent session gets, so that it is paid the way the user picked.

The ``claude`` and ``codex`` CLIs run with their own stored subscription login. Both
prefer a key they find in the environment, so every API-key and endpoint variable is
removed from a session's environment; only an agent that works for a model service
gets the key of that service.
"""

from __future__ import annotations

import os
import subprocess

API_KEY_ENV = "FBV3_API_KEY"  # of a cloud API, or of a local model service that wants one

API_ENV_VARS = (
    API_KEY_ENV,
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_ORG_ID",
    "CODEX_API_KEY",
    "AZURE_OPENAI_API_KEY",
    # Upstream policy lookups may use these on the orchestrator. They are not
    # needed by reasoning sessions or workspace commands.
    "GH_TOKEN",
    "GITHUB_TOKEN",
)


class SubscriptionError(RuntimeError):
    """A backend would not run on a subscription login."""


def scrubbed_env(base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    for name in API_ENV_VARS:
        env.pop(name, None)
    # Never inherit the wiring of a parent Claude Code session (this code is
    # often developed from inside one).
    for name in list(env):
        if name.startswith("CLAUDE_CODE_") or name.startswith("CLAUDECODE"):
            env.pop(name, None)
    return env


def api_key() -> str:
    key = os.environ.get(API_KEY_ENV, "")
    if any(ord(char) < 33 or ord(char) > 126 for char in key):
        from fbv3.common.config import ConfigError
        raise ConfigError(f"{API_KEY_ENV} must contain only visible ASCII characters")
    return key


def redact(value, key: str):
    """Prevent a service echoing its credential into saved model evidence."""
    if not key:
        return value
    if isinstance(value, str):
        return value.replace(key, "[REDACTED]")
    if isinstance(value, dict):
        return {redact(k, key): redact(v, key) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(item, key) for item in value]
    return value


def run_program(argv: list[str], timeout: float) -> tuple[int, str]:
    """Ask one of the CLIs about its login or its version."""
    try:
        proc = subprocess.run(argv, env=scrubbed_env(), capture_output=True, text=True, timeout=timeout,
                              check=False, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 127, f"{argv[0]}: not installed"
    except subprocess.TimeoutExpired:
        return 124, f"{' '.join(argv)}: timed out"
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
