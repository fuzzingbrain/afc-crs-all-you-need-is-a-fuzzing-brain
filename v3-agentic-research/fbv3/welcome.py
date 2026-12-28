"""The screen setup ends with: the logo, what was checked, and the next command."""

from __future__ import annotations

import os
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fbv3.common import constants

LOGO = (
    (202, "███████╗██╗   ██╗███████╗███████╗██╗███╗   ██╗ ██████╗ "),
    (208, "██╔════╝██║   ██║╚══███╔╝╚══███╔╝██║████╗  ██║██╔════╝ "),
    (208, "█████╗  ██║   ██║  ███╔╝   ███╔╝ ██║██╔██╗ ██║██║  ███╗"),
    (214, "██╔══╝  ██║   ██║ ███╔╝   ███╔╝  ██║██║╚██╗██║██║   ██║"),
    (214, "██║     ╚██████╔╝███████╗███████╗██║██║ ╚████║╚██████╔╝"),
    (220, "╚═╝      ╚═════╝ ╚══════╝╚══════╝╚═╝╚═╝  ╚═══╝ ╚═════╝ "),
    (130, "         ██████╗ ██████╗  █████╗ ██╗███╗   ██╗"),
    (166, "         ██╔══██╗██╔══██╗██╔══██╗██║████╗  ██║"),
    (172, "         ██████╔╝██████╔╝███████║██║██╔██╗ ██║"),
    (172, "         ██╔══██╗██╔══██╗██╔══██║██║██║╚██╗██║"),
    (178, "         ██████╔╝██║  ██║██║  ██║██║██║ ╚████║"),
    (180, "         ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝"),
)
GREEN, RED, GREY, BOLD = "32", "31", "90", "1"
MIN_FREE_GB = 2
EXAMPLE = "https://github.com/zserge/jsmn.git"
MODELS = {"local": "Local model", "claude": "Claude", "codex": "Codex"}


def _models() -> dict[str, tuple[bool, str]]:
    """Which of the three ways to reach a model work, asked at the same time. `doctor` tells the full reasons."""
    from fbv3.common.config import AgentsConfig, ChatModelConfig, LOCAL_MODEL_URL, local_address
    from fbv3.llm import routing
    agents = AgentsConfig(chat=ChatModelConfig(base_url=local_address(LOCAL_MODEL_URL)))

    def local() -> tuple[bool, str]:
        try:
            return True, routing.check("local", agents, constants.LOGIN_CHECK_SECONDS).split(";")[0]
        except OSError:  # nothing answers there
            return False, f"no server at {LOCAL_MODEL_URL}"
        except Exception as exc:  # noqa: BLE001 -- a server that answers but cannot be used says why
            return False, " ".join(str(exc).split())[:160]

    def subscription(name: str) -> tuple[bool, str]:
        try:
            return True, routing.check(name, agents, constants.LOGIN_CHECK_SECONDS).partition(": ")[2].partition(";")[0]
        except Exception as exc:  # noqa: BLE001 -- whatever the reason, this one cannot be used now
            return False, "not installed" if "not installed" in str(exc) else "not logged in"
    with ThreadPoolExecutor(1 + len(routing.SUBSCRIPTIONS)) as workers:
        found = {"local": workers.submit(local), **{name: workers.submit(subscription, name) for name in routing.SUBSCRIPTIONS}}
        return {name: result.result() for name, result in found.items()}


def _connect() -> list[tuple[str, str]]:
    """How to connect each model, in the commands of this installation."""
    from fbv3.common.config import LOCAL_MODEL_URL
    from fbv3.common.display import cli_command
    from fbv3.llm.access import API_KEY_ENV
    toolbox = bool(os.environ.get("FBV3_HOST_WORKSPACE"))
    return [("Claude", cli_command("login", "claude") if toolbox else "claude auth login"),
            ("Codex", cli_command("login", "codex") if toolbox else "codex login"),
            ("Local model", cli_command("doctor", "--backend", "local", "--local-url", LOCAL_MODEL_URL)),
            ("Cloud API", f"put the key in {API_KEY_ENV}, then use --backend api --api-model claude-... or gpt-...")]


def show() -> None:
    from fbv3.commands import _effective_engine_resources
    from fbv3.common.display import cli_command
    from fbv3.common.sandbox import docker
    terminal = sys.stdout.isatty()
    colour = terminal and not os.environ.get("NO_COLOR")
    try:
        "█✓✗".encode(sys.stdout.encoding or "ascii")
        plain = not terminal and os.environ.get("FBV3_COMMAND_SHELL") == "powershell"  # it re-encodes what it pipes
    except UnicodeEncodeError:
        plain = True

    def paint(code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if colour else text

    def line(mark: str, name: str, detail: str) -> None:
        sign, code = {"yes": ("[ok]" if plain else "✓", GREEN), "no": ("[no]" if plain else "✗", RED), "unused": ("-", GREY)}[mark]
        print(f"  {paint(code, sign)} {name:<17} {paint(GREY, detail) if mark == 'unused' else detail}")

    print("Checking the models; this can take a minute.", flush=True)
    models = _models()
    connected = [name for name, (works, _) in models.items() if works]
    memory, cpus = _effective_engine_resources(docker.engine_info())
    free = shutil.disk_usage(Path.cwd()).free / 1024 ** 3
    space = free >= MIN_FREE_GB

    print()
    for code, row in LOGO if not plain else ((214, "FuzzingBrain"),):
        print("  " + paint(f"38;5;{code}", row.rstrip()))
    print()
    line("yes", "Docker", f"{memory / 1024 ** 3:.0f} GB memory, {cpus:g} CPUs")
    line("yes", "Workspace image", "ready")
    line("yes" if space else "no", "Disk", f"{free:.0f} GB free" + ("" if space else "; a scan needs several GB"))
    for name, (works, detail) in models.items():
        line("yes" if works else "unused", MODELS[name], detail + (" (optional)" if connected and not works else ""))
    if not connected:
        line("no", "Model", "none connected")
    print()
    subscriptions = [name for name in connected if name != "local"]
    chosen = ",".join(subscriptions) or "local"
    scan = cli_command("scan", EXAMPLE, "--language", "c", "--backend", chosen, "--time-limit", "20m")
    if connected and space:
        print(f"  {paint(f'{BOLD};{GREEN}', 'Ready to go!')}\n  {scan}\n")
        return
    print("  " + paint(BOLD, "Installed, but not ready yet:"))
    if not space:
        print("  Free some disk space.")
    if not connected:
        print("  Connect one model:")
        for name, command in _connect():
            print(f"    {name:<12} {command}")
    print(f"  Then start:\n    {scan}\n")
