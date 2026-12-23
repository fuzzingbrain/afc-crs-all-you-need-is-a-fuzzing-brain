"""Reads the upstream project's own security rules while the LGs are chosen.

Every scan does this. The agent reads the documents only when they changed since
the last time; the program then checks every quote, so nobody has to approve a rule.
A run that cannot read them goes on with the rules it has.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import threading
from pathlib import Path

from fbv3.discovery import policy
from fbv3.agent import prompts
from fbv3.agent.agents import DEFINED
from fbv3.common.files import atomic_text

logger = logging.getLogger(__name__)

DOCUMENT_SUFFIXES = {".md", ".rst", ".adoc", ".txt"}
DOCUMENT_NAMES = ("security", "readme", "contributing")
RESULT = "results/security_rules.json"
RULES_COPY = "results/security_rules.yaml"


def documents_digest(source: Path) -> str:
    """Changes whenever a document of the project changes."""
    digest = hashlib.sha256()
    for parent, directories, names in os.walk(source, followlinks=False):
        directories[:] = sorted(name for name in directories if name != ".git")
        for name in sorted(names):
            path = Path(parent) / name
            if ((path.suffix.lower() in DOCUMENT_SUFFIXES or name.lower().startswith(DOCUMENT_NAMES))
                    and path.is_file() and not path.is_symlink()):
                digest.update(path.relative_to(source).as_posix().encode() + b"\0")
                digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def outdated(contract: dict, documents: str) -> bool:
    if contract.get("documents_sha256") != documents:
        return True
    disabled = {rule.get("id") for rule in contract["rules"] if isinstance(rule, dict) and rule.get("disabled") is True}
    official = {rule.get("id") for rule in contract["rules"] if isinstance(rule, dict) and rule.get("origin") == "official"}
    return any(rule["id"] not in disabled | official for rule in contract["inactive_rules"])


class SecurityRules:
    """One background thread; ``ready`` is set once the rules of this run are settled."""

    def __init__(self, task, store, pool, workspace, *, run_id: str, run_dir: Path):
        self.task, self.store, self.pool, self.workspace = task, store, pool, workspace
        self.run_id, self.run_dir = run_id, Path(run_dir)
        self.ready = threading.Event()
        self.lgs_chosen = threading.Event()
        self._thread = threading.Thread(target=self._run, name="fbv3-security-rules")

    def start(self, image: str) -> "SecurityRules":
        self._image = image
        self._thread.start()
        return self

    def close(self) -> None:
        """Wait for the thread; the caller has stopped the pool."""
        self.lgs_chosen.set()
        if self._thread.ident is not None:
            self._thread.join()

    def _run(self) -> None:
        result = {"status": "incomplete", "read": False, "reason": ""}
        try:
            result.update(self._settle())
        except Exception as exc:  # noqa: BLE001 -- the run goes on with the rules it has
            result["reason"] = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                self._record(result)
            except Exception as exc:  # noqa: BLE001
                logger.warning("the upstream security rules could not be recorded: %s", exc)
            self.ready.set()

    def _settle(self) -> dict:
        source, path = self.workspace.path("src"), policy.proxy_path(self.task.project)
        if not source.is_dir() or not any(source.iterdir()):
            return {"status": "completed", "reason": "this run has no source to read"}
        documents = documents_digest(source)
        contract = policy.load_policy(path, source, self.task.project)
        if not outdated(contract, documents):
            policy.save_rules(path, self.task.project, source, None, documents=documents)
            return {"status": "completed", "reason": "the documents did not change since they were last read"}
        if self.pool.cfg.max_agents == 1:
            # With a single place the choice of LGs goes first.
            while not self.lgs_chosen.wait(1.0):
                if self.pool.stopped.is_set():
                    break
        found, reason = self._read()
        if found is None:
            return {"reason": reason}
        policy.save_rules(path, self.task.project, source, found, documents=documents)
        return {"status": "completed", "read": True}

    def _read(self) -> tuple[list | None, str]:
        ws = self.workspace
        limits = self.task.limits
        try:
            ws.start(self._image, memory_mb=limits.ws_memory_mb, cpus=limits.ws_cpus, pids=limits.ws_pids)
            system, prompt = prompts.security_rules_reader(project=self.task.project)
            session = self.pool.run("security_rules_reader", scope="security_rules", system=system, task=prompt,
                                    tools=DEFINED.tools("security_rules_reader"), session_root=ws.path("sessions"),
                                    subject=self.task.project,
                                    ctx={"container": ws.container, "ws_root": str(ws.root), "run_id": self.run_id})
        finally:
            ws.stop()
        try:
            return json.loads((session.out_dir / "security_rules.json").read_text())["rules"], ""
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None, session.error or "the agent handed in no result"

    def _record(self, result: dict) -> None:
        path = policy.proxy_path(self.task.project)
        rules = policy.load_policy(path, self.workspace.path("src"), self.task.project)
        active = rules["active_rules"]
        official = sum(rule.get("origin") == "official" for rule in active)
        result.update(file=str(path), official=official, local=len(active) - official, inactive=rules["inactive_rules"])
        copy = self.run_dir / RULES_COPY
        copy.parent.mkdir(parents=True, exist_ok=True)
        if path.is_file():
            shutil.copyfile(path, copy)
        atomic_text(self.run_dir / RESULT, json.dumps(result, indent=2, ensure_ascii=False) + "\n")
        self.store.emit("security_rules", **{key: result[key] for key in ("status", "read", "reason", "official", "local")})
        if result["status"] != "completed":
            logger.warning("the upstream security rules were not read: %s", result["reason"])


def line(result: dict) -> str:
    """One sentence for the reports."""
    if not result:
        return ""
    text = (f"{result.get('official', 0) + result.get('local', 0)} in use "
            f"({result.get('official', 0)} official, {result.get('local', 0)} read on this machine)")
    if result.get("status") != "completed":
        text += "; reading them did not finish: " + str(result.get("reason") or "unknown reason")
    return text
