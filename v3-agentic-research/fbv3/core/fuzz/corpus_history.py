"""Carry acknowledged replay order across content-addressed corpus imports."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from fbv3.common.files import atomic_text
from fbv3.core.fuzz.corpus_selection import REPLAY_FORMAT, committed_state, file_stamp
from fbv3.core.fuzz.coverage import measurement_key
from fbv3.triage.triage import sha256

logger = logging.getLogger(__name__)


def stage(parent: Path, destination: Path, *, run_root: Path, key: str, identity: str) -> dict:
    """Keep the parent's acknowledged state beside the compatible profile."""
    source = parent / "coverage" / ("selection-" + key + ".json")
    corpus = parent / "fuzz/global/corpus"
    try:
        if (not source.is_file() or source.is_symlink() or not source.resolve().is_relative_to(run_root)
                or not corpus.is_dir() or not corpus.resolve().is_relative_to(run_root)):
            return {}
        state = committed_state(json.loads(source.read_text()), identity)
        if not any(row[4] > 0 for row in state["files"].values()):
            return {}
        saved = destination / ("continued-selection-" + key + ".json")
        atomic_text(saved, json.dumps({"parent_corpus": str(corpus.resolve()), "state": state}) + "\n")
        return {"schedule_source": str(source), "schedule_sha256": sha256(saved),
                "schedule_generation": state["generation"]}
    except (OSError, ValueError, TypeError, KeyError) as exc:
        logger.info("previous corpus replay order is unavailable: %s", exc)
        return {}


class ImportHistory:
    def __init__(self, workspace: Path, binary: str):
        self.current: dict[str, list[int]] = {}
        self._parents: dict[Path, Path] = {}
        self.state = {}
        self.parent = None
        key = measurement_key("/ws/out/coverage/" + binary, "/ws/fuzz/global/corpus")
        self.destination = workspace / "coverage" / ("selection-" + key + ".json")
        saved = workspace / "coverage" / ("continued-selection-" + key + ".json")
        try:
            if self.destination.exists() or not saved.is_file() or saved.is_symlink() or not saved.resolve().is_relative_to(workspace.resolve()):
                return
            data = json.loads(saved.read_text())
            identity = sha256(workspace / "out/coverage" / binary)
            self.state = committed_state(data["state"], identity)
            self.parent = Path(data["parent_corpus"]).resolve()
        except (OSError, ValueError, TypeError, KeyError) as exc:
            logger.info("continued corpus replay order is unavailable: %s", exc)

    def observe(self, source: Path, target: Path, stamp: list[int] | None) -> None:
        if self.parent is None or stamp is None:
            return
        parent = self._parents.get(source.parent)
        if parent is None:
            parent = source.parent.resolve()
            self._parents[source.parent] = parent
        if parent != self.parent:
            return
        prior = self.state["files"].get(source.name)
        if not prior or prior[:4] != stamp or prior[4] <= 0:
            return
        # The importer hashes the actual copied bytes. Its destination may
        # already exist when multiple old corpus names contain identical data.
        try:
            row = [*file_stamp(target.stat()), prior[4]]
        except OSError:
            return
        previous = self.current.get(target.name)
        if previous is None or previous[4] < row[4]:
            self.current[target.name] = row

    def publish(self) -> int:
        if not self.current or self.destination.exists():
            return 0
        try:
            atomic_text(self.destination, json.dumps({"format": REPLAY_FORMAT,
                "identity": self.state["identity"], "generation": self.state["generation"],
                "files": self.current}, separators=(",", ":")) + "\n")
        except OSError as exc:
            logger.warning("could not retain optional corpus replay order: %s", exc)
            return 0
        return len(self.current)
