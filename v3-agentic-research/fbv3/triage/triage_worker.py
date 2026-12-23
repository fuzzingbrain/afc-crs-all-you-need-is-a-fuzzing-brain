"""One report writer consuming the durable crash store while fuzzing continues."""

from __future__ import annotations

import logging
import threading
import time

from fbv3.common.time_limit import TimeLimitReached, ProviderRefusal, StageIncomplete

logger = logging.getLogger(__name__)


class TriageWorker:
    def __init__(self, task, store, pool, *, run_id, run_dir, source, rules_ready):
        self.task, self.store, self.pool = task, store, pool
        self.rules_ready = rules_ready  # the upstream security rules decide what is reported
        self.options = dict(run_id=run_id, run_dir=run_dir, source=source,
                            deadline=pool.deadline)
        self.attempted: set[str] = set()
        self.incomplete: list[str] = []
        self._producers_done = threading.Event()
        self._reviewing = False
        self._thread = None
        self._failure = None

    def __enter__(self):
        self._thread = threading.Thread(target=self._consume, name="fbv3-triage")
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, traceback):
        # An unfinished stage ends normally: the crashes it found are still reviewed.
        failed = exc_type is not None and not issubclass(exc_type, (TimeLimitReached, StageIncomplete))
        if failed:
            self.pool.stopped.set()
        # Producers have joined. A final database scan cannot miss their last crash.
        self._producers_done.set()
        self.store.crashes_changed.set()
        self._thread.join()
        if exc_type is None and self._failure is not None:
            raise self._failure
        if exc_type is None and not self.pool.stopped.is_set() and self._next() is not None:
            what = "cost" if self.pool.agents_over.is_set() else "time"
            self.incomplete.append(f"the {what} limit was reached before every crash was reviewed; `fbv3 triage` continues")

    def idle(self) -> bool:
        """Whether triage has nothing to do: every crash is reviewed, or no agent may review any more."""
        return self.pool.agents_over.is_set() or not self._reviewing and self._next() is None

    def _available(self):
        deadline = self.options["deadline"]
        return not self.pool.over and (deadline is None or time.monotonic() < deadline)

    def _next(self):
        from fbv3.triage.triage import crashed_versions, finding_id, finding_priority, finding_queue, needs_retriage
        previous = {record["id"]: record for record in self.store.triages()}
        candidates = []
        for harness in crashed_versions(self.store):
            for crashes in finding_queue(self.store, harness, skip_ids=self.attempted):
                fid = finding_id(harness, crashes[0]["signature_short"])
                saved = previous.get(fid, {})
                if saved and not needs_retriage(saved):
                    continue
                candidates.append((finding_priority(saved, crashes), crashes[0]["created_at"], fid, harness))
        return min(candidates, key=lambda row: row[:3]) if candidates else None

    def _consume(self):
        from fbv3.triage.triage import TriageStage
        try:
            while self._available() and not self.rules_ready.wait(1.0):
                pass
            while self._available():
                # Clear before reading: a concurrent insert either appears in the
                # query or leaves the event set for the next pass.
                self.store.crashes_changed.clear()
                producers_done = self._producers_done.is_set()
                candidate = self._next()
                if candidate is None:
                    if producers_done:
                        return
                    self.store.crashes_changed.wait(1.0)
                    continue
                _, _, fid, harness = candidate
                self._reviewing = True
                self.attempted.add(fid)
                stage = TriageStage(self.task, self.store, self.pool, **self.options)
                try:
                    with self.store.working("triage", "Verify " + fid, target=harness.name):
                        stage.run(harness, only_id=fid)
                    if stage.interrupted:
                        self.incomplete.append(f"{fid}: report triage did not finish")
                except ProviderRefusal:
                    raise
                except Exception as exc:
                    self.incomplete.append(f"{fid}: {type(exc).__name__}: {exc}")
                    if isinstance(exc, TimeLimitReached):
                        return
                    logger.exception("report triage failed for %s", fid)
                finally:
                    self._reviewing = False
        except Exception as exc:
            # Exceptions in a thread must reach the run coordinator.
            self._failure = exc
            self.pool.stopped.set()
