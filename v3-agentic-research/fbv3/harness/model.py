"""What is tested, how far its harness got, and every version of that harness.

    LogicGroup      what to test; never changes once chosen (LG for short)
    Harness         one LG's progress in this run
    HarnessVersion  one revision of the code and everything built from it

The store holds the only copy of the state: every step changes a ``Harness`` and
saves it. A harness whose status is no longer ``pending`` never changes status.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

PENDING, ACCEPTED, FAILED, DEFERRED = STATUSES = ("pending", "accepted", "failed", "deferred")
WRITE, BUILD, ADVERSARIAL_PROBING, CHANGE = "write", "build", "adversarial_probing", "change"  # what a pending harness does next


@dataclass(frozen=True)
class LogicGroup:
    name: str
    entry_functions: tuple[str, ...]
    core_functions: tuple[str, ...] = ()
    description: str = ""
    related_file_paths: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict) -> "LogicGroup":
        return cls(name=data["name"], entry_functions=tuple(data["entry_functions"]),
                   core_functions=tuple(data.get("core_functions") or ()),
                   description=data.get("description") or "",
                   related_file_paths=dict(data.get("related_file_paths") or {}))

    def to_dict(self) -> dict:
        return {**asdict(self), "entry_functions": list(self.entry_functions),
                "core_functions": list(self.core_functions)}


@dataclass
class HarnessVersion:
    number: int
    path: str = ""  # where the source goes, relative to the project root
    source_path: str = ""  # the saved source on the host
    source_root: str = ""  # directory the layout of several harness files is relative to
    extra_sources: list[str] = field(default_factory=list)
    notes: str = ""  # what its writer says the build needs
    binary: str = ""
    base: str = ""  # what its project image starts from, as the build agent chose it
    install: str = ""  # the commands that installed what its build needs
    image: str = ""  # the project image: it was built there and runs there
    build_image: str = ""  # only for a target the user built elsewhere than it runs
    recipe: str = ""  # the saved build script on the host
    builds: dict[str, str] = field(default_factory=dict)  # sanitizer -> output directory on the host
    corpus_dirs: list[str] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    qualified: bool = False  # met the submission threshold after its smoke run
    disqualified: str = ""  # why it lost that standing; empty while it holds
    adversarial_probing_log: list[dict] = field(default_factory=list)  # what each Adversarial Probing round on it came to: round, outcome, reason
    dict_file: str = ""  # container path under /out
    seed_corpus_zip: str = ""

    @property
    def built_in(self) -> str:
        return self.build_image or self.image

    @property
    def eligible(self) -> bool:
        return self.qualified and not self.disqualified

    @property
    def sources(self) -> list[Path]:
        return [Path(p) for p in (self.source_path, *self.extra_sources) if p]

    @property
    def paths(self) -> list[str]:
        """Where the sources are compiled, relative to the project root; further files lie beside the first."""
        return [self.path, *[Path(p).name for p in self.extra_sources]]


@dataclass
class Harness:
    name: str  # directory-safe and unique in the run
    lg: LogicGroup | None = None  # None: a fuzz target the user already had
    status: str = PENDING
    stage: str = ""
    reason: str = ""
    next_step: str = WRITE
    research: dict | None = None  # the accepted API research
    recipe: dict | None = None  # the recipe that last built it
    feedback: str = ""  # what its next session has to know
    conversation: dict = field(default_factory=dict)
    conversation_image: str = ""  # where its last session ran; empty: the workspace image
    rounds_before_adversarial_probing: int = 0
    adversarial_probing_rounds: int = 0
    last_good_build: int | None = None
    versions: list[HarnessVersion] = field(default_factory=list)
    sanitizer: str = "address"  # the build that is fuzzed
    about: str = ""  # description of a target that has no LG
    entry_names: tuple[str, ...] = ()  # entries of a target that has no LG
    pinned: int | None = None  # set by ``at``; never stored

    # -- versions ---------------------------------------------------------------

    @property
    def project_image(self) -> str:
        """Where work on it happens once it was built; empty before that."""
        built = self.version(self.last_good_build)
        return built.image if built else ""

    def version(self, number: int | None) -> HarnessVersion | None:
        return next((v for v in self.versions if v.number == number), None)

    def add_version(self, **fields) -> HarnessVersion:
        self.versions.append(HarnessVersion(number=len(self.versions) + 1, **fields))
        return self.versions[-1]

    @property
    def best_build(self) -> int | None:
        """The latest version that met the submission threshold and still stands."""
        return next((v.number for v in reversed(self.versions) if v.eligible), None)

    @property
    def final(self) -> HarnessVersion:
        found = self.version(self.best_build)
        if found is None:
            raise ValueError(f"{self.name} has no version that met the submission threshold")
        return found

    def at(self, number: int) -> "Harness":
        """This harness as version ``number``, for work on a crash that version had."""
        if self.version(number) is None:
            raise ValueError(f"{self.name} has no version {number}")
        return replace(self, pinned=number)

    # -- the version in use: the pinned one, else the final one --------------------

    @property
    def used(self) -> HarnessVersion:
        return self.final if self.pinned is None else self.version(self.pinned)

    @property
    def usable(self) -> bool:
        return self.status == ACCEPTED and self.best_build is not None and self.sanitizer in self.final.builds

    @property
    def binary(self) -> str:
        return self.used.binary

    @property
    def runtime_out(self) -> Path:
        return Path(self.used.builds[self.sanitizer])

    @property
    def coverage_out(self) -> Path | None:
        saved = self.used.builds.get("coverage")
        return Path(saved) if saved else None

    @property
    def description(self) -> str:
        return self.lg.description if self.lg else self.about

    @property
    def entries(self) -> tuple[str, ...]:
        return self.lg.entry_functions if self.lg else self.entry_names

    def source_layout(self) -> dict[str, Path]:
        from fbv3.harness.build.sources import source_layout
        root = self.used.source_root
        return source_layout(self.used.sources, Path(root) if root else None)

    def own_names(self) -> list[str]:
        """Names that belong to the harness itself, not the library (for signatures)."""
        return list(dict.fromkeys([self.binary, *[p.stem for p in self.used.sources]]))

    # -- storage ------------------------------------------------------------------

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("pinned")
        return {**data, "lg": self.lg.to_dict() if self.lg else None,
                "entry_names": list(self.entry_names), "best_build": self.best_build}

    @classmethod
    def from_dict(cls, data: dict) -> "Harness":
        data = {k: v for k, v in data.items() if k != "best_build"}
        return cls(**{**data, "lg": LogicGroup.from_dict(data["lg"]) if data.get("lg") else None,
                      "entry_names": tuple(data.get("entry_names") or ()),
                      "versions": [HarnessVersion(**v) for v in data.get("versions") or []]})
