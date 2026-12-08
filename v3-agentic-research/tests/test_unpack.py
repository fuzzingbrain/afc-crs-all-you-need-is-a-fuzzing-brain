import io
import json

import pytest

from fbv3 import budget, bundles, cli, replay, triage, unpack
from fbv3.config import ConfigError


def archive(tmp_path):
    root = tmp_path / "run"
    triage._json(root / "result.json", {"run_id": "r", "status": "completed"})
    (root / "report.md").write_text("# report\n")
    (root / "results").mkdir()
    (root / "results/poc.bin").write_bytes(b"preserved")
    return bundles.export_bundle(root)


def test_unpack_verifies_and_refuses_existing_destination(tmp_path, capsys):
    source = archive(tmp_path)
    destination = tmp_path / "unpacked 中文"
    assert cli.main(["unpack", str(source), "-o", str(destination), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["run_id"] == "r" and result["directory"] == str(destination)
    assert (destination / "results/poc.bin").read_bytes() == b"preserved"
    with pytest.raises(ConfigError, match="already exists"):
        unpack.unpack(source, destination)
    source.write_bytes(b"not an archive")
    with pytest.raises(ConfigError, match="verify bundle"):
        unpack.unpack(source, tmp_path / "bad")
    assert not (tmp_path / "bad").exists()


def test_hashing_large_members_honors_the_whole_operation_deadline(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(budget.time, "monotonic", lambda: clock[0])
    class SlowReader(io.BytesIO):
        def read(self, size=-1):
            value = super().read(size)
            clock[0] += 2
            return value
    with pytest.raises(budget.BudgetExpired):
        bundles._digest(SlowReader(b"x" * (4 * 1024 * 1024)), deadline=3)


def test_cancelled_extraction_removes_partial_staging(tmp_path, monkeypatch):
    source = archive(tmp_path)
    calls = [0]
    def expired(*args, **kwargs):
        calls[0] += 1
        if calls[0] == 3:
            raise budget.BudgetExpired("test deadline")
        return 1
    monkeypatch.setattr(replay, "remaining_timeout", expired)
    destination = tmp_path / "incomplete"
    with pytest.raises(budget.BudgetExpired):
        replay._extract(source, destination, deadline=123)
    assert not destination.exists()
    assert not list(tmp_path.glob(".fbv3-extract-*"))
