import base64
import sys
from collections import OrderedDict

import pytest

from fbv3.jvm import branch_context


def context(operand):
    return "0\t21\t" + base64.b64encode(operand.encode()).decode() + "\n1\t153\t\n"


@pytest.fixture
def isolated_cache(monkeypatch):
    monkeypatch.setattr(branch_context, "_CACHE", OrderedDict())
    monkeypatch.setattr(branch_context, "_CACHE_BYTES", 0)
    calls = []
    original = branch_context._decode
    def decode(*args):
        calls.append(args)
        return original(*args)
    monkeypatch.setattr(branch_context, "_decode", decode)
    return calls


def test_instruction_cache_returns_fresh_values_and_checks_branch_identity(isolated_cache):
    raw = context("slot=1 count:I")
    first = branch_context.decode(raw, 1, 153)
    first[0]["operand"] = "changed"
    assert branch_context.decode(raw, 1, 153)[0]["operand"] == "slot=1 count:I"
    assert len(isolated_cache) == 1
    for instruction, opcode in ((2, 153), (1, 154)):
        with pytest.raises(ValueError, match="does not end"):
            branch_context.decode(raw, instruction, opcode)
    assert len(isolated_cache) == 3
    assert len(branch_context._CACHE) == 1


def test_instruction_cache_evicts_by_total_bytes_and_skips_oversized_values(isolated_cache, monkeypatch):
    branch_context.decode(context("first"), 1, 153)
    bound = branch_context._CACHE_BYTES + sys.getsizeof(branch_context._CACHE) + 64
    monkeypatch.setattr(branch_context, "MAX_CACHED_CONTEXT_BYTES", bound)
    branch_context.decode(context("second"), 1, 153)
    assert branch_context._CACHE_BYTES + sys.getsizeof(branch_context._CACHE) <= bound
    assert len(branch_context._CACHE) == 1
    branch_context.decode(context("first"), 1, 153)
    assert len(isolated_cache) == 3
    monkeypatch.setattr(branch_context, "MAX_CACHED_CONTEXT_BYTES", 1)
    for _ in range(2):
        branch_context.decode(context("oversized"), 1, 153)
    assert len(isolated_cache) == 5
    assert all(key[0] != context("oversized") for key in branch_context._CACHE)
