"""Preserve evidence from real Docker acceptance independently of pytest cleanup."""

import pytest

from business_helpers import retain_acceptance_evidence


@pytest.fixture(autouse=True)
def isolate_unit_cases(request, monkeypatch, tmp_path_factory):
    """Unit cases set their own limits and never touch the user's data; real workloads keep the user's caps."""
    if not any(request.node.get_closest_marker(marker) for marker in ("docker", "agent", "browser")):
        for name in ("FBV3_RESOURCE_PROFILE", "FBV3_DOCKER_MEMORY_MB", "FBV3_DOCKER_CPUS"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))


@pytest.fixture(autouse=True)
def restore_constants():
    """A test may set a constant through ``flow_helpers.fixed``; the next one gets the real value again."""
    from fbv3.common import constants
    saved = dict(vars(constants))
    yield
    vars(constants).update(saved)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    if outcome.get_result().failed:
        item._fbv3_acceptance_failed = True


@pytest.fixture(autouse=True)
def retain_real_docker_evidence(request):
    if not request.node.get_closest_marker("docker") or "tmp_path" not in request.fixturenames:
        yield
        return
    root = request.getfixturevalue("tmp_path")
    yield
    archive = retain_acceptance_evidence(root, request.node.name,
        failed=getattr(request.node, "_fbv3_acceptance_failed", False))
    if archive:
        retained = getattr(request.config, "_fbv3_retained_evidence", [])
        retained.append(archive)
        request.config._fbv3_retained_evidence = retained


def pytest_terminal_summary(terminalreporter):
    for archive in getattr(terminalreporter.config, "_fbv3_retained_evidence", []):
        terminalreporter.write_line(f"Retained Docker acceptance evidence: {archive}")
