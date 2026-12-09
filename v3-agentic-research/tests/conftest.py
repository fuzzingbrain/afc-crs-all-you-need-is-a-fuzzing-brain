"""Preserve evidence from real Docker acceptance independently of pytest cleanup."""

import pytest

from business_helpers import retain_acceptance_evidence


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
