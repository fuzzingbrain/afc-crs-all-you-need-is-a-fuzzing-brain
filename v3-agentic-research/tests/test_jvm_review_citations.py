import json
import hashlib
import os
import shutil
from pathlib import Path

import pytest

from fbv3.jvm.review_citations import checked
from fbv3.tools import server


def test_review_cites_exact_frozen_harness_and_preserves_prior_submission(tmp_path, monkeypatch):
    source, build, session = tmp_path / "source", tmp_path / "build", tmp_path / "session"
    source.mkdir(); (build / "harness/fuzz").mkdir(parents=True); session.mkdir()
    (source / "Parser.java").write_text("class Parser {\n void parse() {}\n}\n")
    recipe = {"harness_path": "fuzz/Target.java", "harness_code": "class Target {\n void drive() {}\n}\n"}
    harness = build / "harness/fuzz/Target.java"
    harness.write_text(recipe["harness_code"])
    monkeypatch.setattr(server, "CTX", {"session_dir": str(session), "jvm": {
        "source": str(source), "project": "library", "recipe": recipe, "build_out": str(build / "out")}})
    citations = ["/src/library/Parser.java:2", "/ws/harness/fuzz/Target.java:2"]
    result = server.submit_jvm_review(True, "Checked actual entry and harness call.", citations)
    assert result["ok"]
    artifact = session / "out/jvm-review.json"; original = artifact.read_bytes()
    assert json.loads(original)["citations"] == ["library/Parser.java:2", citations[1]]
    for invalid in ([citations[1]], [citations[0], citations[1] + " (call)"],
                    [citations[0], "/ws/harness/../outside.java:1"],
                    [citations[0], "/ws/harness/fuzz/Missing.java:1"]):
        assert not server.submit_jvm_review(True, "Evidence", invalid)["ok"]
        assert artifact.read_bytes() == original
    harness.write_text("class Target {\n void changed() {}\n}\n")
    assert not server.submit_jvm_review(True, "Evidence", citations)["ok"]
    assert artifact.read_bytes() == original


def test_review_harness_citation_uses_recorded_source_encoding(tmp_path):
    source, harness = tmp_path / "source", tmp_path / "harness"
    source.mkdir(); harness.mkdir()
    (source / "A.java").write_text("class A {}\n")
    code = "// 中文\nclass Target {}\n"
    recipe = {"harness_path": "Target.java", "harness_code": code, "harness_encoding": "UTF-16LE"}
    (harness / "Target.java").write_bytes(code.encode("utf-16le"))
    assert checked(source, "library", recipe, harness,
        ["library/A.java:1", "/ws/harness/Target.java:1-2"])[1] == "/ws/harness/Target.java:1-2"


def test_review_can_cite_the_retained_unregistered_checking_api(tmp_path):
    from fbv3.jvm.review_citations import retain_property_api
    source, build = tmp_path / 'source', tmp_path / 'build'
    source.mkdir(); (build / 'harness').mkdir(parents=True)
    (source / 'A.java').write_text('class A {}\n')
    recipe = {'harness_path': 'Target.java', 'harness_code': 'class Target {}\n'}
    implementation = '5d5f46cfd918788e6458b2cb5a24df0123a9ffc0f2be282d74952ff158e8215a'
    retain_property_api(build, recipe, implementation)
    citation = '/ws/harness/fbv3-property-api/PropertyChecks.java:9'
    assert checked(source, 'library', recipe, build / 'harness', ['library/A.java:1', citation])[-1] == citation
    with pytest.raises(ValueError, match='upstream'):
        checked(source, 'library', recipe, build / 'harness', [citation])
    path = build / 'review-property-api/PropertyChecks.java'
    path.write_bytes(path.read_bytes() + b'// changed\n')
    with pytest.raises(ValueError, match='checked implementation'):
        checked(source, 'library', recipe, build / 'harness', ['library/A.java:1', citation])


@pytest.mark.docker
def test_real_netty_property_api_citation_is_bound_to_the_compiled_checker(tmp_path):
    selected = os.environ.get('FBV3_TEST_JVM_PROPERTY_REVIEW_RUN')
    if not selected:
        pytest.skip('set the completed real Netty numeric-API rebuild')
    root = Path(selected).resolve()
    source = json.loads((root / 'results/source.json').read_text())
    assert source['source_commit'] == '6416031822ea659beb0a684b16f15680b9282c78' and not source['source_dirty']
    original = root / 'builds/1'
    runtime = json.loads((original / 'runtime.json').read_text())
    build = tmp_path / 'build'
    shutil.copytree(original / 'harness', build / 'harness')
    shutil.copytree(original / 'out/fbv3-property-api', build / 'out/fbv3-property-api')
    citation = '/ws/harness/fbv3-property-api/PropertyChecks.java:9'
    upstream = 'netty/codec-http/src/main/java/io/netty/handler/codec/http/HttpObjectAggregator.java:64-78'
    result = checked(root / 'source', 'netty', runtime['recipe'], build / 'harness',
                     [upstream, citation], runtime_files=runtime['files'])
    assert result == [upstream, citation]
    from fbv3.jvm.review_citations import property_api_source
    api, implementation = property_api_source(runtime['recipe'], build / 'harness', runtime['files'])
    assert implementation == 'd9b3b4c72a1d41c48cba377835996c16ddaead1fb30820e984da8cbfac07a9f1'
    compiled = build / 'out/fbv3-property-api/fbv3/api/PropertyChecks.class'
    compiled.write_bytes(compiled.read_bytes() + b'changed')
    with pytest.raises(ValueError, match='pinned runtime'):
        checked(root / 'source', 'netty', runtime['recipe'], build / 'harness', [upstream, citation],
                runtime_files=runtime['files'])
    from fbv3.jvm.evidence import save
    save(tmp_path / 'control.json', {'source': source, 'source_run': str(root), 'accepted_citations': result,
        'api_implementation_sha256': implementation, 'api_source_sha256': hashlib.sha256(api.read_bytes()).hexdigest(),
        'api_class_sha256': runtime['files']['fbv3-property-api/fbv3/api/PropertyChecks.class'],
        'changed_class_rejected': True})
