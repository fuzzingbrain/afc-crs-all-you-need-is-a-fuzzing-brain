import subprocess
from pathlib import Path

import pytest

from fbv3.provenance import RUNTIME_RESOURCES, code_repository
from fbv3.source import git_environment


def git(root,*args):
    return subprocess.run(["git","-C",str(root),"-c","user.name=Test Author",
        "-c","user.email=tests@example.invalid",*args],capture_output=True,check=True,
        env=git_environment()).stdout.decode().strip()


def contents(root):
    return {p.relative_to(root).as_posix():p.read_bytes() for p in root.rglob("*")
            if p.is_file() and (p.suffix==".py" or p.relative_to(root).as_posix() in RUNTIME_RESOURCES) and ".git" not in p.parts}


@pytest.mark.parametrize("algorithm", ["sha1","sha256"])
@pytest.mark.parametrize("nested", [False,True])
def test_code_revision_is_bound_to_actual_tracked_package_bytes(tmp_path,algorithm,nested):
    repository=tmp_path/"repo"
    repository.mkdir()
    created=subprocess.run(["git","init","--quiet","--object-format="+algorithm,str(repository)],
        capture_output=True,env=git_environment())
    if created.returncode and algorithm=="sha256":
        pytest.skip("installed Git does not support SHA-256 repositories")
    assert created.returncode==0,created.stderr.decode()
    package=repository/"project/fbv3" if nested else repository
    (package/"sandbox").mkdir(parents=True,exist_ok=True)
    (package/"__init__.py").write_text("# package\n",encoding="utf-8")
    (package/"worker.py").write_text("value = 'original'\n",encoding="utf-8")
    (package/"sandbox/msan-seccomp.json").write_text('{}\n',encoding="utf-8")
    (package/"jvm").mkdir()
    (package/"jvm/jazzer.Dockerfile").write_text('FROM example@sha256:original\n',encoding="utf-8")
    (package/"jvm/coverage-counters.patch").write_text("original patch\n",encoding="utf-8")
    (repository/".gitignore").write_text("ignored.py\n",encoding="utf-8")
    git(repository,"add",".")
    git(repository,"commit","-qm","original code")
    revision=git(repository,"rev-parse","HEAD")
    expected={"code_revision":revision,"code_dirty":False}
    assert code_repository(package,contents(package))==expected
    (package/"jvm/coverage-counters.patch").write_text("modified patch\n",encoding="utf-8")
    assert code_repository(package,contents(package))["code_dirty"]
    (package/"jvm/coverage-counters.patch").write_text("original patch\n",encoding="utf-8")
    (repository/"README.md").write_text("unrelated documentation\n",encoding="utf-8")
    assert code_repository(package,contents(package))==expected
    (package/"jvm/jazzer.Dockerfile").write_text('FROM example@sha256:changed\n',encoding="utf-8")
    assert code_repository(package,contents(package))["code_dirty"]
    (package/"jvm/jazzer.Dockerfile").write_text('FROM example@sha256:original\n',encoding="utf-8")
    (package/"ignored.py").write_text("untracked = True\n",encoding="utf-8")
    assert code_repository(package,contents(package))=={**expected,"code_dirty":True}
    (package/"ignored.py").unlink()
    (package/"worker.py").write_text("value = 'changed'\n",encoding="utf-8")
    assert code_repository(package,contents(package))["code_dirty"]
    (package/"worker.py").unlink()
    assert code_repository(package,contents(package))["code_dirty"]


def test_untracked_installation_does_not_inherit_the_application_commit(tmp_path):
    git(tmp_path,"init","--quiet")
    (tmp_path/"app.py").write_text("# application\n",encoding="utf-8")
    git(tmp_path,"add","app.py")
    git(tmp_path,"commit","-qm","application")
    installed=tmp_path/".venv/site-packages/fbv3"
    installed.mkdir(parents=True)
    (installed/"__init__.py").write_text("# installed library\n",encoding="utf-8")
    assert code_repository(installed,contents(installed))=={}
