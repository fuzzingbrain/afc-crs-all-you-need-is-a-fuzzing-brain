import hashlib
import time

import pytest

from fbv3.triage import triage
from fbv3.common.time_limit import TimeLimitReached
from fbv3.core.fuzz import runtime_identity


def test_complete_runtime_check_reuses_the_same_pass_file_hashes(tmp_path, monkeypatch):
    runtime=tmp_path/"out/address"
    (runtime/"lib").mkdir(parents=True)
    (runtime/"empty").mkdir()
    (runtime/"fuzz").write_bytes(b"executable")
    (runtime/"lib/real.so").write_bytes(b"shared code")
    (runtime/"lib/current.so").symlink_to("real.so")
    expected={"binary_sha256":hashlib.sha256(b"executable").hexdigest(),
              "runtime_sha256":triage.bundle_fingerprint(runtime)}
    original=triage.sha256
    reads=[]
    def checked(path,**kwargs):
        reads.append(path.relative_to(runtime).as_posix())
        return original(path,**kwargs)
    monkeypatch.setattr(triage,"sha256",checked)
    assert runtime_identity.record(tmp_path,"fuzz")["builds"]["address"]==expected
    assert reads==["fuzz","lib/real.so"]
    reads.clear()
    assert runtime_identity.verify(runtime,"fuzz",**expected)==expected
    assert reads==["fuzz","lib/real.so"]


def test_selected_executable_symlink_keeps_its_referent_identity(tmp_path):
    runtime=tmp_path/"out/address"
    runtime.mkdir(parents=True)
    (runtime/"real").write_bytes(b"original executable")
    (runtime/"fuzz").symlink_to("real")
    expected=runtime_identity.record(tmp_path,"fuzz")["builds"]["address"]
    assert runtime_identity.verify(runtime,"fuzz",**expected)==expected
    (runtime/"real").write_bytes(b"different executable")
    with pytest.raises(ValueError,match="binary changed"):
        runtime_identity.verify(runtime,"fuzz",**expected)


def test_runtime_check_obeys_the_operation_deadline(tmp_path):
    with pytest.raises(TimeLimitReached):
        runtime_identity.verify(tmp_path,"fuzz",binary_sha256="0"*64,
            runtime_sha256="1"*64,deadline=time.monotonic()-1)
