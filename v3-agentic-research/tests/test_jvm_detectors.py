import hashlib

from fbv3.jvm.detectors import guidance, observe


def test_detector_receipt_uses_only_positive_loaded_hooks_and_exact_log():
    output = (b"INFO: Loaded 48 hooks from com.code_intelligence.jazzer.sanitizers.ReflectiveCall\n"
              b"INFO: Loaded 0 hooks from com.code_intelligence.jazzer.sanitizers.Deserialization\n"
              b"INFO: Loaded 3 hooks from com.code_intelligence.jazzer.sanitizers.ServerSideRequestForgery\n"
              b"INFO: Loaded 2 hooks from example.CustomHooks\n"
              b"Disabled com.code_intelligence.jazzer.sanitizers.SqlInjection\n")
    receipt = observe(output, image="sha256:image", runtime_sha256="a" * 64)
    assert receipt["log_sha256"] == hashlib.sha256(output).hexdigest()
    assert receipt["security_detectors"] == ["ReflectiveCall", "ServerSideRequestForgery"]
    assert receipt["loaded_hooks"][-1] == {"class": "example.CustomHooks", "count": 2}
    prompt = guidance(receipt)
    assert "jaz.Zer" in prompt and "production confirmation" in prompt
    assert "Deserialization" not in prompt and "SqlInjection" not in prompt
    assert guidance(observe(b"startup failed", image="sha256:image")) == ""
