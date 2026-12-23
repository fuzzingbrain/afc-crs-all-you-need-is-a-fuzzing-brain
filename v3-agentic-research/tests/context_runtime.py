"""The runtime identity every context manifest and measurement records."""

RUNTIME = {"sanitizer_sha256": "1" * 64, "sanitizer_runtime_sha256": "2" * 64,
           "coverage_sha256": "3" * 64, "coverage_runtime_sha256": "4" * 64}
MEASURED = {"runtime": {"binary_sha256": RUNTIME["coverage_sha256"], "runtime_sha256": RUNTIME["coverage_runtime_sha256"]}}
