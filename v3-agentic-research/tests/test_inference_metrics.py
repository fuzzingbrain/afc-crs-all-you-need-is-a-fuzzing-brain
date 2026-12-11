import json

from fbv3 import report, summary_ui, terminal_summary
from fbv3.runtime import inference_metrics
from fbv3.runtime.session import SessionResult
from fbv3.store import Store


def test_reports_weighted_model_throughput_from_recorded_sessions(tmp_path):
    store = Store(tmp_path / "run")
    try:
        store.start_run("timing", {"project":"parser"})
        for index, (tokens, seconds) in enumerate(((100, 1.0), (900, 3.0))):
            usage = {"model":"qwen-test", "base_url":"http://localhost/v1", "local_completed_requests":1,
                     "local_request_seconds":seconds + 1, "local_measured_output_tokens":tokens,
                     "local_output_seconds":seconds + 1, "local_server_generation_tokens":tokens,
                     "local_server_generation_seconds":seconds, "local_first_token_requests":1,
                     "local_first_token_seconds":0.5}
            store.record_session(SessionResult(str(index), "finder", "local", "completed", usage=usage), "directed")
        store.end_run("completed")
        summary = report.summarize(store)
        measured = summary["sessions"]["local_inference"][0]
        assert measured["completed_requests"] == 2
        assert measured["server_generation_tokens_per_second"] == 250
        assert measured["end_to_end_tokens_per_second"] == 166.667
        assert measured["mean_first_token_seconds"] == 0.5
        assert terminal_summary.data(summary)["sessions"]["local_inference"] == [measured]
        for rendered in (report.render(summary), report.markdown(store, summary, store.run_dir),
                         terminal_summary.render(summary), summary_ui.hunt_summary(summary)):
            rendered = " ".join(rendered.split())
            assert "250.0 tokens/s server generation" in rendered
            assert "166.7 tokens/s end to end" in rendered
    finally:
        store.close()


def test_unknown_server_timing_is_not_presented_as_generation_speed():
    sessions = [{"backend":"local", "usage":json.dumps({"model":"kimi-test", "local_completed_requests":1,
                "local_measured_output_tokens":100, "local_output_seconds":2.0})},
                {"backend":"codex", "usage":{"local_completed_requests":1}},
                {"backend":"local", "usage":"invalid"}]
    measured, = inference_metrics.summarize(sessions)
    assert measured["end_to_end_tokens_per_second"] == 50
    assert "server_generation_tokens_per_second" not in measured
    assert "server generation" not in inference_metrics.describe(measured)
