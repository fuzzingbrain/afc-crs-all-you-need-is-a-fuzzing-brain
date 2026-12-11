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
                     "local_first_token_seconds":0.5, "local_history_exchanges_dropped":index+1}
            store.record_session(SessionResult(str(index), "finder", "local", "completed", usage=usage), "directed")
        store.end_run("completed")
        summary = report.summarize(store)
        measured = summary["sessions"]["local_inference"][0]
        assert measured["completed_requests"] == 2
        assert measured["server_generation_tokens_per_second"] == 250
        assert measured["end_to_end_tokens_per_second"] == 166.667
        assert measured["mean_first_token_seconds"] == 0.5
        assert measured["history_exchanges_dropped"] == 3
        assert terminal_summary.data(summary)["sessions"]["local_inference"] == [measured]
        for rendered in (report.render(summary), report.markdown(store, summary, store.run_dir),
                         terminal_summary.render(summary), summary_ui.hunt_summary(summary)):
            rendered = " ".join(rendered.split())
            assert "250.0 tokens/s server generation" in rendered
            assert "166.7 tokens/s end to end" in rendered
            assert "3 history exchanges dropped" in rendered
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


def test_first_request_context_failure_survives_report_aggregation(tmp_path):
    store = Store(tmp_path / "run")
    try:
        store.start_run("failed-local", {"project":"parser"})
        usage = {"model":"qwen-test", "base_url":"http://localhost/v1"}
        inference_metrics.observe(usage, {"type":"local.context", "action":"reduce_output_budget"})
        inference_metrics.observe(usage, {"type":"local.context", "action":"retry_server_context_overflow"})
        store.record_session(SessionResult("failed", "finder", "local", "failed", usage=usage), "directed")
        store.end_run("incomplete")
        summary = report.summarize(store)
        measured, = summary["sessions"]["local_inference"]
        assert measured["completed_requests"] == 0
        assert measured["context_overflow_retries"] == measured["history_exchanges_dropped"] == 1
        assert measured["output_budget_reductions"] == 1
        assert not any("tokens_per_second" in key for key in measured)
        rendered = terminal_summary.render(summary)
        assert "0 completed requests" in rendered and "1 server context retries" in rendered
    finally:
        store.close()


def test_context_pressure_is_counted_from_events_and_does_not_duplicate_request_usage():
    usage = {'model':'qwen-test','local_completed_requests':2}
    for action in ('reduce_output_budget','drop_oldest_exchange','retry_server_context_overflow',
                   'retry_truncated_output','repair_truncated_response','repair_missing_submission','unknown'):
        inference_metrics.observe(usage, {'type':'local.context','action':action})
    for reason in ('length','length','stop'):
        inference_metrics.observe(usage, {'type':'local.response','finish_reason':reason})
    inference_metrics.observe(usage, {'type':'local.tool_result','original_chars':9000,'context_chars':1200})
    measured, = inference_metrics.summarize([{'backend':'local','usage':usage}])
    assert measured['history_exchanges_dropped'] == 2
    assert measured['context_overflow_retries'] == 1
    assert measured['output_budget_reductions'] == measured['truncated_response_retries'] == 1
    assert measured['truncated_response_repairs'] == measured['missing_submission_repairs'] == 1
    assert measured['truncated_responses'] == 2
    assert measured['tool_result_original_chars'] == 9000 and measured['tool_result_context_chars'] == 1200
    assert '2 history exchanges dropped' in inference_metrics.describe(measured)
    assert '1 server context retries' in inference_metrics.describe(measured)
    assert '1 tool results shortened' in inference_metrics.describe(measured)
    assert '2 output-limit responses' in inference_metrics.describe(measured)
