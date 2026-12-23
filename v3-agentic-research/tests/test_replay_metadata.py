from fbv3.core.fuzz.replay_metadata import report


def test_failed_batch_keeps_bounded_diagnostics_and_individual_outcomes(tmp_path):
    log = tmp_path / "batch.log"
    log.write_bytes(b"prefix" * 2000 + b"\nactual replay failed\n")
    result = report({"selected": 6}, selection_seconds=2, batch_status="timeout", batch_exit_code=124,
                    batch_seconds=10, batch_log=log, individual_counts=[2, 1, 1],
                    cumulative=True, cache_reused=True, cache_saved=True, binary_sha256="a" * 64)
    assert result["replayed"] == 4 and not result["replay_complete"]
    assert result["individual_replay"] == {"attempted": 4, "clean_exits": 2, "timeouts": 1, "nonzero_exits": 1}
    batch = result["batch_replay"]
    assert batch["status"] == "timeout" and batch["exit_code"] == 124 and batch["elapsed_seconds"] == 10
    assert len(batch["output_tail"]) <= 4096 and batch["output_tail"].endswith("actual replay failed\n")


def test_successful_batch_accounts_for_every_selected_input(tmp_path):
    result = report({"selected": 8}, selection_seconds=0, batch_status="completed", batch_exit_code=0,
                    batch_seconds=1, batch_log=tmp_path / "unused", individual_counts=[0, 0, 0],
                    cumulative=False, cache_reused=False, cache_saved=False, binary_sha256="")
    assert result["replayed"] == 8 and result["replay_complete"]
    assert result["individual_replay"]["attempted"] == 0
    assert "output_tail" not in result["batch_replay"]
