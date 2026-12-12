"""Bound unproductive JVM mutation work using independently measured trials."""
from __future__ import annotations

MAX_STAGNANT_TRIALS = 16
MAX_PENDING_TRIALS = 6
MAX_MEASUREMENT_FAILURES = 16


def gained(trial: dict) -> bool:
    return trial.get("new_features", 0) > 0 or bool(trial.get("target_branch", {}).get("transition"))


def measurement_failed(trial: dict) -> bool:
    return trial.get("status") == "failed" and (trial.get("failure_stage") == "measurement"
        or trial.get("error") == "JVM probe has no intact JaCoCo coverage")


def recoverable_measurement(trial: dict, measured_inputs: set[str]) -> bool:
    """Retry the script once only when its prior output now has saved coverage."""
    return (measurement_failed(trial) and not trial.get("measurement_recovery")
            and trial.get("output_sha256") in measured_inputs
            and trial.get("parent_sha256") in measured_inputs)


def states(mutators: list[dict], trials: list[dict]) -> dict[str, dict]:
    grouped = {mutator["id"]: [] for mutator in mutators}
    for trial in trials:
        if trial.get("mutator_id") in grouped:
            grouped[trial["mutator_id"]].append(trial)
    # A failed replacement must not silently disable its usable predecessor.
    replaced = {mutator.get("replaces_mutator_id") for mutator in mutators
                if any(trial.get("status") == "measured" for trial in grouped[mutator["id"]])}
    result = {}
    for mutator in mutators:
        records = grouped[mutator["id"]]
        measurement_failures = sum(measurement_failed(trial) for trial in records)
        failures = sum(trial.get("status") == "failed" for trial in records) - measurement_failures
        gains = sum(gained(trial) for trial in records)
        consecutive_measurement_failures = 0
        for trial in reversed(records):
            if not measurement_failed(trial):
                break
            consecutive_measurement_failures += 1
        stagnant = 0
        for trial in reversed(records):
            if gained(trial):
                break
            # A timed-out coverage report says nothing about the script's
            # effectiveness. Broken scripts have their separate failure cap.
            stagnant += trial.get("status") == "measured"
        reason = ("replaced by an independently executed script" if mutator["id"] in replaced else
                  "three mutation failures" if failures >= 3 else
                  "sixteen consecutive coverage measurement failures" if consecutive_measurement_failures >= MAX_MEASUREMENT_FAILURES else
                  "no verified progress in six measured trial inputs" if not gains and stagnant >= MAX_PENDING_TRIALS else
                  "no verified progress in the last sixteen trials" if stagnant >= MAX_STAGNANT_TRIALS else "")
        result[mutator["id"]] = {"status": "paused" if reason else "active" if gains else "pending",
            "reason": reason, "trials": len(records), "gains": gains, "failures": failures,
            "measurement_failures": measurement_failures,
            "consecutive_measurement_failures": consecutive_measurement_failures,
            "consecutive_unproductive": stagnant}
    return result
