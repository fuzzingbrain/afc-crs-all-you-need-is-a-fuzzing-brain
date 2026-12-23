import pytest

from fbv3.core import exploration
from fbv3.core.exploration import Plateau, breaker_pause, plateaued, share_seconds

IDLE = Plateau(breaker_no_progress=2, flat_seconds=900, measurement_age_seconds=10,
               measurement_complete=True, analysed_all=True, work_pending=False)
RULES = dict(rounds=2, stagnation_s=900, interval_s=180)


def test_an_lg_that_has_nothing_left_may_hand_off_its_slot():
    assert plateaued(IDLE, **RULES)


@pytest.mark.parametrize("change", [
    {"breaker_no_progress": 1},
    {"flat_seconds": 899},
    {"measurement_age_seconds": 186},
    {"measurement_complete": False},
    {"analysed_all": False},
    {"work_pending": True},
])
def test_any_single_open_condition_keeps_the_lg_running(change):
    assert not plateaued(Plateau(**{**IDLE.__dict__, **change}), **RULES)


@pytest.mark.parametrize("rules", [{"rounds": 0}, {"stagnation_s": 0}])
def test_a_disabled_rule_never_hands_off(rules):
    assert not plateaued(IDLE, **{**RULES, **rules})


def test_the_breaker_rests_longer_after_each_failure_but_never_stops():
    assert breaker_pause(0, 2, 180) == breaker_pause(1, 2, 180) == 0
    assert [breaker_pause(n, 2, 180) for n in (2, 3, 4)] == [180, 360, 540]
    assert breaker_pause(500, 2, 180) == 1800
    assert breaker_pause(5, 0, 180) == 0


def test_the_next_lg_gets_an_equal_share_of_the_time_left_up_to_its_ceiling():
    assert share_seconds(3700, 100, 3, 43200) == 1200
    assert share_seconds(3700, 100, 3, 600) == 600
    assert share_seconds(None, 100, 3, 600) == 600
    assert share_seconds(3700, 100, 0, 43200) == 3600


def test_the_scheduler_only_needs_the_worker_contract():
    from fbv3.core.loop import DirectedRun
    for name in ("run", "extend_deadline"):
        assert callable(getattr(DirectedRun, name))
    assert set(exploration.LgWorker.__dict__) >= {"run", "extend_deadline"}
