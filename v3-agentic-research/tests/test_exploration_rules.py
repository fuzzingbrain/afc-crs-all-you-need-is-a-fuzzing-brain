import pytest

from fbv3.common import constants
from fbv3.core import exploration
from fbv3.core.exploration import GrowthWatch, Plateau, plateaued, share_seconds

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


def watched(*branches, step=180):
    watch = GrowthWatch()
    for number, covered in enumerate(branches):
        watch.measured(covered, number * step)
    return watch


def test_breaker_is_worth_it_only_when_fuzzing_alone_gets_no_further():
    assert constants.BREAKER_STALL_SECONDS == 5 * 180
    assert not watched().stalled() and not watched(1000).stalled()
    assert not watched(*[1000] * 5).stalled()  # 12 minutes
    assert watched(*[1000] * 6).stalled()  # 15 minutes
    assert watched(1000, 1002, 1004, 1006, 1008, 1009).stalled()  # less than 1%
    assert not watched(1000, 1002, 1004, 1006, 1008, 1010).stalled()
    assert watched(0, 0, 0, 0, 0, 0).stalled()
    assert watched(100, 1000, 1000, 1000, 1000, 1000, 1000).stalled()  # only the last 15 minutes count
    assert not watched(1000, 1000, 1000, 1000, 1000, 1000, 1100).stalled()


def test_after_a_round_of_breaker_fuzzing_gets_the_whole_time_again():
    watch = watched(*[1000] * 6)
    watch.restart(1000)
    assert not watch.stalled()
    for when in (1180, 1360, 1540, 1720):
        watch.measured(1000, when)
        assert not watch.stalled()
    watch.measured(1000, 1900)
    assert watch.stalled()


def test_fruitless_rounds_of_breaker_come_ever_more_rarely_until_there_is_new_code():
    def waits(watch, now, rounds, branches=1000):
        result = []
        for _ in range(rounds):
            watch.restart(now)
            begin = now
            while not watch.stalled():
                now += 180
                watch.measured(branches, now)
            result.append((now - begin) // 900)
        return result, now
    watch = watched(1000)
    found, now = waits(watch, 0, 9)
    assert found == [1] * 6 + [2, 4, 8]  # the first restart follows new code; five fruitless rounds change nothing
    watch.measured(1001, now + 180)
    assert waits(watch, now + 180, 6, 1001)[0] == [1] * 6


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
