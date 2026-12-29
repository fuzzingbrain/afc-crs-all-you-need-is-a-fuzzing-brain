"""Every fixed number of FBv3, in one place and by name.

What a user may choose is an option of ``fbv3 scan`` and nothing else. The
settings of the agents are in ``agents.yaml``. What depends on the resource
profile is in ``config.py``.
"""

from __future__ import annotations

# -- time ----------------------------------------------------------------------------------------
SECONDS_PER_HARNESS = 1800  # fuzzing per harness when the scan has no time limit
COMMAND_SECONDS = 1200  # commands on a saved run: export, reproduce, compare, ...
CLOSING_SECONDS = 20  # after the last fuzzer: stop its container, write the summary and the report
TRIAGE_RESERVE_SECONDS = 600  # kept for replay, production and security review
RESERVE_DECISION_SECONDS = 300  # so long before that reserve starts, fuzzing gets it when no crash waits for review
RATE_LIMIT_BACKOFF_S = 300  # first wait when a backend is rate limited; it doubles
RATE_LIMIT_BACKOFF_MAX_S = 3600
MODEL_RETRIES = 5  # of one request, when a model service is busy or does not answer; the wait starts at 2 s and doubles
MAX_REFUSALS = 5  # sessions a provider's security check may refuse in one scan before no agent runs any more
PRICE_TABLE_SECONDS = 30  # download of the model prices
MODEL_CHECK_SECONDS = 120  # to find out whether a picked model works, before a scan
LOGIN_CHECK_SECONDS = 60  # to ask one of the CLIs about its login or version
UNSEEN_OUTPUT_TOKENS = 1000  # charged for thinking that a cloud API did not show before its answer broke off

# -- prompt cache of a paid cloud API ------------------------------------------------------------
CACHE_LIFE_SECONDS = 240  # a prompt sent again within this time must come from the cache
CACHE_MIN_TOKENS = 4096  # shorter prompts are not judged
CACHE_MIN_SHARE = 0.5  # of the last prompt, that the next request has to read from the cache
CACHE_MAX_MISSES = 3  # requests in a row that may miss it before the scan stops, so that it never pays the full price
CONTEXT_KEPT = 0.5  # of a full context, after old exchanges are dropped: dropping some every turn would empty the cache

# -- threat model discovery ----------------------------------------------------------------------
MAX_LGS = 2  # the most new LGs one scan chooses

# -- harness stage -------------------------------------------------------------------------------
MAX_ROUNDS_BEFORE_ADVERSARIAL_PROBING = 5  # versions written before one builds
MAX_ADVERSARIAL_PROBING_ROUNDS = 5  # test, seed, smoke and review rounds of one harness
MAX_RETRIES_PER_BUILD = 5  # missing or wrong recipes and infrastructure failures, counted per build
MAX_HARNESSES_PER_BUILD = 8  # harnesses one build command compiles
SMOKE_SECONDS = 180  # the mandatory fuzz run of every Adversarial Probing round
BUILD_TIMEOUT_S = 3600

# -- directed stage ------------------------------------------------------------------------------
STAGNATION_S = 900  # hand off after measured stagnation, 0 disables
PLANNING_MODE = "auto"  # auto | model | coverage
PHASE1_MAX_FUNCTIONS = 12
MAX_FUNCTIONS = 0  # 0: no limit
COVERAGE_INTERVAL_S = 180
CORPUS_COVERAGE_SECONDS = 120  # to measure what the corpus agent's inputs reach, before breaker starts
VERIFY_THRESHOLD = 0.3
POC_THRESHOLD = 0.5
MAX_POC_ATTEMPTS = 2
BREAKER = True
BREAKER_STALL_SECONDS = 900  # breaker starts when coverage grew by less than BREAKER_STALL_GROWTH in this time
BREAKER_STALL_GROWTH = 0.01  # share of the branches covered at its start
BREAKER_PATIENT_ROUNDS = 5  # rounds of breaker in a row without new code; each further one doubles the wait for the next
BREAKER_ROUNDS_SHOWN = 10  # earlier rounds on the same harness that breaker is told about
BREAKER_REPORT_CHARS = 800  # of each of them
BREAKER_STAGNANT_ROUNDS = 2  # rounds of breaker without new code before a harness may hand off its slot; 0: never
SESSION_SHARE = 0.4  # the most of a directed stage, or of the time left to choose LGs, that one session may take
BREAKER_SLICE_S = 600  # the longest turn of breaker where sessions run one after another
PER_INPUT_TIMEOUT_S = 25
JAVA_MAX_CRASHES = 20  # distinct failures after which one Jazzer engine starts again
CONTEXT_GUIDANCE = False  # runtime seed/condition/mutator cooperation
CONTEXT_WALL_SHARE = 0.1  # target fraction of directed wall time used by the extra worker
CONTEXT_INTERVAL_S = 15
CONTEXT_SLICE_S = 45
CONTEXT_SEED_BATCH = 2
CONTEXT_MUTATOR_BATCH = 4

# -- triage --------------------------------------------------------------------------------------
TRIAGE_MAX_ROUNDS = 3
REPLAY_ATTEMPTS = 3
REPRODUCE_TIMEOUT_S = 600
REPLAY_SECONDS = 120  # one replay of a saved crash input
MINIMIZE_TIMEOUT_S = 120
UPSTREAM_CACHE_SECONDS = 300
UPSTREAM_LOOKUP_LIMIT = 5
