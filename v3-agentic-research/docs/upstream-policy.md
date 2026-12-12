# Upstream verification and feedback

FBv3 follows the project's [upstream verification policy](https://fuzzingbrain.github.io/posts/how-we-verify-fuzzer-crashes.html).
GitHub upstream identity is resolved from the actual remote hostname and its
owner/repository path. New evidence manifests retain that canonical identity;
lookalike hosts and extra URL path components cannot redirect issue searches
or maintainer attribution to a different project.
A report moves through a crash-path audit, repeated stable harness execution,
an independent production reproduction and bundle review, an independent security-impact
review, and an upstream security-scope
decision. A reproducible crash alone is insufficient for a reportable security
finding. Rejected candidates remain inspectable under `results/findings/` and
`results/dropped_crashes/`.
The attack-surface audit checks the selected version's public headers,
build/install rules and usage documentation. A missing `SECURITY.md` or formal
maintenance statement does not by itself invalidate an API that still ships.
Explicit upstream deprecation, removal and support restrictions remain binding;
security relevance is assessed separately by the Security Proxy.

The production reviewer examines the saved build script and minimal application
against the original source. Public entry, API contract, unchanged target, and
authentic sanitizer failure must all pass with source citations. The report
retains `production_review.json` and the reviewed bundle's SHA-256 fingerprint.
Saved verification claims must contain explicit successful Boolean results,
readable review explanations, and nonempty citation entries. Missing or
malformed proof keeps the report pending. Recorded maintainer questions also
require a matching, complete response record; an old cached status cannot
clear them by itself.
New production bundles separate compilation in `build.sh` from execution in
`run.sh`. They retain `poc.bin`, a deterministic `generate_poc.py`, application
sources, and an orchestration script. The generated input must match the saved
input byte for byte before the build runs. Existing one-script reproducer
packages remain usable and retain their original reviewed fingerprints.

The security reviewer separately establishes attacker control, a supported
production path, a concrete security consequence, and practical feasibility.
Its source-cited decision and limitations are saved in `security_impact.json`.
Its recorded SHA-256 values must match the retained crash input and independently
reviewed production bundle. Missing or mismatched bindings keep the assessment
unverified, including in an offline report or guarded export.
The report's main Impact section uses this independent assessment; the initial
triager's claims remain available in `triage.json` for inspection.
Credible memory corruption does not require a weaponized exploit. Claims such
as code execution or information disclosure need evidence beyond a crash;
denial-of-service claims must account for documented input limits and recovery.
An invalid memory read is recorded separately from memory corruption and data
disclosure, so a demonstrated read does not imply a write or an attacker-visible leak.
A demonstrated or credible consequence can establish security relevance even
when it is not one of the default memory-safety categories. Reviewed upstream
exclusions still apply. Missing or contradictory evidence remains `needs_review`.
A complete, source-cited `not_security` assessment resolves the finding as
`out_of_scope`. Missing citations, unresolved impact claims, or an incomplete
assessment cannot close the finding this way.
The policy review considers the full source-located sanitizer call path, including
outer callers omitted from the short crash-deduplication signature. A matching
selector only identifies a potentially applicable rule; the reviewer must still
establish whether its documented trust boundary applies to this input.
Reports created before verification version 5 need retriage before they can be
exported as newly reportable findings; their original files remain intact.

Before writing a security report, FBv3 searches the selected project's GitHub
issues and pull requests for the located faulting function and the recorded
memory-safety or stack-overflow symptom. Published security/CVE records receive
priority in the bounded review queue, so an unrelated mention of an internal
helper cannot hide a known issue that describes only its external behavior.
The triager must
compare each candidate's root cause with the actual reproduction. Matching
reports receive `upstream_status: known_issue`: their technical evidence remains
confirmed, but they do not count as new reportable findings. An unresolved
comparison stays `needs_review`. Public issue authors are not automatically
treated as maintainers. Queries, cited text, hashes, and comparisons remain in
`upstream_lookup.json` and the report package.

```bash
fbv3 policy search --project mylib --src ./mylib --function parse_record
fbv3 triage runs/mylib --finding FINDING_ID --budget 20
```

`triage --budget` bounds the complete retry, including agent sessions and
reproduction containers. It defaults to the saved scan's time limit. Users
can inspect partial findings and rerun triage with a fresh budget. Retries
can select a currently logged-in provider with `--backend claude` or
`--backend codex`; choosing Claude clears an inherited Codex Daybreak request.
Use `--daybreak` only when explicitly requesting approved Codex access.
Triage defaults to one agent session at a time; `--sessions` changes that limit.
Retries
include the same finding's recent saved triager sessions and standalone
reproducer files as unverified starting points. New submissions still receive
fresh replay and independent review, so a previous PoC claim is never enough.
Retries
handle unanswered maintainer feedback first, then prioritize new memory-safety
faults and independently evidenced security impact over unclassified and
resource-exhaustion signals. Already known upstream reports are retained and
reviewed after new candidates. Within the same priority, unfinished replay and
production evidence come first. A bounded retry shares its remaining
time across the targets that still need work. During
a bounded scan, the remaining time is shared across remaining fuzz targets;
each target leaves up to ten minutes, and at most half its share, for report
verification. Adjust this with `--set triage.reserve_seconds=SECONDS` (zero
disables the reserve). This gives strict triage time to work without extending
the whole-run deadline. Offline
users can set `--set triage.upstream_lookup=false`; the resulting report records
that the lookup was disabled. A network or rate-limit failure keeps the finding
in `needs_review` until the lookup can be completed or explicitly disabled.
The same applies when GitHub marks a successful response as incomplete: FBv3
retains the returned candidates but does not cache or clear that partial search.
Saved reports must retain completed issue and pull-request queries for the same
upstream repository and search terms. Missing lookup metadata or an issue-only
search does not establish that the finding is new; older records without that
evidence stay pending until retriage or an explicit manual-search override.
If the API rate limit is reached, the diagnostic includes its retry time. The
running process honors the server's cooldown for that API resource and account,
while retaining issue results already found before a later search failed.
If fetching an issue's full discussion fails, its validated search URL, title,
and available body remain in the report with a context error. That partial
record is not treated as verified maintainer feedback.
An unidentified repository or an upstream hosted outside GitHub also remains
in `needs_review`: an unsupported issue lookup does not count as a successful
search. Configure the correct GitHub `owner/repository` in the Security Proxy
when applicable, or perform the upstream search manually before explicitly
disabling the automatic lookup.
The lookup searches issues and pull requests in the selected repository. If
the first located function has no matches, it tries distinct callers from the
saved stack, up to three symbols in total. This can find reports filed against
the parser or public API when the immediate fault occurs in a cleanup helper.
C++
templates and operators use their source symbol; an unsearchable demangled
name falls back to the located source filename. The exact queries and matched
upstream links are retained with the finding. Candidate issues also retain up
to six opening and recent comments, including permalinks, content hashes, and
the author's verified GitHub association. Long comments and discussions are
marked as shortened; the full text of each retained comment remains in the policy evidence
store and the finding's `upstream_lookup.json`. Only the bounded excerpts enter
the agent context. Long issue bodies are also shortened only in the prompt;
the complete saved body remains available to the triager and in the export.
This gives the triager relevant explanations and fixes that were added
after the original report without treating every commenter as a maintainer.
JVM targets also query public, GitHub-reviewed Maven advisories using the
unchanged project's declared reactor packages and versions. Candidates must
identify the selected upstream repository. Reports retain the advisory, affected
versions, exact fix commits and available patches. The triager compares the
actual root cause; a vulnerable-version match alone never marks a duplicate.
Incomplete or bounded advisory searches keep the finding pending.
Candidate pull requests also retain their exact base and head commits and up to
300 changed files, including the available patches and their hashes. FBv3
checks that the commits did not move while collecting the files. The prompt
prioritizes files and symbols from the crash stack; the triager can read the
complete retained evidence from its workspace. Missing patches, shortened file
lists, and interrupted requests are recorded explicitly and do not establish
that two defects differ. Reports link the PR and identify the captured commits.

For private upstream repositories or authenticated GitHub rate limits, set
`GH_TOKEN` or `GITHUB_TOKEN` in the shell that launches FBv3. Both portable
launchers pass the variable by name only to commands that need upstream access.
It is not stored in the Compose service configuration, and reasoning sessions
receive an environment with these credentials removed.
Successful searches are cached for five minutes per repository, function, and
result limit. Use `policy search ... --refresh` to refetch immediately, or set
`triage.upstream_cache_seconds=0` to disable the cache. Failed searches never
replace a successful cached result. Different crash stacks share complete
search queries and verified PR snapshots during the same cache window,
reducing repeated GitHub API requests. Refreshing or disabling the cache
applies to those queries and snapshots as well. Imported private correspondence and search
documents are written with owner-only file permissions.

A finished run can be moved to another workspace and retriaged there. Saved
crash paths resolve inside the moved run. Image identities include a digest of
the image layers and execution configuration, allowing the same image to be
recognized across Docker's classic and containerd stores. If the original
image is unavailable, load it into the current engine or explicitly use
`--set triage.allow_image_change=true`. In that case the new finding records
both the original and replacement image identities; earlier report revisions
and their environment manifest remain intact.

## Per-project Security Proxy

Policies live in `~/.local/share/fbv3/policies/<project>/security_proxy.yaml` by
default. The Docker toolbox keeps this directory in its persistent home volume.
Use `FBV3_POLICY_DIR`, `--policy-dir`, or `triage.policy_dir` to choose another
location. `triage.security_proxy` selects one explicit policy file.

```bash
fbv3 policy init --project mylib --src ./mylib
fbv3 policy derive --project mylib --src ./mylib --budget 20 -o runs/mylib-policy
fbv3 policy propose --project mylib --src ./mylib --file proposed-rule.yaml
fbv3 policy review --project mylib --src ./mylib TB-1 --accept
fbv3 policy check --project mylib --src ./mylib
```

`policy derive` reads the saved upstream source and imported maintainer feedback,
then proposes only rules whose exact quotes and source locations validate. The
source snapshot, agent session, and derivation result are retained in the run.
Use `scan ... --prepare-policy` to include this step before harness generation.
Proposals stay inactive until reviewed. Existing reviewed rules are supplied to
target discovery, API research, harness generation/review, and directed analysis.

A proposed rule contains an ID, `in_scope` or `out_of_scope`, its meaning,
the exact upstream source and quote, and nonempty match patterns:

```yaml
id: TB-1
decision: out_of_scope
statement: The documented schema input is caller-trusted.
source: DOC:SECURITY.md#L10-L14
quote: "Copy the exact relevant text from those upstream lines."
match:
  functions: ["parse_schema*"]
  crash_classes: ["*buffer-overflow"]
```

Replace the example with real text and line numbers. FBv3 refuses invented,
missing, or mismatched citations. Proposed rules do not apply until explicitly
reviewed. Review records a source hash; changing the cited upstream document
invalidates the rule until it is reviewed again. During triage, the agent must
explain whether each potentially applicable exclusion matches the actual path.
An unresolved exclusion leaves the candidate for review.

## Maintainer feedback

Read a specific upstream issue/comment into the local evidence store, then
record its effect on a finding:

```bash
fbv3 feedback runs/mylib FINDING_ID --decision needs_information \
  --url https://github.com/OWNER/REPO/issues/123#issuecomment-456
fbv3 triage runs/mylib --finding FINDING_ID
```

`--retriage` combines the two steps. The feedback command is read-only toward
upstream: it does not post an issue or comment. It verifies the configured
repository and records the author's GitHub association. Only a verified
maintainer statement can become an active issue-based rule. For private
correspondence or an offline workflow, use `--source` and `--message-file`;
that preserves the evidence without pretending it was independently fetched.

To collect new or edited maintainer replies on an issue, run:

```bash
fbv3 feedback runs/mylib FINDING_ID \
  --sync-url https://github.com/OWNER/REPO/issues/123 --retriage
```

To keep several findings up to date, associate their upstream discussions once
and sync the run as a batch:

```bash
fbv3 feedback runs/mylib FINDING_ID --track-url https://github.com/OWNER/REPO/issues/123
fbv3 sync-feedback runs/mylib --budget 20 --retriage
```

The batch also follows previously imported feedback and confirmed matching
upstream issues. It fetches each discussion once, retains changed text, and
reports individual network failures without discarding other updates. Repeat
`--finding ID` to restrict the batch, or use `--json` for automation. No upstream
messages are posted. Links survive report regeneration and retriage.
If an earlier sync saved a reply but ran out of time during retriage, the next
`sync-feedback --retriage` resumes findings with unanswered feedback even when
the upstream text has not changed. Its JSON result lists attempted retriages
and findings still pending; pending responses produce a nonzero exit status
when retriage was requested.
The single-finding `feedback --sync-url URL --retriage --budget 20` command
also resumes an unanswered saved reply. Its budget covers the upstream fetch
and retriage together, and it reports failure while a requested response remains
unfinished.
New retriage analyses answer each recorded statement by feedback ID, with a
direct response and evidence references. The report retains the original text's
SHA-256 beside each answer. A general summary cannot close missing answers;
changed statements receive new IDs and reopen the finding. Earlier saved report
revisions remain readable, and the next feedback-triggered retriage applies these
checks.
The offline HTML report shows each statement beside its saved response and
evidence. Its “Needs maintainer response” filter isolates findings that still
have unanswered or changed feedback.

Sync follows every comments page, verifies each reply's repository and issue,
and ignores statements already recorded with identical text. New replies default
to `needs_information`; use an explicit `--decision` when their disposition is
known. Original and edited statements remain in the policy document history.
Deleted or inaccessible-with-404 citations deactivate their reviewed rules when
refreshed. Transient network errors are reported without inventing a new policy.

Use `policy import` to save a maintainer statement before proposing a rule
whose `source` is `DOC:https://github.com/...#issuecomment-...`. The `quote`
must occur in the fetched statement. `policy check --refresh` refetches those
statements and detects changed text. File-based citations are checked against
the exact source tree supplied with `--src`.

Feedback is stored in the run database, the report package, and the project's
shared policy directory. A challenged finding is reopened. Recording a reply
and reopening its finding is one database
transaction. If publication of the report files is interrupted, `recover RUN`
rewrites them from that committed state; exports wait until the saved report
is consistent. Retriage receives the feedback, must address it in the new
report, and can propose additional
cited rules for review. Every replaced report package is retained in
`results/history/`; the crash inputs and reproducer files are not discarded.
Finding replacements are journaled before the previous directory moves. If a
retriage process is killed, `recover RUN` finishes a fully written replacement
or restores the previous complete report, retaining the interrupted attempt in
history. Recovery never promotes an incomplete evidence package.
Inspect the retained versions with `fbv3 history RUN --finding FINDING_ID`.
Add `--diff` to compare the latest archived Markdown report with the current
one, or `--revision REVISION_ID --json` for the precise changed fields and
submission gates. New revisions record when and why they were archived.
The command also reads an exported archive created with `--include-history`;
it does not need Docker, an agent login, or upstream network access.

Record an existing submission, advisory, or fix locally with `disclosure`:

```bash
fbv3 disclosure runs/mylib FINDING_ID --status submitted \
  --channel GitHub --url https://github.com/OWNER/REPO/issues/123 --submitted-at 2026-12-01
fbv3 disclosure runs/mylib FINDING_ID --cve CVE-2026-12345 \
  --fix-status fixed --fix-commit COMMIT --fixed-version 1.2.3 --patch fix.diff
fbv3 disclosure runs/mylib FINDING_ID --affected-versions '1.0 through 1.2' \
  --severity high --cwe CWE-787 --discoverer 'Researcher Name' --notes-file notes.txt
```

These commands update the O2-compatible `vuln.yaml` and report, preserve the
previous revision, and retain an optional patch with its SHA-256. With no
options the command prints the current metadata. `--fix-description` records
the actual upstream fix separately from the triager's suggested fix. Reviewed
release ranges and researcher credit can be added after the initial scan;
these edits do not satisfy or bypass any technical verification gate. Retriage retains disclosure
metadata and patch files. Verified maintainer feedback marked `accepted` or
`fixed` also supplies the official acknowledgement in `vuln.yaml`; dates,
release versions, and advisory IDs are never guessed. Each manually edited
field retains its own timestamp, so changing severity or researcher credit
cannot hide a newer verified maintainer response. An explicit later edit to
that response still takes precedence. Recording a disclosure
does not bypass any technical verification gate or post anything upstream.

Test a candidate source patch with `verify-fix REPORT --patch fix.diff`. The
original reviewed production reproduction must first trigger its saved fault;
the same reproducer must then run cleanly against three fresh patched builds.
Use `disclosure RUN FINDING_ID --verification FIX_VERIFICATION_DIRECTORY` to
attach the result, exact patch, source copies and logs to the report. The import
checks the original source/input/reproducer hashes and complete result evidence.
`verify-report` rechecks attached fix evidence after export or relocation.
This local test does not declare that an upstream fix has been accepted or released.
If retriage changes the reviewed reproducer, earlier fix tests move into the
finding's verification history. Their original review, hashes, patch, source,
and logs remain in the package and are audited independently. They do not prove
that the new reproducer passes. Use `recover RUN --refresh-reports` to regenerate
older saved reports with this metadata handling, without running agents again.

Useful statuses are `confirmed`, `duplicate`, `needs_review`, `harness_issue`,
`not_reproduced`, `unstable`, `harness_only`, and `out_of_scope`. The result JSON
distinguishes confirmed technical findings from `reportable_bugs` that satisfy
the current upstream verification gates.
`not_reproduced` means the original replay completed without the expected fault.
An incomplete replay or production build stays `needs_review`, with its exit
status, failure reason, and complete logs preserved. Split reproducers record
whether input generation, compilation, or execution was interrupted.

Inspect the exact gate that holds a candidate back with
`fbv3 findings RUN FINDING_ID`. The command reads the saved database without
starting agents or Docker. `--reportable`, `--status STATUS`, and `--json`
support local review queues and CI. The same named checks drive SARIF output
and the `reportable_bugs` count.
