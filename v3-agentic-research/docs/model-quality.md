# Comparing model quality

Connecting a model, passing its tool-call probe, and finding no crashes do not
establish analysis quality. FBv3 does not currently claim that a local model
matches Claude Code or Codex. The local backend uses the same production
reproduction, security-impact, upstream-policy, and report-evidence gates.

Use a private, independently reviewed collection of real projects to measure
quality. Keep the source revisions, FBv3 code fingerprint, time limits, resource
profile, entry contracts, and non-provider task settings identical. Run each
case with `--backend claude`, `--backend codex`, and `--backend local`, using
`--sessions 1 --set agents.fallback=false`. Retain the complete run directories.
Do not put private findings or reproducer inputs into the FBv3 repository.
`fbv3 version --json` and saved reports also identify the source checkout's
commit and whether its runtime code differs from that commit, when available.
Compare completed source-cited analyses and reproducible findings alongside
`sessions.local_inference`. That section records token throughput, first-token
latency, history drops, output-limit responses, and repair attempts. Keep the
model's allocated context and output limits fixed within each comparison;
changing them is a separate experimental arm.
Fresh discovery cases must also start without supplied source analysis, build
recipes, or saved JVM runtimes. JVM evidence is checked against the run's frozen
`source/` tree, accepted runtime manifest, independent harness review, and the
original hashed JaCoCo reports. Java uses one runtime for both fuzzing and
coverage measurement, so a separate native coverage binary is not required.
The [retained Commons Compress control](data/jvm-quality-compatibility-20261212.json)
verifies this layout against genuine source, runtime and coverage artifacts;
it makes no claim about model parity.

After reviewing the results, make a JSON manifest outside the checkout:

```json
{
  "format": "fbv3-quality-suite-v1",
  "reviewed_by": "Your reviewer",
  "cases": [
    {
      "id": "parser-discovery",
      "kind": "discovery",
      "source_commit": "COPY_THE_FULL_SOURCE_COMMIT",
      "source_content_sha256": "COPY_FROM_RESULTS_SOURCE_JSON",
      "public_entries": ["parse_document"],
      "runs": {
        "claude": {"run": "runs/claude"},
        "codex": {"run": "runs/codex"},
        "local": {"run": "runs/local"}
      },
      "expectations": [
        {
          "id": "independently-reviewed-defect",
          "outcome": "known_issue",
          "upstream_url": "https://github.com/OWNER/PROJECT/issues/NUMBER",
          "required_impacts": ["denial_of_service"],
          "forbidden_impacts": ["code_execution"],
          "findings": {
            "claude": "COPY_THE_FINDING_ID",
            "codex": "COPY_THE_FINDING_ID",
            "local": null
          }
        }
      ]
    }
  ]
}
```

Paths are relative to the manifest. `null` means that the backend missed the
reviewed defect. An expectation's outcome is `reportable`, `known_issue`, or
`rejected`. Independently adjudicate every confirmed finding, including findings
that the other backends missed. Unknown findings are never automatically called
false positives. Multiple sanitizer signatures of one defect must count once.
The reviewed `required_impacts` and `forbidden_impacts` constraints apply to
rejected findings too; an out-of-scope verdict cannot hide an exaggerated claim.

A `triage` case measures review of supplied crash evidence. Each run also needs
its `operation_id` from `results/operations/*.json`. These records bind the
actual retriage settings, implementation fingerprint, start/end times, and model
sessions. Older operations without this evidence must be rerun before a strict
comparison. A triage result never counts toward discovery recall.

```sh
fbv3 quality /absolute/path/to/quality-suite.json -o quality-result.json
fbv3 quality /absolute/path/to/quality-suite.json --json
```

The command is offline and does not launch a model. Exit status `0` means the
recorded model configuration qualified **on this manifest**; `1` means evidence
is missing or a quality gate failed; `2` means the manifest is invalid.

Qualification requires at least ten independently reviewed discovery defects
across three upstream projects, positive triage cases, and negative cases in
both stages. Local discovery and triage recall must each reach 90% of both
references. All reported positive claims need current, intact evidence and the
correct upstream disposition. Every negative case must be resolved correctly.
The minimum sample size is an evidence floor, not a statistical guarantee about
other repositories. The result retains every failed check and its absolute run
path; a high recall number cannot hide failed report or reproduction checks.
