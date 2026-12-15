# [Observed failure] in [component] via [public entry point]

## Summary

When [caller] passes [input] to [public API or CLI] under [trigger condition], [observed behavior]. According to [documentation or API contract], the expected result is [expected behavior].

## Tested version

- Project and release: [project, version]
- Source revision: [link to exact commit]
- Environment: [platform, build flags, and runtime settings relevant to reproduction]

## Steps to reproduce

### Standalone reproduction

1. Build or install [tested revision] using [command].
2. Place the attached [input filename] and [standalone reproducer, if needed] in [directory].
3. From [working directory], run:

```sh
[exact command using the attached input]
```

Observed output:

```text
[short diagnostic, relevant stack frames, or incorrect output]
```

[If the issue is intermittent, describe the required conditions and how often it reproduced.]

### Harness replay

Replay the same attached input with [saved fuzz target and build configuration]:

```sh
[exact harness replay command from the unpacked report root]
```

Observed result: [matching diagnostic or behavior]. For either reproduction that has not been verified, state its status.

## Root cause

[Link to the relevant source at the tested revision. Describe how the input reaches the fault and which assumption fails. Identify any part that is still a hypothesis.]

## Impact

[Who can supply the input? What configuration or permissions are required? What consequence did the reproduction demonstrate? State any important limit on that conclusion.]

## Attachments

- `[input filename]` — input used to reproduce the issue.
- `[reproducer filename]` — standalone program or script invoking the public entry point.
- `[log filename]` — complete output from the tested build.

<!-- Remove unused attachment entries. If you tested a fix, add a Suggested fix section describing the change and the result of replaying the same input. -->
