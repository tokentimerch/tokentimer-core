# Integration impact selection

Core CI still runs the complete integration suite. The selector only reports
which suite files a change would select, and whether a failing test sits
outside that proposed set.

## What the selector reads

- Suite inventory: `tests/integration/suites/core.txt`, read at run time.
- Impact model: `tests/integration/impact-model.json`.
- Diff: `git diff --name-status -M` between the merge base and the head commit.

The command is:

```powershell
node scripts/select-integration-tests.js --base <base-ref> --head <head-ref> --suite core --json test-results/integration-selection.json
```

Use `--force-full` or `TT_INTEGRATION_FORCE_FULL=1` to select every suite file.
A tag ref, or `--release`, also selects the full suite.

## How to classify a change

1. If a suite file is added, give it one group in the model. A suite file that
   is missing from the model forces the full suite.
2. If a source file belongs to one domain, add the longest matching prefix
   under `sources`.
3. If a path can affect authentication, authorization, migrations, shared
   configuration, workers, or the test runner, add it to `fullPaths`.
4. If a path cannot change integration behavior, add it to `noImpactPaths`.
5. If a path matches none of those lists, the selector forces the full suite.

A direct edit of a suite file selects at least that file. Removing or renaming
a suite file, or editing an integration helper, forces the full suite.
Group dependencies and dependents are expanded transitively. A cycle or an
invalid model forces the full suite.

## Shadow mode

The CI job writes the proposed selection before the suite, runs every
integration test, then compares failures with that selection. A failing test
outside the proposed set fails the comparison. An incomplete result file is
reported as unknown, not as a safe selection. The suite exit code stays the
authority for the job.

Do not use this report to skip tests. Release validation and the current CI
job continue to run the complete suite.

## Local reproduction

From the repository root, with Git history available:

```powershell
node --test tests/unit/integration-impact-select.test.js tests/unit/integration-impact-shadow.test.js
node scripts/select-integration-tests.js --base HEAD~1 --head HEAD --suite core
```
