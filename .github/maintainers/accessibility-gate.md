# Dashboard accessibility gate

The gate opens the dashboard in Chromium, checks the rendered pages with
[axe-core](https://github.com/dequelabs/axe-core) and uses them with the
keyboard. It fails when a change adds a serious defect. It does not establish
WCAG conformance and does not replace a review with a keyboard and a screen
reader.

## Run it

You need Node 24, pnpm and Docker. The first time, install the browser:

```bash
pnpm install --frozen-lockfile
pnpm exec playwright install --only-shell chromium
```

Then run the gate:

```bash
pnpm test:accessibility
```

| Command | Purpose |
| --- | --- |
| `pnpm test:accessibility` | The complete gate |
| `pnpm test:accessibility --self-test` | The complete gate, then proof that it detects deliberate defects. CI runs this |
| `pnpm test:accessibility --list` | The scenarios |
| `pnpm test:accessibility --scenario inventory-manager` | One scenario. Repeat the option for several |
| `pnpm test:accessibility --fault control-without-name` | One deliberate defect. The command must fail |
| `pnpm test:accessibility --port-base 46000` | Other local ports, when 44170 to 44172 are in use |

The command starts PostgreSQL in Docker, the real API and a production build of
the dashboard. It creates synthetic accounts and assets, then removes
everything, also after a failure. It ignores `.env` files and does not pass
provider credentials from your shell to the services. The browser cannot reach
any other host, so pages use the fallback fonts.

## Read the result

| Exit code | Meaning |
| --- | --- |
| 0 | Passed: everything selected was checked, and nothing new was found |
| 1 | Failed: the report lists a regression or an outdated baseline entry |
| 2 | Incomplete: something was not checked. This is never a pass |

The console and `test-results/accessibility/summary.md` name the scenario, the
route, the rule and the element. `report.json` has the details, and a failed
scenario also leaves a screenshot. Each line starts with one of these words:

- `NEW`: a serious or critical violation that the baseline does not list.
- `MORE`: a listed violation now affects more elements.
- `KEYBOARD`: a keyboard or focus check failed.
- `STALE`: a listed violation is gone or affects fewer elements. Lower the
  `count` of the entry or remove it, so that the defect cannot come back
  unnoticed.
- `INCOMPLETE`: a page did not reach the expected state, or a check did not run.
  Look at the service logs in the same directory.

## What it checks

`tests/accessibility/scenarios.cjs` defines every scenario: route, state, role,
theme, window size, and the assertions that prove the page is ready.

| Scenario | Route and state | Role | Keyboard and focus |
| --- | --- | --- | --- |
| `login` | `/login`, empty form | Signed out | Order, visible focus, sign-in |
| `login-rejected` | `/login`, rejected credentials | Signed out | Form still usable |
| `inventory-manager` | `/dashboard`, assets listed | Manager | Order without trap, visible focus, navigation link |
| `inventory-manager-dark` | The same in the dark theme | Manager | Visible focus |
| `inventory-viewer` | `/dashboard`, read only | Viewer | Order without trap, details dialog, manager route refused |
| `inventory-filtered` | `/dashboard`, search and status filter | Manager | Clear the search, use a filter |
| `inventory-no-match` | `/dashboard`, no matching asset | Manager | Clear the filters |
| `inventory-empty` | `/dashboard`, workspace without assets | Viewer | Order without trap |
| `account-menu` | `/dashboard`, account menu open | Manager | Arrow keys, Escape, focus return |
| `create-asset-dialog` | `/dashboard`, creation form open | Manager | Focus stays in, visible focus, Escape, focus return |
| `delete-asset-dialog` | `/dashboard`, confirmation open | Manager | Focus stays in, Cancel, focus return |
| `phone-navigation` | `/dashboard`, 390 px wide, drawer open | Manager | Focus stays in, Escape, focus return |
| `workspaces-manager` | `/workspaces`, settings and members | Manager | Order without trap, visible focus |

**Rendered semantics.** All the default axe-core rules run. Violations with a
serious or critical impact block. Lower impacts are in `report.json` as
`advisory`, and elements that axe-core cannot decide are in `needsReview`: often
the contrast of text over an image. An additional rule, `pointer-only-control`,
finds elements that look clickable but that Tab cannot reach. In a dialog or
menu scenario, the scan covers only the dialog or the menu.

**Keyboard and focus.** The checks press real keys. Focus is visible when both
the style and the rendered pixels of the element change. axe-core does not test
any of this.

## Known defects

`tests/accessibility/baseline.json` lists the defects that existed when the gate
was added. Each entry accepts an exact number of elements for one scenario, one
rule and one element signature, and explains the defect. Wildcards and entries
without a reason are refused. Keyboard failures cannot be accepted.

A signature is the path of the meaningful parents of the element, with its role,
name and first words. Generated class names are left out and digits are replaced
by `#`. Two limits follow. If a change fixes one element and breaks another with
the same signature, the count stays the same. If an accepted contrast gets
worse, the entry still applies.

Fix a new defect instead of accepting it. When that is not possible, add an entry
by hand with the values of the report and a measured reason, and have it
reviewed. Nothing rewrites the baseline automatically.

## Change the scenarios

Give every scenario a stable `id`, at least one assertion that fails on the
wrong page, one keyboard check and its `sources`. The sources list the files
that affect the scenario, so that a later test selection can use them. The gate
runs every scenario today. `tests/unit/accessibility-gate.test.js` holds the list
of scenarios, so that removing one is a visible decision.

## In CI

The workflow [`accessibility.yml`](../workflows/accessibility.yml) runs after a
push to the default branch that changes the dashboard, the API or the gate.
Like the main CI, it does not run on pull requests. Run the command locally
before you ask for a review of a dashboard change, and report the result.
