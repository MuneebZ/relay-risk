# What 232 passing tests missed

The original [green build](https://github.com/MuneebZ/relay-risk/actions/runs/51398484898) left four questions unanswered. Would the suite notice if 90.0 points silently became P1? What about the other two cutoffs? Would it notice if a reviewer supplied the wrong KEV listing date?

On 23 December 2026, I tested the suite itself by running one deliberately incorrect edit at a time in temporary copies. The first suite detected **9 of 13** defects. Adding 13 focused test cases raised detection to **13 of the same 13**. The production logic did not change.

| Change to a disposable copy | First suite | Revised suite |
| --- | ---: | ---: |
| Alter one AIVSS lookup cell | Detected | Detected |
| Treat session persistence as cross-session | Detected | Detected |
| Triage the low end of an uncertain range | Detected | Detected |
| Ignore reach weights | Detected | Detected |
| Exclude exactly 90 points from P0 | Missed | Detected |
| Exclude exactly 70 points from P1 | Missed | Detected |
| Exclude exactly 40 points from P2 | Missed | Detected |
| Disable KEV priority override | Detected | Detected |
| Accept conflicting KEV dates | Missed | Detected |
| Compare an access filter with reach | Detected | Detected |
| Cancel overlapping coverage instead of merging | Detected | Detected |
| Exclude a plan at the maximum budget | Detected | Detected |
| Remove markup escaping from embedded JSON | Detected | Detected |

[Initial measurements](checks/before.json) · [Revised measurements](checks/after.json) · [Probe runner](../tools/probe_tests.py) · [Regression cases](../tests/test_integration.py)

## Replay both suites

Use a clean, trusted clone. Run the following from the release checkout. The runner creates an isolated directory per case, checks that the clean suite passes, compiles each edit and requires an actual failing test for detection. Setup errors stop the run. These temporary copies provide file isolation only. They are not a security sandbox.

```sh
uv sync --locked
uv run python tools/probe_tests.py
baseline=$(mktemp -d)
git archive 9cbe8eda76cacfb9f4cd2f831a5d6489ea8d32c3 | tar -x -C "$baseline"
mkdir -p "$baseline/tools"
cp tools/probe_tests.py "$baseline/tools/"
uv run python "$baseline/tools/probe_tests.py"
```

The second run exits 1, because the first suite misses four defects. Nine show `detected`. Two of those have no `intended_failure`, because the tests named for them came later.

The first suite contained 232 tests. The revised 1.0 suite had 245. The current checkout includes additional collector and comparison tests. To reproduce the exact 245-test suite, run the probe at commit [83e9230](https://github.com/MuneebZ/relay-risk/commit/83e9230a0fa868e7191cc0f52a70694a1dfef630). A neutral policy isolates exact threshold values. Two separate checks exercise conflicting dates across paths and against the catalogue. The measured environment used CPython 3.13 on macOS. How many tests fail for a given change is only a clue to where to look.

## The 1.2 candidate

The runner now asks for more. Each defect names the test that should fail because of it, so a changed page or digest no longer counts as detection. All 13 are caught by their named test. [Results](checks/probes.json).

An adversarial review of the new pages found five edits to the page script that every check missed. They included calling an unknown KEV status "not listed" and reversing the reason a finding falls outside a plan. The [browser check](../tools/check_browser.py) now builds reports from awkward data and reads what they say. It catches all five and runs in CI with the network off.

A last regression review replayed 400 random inventories against 1.1.0 and found no difference in JSON or text beyond the version. It also found defects that 398 passing tests missed. `compare` ignored invalid steps. A one-off file could supply a title that wasn't text. The example consumer dropped advisories that a filter had left out. Each now has a test that fails on the earlier code. A later review of the path figure found five drawing faults that a passing browser suite had missed, including lines left behind when a label rewrapped. The suite now measures seeded random paths at six widths. The pages were also measured once by hand in WebKitGTK 2.52, at four widths, with no drawing faults. CI runs Chrome only. The reviewers were AI agents working from a clean checkout, so this isn't an independent human audit.

## Limits

I chose these defects by hand from known requirements, and revised the suite after seeing which ones it missed. The improvement is therefore measured on the same defects that prompted it. It does not estimate general defect detection, field safety or model performance. Snapshot mismatches alone can detect some edits. Read the first failing assertion and check that it targets the intended behaviour. A stronger follow-up would have an independent reviewer keep a second set of defects sealed until the test suite is frozen.
