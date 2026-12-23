# When a different rating changes the work

Two plausible questions lead to different tests. Would a reviewer put a different finding first? Would a maintenance lead schedule a different change? Relay checks both.

## One controlled substitution at a time

[Run the experiment](../tools/review_demo.py) on the fictional cold store. Leave the inventory, deployment, policy, evidence, CVSS vectors, KEV and EPSS files fixed. For each of four agentic paths, substitute each different defined value of LC, CP, AP, RH or ES, one at a time. Existing X values can be replaced. No new unknowns are introduced. Reset the previous substitution before the next test. Compare the ordered top three, membership and selected controls for every integer budget from 0 to 20.

```sh
uv run python tools/review_demo.py > review-results.json
cmp docs/checks/sensitivity.json review-results.json
```

| Outcome | Count | Interpretation |
| --- | ---: | --- |
| Candidate edits | 46 | One curated inventory, four paths, three agentic findings |
| Rejected at validation | 5 | Reward evidence did not support the substituted RH rating |
| Accepted | 41 | Mechanically valid. The evidence narrative can still contradict a label. |
| Top three reordered | 4 of 41 | All four changed the first two positions |
| Top three membership changed | 0 of 41 | A set-overlap metric alone misses the changes above |
| Any recommended control set changed | 4 of 41 | All at budget 12, on a different finding from the ordering changes |
| Control set changed at the example budget of five | 0 of 41 | A fixed-budget test misses all four changes |

**R-01 illustrates a rank change.** Changing the retained path's persistence from cross-session to session-only reduces AIVSS from 8.9 to 7.5 and priority from 112.1 to 94.5. The gateway at 104.4 moves first. Both remain P0. All recommended control sets stay the same.

**R-09 illustrates a scheduling change.** The same CP substitution leaves the top three in the same order. At budget 12, the selected set changes from C02, C04, C05, C06 to C04, C05, C06, C08. A reviewer looking only at the first screen could miss that substitution.

[Every substitution and both complete example comparisons](checks/sensitivity.json) are machine-readable. These are deterministic counterfactuals, not independent reviewers or measured probabilities. Cases share evidence and controls. They cannot establish human agreement, real-world safety, attack likelihood or the relative quality of two coding models.

## Compare two assessments

```sh
uv run relay compare private/left.json private/right.json --kev examples/kev.json --epss examples/epss.csv
```

Use the same local snapshots available to both reviewers. The example files above are for fictional exercises only. `compare` also accepts `--policy`. It rejects differences in validated inventory fields or array order except the assessor name and agentic metric labels. It checks file digests across reads and includes the policy and snapshot identifiers. The JSON omits assessor names. Treat identifiers and digests as sensitive.

The unit is a finding and path pair. Each metric includes raw agreement, the number of pairs with at least one X and unweighted Cohen's κ. X is an explicit category. For n pairs with m matches and label counts aᵢ, bᵢ, use `κ = (m × n − Σ aᵢbᵢ) / (n² − Σ aᵢbᵢ)`. A zero denominator gives null. Constant LC labels in the demonstration agree perfectly while κ is undefined. Report both. The output also lists disagreements, rank, band, leading path, review flag, score changes, and budgets with a different control selection.

For a human study, freeze balanced cases across IT, OT and IoT. Have two people rate evidence independently before seeing any scores, then materialize each set of labels in copies of the frozen inventory. Record unsupported ratings separately. Blind identities, preserve disagreement before adjudication and hold out complete scenario families for any rubric revision. Report raw counts and uncertainty grouped by scenario. Obtain consent before sharing records. The [backlog](backlog.md) separates this study from an agent benchmark.

## Is the runtime the bottleneck?

The first catalog reader built a Python dictionary with two floats for every forecast even for a nine-finding assessment. A revised reader validates the whole file once during ingestion, checks the saved byte digest on reads and streams only requested IDs into memory. Quoted CSV falls back to the complete parser. Standalone `--epss` inputs still receive complete validation. This changes repeated read cost. Initial ingestion still builds a full index.

| Fresh CLI invocation | Median before | Median after | Peak resident before | Peak resident after |
| --- | ---: | ---: | ---: | ---: |
| Assess nine findings with local intelligence | 746 ms | 304 ms | 162.5 MiB | 60.0 MiB |
| List first 25 inbox groups | 762 ms | 336 ms | 179.2 MiB | 76.7 MiB |

Seven runs per cell, 28 child processes, CPython 3.13.18 on macOS arm64, same SQLite file with 433,425 forecasts and 11,492 groups. Each task ran the baseline first, then the revision. The [raw timings](checks/runtime.json) include interpreter startup and formatting to a null output stream. Peak is the largest child high-water mark. The full inbox and assessment matched across the optimization. The release also hides HTTP validators and adds publisher attribution to source metadata.

The snapshot was assembled from public feeds on 23 December 2026. It is excluded from the public tree. Reproduce the method on one frozen catalog of your own. Use a clean checkout at the repository root.

```sh
uv sync --locked
uv run relay collect --config examples/monitor.toml --store private/benchmark.sqlite3
baseline=$(mktemp -d)
git archive 252e60fc0f8dc497a42520149ab00f1126d15b14 src | tar -x -C "$baseline"
for task in assess inbox
do
  PYTHONPATH="$baseline/src" .venv/bin/python tools/bench_catalog.py private/benchmark.sqlite3 --task "$task" --repeats 7
  PYTHONPATH=src .venv/bin/python tools/bench_catalog.py private/benchmark.sqlite3 --task "$task" --repeats 7
done
```

Absolute timings vary with data, filesystem caching and machine load. The measured snapshot also included a Cisco sample subject to separate terms. No network latency, concurrency or cross-language trial is included. Larger catalogs still require a scan for grouped results. Repeat in randomized order on target hardware and measure ingest separately before setting an operational objective.

## Implementation decision

Python keeps customer adapters short and lets the same codebase validate inventory, generate schemas, score and run the evaluation. SQLite provides atomic local persistence. The report runs in a browser without a server. These measurements supported keeping the existing interfaces and addressing the unnecessary allocation first. If edge hardware needs a stricter memory ceiling, benchmark a disk-backed forecast index and bounded result streaming, then consider a native module or binary against the same fixtures. Verify output equivalence before committing to a port.
