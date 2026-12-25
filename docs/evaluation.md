# When a different rating changes the work

Suppose two reviewers rate the same evidence differently. Would a different finding come first? Would the maintenance lead schedule a different change? These are separate tests, and Relay runs both.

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

**R-09 illustrates a scheduling change.** The same CP substitution leaves the top three in the same order. At budget 12, the selected set changes from C02, C04, C05, C06 to C04, C05, C06, C08. A reviewer who looks only at the first screen could miss it.

[Every substitution and both complete example comparisons](checks/sensitivity.json) are machine-readable. These are deterministic counterfactuals, not independent reviewers or measured probabilities. Cases share evidence and controls. They cannot establish human agreement, real-world safety, attack likelihood or the relative quality of two coding models.

## Compare two assessments

```sh
uv run relay compare private/left.json private/right.json --kev examples/kev.json --epss examples/epss.csv
```

Use the same local snapshots available to both reviewers. The example files above are for fictional exercises only. `compare` also accepts `--policy`. It rejects differences in validated inventory fields, declared steps or array order except the assessor name and agentic metric labels. Raters may disagree about a rating that a step cites, so `compare` accepts that and `validate` doesn't. It checks file digests across reads and includes the policy and snapshot identifiers. The JSON omits assessor names. Treat identifiers and digests as sensitive.

The unit is a finding and path pair. Each metric includes raw agreement, the number of pairs with at least one X and unweighted Cohen's κ. X is an explicit category. For n pairs with m matches and label counts aᵢ, bᵢ, use `κ = (m × n − Σ aᵢbᵢ) / (n² − Σ aᵢbᵢ)`. A zero denominator gives null. Constant LC labels in the demonstration agree perfectly while κ is undefined. Report both. The output also lists disagreements, rank, band, leading path, review flag, score changes, and budgets with a different control selection.

For a human study, freeze balanced cases across IT, OT and IoT. Have two people rate evidence independently before seeing any scores, then materialise each set of labels in copies of the frozen inventory. Record unsupported ratings separately. Blind identities, preserve disagreement before adjudication and hold out complete scenario families for any rubric revision. Report raw counts and uncertainty grouped by scenario. Obtain consent before sharing records. The [backlog](backlog.md) separates this study from an agent benchmark.

## Does a link mean what it says?

[The join grader](../tools/grade_joins.py) sends 13 labelled records through the whole import. It counts four outcomes separately, because a join that links everything and one that links nothing can both look good on a single score.

| | Correct links | Missed links | False links | Correct abstentions |
| --- | ---: | ---: | ---: | ---: |
| Relay | 8 of 8 | 0 | 0 | 6 of 6 |
| Control that trusts product names | 8 | 0 | 7 | 0 |
| Control that drops every link | 0 | 8 | 0 | 6 |

The two controls are broken on purpose. They show that the grader can fail. The records include a longer identifier that starts with an assessed one, the right product with another CVE, and a CVE that appears only in a title. [Raw counts](checks/joins.json). These are public regression cases, written alongside the join. They say nothing about exports nobody here has seen.

## What the new pages cost

[The page benchmark](../tools/bench_pages.py) compares 1.1.0 with the release candidate on the same inventory, machine and interpreter. Each figure is the median of five fresh runs, with the range in brackets. The order alternates. The machine was a two-core Linux virtual machine with CPython 3.13 and Chrome 159.

| | 9 findings, 1.1.0 | 9 findings, 1.2.0 | 495 findings, 1.1.0 | 495 findings, 1.2.0 |
| --- | ---: | ---: | ---: | ---: |
| Page size | 81 KB | 206 KB | 1,952 KB | 2,077 KB |
| First paint | 112 ms (108 to 164) | 120 ms (112 to 172) | 212 ms (200 to 220) | 252 ms (240 to 276) |
| Settled view | 100 ms (87 to 143) | 128 ms (98 to 176) | 190 ms (171 to 199) | 314 ms (289 to 400) |
| Filter the list | 4.3 ms (3.4 to 8.8) | 2.0 ms (1.8 to 2.9) | 12.0 ms (11.2 to 15.6) | 18.3 ms (16.2 to 23.4) |
| Export JSON | 72 ms (66 to 73) | 119 ms (115 to 123) | 124 ms (117 to 129) | 244 ms (216 to 294) |
| Page memory | 1.6 MiB (1.6 to 1.6) | 1.8 MiB (1.8 to 1.8) | 3.2 MiB (3.2 to 3.2) | 3.4 MiB (3.4 to 3.4) |
| `assess --format json` | 209 ms (192 to 242) | 229 ms (213 to 290) | 374 ms (346 to 431) | 385 ms (374 to 486) |
| Its peak memory | 36.2 MiB (36.1 to 36.3) | 36.7 MiB (36.5 to 36.7) | 60.1 MiB (60.1 to 60.1) | 60.7 MiB (60.7 to 60.7) |

First paint is the browser's own mark for the first text. The settled view has every row laid out in its final fonts, so it can come before the reported paint on a short list.

The page is 125 KB larger at any size of inventory. The three embedded font subsets account for 47 KB, and the path figure, the plan comparison and the record views for most of the rest.

Two figures got clearly worse. At 495 findings the settled view takes about 125 ms longer, because the browser lays the list out again once the fonts are ready and each row carries more. Relay accepts at most 500 findings, so this is close to the worst case. Showing the first 40 rows early gave no consistent gain over repeated runs, so the list still arrives in one piece. Export takes longer because it includes a second click. The page now shows what the file will contain before it saves. [Raw timings](checks/pages.json). The published example is slightly larger than the second column suggests because it also contains five imported records.

Nobody has timed analysts on these pages. A fair trial would give each person counterbalanced cases on both versions and record the time to a correct decision, unsupported claims and missed work.

## Is the runtime the bottleneck?

The first catalogue reader built a Python dictionary with two floats for every forecast even for a nine-finding assessment. A revised reader validates the whole file once during ingestion, checks the saved byte digest on reads and streams only requested IDs into memory. Quoted CSV falls back to the complete parser. Standalone `--epss` inputs still receive complete validation. This changes repeated read cost. Initial ingestion still builds a full index.

| Fresh CLI invocation | Median before | Median after | Peak resident before | Peak resident after |
| --- | ---: | ---: | ---: | ---: |
| Assess nine findings with local intelligence | 746 ms | 304 ms | 162.5 MiB | 60.0 MiB |
| List first 25 inbox groups | 762 ms | 336 ms | 179.2 MiB | 76.7 MiB |

Seven runs per cell, 28 child processes, CPython 3.13.18 on macOS arm64, same SQLite file with 433,425 forecasts and 11,492 groups. Each task ran the baseline first, then the revision. The [raw timings](checks/runtime.json) include interpreter startup and formatting to a null output stream. Peak is the largest child high-water mark. The full inbox and assessment matched across the optimization. The release also hides HTTP validators and adds publisher attribution to source metadata.

The snapshot was assembled from public feeds on 23 December 2026. It is excluded from the public tree. Reproduce the method on one frozen catalogue of your own. Use a clean checkout at the repository root.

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

Absolute timings vary with data, filesystem caching and machine load. The measured snapshot also included a Cisco sample subject to separate terms. No network latency, concurrency or cross-language trial is included. Larger catalogues still require a scan for grouped results. Repeat in randomised order on target hardware and measure ingest separately before setting an operational objective.

## Implementation decision

Python keeps customer adapters short and lets the same codebase validate inventory, generate schemas, score and run the evaluation. SQLite provides atomic local persistence. The report runs in a browser without a server. On these measurements Relay kept its existing interfaces and dropped the unnecessary allocation first. If edge hardware needs a stricter memory ceiling, benchmark a disk-backed forecast index and bounded result streaming, then consider a native module or binary against the same fixtures. Verify output equivalence before committing to a port.
