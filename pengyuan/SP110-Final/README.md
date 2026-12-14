# SP-110 | Linux user activity anomaly detection

**CS 4850 · Fall 2026 · V3.4 technical review**  
Open [Start.html](Start.html) after extracting the full archive. It runs offline and includes the two-session demonstration, the error analysis and diagrams.

| Task | Start here |
|---|---|
| See a worked example | Compare [two completed SSH sessions](Live/index.html) with the [demonstration guide](docs/Demonstration.md). |
| Check the download | Run `python -B -S verify_package.py` in the extracted folder. The manifest checks file integrity, not authorship. |
| Rebuild and evaluate | Follow the replay steps below. Two batches of 192 test sessions form the primary evaluation. |
| Understand the design | [System architecture](docs/figures/system-architecture.svg) and [data flow](docs/figures/data-flow.svg) |
| Review evidence and gaps | [Test record](docs/Evaluation.md), [requirements](docs/requirements-matrix.md), [inventory](docs/Inventory.md) and [effort](docs/effort.md) |

This is a completed-session detector for four scripted accounts. The learned profile replaces an earlier Isolation Forest design. The original five-minute aggregation and authentication counts are outside this model. Training and scoring use the standard library. The private host launcher, VM access details and unfiltered system logs are excluded. Only use logs that you are authorized to process.

## V3.4 evaluation

Start with [Model acceptance](Results/acceptance.html) and [Session explorer](Results/index.html). Open the files locally after extracting the entire ZIP. The dashboard is offline. This version passed **9 of 10** predefined evaluation checks. Keep the previous version available for comparison.

## Run the demo

Double-click **Demo.cmd** on Windows, or run the following command here. Use `python3` on Ubuntu. The application uses Python 3.11+ and the standard library.

```text
python -B -S sp110.py demo --open
python -B -S test_system.py
```

Omit `--open` on a headless host. Each demo rebuilds the profiles from reduced observations of actual commands, scores the same holdouts, then writes a fresh directory under `runs/`. Choose a new name with `--out review`. Existing runs are protected. No server, account changes or network access are required. A failed model acceptance criterion appears in the results. Software tests check that the report represents that failure correctly.

## Inspect the results

1. In **Model acceptance**, switch the baseline from the previous frozen profile to V3.3 retrained on the same new data. Compare both batches and individual accounts. Expand the checks.
2. Open the session explorer. Search for **10300**, a normal byte-count session cleared by V3.4. Inspect **10308**, a two-step change that both earlier models missed. Compare false alert **10305** and missed change **10321**. The explanation separates evidence in the highlighted window from the shortfall in characteristic activity.
3. Review [predictions.csv](Results/predictions.csv) for all three models. The 1,152 predictions represent 384 sessions. Group IDs link matched normal and changed tasks. See [report.json](Results/report.json) for the complete V3.4 decisions, [model.json](Results/model.json) for the fitted parameters and [operations.csv](Results/operations.csv) for ordered program and operation categories.

| Method | Normal alerts | Normal alerts with a byte count | Two-step misses | Balanced accuracy |
|---|---:|---:|---:|---:|
| V3.3 frozen | 104/192 | 81/96 | 23/192 | 66.93% |
| V3.3 retrained | 31/192 | 18/96 | 34/192 | 83.07% |
| V3.4 | 15/192 | 10/96 | 21/192 | 90.625% |

The 10.42% false alert rate on normal sessions containing a byte count exceeded the 10% limit. In 64 separate pairs, switching only the option from `wc -l` to `wc -c` changed 37 frozen-model decisions and zero V3.4 scores or decisions. The retrained V3.3 model also had zero decision changes. All three models used the same observed pairs. The additional diagnostic does not change the primary result.

The two independent test batches used the same four scripted accounts on one Ubuntu VM within minutes. The second batch included a different routine. False alert rates changed from 10.42% to 5.21%, and miss rates from 7.29% to 14.58%. The change in balanced accuracy was −1.04 percentage points. In the earlier 512-session confirmation set, V3.4 missed eight fewer changes but produced 15 more false alerts than frozen V3.3. Review [transfer.json](transfer.json) and [diagnostics.json](diagnostics.json) for these separate replays, paired statistics and the byte-count experiment. The older midnight data were known during design. Long-term performance on real users remains unverified.

## Scoring

The unit is a completed SSH audit session. All four accounts have 96 normal training and 48 normal calibration sessions, with byte counting in half of each set. Each training session contributes at most one occurrence per operation to the account prevalence estimate. The model uses smoothed session frequency, program operations and their order. It excludes filenames, literal arguments, time, speed, file event counts and experimental labels. The 192 independent normal calibration sessions set per-account thresholds. The cutoff is the 44th of 48 ordered scores. Equality does not trigger an alert.

- **Local evidence** uses the strongest two unusual steps in each consecutive six-step window. An operation must be uncommon for the account and sufficiently prevalent for a peer. Each step contributes at most 1.4. Multiple invocations of one tool may contribute. The maximum window is retained.
- **Characteristic activity** counts operations that are common for this account and at least twice as prevalent as for the strongest peer. The lower tail of the training count distribution determines the shortfall penalty, capped at 2.7. The final score adds this penalty to the window score. A short or unusually generic session can trigger a false positive.
- The cap and shortfall weight were selected on training sessions only using four internal folds and in-memory substitutions. The real holdouts were collected after locking parameters. No test cases or labels participate in scoring. All changes are benign, scripted substitutions. An alert requests review and cannot establish malicious intent.

## Process authorized logs

These eight synthetic examples test the parser separately. They do not count toward evaluation.

```text
python -B -S sp110.py logs --model Results/model.json --auth examples/auth.log --audit examples/audit.log --out examples-run
python -B -S sp110.py collect --model Results/model.json --auth examples/auth.log --audit examples/audit.log --scope examples/scope.json --out capture.json
python -B -S sp110.py score --model Results/model.json --capture capture.json --out capture-run
```

Use complete text slices from one host and one boot, with the proper account and UID mapping. The parser expects ISO timestamps, SSH acceptance, PAM session open and close, and matching x86-64 SYSCALL and EXECVE events with the lab audit keys `sp110_exec` and `sp110_file`. Supply uncompressed rotations oldest first to `collect`, plus the audit session numbers, source ports and UTC limits shown in the example scope. Check audit loss and coverage separately. It accepts the restricted lab launcher or a subset of ordinary foreground operations on awk, cat, cp, cut, git, grep, head, sha256sum, sort, stat, tail and wc. Shell built-ins and unsupported commands can be absent. Unlinked or incomplete evidence can be rejected. Unknown profiles and unsupported sequences may be unscored. A zero count cannot prove that no other file activity occurred. This is a batch tool.

## Private VM workflow

From the dedicated lab deployment only, use these commands to retrain and check the exact recorded batches.

```text
python3 -B -S sp110.py train --train train --cal cal --out reviewed.json
python3 -B -S sp110.py run --base . --out validation
```

Each of train, cal, test and later supplies raw/auth.log, raw/audit.log, raw/sessions.jsonl and execve.jsonl. The run checks each normalized observation against the packaged replay. The archive omits private source logs, original argument lists, terminal output and connection information. Files in examples/ are sanitized parser fixtures with illustrative arguments. Lab aliases, numeric IDs, session numbers, timestamps and structural operation sequences remain. The demonstration uses a pseudonymous boot identifier, so the development input digest differs from the private run while the model hash is identical.
