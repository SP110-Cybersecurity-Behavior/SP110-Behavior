# Two completed SSH sessions

**Question.** Can a change in routine raise an alert even when the account, file contents, command count and byte check stay the same?

## Walkthrough

1. Open [the comparison](../Start.html) and expand the operation list. Each session contains 11 operations. Both use a byte count at step 4.
2. Open the [saved session explorer](../Live/index.html). The first VM run is preserved in this package. Inspect SSH 10868, then SSH 10870. Compare the operation list, threshold and explanation.
3. Reproduce the decisions in a fresh directory with the following command, run from the extracted project root.

```text
python -B -S sp110.py score --model Results/model.json --capture Live/capture.json --out pair-review
```

Open `pair-review/index.html`. The `--model` option selects the frozen per-account profiles. The `--capture` option selects two sequences derived from the guest logs. The `--out` option names a new directory. Use another name for a repeat. This command replays recorded data offline.

## Observed change

| Step | Normal session | Controlled change |
|---|---|---|
| 4, unchanged | Measure byte count | Measure byte count |
| 5 | Compute a Git object ID | Read the file |
| 9 | Validate the record format with awk | Count lines |

For alice, three characteristic steps became one. Both sessions had zero local evidence. The contribution from the shortfall in characteristic activity increased from 0.6912 to 2.7000, crossing the threshold of 2.0449. Neither reading a file nor counting lines is inherently suspicious. These tasks were harmless. A reviewer would need context to interpret a real alert.

The separate [primary test explorer](../Results/index.html) illustrates the other part of the score. Search for SSH 10470 under charlie. Two unusual operations in a six-step window contributed 2.800, and the shortfall contributed 1.087.

## How the VM run was produced

On December 13, 2026, an authorized Windows operator ran a fixed pair of tasks under the same restricted Ubuntu account. A fresh pair of SSH sessions was used on each run. The controller checked the VM clock, SSH, logging services, audit rules and loss counter. It used short-lived access restricted to a fixed lab command and removed that authorization after each pair. It compared the command receipts with the parsed operations.

The collector matched the account, UID, session number, source port and time range in one boot. It read the selected authentication and audit records in the guest, converted program arguments to operation categories and returned a reduced capture. An unprivileged VM process ran the scoring command. The host checked the output hashes and independently reproduced the two decisions. This workflow runs after logout and does not require a continuously running detector.

| Run | Completed SSH sessions | Authentication records | Commands | File events | Outcomes |
|---|---|---:|---:|---:|---|
| 1, archived here | 10868 and 10870 | 6 | 22 | 20 | Normal, Alert |
| 2, repeat | 10873 and 10875 | 6 | 22 | 20 | Normal, Alert |

The audit loss counter stayed at zero. All 44 commands exited successfully. There were no rejected sessions. These runs repeated a deliberately chosen pattern from archived sessions 10351 and 10308 with fresh session IDs. They illustrate the workflow, and contribute no new accuracy evidence. A recording of a live run should show the authorized VM operation and newly assigned IDs. The private VM launcher, login material and raw evidence are excluded from this package.

[Reduced capture](../Live/capture.json) · [Decisions](../Live/decisions.csv) · [Operations](../Live/operations.csv) · [Scored evidence](../Live/report.json)
