# SP-110 · V3.4 figures

Use the 16∶9 PNGs for slides or video and the SVGs for scalable print. Both figures work offline.

## Figure 1 · System architecture

[PNG](system-architecture.png) · [SVG](system-architecture.svg)

The Windows controller repeats a selected pair of benign tasks under the lab account `alice`. The Ubuntu VM reads scoped authentication and audit records after both SSH sessions close. The log reader has permission to access protected files. It discards literal arguments from the normalized observations in memory. The controller verifies the capture and returns it to the VM with the frozen model for scoring as an ordinary user. Windows verifies the results and opens the local HTML report.

The live demonstration reuses two known tasks and contributes no new evaluation cases. The separate offline replay rebuilds profiles from saved observations and reproduces the evaluation. Both paths use batch processing. Neither performs continuous monitoring or automated enforcement.

## Figure 2 · Data flow and worked example

[PNG](data-flow.png) · [SVG](data-flow.svg)

The four scripted accounts contribute 384 normal training sessions and 192 separate normal calibration sessions. After freezing the profiles and cutoffs, the evaluation uses 192 pairs across two batches. Each pair consists of one routine task and one benign task with two changed operations.

The example comes from `Results/report.json`, session 10470 for `charlie`. Steps 4 and 7 each contribute 1.400 within the strongest six-step window. The shortfall in familiar activity adds 1.087, producing a score of 3.887. The score exceeds this account's cutoff of 2.487, so the session receives an alert for review. Equality at the cutoff yields a normal verdict. Values are rounded for display.

Scores use ordered operation types and account profiles. Timestamps and file event counts help establish session coverage and stay outside the score. The example illustrates a controlled change. It does not establish malicious intent or performance on human users.
