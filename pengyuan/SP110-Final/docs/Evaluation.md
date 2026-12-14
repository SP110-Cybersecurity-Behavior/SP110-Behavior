# Evaluation and acceptance record

**Decision.** Keep V3.4 as the demonstration candidate. Nine of ten predefined model checks passed. The remaining false-alert criterion stays open. The tests below distinguish software behavior, classifier performance and longer-term uncertainty.

## Protocol

Four automated accounts executed real commands on a single Ubuntu VM. Each had 96 normal training sessions and 48 separate normal calibration sessions. Model configuration and thresholds were frozen before the new test observations. Neither labels nor the time taken by a user enter the score. The 384 held-out sessions contain 192 matched pairs of normal and changed tasks in two batches. Each changed task substitutes two benign operations. All three models scored the same observations.

| Dataset | Sessions | Use |
|---|---:|---|
| Training | 384 | Learn the account profiles |
| Calibration | 192 | Set account-specific thresholds |
| Initial test | 192 | 96 normal and 96 changed |
| Later test | 192 | 96 normal and 96 changed with a routine variation |
| Separate byte-count probe | 128 | 64 pairs differing in one option |
| Two repeated demonstrations | 4 | Illustrate a selected pair, excluded from evaluation |

The first five rows total 1,088 actual SSH sessions and 10,804 executed commands. The portable replay uses 960 reduced observations, plus summary evidence from the separate 128-session probe. The two demonstrations were run later. Only the first pair is included as a reduced capture. The 1,152 primary predictions comprise three decisions per test session.

## Results

| Profile | False alerts / 192 | Misses / 192 | Balanced accuracy |
|---|---:|---:|---:|
| Frozen V3.3 | 104 | 23 | 66.93% |
| Retrained V3.3 | 31 | 34 | 83.07% |
| V3.4 | 15 | 21 | 90.625% |

| V3.4 ground truth | Predicted normal | Predicted alert |
|---|---:|---:|
| Normal | 177 | 15 |
| Controlled change | 21 | 171 |

Precision was 91.94%, recall 89.06%, F1 90.48% and the false-alert rate 7.81%. Balanced accuracy averages sensitivity and specificity. In this evenly split test it also equals the fraction correctly classified. Precision on a population with fewer changes could be much lower.

**Open criterion.** At most 10% of normal sessions containing a byte count were allowed to alert. The observed 10/96 is 10.42%. The separate 64-pair experiment changed only the counting option. This flipped 37 decisions for frozen V3.3 and none for V3.4. Errors among sessions that include a byte check can have other causes. The separate experiment does not override the failed check.

## Verification record

| Check | Expected | Observed | Status |
|---|---|---|---|
| Extract and normalize | The fixture yields eight sessions with no retained argument vectors | Direct parsing and scoped collection agree on all eight | Pass |
| Rebuild from reduced data | Same model and decisions | The fitted model and all 1,152 comparison rows match the VM evaluation | Pass |
| Missing and invalid evidence | Reject invalid input and keep missing evidence distinct | Negative tests exercise missing users, invalid observations and unavailable evidence | Pass |
| Protect existing files | Refuse to overwrite previous outputs | The overwrite test passes | Pass |
| Demonstrate after logout | Normal then Alert with the original threshold | Same decisions twice with four distinct SSH IDs and no observed audit loss | Pass |
| Compare normal sessions with a byte count | At most 10% false alerts | 10.42% | Open |

To rerun software checks, use `python -B -S test_system.py` and `python -B -S verify_package.py` in the extracted folder. Passing software checks verifies the recorded failure as well as the successes. See [all ten checks](../Results/acceptance.html), [predictions](../Results/predictions.csv) and [diagnostics](../diagnostics.json).

## Inspect the errors

In the [session explorer](../Results/index.html), use the SSH number to locate these examples.

- **10305, false alert.** A normal david task had no characteristic steps. Its 2.140 shortfall and 1.400 local evidence exceeded the 2.071 threshold.
- **10321, missed change.** The bob session had no unusual local evidence. Its 2.700 shortfall alone was below the 3.253 threshold.

## Stability and limits

The two primary batches span approximately 138 seconds on one date. The false-alert rate fell from 10.42% to 5.21% while the miss rate rose from 7.29% to 14.58%. An older 512-session confirmation set gave **83.98%** balanced accuracy for V3.4 versus **85.35%** for frozen V3.3. Eight fewer misses came with 15 extra false alerts. The separate two-date normal replay crossed New York midnight within just 8 minutes 51 seconds. Historical samples were known during design. See [historical comparisons](../transfer.json).

These observations support a controlled classroom demonstration. They do not establish long-term stability, performance on natural users, detection of real intrusions or real-time coverage. A stronger test would freeze this model and collect previously unseen, consented tasks over multiple well-separated days.

## Figures for review

[Architecture](figures/system-architecture.png) · [Data flow](figures/data-flow.png) · [Acceptance](screenshots/acceptance.png) · [Overview](screenshots/overview.png) · [Test sessions](screenshots/sessions.png) · [Later batch](screenshots/later.png) · [VM pair](screenshots/live.png)
