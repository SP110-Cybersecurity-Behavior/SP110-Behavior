# SP-110 | Requirements and evidence

**Behavior-Based Anomaly Detection in Linux User Activity Logs**  
V3.4 candidate · December 13, 2026 · CS 4850

This map separates the original project brief from the earlier team specification and the current implementation. The final report should explain the changes and identify who contributed each part. No instructor approval of the changes is assumed.

## What the detector does

On one Ubuntu lab host, the detector groups authentication and audit evidence by completed SSH session. It learns which operations are common for each account. A score above that account's calibrated threshold requests human review. The system does not establish intent, block an account or monitor an open session continuously.

| Project brief | Evidence in this package | Scope and remaining work |
|---|---|---|
| Working host-based script or service | `sp110.py` exposes collection, training, scoring and replay. See the [run instructions](../README.md). | A Python 3.11+ batch script. Replay works offline. Native collection needs authorized readable logs, matching audit rules and account mappings. |
| Document collection, preprocessing and modeling | `ingest.py`, `engine.py`, `model34.py`, [fitted parameters](../Results/model.json) and [ordered operations](../Results/operations.csv) | Explain the data flow, identity joins, rejection paths, calibration and reviewed outputs in the report. Include an architecture diagram and a processing diagram. |
| Profile normal behavior and flag unusual sessions | `model34.py` learns smoothed per-account operation frequencies and the distribution of characteristic activity. A six-operation window captures local changes. | Order matters. Speed, login hour and filenames do not enter the score. Model development used controlled changes within training data to select settings. Final fitting and threshold calibration used separate normal sessions. |
| Demonstrate a controlled change and the resulting alert | [SSH demonstration evidence](../Live/index.html) and [session explorer](../Results/index.html) | For the presentation, show a normal task and controlled task in the VM, close each session, run detection and display the verdict, score, threshold and explanation. A saved page alone cannot demonstrate the live sequence. |
| Real-time scoring in the project guide | Explicit analysis after logout. The offline explorer shows scored sessions. | Partial coverage. There is no automatic log tailing, mid-session decision or measured real-time guarantee. Confirm the accepted timing with the instructor. The brief lists a dashboard or real-time terminal alerts as optional. |
| Evaluate errors, alert burden and limitations | [Model acceptance](../Results/acceptance.html), [predictions](../Results/predictions.csv) and [decisions](../Results/decisions.csv) | Include both false positives and false negatives. A false alert rate per normal session estimates review burden in this test. No operational alerts-per-day or analyst fatigue study was conducted. |
| Written report and demonstration | Reproducible results and examples are provided here. | The final report, narrated recording and public project website are separate course deliverables. |

## Changes from the earlier specification

| Earlier source | V3.4 evidence | Reporting decision |
|---|---|---|
| SRS §3.1 and §3.3, read and structure Linux logs | SSH acceptance and PAM open/close records are linked to audit session, original user ID and command events. File event counts are retained for review. | Explain the single-host, single-boot scope and the required log coverage. The detector does not depend on shell history. |
| SRS §3.2, authentication failures, sudo, logins, commands and time of day | The scoring input is an ordered sequence of supported program operations. Login metadata and timestamps support alignment and review. | Changed scope. Failed login bursts, sudo frequency, time of day and file-event counts are outside this scoring model. No claim of detection for those cases. |
| SRS §3.4, Isolation Forest | Earlier prototypes used Isolation Forest. The original project brief gives it as an example. V3.4 uses a learned statistical profile and calibrated threshold. | This specific SRS requirement changed. Retain the earlier implementation as historical evidence. Confirm the revised scope before claiming conformance. The V3.3 comparisons below are profile comparisons. |
| SRS §3.5 through §3.7, review, simulated activity and reruns | The explorer shows session, account, threshold and local evidence. Replay uses saved observations. The native workflow accepts new complete records. | Demonstrate a correct decision and an error. Check rejected and unscored observations separately. An unknown profile must not count as a normal prediction. |
| SRS §4 and §5, privacy, capacity, usability, repeatability and interfaces | Offline CLI and HTML with local files. `test_system.py` checks data integrity, calibration, missing evidence, repeatability and overwrite protection. | Validate data permissions and minimize identifying metadata before sharing. No production capacity, memory ceiling, accessibility or usability guarantee has been established. |
| SDD and development prototype | An earlier prototype scored four counts from 38 five-minute windows. The separate combined extractor proposed 12 numerical features. V3.4 scores one completed session at a time. | Distinguish the old data contracts from the current operation sequence. The six-step window is within one session and has no fixed duration. |
| Earlier test plan and report, TC-01 through TC-07 | Those cases covered the extraction and Isolation Forest prototypes. Current checks are in `test_system.py` and [acceptance results](../Results/summary.json). | Preserve the earlier results as history. Give the final tests their own expected outcomes, observed outcomes and open issues. |

## Evaluation evidence for the report

Four scripted accounts on one Ubuntu VM produced 384 normal training sessions and 192 separate normal calibration sessions. Each account had 48 calibration scores. Its threshold is the 44th ordered score. Equality produces no alert. Two subsequent test batches used 192 matched pairs in total. Each pair contains one normal task and one task with two benign operation substitutions. All three models scored the same 384 sessions, yielding 1,152 predictions.

| Model | TP | FP | TN | FN | Balanced accuracy | False alerts among 96 normal byte-count sessions |
|---|---:|---:|---:|---:|---:|---:|
| V3.3 frozen | 169 | 104 | 88 | 23 | 66.93% | 81 |
| V3.3 retrained on the new data | 158 | 31 | 161 | 34 | 83.07% | 18 |
| V3.4 | 171 | 15 | 177 | 21 | 90.625% | 10 |

- **Review burden.** V3.4 flagged 15 of 192 normal sessions (7.81%) and missed 21 of 192 controlled changes (10.94%). Precision was 91.94%, recall 89.06% and F1 90.48%. Half the test sessions contained controlled changes, so precision may differ substantially in deployment.
- **Open criterion.** Nine of ten internal checks passed. The normal byte-count subset had 10 false alerts in 96 sessions (10.42%), above the 10% target. In a separate 64-pair diagnostic, switching only `wc -l` to `wc -c` changed zero V3.4 scores or decisions. The diagnostic cannot replace the failed check. Internal checks do not determine a course grade or completion percentage.
- **Transfer limits.** The two test batches ran within minutes. In an earlier 512-session replay, V3.4 made 15 more false alerts and missed eight fewer changes than frozen V3.3. See [historical transfer](../transfer.json). No long-term, multi-host or natural-user generalization has been demonstrated.
- **Coverage limits.** The parser recognizes selected operations on 12 utilities. Commands outside that set and shell built-ins may be absent. Incomplete evidence can be rejected. An empty result does not prove inactivity. The scenarios model changes of routine. They provide no direct evidence of intrusion detection.

For a concise walkthrough in the session explorer, compare normal session `10300`, detected change `10308`, false alert `10305` and missed change `10321`. Keep these archived examples distinct from any newly collected demonstration.
