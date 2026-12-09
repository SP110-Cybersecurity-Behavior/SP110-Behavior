# SP110 log extractor

Extract SSH, sudo, program-execution and file-activity counts from **one Linux VM** into one CSV. Each row represents **one local account in one fixed UTC five-minute window**. This is a small preprocessing tool for discussing the team's ML input interface.

## Run on the VM

Requires Python 3.11+, Ubuntu ISO-timestamp `auth.log`, x86 Linux Audit logs, a synchronized clock, and existing audit rules. There are no Python packages to install. Copy this folder to the VM, then run:

```bash
sudo python3 extract_logs.py --users sp110lab --last-minutes 30 --output output/run1
```

This reads `/var/log/auth.log` and `/var/log/audit/audit.log`, including numbered and `.gz` rotations. It uses the last six completed five-minute windows, leaving at least three seconds for log writers. Choose a **new output directory** for each run.

For a specific interval, use explicit timezone-bearing timestamps on five-minute boundaries. The start is included and the end is excluded:

```bash
sudo python3 extract_logs.py --users sp110lab sp110admin \
  --start 2026-10-25T03:35:00Z --end 2026-10-25T03:45:00Z \
  --output output/run2
```

The interval must belong to the VM's **current boot**. Replace these example dates with your retained observation period.

## The two output files

| File | Purpose |
| --- | --- |
| `features.csv` | Eight metadata columns and twelve numeric features. Missing/unverified source features are blank. |
| `report.json` | Feature definitions, input hashes, account/rule snapshots, health checks, exclusions and contributing source references. |

Outputs are private to the account running the program; use `sudo` to inspect root-created output. The extractor reads logs and configuration but does not change rules, users, services or input files.

Metadata: `window_start_utc`, `window_end_utc`, `host_id`, `boot_id`, `user_id`, `username`, `auth_source_status`, `audit_source_status`.

| Source | Feature | Meaning |
| --- | --- | --- |
| auth | `ssh_login_success` | Accepted SSH authentications. |
| auth | `ssh_login_failure_target` | Failed SSH authentications targeting this known account. These are not authenticated actions by its owner. |
| auth | `ssh_sessions_opened` | SSH PAM session-open records; excludes sudo/cron/systemd sessions. |
| auth | `sudo_command_records` | Structured sudo command records; not proof of execution success. |
| audit | `execution_count` | Selected `execve`/`execveat` syscall events, successful or failed. |
| audit | `failed_execution_count` | Failed selected execution events. |
| audit | `unique_executables` | Distinct executable paths among successful execution events. |
| audit | `file_event_count` | Selected non-execution syscall events under the configured file rule key. |
| audit | `file_open_count` | Selected `open`/`openat`/`openat2`/`creat` events. |
| audit | `file_change_count` | Recognized mkdir/rename/unlink/chmod-family events; not every content write. |
| audit | `failed_syscall_count` | Failed selected execution/file events. |
| audit | `permission_denied_count` | Selected syscall failures with `EACCES` or `EPERM`. |

Audit attribution uses **`auid` (original login identity)**, including when `sudo` changes `euid` to root. Separate audit records belonging to one syscall event count once. Repeated records across rotations are deduplicated. Command arguments and file paths are not exported as feature values.

## Coverage and interpretation

- Default audit keys are `sp110_exec` and `sp110_file`; override with `--exec-key` / `--file-key` if needed. Coverage recognition requires explicit per-`auid` b64 and b32 `execve,execveat` rules and directory `perm=rwa` rules with `-S all`. Narrower or unsupported rules leave audit features blank.
- In the project VM, `sp110lab` and the additional test account `sp110lab2` have these rules for their separate lab directories. `sp110admin` does not: its audit features must be blank, even when auth counts are available. File counts cover the rule's directory, not the whole VM. The additional account's coverage starts when its rules were installed; do not treat earlier windows as complete observations.
- Source status is `retained_snapshot` for available auth data, `retained_snapshot_in_rule_scope` for recognized audit coverage, `scope_unverified` for unsupported audit scope, or `missing` for absent files. **Zero means no qualifying record in the retained snapshot. It does not prove complete historical monitoring.**
- Current account/rule snapshots do not establish historical continuity or retention. Review `report.json` before using any row for training. No labels, train/calibration/test split or model are created.
- This initial tool supports local explicit-year, timezone-bearing ISO auth timestamps and x86 audit `SYSCALL` records. Legacy `Oct 25 03:35:01` timestamps are rejected instead of guessing the year/timezone. Identity conflicts, unsupported selected architectures, audit loss, malformed input or detected rotation stop the run.
- Five minutes is a proposed aggregation unit, not a team-approved or experimentally optimal choice. Rows combine counts for the same host/boot/account/time window; they do not prove an exact login-session or auth-to-audit event relationship.
- For ML input, select **only** `report.json`'s `feature_columns`; metadata and source-status fields are not numeric inputs. Review blanks before modeling. This twelve-feature proposal is not a drop-in replacement for earlier four-, twenty-four- or thirty-two-feature inputs.

## Reproduce a saved run

Preserve the original input files named in the report before rotation removes them. Replay that exact set with its report as context; use the same users, interval and any custom rule keys:

```bash
python3 extract_logs.py --users sp110lab \
  --start 2026-10-25T03:35:00Z --end 2026-10-25T03:45:00Z \
  --auth-log saved/auth.log --audit-log saved/audit.log \
  --context saved/report.json --output output/replay1
```

Offline replay runs no host commands. The caller must verify that the saved context belongs to those logs. Raw files are not copied by the extractor. Input reads are bounded to 256 MiB per source (auth/audit); use a smaller preserved set for larger histories.

## Files and tests

Only three files are needed: `extract_logs.py` (program), this `README.md` (usage/interface), and `test_extract_logs.py` (inline synthetic tests). Run without root or a VM:

```bash
python3 -m unittest -v test_extract_logs.py
```

Tests cover account isolation, exact time boundaries, sudo/session semantics, duplicate events, missing coverage, malformed input, compressed rotations and the command-line output contract.

The 21 tests passed on Windows/Python 3.11 and Ubuntu/Python 3.12. A ten-minute retained VM sample produced four rows; all twelve features matched previously verified raw-log counts. The live VM and offline replay produced byte-identical CSV files. The latest-30-minutes command also completed successfully. These checks establish extraction behavior, not model accuracy or training-data sufficiency.

A fresh functional run used two ordinary SSH accounts and separate watched directories. Its four rows and all 48 feature values were reconciled against raw logs (4 selected auth records and 194 audit events). One authentication crossed a five-minute boundary before its PAM session opened; each record stayed in the window of its own timestamp. This is validation data, not a labeled training or held-out evaluation set.
