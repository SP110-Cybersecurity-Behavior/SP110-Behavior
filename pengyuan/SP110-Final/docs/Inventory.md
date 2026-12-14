# Software inventory

**Eight application components in ten Python files** contain **1,610 source lines** across 1,782 physical lines. Two additional Python files test the application and verify the distribution. Including these gives 1,733 source lines in 1,922 physical lines. The separate Windows launcher has 11 nonblank lines.

| Responsibility | File | Physical lines | Source lines |
|---|---|---:|---:|
| Entry point and workflow | [sp110.py](../sp110.py) | 137 | 129 |
| Log ingestion and identity matching | [ingest.py](../ingest.py) | 427 | 363 |
| Operation encoding | [behavior33.py](../behavior33.py), [detail33.py](../detail33.py) | 130 | 109 |
| Validation and output | [engine.py](../engine.py) | 183 | 166 |
| Per-account profile and detection | [model34.py](../model34.py) | 92 | 80 |
| Evaluation and stability | [evaluate34.py](../evaluate34.py), [stability.py](../stability.py) | 236 | 199 |
| Session dashboard | [dashboard.py](../dashboard.py) | 305 | 298 |
| Model acceptance page | [acceptance.py](../acceptance.py) | 272 | 266 |
| Software tests | [test_system.py](../test_system.py) | 90 | 86 |
| Release verification | [verify_package.py](../verify_package.py) | 50 | 37 |

Physical counts use splitlines. The source count includes lines covered by Python tokens, excluding blank lines, comment-only lines and module, function and class docstrings. Embedded markup, styles and JavaScript in template strings count once. The total excludes screenshots, generated pages, data, documents, historical releases, private VM orchestration and external dependencies. It measures the application distribution and does not attribute authorship by line.

## Runtime and tools

- **Offline replay** uses Python 3.11 or later and its standard library. A local browser displays HTML, CSS and JavaScript. Windows Command Prompt is optional. No database or third-party model runtime is needed.
- **VM experiment** used an Ubuntu guest with Python 3.12, OpenSSH, PAM, rsyslog and Linux Audit (auditd). The Windows controller used Paramiko for the private SSH and SFTP connections. The demonstration task invokes tail, head, cat, wc, git, cut, stat and awk on lab materials.
- **Verification** uses unittest, SHA-256 and a separate browser check with Node.js, Playwright and Google Chrome. Browser automation and the VM controller are outside the offline package.
