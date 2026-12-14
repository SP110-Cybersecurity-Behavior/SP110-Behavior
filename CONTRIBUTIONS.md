# SP-110 development history

The SP-110 team started with Linux log collection, five-minute aggregation and a first model. The [team site](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/) preserves that work. The [V3.4 project page](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/pengyuan/) presents the later study of completed SSH sessions.

## Original team responsibilities

| Contributor | Assignment | Selected work in the development repository |
| --- | --- | --- |
| Najii Cox | Data collection and documentation | `senior-project-code` · `4c8bf61` updated the Linux authentication dataset with November activity. |
| Jia Liu | Model training and documentation | `Jia-ML-Pipeline` · `09e489f` added the first Isolation Forest pipeline. `b36ff7a` recorded its demonstration results. |
| Pengyuan Sun | Linux activity history collection, data collection and processing | `data/audit-interface-samples` · `ac98149` delivered the combined log extractor, instructions and tests in draft pull request #1. |

These short commit IDs identify the original work in the private development repository as reviewed on December 13, 2026. Its authorship and branch history remain there. The public repository has its own Git history.

## Public material

- [Initial model and feature data](source-code/ml_starter/) and [combined extractor](source-code/tools/log-extractor/)
- [Five-minute study report by Jia Liu](SP110-LinuxBehavior-FinalReport.pdf) and [presentation](https://youtu.be/WqUmsWKMFu8)
- [Session study report by Pengyuan Sun](pengyuan/SP110-LinuxBehavior-FinalReport.pdf) · [Presentation (9:10)](https://youtu.be/IskDKlnRl_8) · [V3.4 software](pengyuan/SP110-Final/)

The first model scores five-minute windows. V3.4 scores completed SSH sessions for four scripted accounts. The two studies have different inputs and evaluation designs. Their alert counts are not directly comparable.
