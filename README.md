# SP-110 Behavior
**Cybersecurity — Behavior-Based Anomaly Detection in Linux User Activity Logs**  
CS 4850 · Fall 2026

[Project website](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/) · [Contributors and original commits](CONTRIBUTIONS.md)

## Project guide

| Implementation | What it measures | Report and software |
| --- | --- | --- |
| [Five-minute study](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/) | Isolation Forest scores five-minute windows. | [Report](SP110-LinuxBehavior-FinalReport.pdf) · [Code](source-code/) · [Video](https://youtu.be/WqUmsWKMFu8) |
| [SSH session study · V3.4](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/pengyuan/) | Account profiles score completed SSH sessions. | [Report](pengyuan/SP110-LinuxBehavior-FinalReport.pdf) · [Code](pengyuan/SP110-Final/) · [Download ZIP](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/pengyuan/SP110-LinuxBehavior-SourceCode.zip) · [Presentation (9:10)](https://youtu.be/IskDKlnRl_8) |

Najii Cox collected authentication data and wrote project documentation. Jia Liu trained the initial model and wrote project documentation. Pengyuan Sun collected and processed Linux activity histories and built the combined extractor. The two studies use different observation units. Each report describes its own data and tests.

## Replay V3.4

[Compare two SSH sessions](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/pengyuan/SP110-Final/Start.html) in the browser or extract the source ZIP and open `Start.html` offline. For a fresh replay use Python 3.11 or newer from the extracted `SP110-Final` folder.

```sh
python -B -S verify_package.py
python -B -S test_system.py
python -B -S sp110.py demo --out reproduced
```

Use a new output folder for each run. No VM connection is required. The 384 test sessions include 192 ordinary routines and 192 controlled changes. V3.4 detected 171 changes and raised 15 false alerts. Normal byte counts exceeded one false-alert target. See [all ten model checks](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/pengyuan/SP110-Final/Results/acceptance.html).

## Original five-minute study

The team grouped authentication activity into five-minute windows. The initial Isolation Forest flagged 12 of the 38 windows used to fit it. These flags illustrate how the first model ranked work for review. The later session study uses independent tests.

### Original project links

- [Project website](https://sp110-cybersecurity-behavior.github.io/SP110-Behavior/)
- [Final report (PDF)](./SP110-LinuxBehavior-FinalReport.pdf)
- [Final presentation video](https://youtu.be/WqUmsWKMFu8)
- [Source code and run instructions](./source-code/)
