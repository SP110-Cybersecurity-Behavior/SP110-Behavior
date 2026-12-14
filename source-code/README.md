# SP-110 · Behavior-Based Anomaly Detection in Linux User Activity Logs

CS 4850 · Fall 2026

## What the project does

An Isolation Forest scores five-minute windows of Linux activity. Each row in the CSV contains activity counts for one window.

Najii Cox collected authentication data and wrote documentation. Jia Liu trained the initial model and wrote documentation. Pengyuan Sun collected and processed Linux activity histories.

## Run the model demo

Use Python 3.12 or 3.13. Open Terminal in the folder you got when you unzipped this package. Run these commands:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r ml_starter/requirements.txt
python ml_starter/run_pipeline.py --input ml_starter/data/linux_features.csv --output results/demo
```

Open `results/demo/ranked_for_review.csv`. The rows with the lowest scores appear first. Pick a row that is flagged for review. Use its timestamp to find the same row in `ml_starter/data/linux_features.csv`.

The 38 windows contained 11 distinct combinations of activity counts. The model flagged 12 windows for review on the data used to train it. The five-minute study report also describes a separate test with six synthetic examples.

## Run the log extractor tests

```sh
python -m unittest discover -s tools/log-extractor -v
```

The extractor runs on its own. It reads supported Ubuntu logs and counts activity for each user. It also reports which logs were available. For details, see `tools/log-extractor/README.md`.
