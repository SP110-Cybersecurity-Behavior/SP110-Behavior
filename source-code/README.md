# SP-110 · Behavior-Based Anomaly Detection in Linux User Activity Logs

CS 4850 · Fall 2026 · White Team

## What the project does

I used an Isolation Forest model to look for unusual activity in Linux logs. The model reads a CSV. Each row has the activity counts for five minutes. The model scores each window and flags some for review.

Najii Cox and Pengyuan Sun helped provide the original dataset. I used that dataset for the demo.

## Run the model demo

Use Python 3.12 or 3.13. Open Terminal in the folder you got when you unzipped this package. Run these commands:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r ml_starter/requirements.txt
python ml_starter/run_pipeline.py --input ml_starter/data/linux_features.csv --output results/demo
```

Open `results/demo/ranked_for_review.csv`. The rows with the lowest scores appear first. Pick a row that is flagged for review. Use its timestamp to find the same row in `ml_starter/data/linux_features.csv`.

I ran the demo on 38 windows. There were 11 different combinations of activity counts. The model flagged 12 windows for review. I used the same data to train the model and get these scores. I also tried six synthetic examples in a separate test. Those results are in the final report.

## Run the log extractor tests

```sh
python -m unittest discover -s tools/log-extractor -v
```

The extractor runs on its own. It reads supported Ubuntu logs and counts activity for each user. It also reports which logs were available. For details, see `tools/log-extractor/README.md`.
