# Linux Activity Model Demo

This prototype ranks five-minute windows of Linux activity. Najii Cox collected authentication data, Jia Liu trained the Isolation Forest, and Pengyuan Sun collected and processed Linux activity histories. You can run it on a Mac with the CSV in this folder.

## Run it on a Mac

Use Python 3.12 or 3.13. Open Terminal and type `cd ` with a space at the end. Drag the `ml_starter` folder into Terminal and press Return. Then run:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python run_pipeline.py
```

You need an internet connection to install the packages. Each run replaces the files in `outputs/` that have the same names. The input CSV stays the same.

## How it works

1. The script reads `data/linux_features.csv`. It checks for missing columns, blank values, duplicate times, and invalid counts. It also checks that the times line up with five-minute boundaries.
2. The model uses four counts from each window. They are failed logins, sudo activity, sessions opened, and total events. Windows with identical counts remain separate when their timestamps differ. Time gaps remain in the data.
3. The Isolation Forest uses 100 trees, a random seed of 42 and the default threshold. It scores the same windows used for training.
4. The script saves the scores and review flags. Use the timestamp to find a flagged window in the input CSV.

## What to open after the run

| File | What you can see |
| --- | --- |
| `outputs/anomaly_results.csv` | The results in time order. |
| `outputs/ranked_for_review.csv` | The same results with the lowest scores first. |
| `outputs/data_quality_summary.json` | A summary of the data and the run. |
| `outputs/isolation_forest_demo.joblib` | The saved model and feature list. Only load joblib files from a source you trust. |

A lower score means the activity looks more unusual to the model. A prediction of `-1` flags the window for review. A prediction of `+1` leaves it unflagged. The demo included 38 windows. There were 11 different combinations of counts, and the model flagged 12 windows.

## Further testing

The data covers two dates. There are no usernames or labels in the CSV. The most common set of counts appears in 24 windows. Future tests should include more days and users. A separate set of labeled windows would show how often the model misses changes or flags normal activity.
