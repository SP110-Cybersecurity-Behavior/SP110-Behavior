"""Small-data workflow demonstration; not an independent detection evaluation."""
import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURES = ['failed_auth', 'sudo_count', 'sessions_opened', 'total_events']
BASE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=BASE / 'data/linux_features.csv')
    parser.add_argument('--output', type=Path, default=BASE / 'outputs')
    args = parser.parse_args()
    df = pd.read_csv(args.input)
    required = ['timestamp'] + FEATURES
    missing = set(required) - set(df.columns)
    if missing:
        raise ValueError(f'Missing columns: {sorted(missing)}')
    if len(df) < 2:
        raise ValueError('At least two rows are required for this demonstration.')
    if df[required].isna().any().any():
        raise ValueError('Missing values detected. Inspect the source before filling or deleting.')
    parsed = pd.to_datetime(df['timestamp'], utc=True, errors='raise')
    if parsed.duplicated().any():
        raise ValueError('Duplicate timestamps: check whether a user grouping column is needed.')
    if ((parsed.dt.minute % 5 != 0) | (parsed.dt.second != 0) | (parsed.dt.microsecond != 0)).any():
        raise ValueError('Timestamps are not aligned to five-minute boundaries.')
    df = df.assign(_time=parsed).sort_values('_time').drop(columns='_time').reset_index(drop=True)
    X = df[FEATURES].apply(pd.to_numeric, errors='raise')
    import numpy as np
    if not np.isfinite(X.to_numpy()).all() or (X < 0).any().any() or (X % 1 != 0).any().any():
        raise ValueError('Features must be finite, nonnegative integer counts.')
    if X[FEATURES[:-1]].gt(X['total_events'], axis=0).any().any():
        raise ValueError('A category count exceeds total_events; inspect the extraction.')
    # Repeated behavior vectors are valid observations; do not remove them.
    # Scaling is not required for this axis-aligned tree baseline.
    # auto uses sklearn's default score cutoff, not a measured anomaly proportion.
    model = IsolationForest(n_estimators=100, contamination='auto', random_state=42, n_jobs=1)
    model.fit(X)
    result = df.copy()
    result['decision_score'] = model.decision_function(X)  # lower = more unusual
    result['prediction'] = model.predict(X)  # -1 = flagged, +1 = not flagged
    result['flagged_for_review'] = result['prediction'].eq(-1)
    summary = {
        'purpose': 'In-sample pipeline demonstration; no independent evaluation',
        'rows': len(df), 'features': FEATURES,
        'missing_required_values': int(df[required].isna().sum().sum()),
        'unique_feature_vectors': len(X.drop_duplicates()),
        'most_common_vector_count': int(X.value_counts().iloc[0]),
        'date_counts_as_recorded': df['timestamp'].str[:10].value_counts().sort_index().to_dict(),
        'feature_ranges': {k: {'min': int(X[k].min()), 'max': int(X[k].max()),
                               'nonzero_windows': int(X[k].gt(0).sum())} for k in FEATURES},
        'flagged_windows': int(result['flagged_for_review'].sum()),
        'contamination': 'auto', 'random_state': 42,
        'limitations': ['38-row initial sample', 'No user identifier', 'No ground-truth labels',
                       'Fit and scoring use the same observations', 'Gaps are not filled with zeros',
                       'A flag indicates unusual counts, not a confirmed attack']
    }
    args.output.mkdir(parents=True, exist_ok=True)
    result.to_csv(args.output / 'anomaly_results.csv', index=False)
    result.sort_values('decision_score').to_csv(args.output / 'ranked_for_review.csv', index=False)
    (args.output / 'data_quality_summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    joblib.dump({'model': model, 'features': FEATURES, 'purpose': summary['purpose']},
                args.output / 'isolation_forest_demo.joblib')
    print(f'Rows: {len(df)}; unique feature vectors: {summary["unique_feature_vectors"]}')
    print(f'Flagged for review: {summary["flagged_windows"]} (not confirmed attacks)')
    print('Fit and scoring used the same data; accuracy was not evaluated.')
    print(f'Outputs: {args.output}')


if __name__ == '__main__':
    main()
