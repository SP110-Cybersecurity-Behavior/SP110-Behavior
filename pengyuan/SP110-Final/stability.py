"""Short midnight replay using sanitized operation sequences and complete material groups."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from math import ceil, isfinite, log, sqrt
from random import Random
from statistics import median

USERS = ("alice", "bob", "charlie", "david")
# The archived December 2026 samples are in EST. This is not a generic timezone converter.
EST = timezone(timedelta(hours=-5))
WAVES = ("first", "second", "test")
TRAIN_GROUPS = 9
FORMATS = 4


def require(condition, message):
    if not condition:
        raise ValueError(message)


def stamp(value):
    utc = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(utc.utcoffset() == timedelta(0), "UTC timestamps required")
    return utc


def validate(history):
    require(history["schema"] == "sp110.midnight.1" and history["formats"] == FORMATS, "History schema")
    require(set(history["waves"]) == set(WAVES), "Incomplete history")
    previous = None
    for name in WAVES:
        wave = history["waves"][name]
        start, end = stamp(wave["start_utc"]), stamp(wave["end_utc"])
        require(start < end and (previous is None or previous < start), "Overlapping history")
        previous = end
        day = "2026-12-12" if name == "first" else "2026-12-13"
        require(all(t.astimezone(EST).date().isoformat() == day for t in (start, end)), "Wrong local date")
        groups = wave["groups"]
        size = 6 if name == "test" else 20
        require(Counter(row["user"] for row in groups) == {u:size for u in USERS}, "Unbalanced materials")
        labels = {"normal", "changed"} if name == "test" else {"normal"}
        for row in groups:
            require(set(row) == labels | {"user"}, "Unexpected paired structure")
            for key in labels:
                require(8 <= len(row[key]) <= 10, "Unexpected number of commands")
                for prog, op in row[key]:
                    require(isinstance(prog, str) and isinstance(op, str) and prog and op, "Invalid operation")


def score_encoded(model, user, sequence):
    """Equivalent to detail33.score on a sequence of (program, operation) pairs."""
    table = model["table"]
    weights = []
    for _, op in sequence:
        frequency = {u:(x["counts"].get(op, 0)+1)/(x["n"]+2) for u, x in table.items()}
        own = frequency.pop(user)
        peer = max(frequency.values())
        weights.append(max(0.0, log(peer/own)) * sqrt(peer/(peer+.10)) * (1-own))
    # Enumerating pairs at distance < span is equivalent to the rolling top-two rule.
    best = max(weights)
    for i, (program, _) in enumerate(sequence):
        for j in range(i+1, min(i+model["span"], len(sequence))):
            if program != sequence[j][0]:
                a, b = weights[i], weights[j]
                best = max(best, max(a, b)+.5*min(a, b))
    return best


def fit_forward(history):
    """Split the first date only. Preserve whole materials in the original random plan order."""
    by_user = defaultdict(list)
    for row in history["waves"]["first"]["groups"]:
        by_user[row["user"]].append(row["normal"])
    model = {"table":{}, "span":6, "thresholds":{}}
    for user in USERS:
        train = by_user[user][:TRAIN_GROUPS]
        counts = Counter()
        for seq in train:
            for op in set(token for _, token in seq):
                counts[op] += FORMATS
        model["table"][user] = {"counts":dict(sorted(counts.items())), "n":len(train)*FORMATS}
    for user in USERS:
        calibration = by_user[user][TRAIN_GROUPS:]
        scores = sorted(score_encoded(model, user, seq) for seq in calibration for _ in range(FORMATS))
        model["thresholds"][user] = scores[ceil(.9*(len(scores)-1))]
    return model


def _records(wave, model):
    result = []
    for row in wave["groups"]:
        user = row["user"]
        for label in ("normal", "changed"):
            if label in row:
                value = score_encoded(model, user, row[label])
                result.append((user, value, value > model["thresholds"][user], label == "changed"))
    return result


def _summary(rows):
    values = sorted(x[1] for x in rows for _ in range(FORMATS))
    flags = sum(x[2] for x in rows)*FORMATS
    return dict(n=len(values), groups=len(rows), flags=flags, fpr=flags/len(values),
                median=median(values), p90=values[ceil(.9*(len(values)-1))], mean=sum(values)/len(values),
                minimum=values[0], maximum=values[-1])


def _day(wave, results):
    start, end = wave["start_utc"], wave["end_utc"]
    users = {u:_summary([x for x in results if x[0]==u]) for u in USERS}
    return dict(date=stamp(start).astimezone(EST).date().isoformat(), start_utc=start, end_utc=end,
                users=users, **_summary(results))


def _matrix(rows):
    counts = Counter(("T" if flag==truth else "F")+("P" if flag else "N")
                     for user, score, flag, truth in rows)
    tp, fp, tn, fn = (counts[k]*FORMATS for k in ("TP","FP","TN","FN"))
    recall = tp/(tp+fn)
    fpr = fp/(fp+tn)
    return dict(test_n=len(rows)*FORMATS, test_groups=len(rows)//2, tp=tp, fp=fp, tn=tn, fn=fn,
                recall=recall, fpr=fpr, balanced_accuracy=(recall+1-fpr)/2)


def _bootstrap(before, after):
    """Independent samples by date, stratified by user. One draw represents four file formats."""
    rng = Random(16013)
    cells = [[int(row[2]) for row in cohort if row[0] == user]
             for cohort in (before, after) for user in USERS]
    deltas = []
    half = len(USERS)
    for _ in range(5000):
        samples = [sum(rng.choices(cell, k=len(cell))) for cell in cells]
        deltas.append((sum(samples[half:])-sum(samples[:half]))/len(before))
    deltas.sort()
    return [deltas[124], deltas[4874]]


def analyze(history, model):
    """Evaluate fixed-profile retrospective scores and an independent forward-only refit."""
    validate(history)
    require(model["span"] == 6 and set(model["table"]) == set(model["thresholds"]) == set(USERS)
            and all(isfinite(x) for x in model["thresholds"].values()), "Expected a four-account detail model")
    waves = history["waves"]
    a, b, t = (waves[k] for k in WAVES)
    old, new = _records(a, model), _records(b, model)
    days = [_day(a, old), _day(b, new)]
    fit = fit_forward(history)
    later = _summary(_records(b, fit))
    train_groups = TRAIN_GROUPS*len(USERS)
    cal_groups = len(old)-train_groups
    forward = dict(train_n=train_groups*FORMATS, cal_n=cal_groups*FORMATS, train_groups=train_groups,
                   cal_groups=cal_groups, normal_n=later["n"], normal_groups=later["groups"],
                   normal_flags=later["flags"], normal_fpr=later["fpr"], thresholds=fit["thresholds"],
                   **_matrix(_records(t, fit)))
    return dict(timezone="America/New_York", days=days,
                gap_seconds=(stamp(b["start_utc"])-stamp(a["end_utc"])).total_seconds(),
                span_seconds=(stamp(b["end_utc"])-stamp(a["start_utc"])).total_seconds(),
                delta_fpr=days[1]["fpr"]-days[0]["fpr"], delta_median=days[1]["median"]-days[0]["median"],
                delta_fpr_interval=_bootstrap(old, new), forward=forward,
                replay_test=_matrix(_records(t, model)), test_start_utc=t["start_utc"], test_end_utc=t["end_utc"],
                notes=["Two real New York dates on one VM, separated by only a few minutes at midnight.",
                       "The frozen detail model was trained later. Its two daily summaries are retrospective.",
                       "The forward refit uses only first-date material groups for training and calibration.",
                       "Four formats repeat each material. Scripts and workflow order vary by date.",
                       "This short check cannot establish stability over longer periods or on new accounts."])
