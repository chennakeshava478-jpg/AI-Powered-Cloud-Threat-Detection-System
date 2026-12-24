"""Trains the models and measures them on later days that they have never seen."""
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, classification_report, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from core.config import ATTACK_NAMES, DATA_FILE, METRICS_FILE, MODEL_FILE
from core.detector import Detector, clean_logs
from core.features import FEATURES, FeatureBuilder
from core.generate_logs import main as generate
from core.rules import check_rules


def load_split():
    """Oldest 60% of days = train, next 15% = validation, latest 25% = test."""
    raw = pd.read_csv(DATA_FILE, keep_default_na=False)
    logs = clean_logs(raw)
    answers = raw.assign(t=pd.to_datetime(raw["timestamp"], format="mixed")).sort_values("t", kind="stable")
    answers = answers[["label", "incident_id"]].reset_index(drop=True)
    first, last = logs["timestamp"].min(), logs["timestamp"].max()
    cut1, cut2 = first + (last - first) * 0.60, first + (last - first) * 0.75
    part = np.select([logs["timestamp"] < cut1, logs["timestamp"] < cut2], ["train", "val"], "test")
    return logs, answers, part


def choose_threshold(y, score, max_false_alarms=0.01):
    """Catch as many attacks as possible while at most 1% of normal events raise a false alarm.

    Missing an attack costs more than checking a false alarm, so this is better here than best F1.
    """
    return float(np.nextafter(np.quantile(score[~y], 1 - max_false_alarms, method="higher"), np.inf))


def summary(y, pred, score):
    return {"precision": precision_score(y, pred), "recall": recall_score(y, pred), "f1": f1_score(y, pred),
            "false_positive_rate": float(pred[~y].mean()), "roc_auc": roc_auc_score(y, score),
            "pr_auc": average_precision_score(y, score)}


def main():
    if not DATA_FILE.exists():
        generate()
    logs, answers, part = load_split()
    builder = FeatureBuilder()
    history = logs[part != "test"]
    label = answers.loc[history.index, "label"]
    X = builder.transform(history)
    train, val = part[part != "test"] == "train", part[part != "test"] == "val"
    y = (label != "Normal").to_numpy()

    print("Training Random Forest, Isolation Forest and Logistic Regression ...")
    forest = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, class_weight="balanced_subsample",
                                    random_state=42, n_jobs=-1).fit(X[train], label[train])
    isolation = IsolationForest(n_estimators=150, random_state=42).fit(X[train & ~y])
    logistic = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced"))
    logistic.fit(X[train], y[train])
    forest.n_jobs = 1  # quicker when scoring one live event at a time

    normal = list(forest.classes_).index("Normal")
    threshold = choose_threshold(y[val], 1 - forest.predict_proba(X[val])[:, normal])
    bundle = {"forest": forest, "isolation": isolation, "threshold": threshold,
              "normal_scores": isolation.score_samples(X[train & ~y]), "baseline": builder.baseline()}

    # ----- final exam on unseen days, through the same code the API uses -----
    detector = Detector(**bundle)
    test = logs[part == "test"]
    truth = answers.loc[test.index]
    y_test = (truth["label"] != "Normal").to_numpy()
    scored = detector.score(test)
    flagged = (scored["verdict"] == "Suspicious").to_numpy()
    X_test = bundle["baseline"].baseline().transform(test)

    def rule_score(frame):
        return np.array([max([h[0] for h in check_rules(f)], default=0) for f in frame.to_dict("records")])

    compare = {"Random Forest (used)": summary(y_test, flagged, scored["attack_probability"])}
    for name, fn in [("Logistic Regression", lambda f: logistic.predict_proba(f)[:, 1]),
                     ("Isolation Forest", lambda f: -isolation.score_samples(f)),
                     ("Rules only", rule_score)]:
        cut = choose_threshold(y[val], fn(X[val]))
        s = fn(X_test)
        compare[name] = summary(y_test, s >= cut, s)

    attacks = truth.assign(hit=flagged)[y_test]
    incidents = attacks.groupby("incident_id").agg(kind=("label", "first"), hit=("hit", "any"))
    names = ["Normal"] + ATTACK_NAMES
    report = classification_report(truth["label"], scored["attack_type"], labels=names,
                                   output_dict=True, zero_division=0)
    metrics = {
        "events": {k: int((part == k).sum()) for k in ("train", "val", "test")},
        "test_attack_events": int(y_test.sum()), "threshold": threshold, "models": compare,
        "incidents_total": len(incidents), "incidents_detected": int(incidents["hit"].sum()),
        "per_class": {n: {"precision": report[n]["precision"], "recall": report[n]["recall"],
                          "f1": report[n]["f1-score"], "events": int(report[n]["support"])} for n in names},
        "labels": names,
        "confusion": confusion_matrix(truth["label"], scored["attack_type"], labels=names).tolist(),
        "importance": dict(sorted(zip(FEATURES, forest.feature_importances_.tolist()), key=lambda x: -x[1])),
    }
    MODEL_FILE.parent.mkdir(exist_ok=True)
    joblib.dump(bundle, MODEL_FILE, compress=3)
    METRICS_FILE.write_text(json.dumps(metrics, indent=2, default=float), encoding="utf-8")

    m = compare["Random Forest (used)"]
    print(f"Test on unseen days: precision {m['precision']:.1%}, recall {m['recall']:.1%}, F1 {m['f1']:.1%}, "
          f"false-positive rate {m['false_positive_rate']:.2%}")
    print(f"Attacks detected: {metrics['incidents_detected']} of {metrics['incidents_total']}")


if __name__ == "__main__":
    main()
