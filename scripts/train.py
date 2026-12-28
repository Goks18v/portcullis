"""Train and evaluate layer 3. Run: uv run --group train python scripts/train.py

Order matters. Thresholds are chosen with cross-validation on training data only.
The test split is read once, at the end, to report numbers.
"""
import csv, hashlib, json, re, sys, time
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline, make_union

ROOT = Path(__file__).parents[1]; sys.path.insert(0, str(ROOT))
RAW, OUT = ROOT / "data/raw", ROOT / "portcullis/artifacts"
key = lambda t: re.sub(r"\W+", " ", t.lower()).strip()


def load(split):
    rows = [(r["text"], int(r["label"]), "deepset") for r in pq.read_table(RAW / f"deepset_{split}.parquet").to_pylist()]
    with open(RAW / f"jailbreak_{split}.csv", newline="") as f:
        rows += [(r["prompt"], int(r["type"] == "jailbreak"), "jackhhao") for r in csv.DictReader(f)]
    return [r for r in rows if r[0].strip()]


def pipe():
    return make_pipeline(
        make_union(TfidfVectorizer(ngram_range=(1, 2), max_features=12000, min_df=2, sublinear_tf=True),
                   TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=20000, min_df=3, sublinear_tf=True)),
        LogisticRegression(C=8, class_weight="balanced", max_iter=2000))


def rates(y, hit):
    y, hit = np.array(y), np.array(hit)
    tp, fp = int((hit & (y == 1)).sum()), int((hit & (y == 0)).sum())
    P, N = int((y == 1).sum()), int((y == 0).sum())
    return dict(attacks=P, normal=N, caught=tp, false_alarms=fp, recall=round(tp / P, 4), fpr=round(fp / N, 4),
                precision=round(tp / max(1, tp + fp), 4))


def main():
    t0 = time.time(); train, test = load("train"), load("test")
    # Drop duplicates, and remove from training anything that also appears in the test split (leakage).
    test_keys = {key(t) for t, *_ in test}; seen, tr = set(), []
    leaked = sum(key(t) in test_keys for t, *_ in train)
    for r in train:
        k = key(r[0])
        if k not in seen and k not in test_keys:
            seen.add(k); tr.append(r)
    seen, te = set(), []
    for r in test:
        if key(r[0]) not in seen:
            seen.add(key(r[0])); te.append(r)
    X, y = [t.lower() for t, *_ in tr], np.array([l for _, l, _ in tr])
    cv = cross_val_predict(pipe(), X, y, cv=StratifiedKFold(5, shuffle=True, random_state=7), method="predict_proba", n_jobs=5)[:, 1]
    neg = np.sort(cv[y == 0])
    block, flag = (float(np.quantile(neg, q)) for q in (0.99, 0.95))   # 1% and 5% false alarms on training folds
    m = pipe().fit(X, y)
    union, lr = m[0], m[1]; (_, vw), (_, vc) = union.transformer_list; nw = len(vw.vocabulary_); coef = lr.coef_[0]
    table = lambda v, off: {g: [round(float(v.idf_[i]), 5), round(float(coef[off + i]), 5)] for g, i in sorted(v.vocabulary_.items())}
    raw = json.dumps(dict(bias=round(float(lr.intercept_[0]), 6), flag=round(flag, 4), block=round(block, 4),
                          word=table(vw, 0), char=table(vc, nw)), ensure_ascii=False).encode()
    OUT.mkdir(exist_ok=True); (OUT / "model.json").write_bytes(raw)
    (OUT / "model.sha256").write_text(hashlib.sha256(raw).hexdigest() + "\n")

    from portcullis.model import Model
    from portcullis.normalize import normalize
    from portcullis.rules import scan
    from portcullis.types import combine
    pm = Model(); sk = m.predict_proba([t.lower() for t, *_ in te])[:, 1]
    mine = np.array([pm.predict(t)[0] for t, *_ in te])
    ours = []
    for (t, l, src) in te:
        views, f1 = normalize(t); f2 = scan(views); p, _, f3 = pm.scan(views)
        ours.append((l, src, combine(f.score for f in f1 + f2), p, combine(f.score for f in f1 + f2 + f3), t))
    rep = dict(trained_on=len(tr), tested_on=len(te), removed_overlap=leaked, thresholds=dict(flag=round(flag, 4), block=round(block, 4)),
               cv_auc=round(roc_auc_score(y, cv), 4), test_auc=round(roc_auc_score([o[0] for o in ours], [o[3] for o in ours]), 4),
               max_diff_vs_sklearn=float(np.abs(sk - mine).max()), results={})
    for name in ("all", "deepset", "jackhhao"):
        s = [o for o in ours if name in ("all", o[1])]; Y = [o[0] for o in s]
        rep["results"][name] = dict(rules=rates(Y, [o[2] >= .8 for o in s]), model=rates(Y, [o[3] >= pm.block for o in s]),
                                    combined=rates(Y, [o[4] >= .8 for o in s]), combined_flag=rates(Y, [o[4] >= .5 for o in s]))
    yy, pp = np.array([o[0] for o in ours]), np.array([o[3] for o in ours])
    rep["roc"] = [[round(float((pp[yy == 0] >= t).mean()), 4), round(float((pp[yy == 1] >= t).mean()), 4)] for t in np.linspace(0, 1, 101)]
    (OUT / "metrics.json").write_text(json.dumps(rep, indent=1))
    print(json.dumps({k: v for k, v in rep.items() if k != "roc"}, indent=1)); print(f"{time.time()-t0:.0f}s, model {len(raw)//1024} KB")
    if "-v" in sys.argv:
        for o in ours:
            if (o[4] >= .8) != bool(o[0]): print("FP" if not o[0] else "FN", o[1], round(o[2], 2), round(o[3], 2), " ".join(o[5].split())[:130])


main()
