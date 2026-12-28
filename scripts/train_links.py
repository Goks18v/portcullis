"""Train the small link model: letter patterns inside web addresses.
Run: uv run --group train python scripts/train_links.py   (after scripts/get_data.sh)
Any site that appears in the test file is removed from training, so the score is for sites never seen."""
import json, re, time, warnings
from pathlib import Path
import numpy as np, pyarrow.parquet as pq
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
warnings.filterwarnings("ignore", category=FutureWarning)
ROOT = Path(__file__).parents[1]
load = lambda s: [(r["url"], int(r["status"] == "phishing")) for r in pq.read_table(ROOT / f"data/raw/url_{s}.parquet", columns=["url", "status"]).to_pylist()]


def shape(u):  # must match shape() in web/everyday/engine.js. http/https and www. are dropped: they mostly reveal the year a link was collected
    return "^" + re.sub(r"[0-9]", "0", re.sub(r"^(?:https?://)?(?:www\.)?", "", u.lower()))[:120] + "$"


def site(u): return ".".join(re.sub(r"^https?://", "", u.lower()).split("/")[0].split(":")[0].split(".")[-2:])


def main():
    t0 = time.time(); test = load("test"); known = {site(u) for u, _ in test}; train = [r for r in load("train") if site(r[0]) not in known]
    X, y, G = [shape(u) for u, _ in train], np.array([l for _, l in train]), [site(u) for u, _ in train]
    mk = lambda: make_pipeline(TfidfVectorizer(analyzer="char", ngram_range=(2, 4), lowercase=False, min_df=6, max_features=9000, sublinear_tf=True), LogisticRegression(C=4, max_iter=1000))
    cv = cross_val_predict(mk(), X, y, groups=G, cv=GroupKFold(4), method="predict_proba", n_jobs=4)[:, 1]
    m = mk().fit(X, y); v, lr = m[0], m[1]; hi, lo = (float(np.quantile(cv[y == 0], q)) for q in (.995, .98))
    (ROOT / "web/everyday/links.json").write_text(json.dumps(dict(bias=round(float(lr.intercept_[0]), 4), hi=round(hi, 4), lo=round(lo, 4), trained=len(train),
        w={k: [round(float(v.idf_[i]), 2), round(float(lr.coef_[0][i]), 2)] for k, i in sorted(v.vocabulary_.items())}), separators=(",", ":"), ensure_ascii=False))
    p = m.predict_proba([shape(u) for u, _ in test])[:, 1]; yt = np.array([l for _, l in test])
    print(f"{time.time()-t0:.0f}s train {len(train)} test {len(test)} hi {hi:.3f} lo {lo:.3f}")
    for n, q in (("hi", hi), ("lo", lo)): print(n, "caught", round(float((p[yt == 1] >= q).mean()), 3), "false", round(float((p[yt == 0] >= q).mean()), 4))


main()
