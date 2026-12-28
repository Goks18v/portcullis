"""Train the scam-message model used by the everyday page.
Run: uv run --group train python scripts/train_everyday.py && node scripts/eval_everyday.mjs

Writes web/everyday/model.json (weights) and data/work/eval.json (held-out messages, git-ignored).
The JavaScript that people actually use is what gets measured, so the numbers come from eval_everyday.mjs.
"""
import csv, hashlib, json, random, re, time
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
import yaml
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.pipeline import make_pipeline

ROOT = Path(__file__).parents[1]; RAW = ROOT / "data/raw"; rnd = random.Random(7)
URL = re.compile(r"(?:https?://|www\.)\S+|\b[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,6}\.[a-z]{2,8}/\S*", re.I)


def tokens(t):
    """Must match tokens() in web/everyday/engine.js. Links become one token and digits become 0, so the model
    learns wording and not one campaign's address or phone number."""
    t = URL.sub(" xxurl ", t.lower().replace("’", "'"))
    return re.findall(r"[a-z0-9']+|[£$€]", re.sub(r"\d+", "0", t))


def tidy(t):  # the reports hold placeholders that no real message has; left in, they would give the answer away
    t = t.replace("<URL>", " https://x.example/a ")
    return re.sub(r"<(?:DATE_TIME|PHONE_NUMBER|NAMED_ENTITY|[A-Z_]+)>", " ", t)


def group(t):  # messages that open the same way come from one template, and must not sit on both sides
    return hashlib.sha256(" ".join([w for w in tokens(t) if w not in ("0", "xxurl")][:5]).encode()).hexdigest()


def fill(t):
    v = dict(n6=str(rnd.randrange(10**5, 10**6)), n4=str(rnd.randrange(1000, 9999)), g=str(rnd.randrange(1, 60)),
             d=rnd.choice(["12 May", "Friday", "3 June", "Monday", "May 21", "tomorrow", "30/11"]), t=rnd.choice(["09:30", "2pm", "14:15", "6 pm", "18:00"]),
             m=f"{rnd.randrange(3, 900)}.{rnd.randrange(10, 99)}", f=rnd.choice(["NH203", "BA117", "UA88"]),
             b=rnd.choice(["Amazon", "PayPal", "Microsoft", "Apple", "Netflix", "HSBC", "Chase", "DHL", "FedEx", "Vodafone", "Google", "Royal Mail", "IKEA", "the bank"]),
             p=rnd.choice(["the clinic", "Station Road", "Osaka", "the City Library", "Grand Hotel", "Green Pharmacy", "the store"]))
    return re.sub(r"\{(\w+)\}", lambda m: v[m[1]], t)


def main():
    t0 = time.time(); rows, ja = [], []
    with open(RAW / "smishing_reports.csv", newline="", errors="replace") as f:
        for r in csv.DictReader(f):
            t = tidy(r["text"]).strip()
            if len(t) < 15 or r["scam_type"] in ("spam", ""):
                continue
            if r["language"] == "English": rows.append((t, 1, "reported texts"))
            if r["language"] == "Japanese": ja.append(t)
    for r in pq.read_table(RAW / "uci_sms.parquet").to_pylist():
        if r["label"] == 0: rows.append((r["sms"].strip(), 0, "personal texts"))
    mails = [r for r in json.loads((RAW / "texts.json").read_text()) if len(r["text"]) >= 250]
    rnd.shuffle(mails)
    rows += [(r["text"][:3000], int(r["label"]), "emails") for r in mails[:9000]]
    seen, uniq = set(), []
    for r in rows:
        k = " ".join(tokens(r[0]))
        if len(k) > 5 and k not in seen: seen.add(k); uniq.append(r)
    held = lambda t: int(group(t)[:8], 16) % 10 < 3
    train, test = [r for r in uniq if not held(r[0])], [r for r in uniq if held(r[0])]
    g = yaml.safe_load((ROOT / "redteam/genuine.yaml").read_text())
    train += [(fill(t), 0, "service") for t in g["train"] for _ in range(40)]
    test += [(t, 0, "service messages") for t in g["test"]]
    X, y, G = [r[0] for r in train], np.array([r[1] for r in train]), [group(r[0]) for r in train]
    mk = lambda: make_pipeline(TfidfVectorizer(tokenizer=tokens, token_pattern=None, lowercase=False, ngram_range=(1, 2), min_df=4, max_features=9000, sublinear_tf=True),
                               LogisticRegression(C=6, class_weight="balanced", max_iter=1000))
    cv = cross_val_predict(mk(), X, y, groups=G, cv=GroupKFold(4), method="predict_proba", n_jobs=4)[:, 1]
    hi, lo = (float(np.quantile(cv[y == 0], q)) for q in (.99, .95))
    m = mk().fit(X, y); v, lr = m[0], m[1]
    out = dict(bias=round(float(lr.intercept_[0]), 4), hi=round(hi, 4), lo=round(lo, 4), trained=len(train),
               w={k: [round(float(v.idf_[i]), 2), round(float(lr.coef_[0][i]), 2)] for k, i in sorted(v.vocabulary_.items())})
    (ROOT / "web/everyday/model.json").write_text(json.dumps(out, separators=(",", ":"), ensure_ascii=False))
    # Japanese has too few examples to train on: half guides the hand-written rules, the other half only measures them.
    ja = sorted(set(ja)); jh = lambda t: int(hashlib.sha256(re.sub(r"[\W\d]", "", t)[:10].encode()).hexdigest()[:8], 16) % 2
    urls = lambda s: [(r["url"], int(r["status"] == "phishing")) for r in pq.read_table(RAW / f"url_{s}.parquet", columns=["url", "status"]).to_pylist()]
    s26 = [json.loads(l) for f in ("train", "val") for l in open(RAW / f"scam2026_{f}.jsonl")]
    work = ROOT / "data/work"; work.mkdir(exist_ok=True)
    prob = m.predict_proba([r[0] for r in test])[:, 1]
    (work / "eval.json").write_text(json.dumps(dict(
        test=[(*r, round(float(p), 5)) for r, p in zip(test, prob)], ja_dev=[t for t in ja if jh(t)], ja_test=[t for t in ja if not jh(t)], ja_ok=g["test_ja"],
        url_dev=urls("train"), url_test=urls("test"),
        synthetic=[(r["text"], r["label"], r["language"]) for r in s26 if r["modality"] == "email" and r["language"] in ("en", "ja")]), ensure_ascii=False))
    print(f"{time.time()-t0:.0f}s train {len(train)} (scam {int(y.sum())}) test {len(test)}, hi {hi:.3f} lo {lo:.3f}, model {(ROOT/'web/everyday/model.json').stat().st_size//1024} KB")
    from collections import Counter; print(Counter((r[2], r[1]) for r in test))
    for s in ("reported texts", "personal texts", "emails", "service messages"):
        for l in (0, 1):
            q = np.array([p for r, p in zip(test, prob) if r[2] == s and r[1] == l])
            if len(q): print(s, l, len(q), f">=hi {np.mean(q>=hi):.3f} >=lo {np.mean(q>=lo):.3f}")


main()
