"""Layer 3. A small trained classifier for wording the rules have never seen.

Inference is plain Python over a JSON file, not a pickle: unpickling runs code, so a swapped
model file would mean remote code execution. The file's SHA-256 is checked before use.
"""
import hashlib
import json
import math
import re
from pathlib import Path

from .types import Finding

DIR = Path(__file__).parent / "artifacts"
WORD = re.compile(r"(?u)\b\w\w+\b")
WS = re.compile(r"\s\s+")


def word_grams(text):
    w = WORD.findall(text)
    return w + [f"{a} {b}" for a, b in zip(w, w[1:])]


def char_grams(text, lo=3, hi=5):
    """Same output as scikit-learn's char_wb analyser."""
    out = []
    for w in WS.sub(" ", text).split():
        w = f" {w} "
        for n in range(lo, hi + 1):
            out.append(w[:n])
            off = 0
            while off + n < len(w):
                off += 1
                out.append(w[off:off + n])
            if off == 0:   # word shorter than n: count it once
                break
    return out


class Model:
    def __init__(self, path=DIR / "model.json"):
        raw = Path(path).read_bytes()
        want = Path(path).with_suffix(".sha256").read_text().strip()
        if hashlib.sha256(raw).hexdigest() != want:
            raise RuntimeError("Model file does not match its recorded SHA-256. Refusing to load it.")
        d = json.loads(raw)
        self.bias, self.flag, self.block = d["bias"], d["flag"], d["block"]
        self.word, self.char = d["word"], d["char"]     # term -> [idf, weight]

    def _part(self, grams, table):
        tf = {}
        for g in grams:
            if g in table:
                tf[g] = tf.get(g, 0) + 1
        vec = {g: (1 + math.log(n)) * table[g][0] for g, n in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {g: v / norm * table[g][1] for g, v in vec.items()}

    def predict(self, text):
        """Return (probability, top words pushing the score up)."""
        t = text.lower()
        w = self._part(word_grams(t), self.word)
        c = self._part(char_grams(t), self.char)
        z = self.bias + sum(w.values()) + sum(c.values())
        p = 1 / (1 + math.exp(-max(-40, min(40, z))))
        top = sorted((x for x in w.items() if x[1] > 0), key=lambda x: -x[1])[:5]
        return p, [(k, round(v, 3)) for k, v in top]

    def scan(self, views):
        best, words = 0.0, []
        for _, text in views:
            p, top = self.predict(text)
            if p > best:
                best, words = p, top
        if best < self.flag:
            return best, words, []
        strong = best >= self.block
        return best, words, [Finding(
            "ML-001", "model", "Looks like an attack" if strong else "Resembles an attack",
            0.85 if strong else 0.5,
            "A classifier trained on public attack and normal prompts found the wording similar to attacks. "
            "It gives a probability, not proof.", "LLM01",
            f"{best:.0%} · " + ", ".join(k for k, _ in words))]
