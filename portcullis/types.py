"""Shared result types."""
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    id: str          # stable identifier, e.g. INJ-001
    layer: str       # normalise | rules | model | data | policy
    title: str
    score: float     # 0..1, how strongly this alone suggests an attack
    why: str         # plain-language reason shown to the analyst
    owasp: str = ""  # OWASP Top 10 for LLM Applications (2025) id
    evidence: str = ""

    def dict(self):
        return asdict(self)


def combine(scores) -> float:
    """Noisy-OR: independent weak signals add up, and the result never exceeds 1."""
    left = 1.0
    for s in scores:
        left *= 1 - max(0.0, min(1.0, s))
    return round(1 - left, 4)
