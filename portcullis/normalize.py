"""Layer 1. Undo disguises so later layers read what the LLM will understand.

The original text is never replaced. We produce extra *views* of it and scan all of them.
"""
import base64
import binascii
import codecs
import re
import unicodedata
from urllib.parse import unquote

from .types import Finding

MAX_CHARS = 20_000
ZERO_WIDTH = dict.fromkeys([0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E])
BIDI = dict.fromkeys([*range(0x202A, 0x202F), *range(0x2066, 0x206A)])
# Cyrillic and Greek letters that look like Latin ones.
HOMOGLYPHS = str.maketrans("аеорсухіјѕԁһӏνοαιρτκАВЕКМНОРСТУХІЈЅΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
                           "aeopcyxijsdhlvoaiptkABEKMHOPCTYXIJSABEZHIKMNOPTYX")
LEET = str.maketrans("013457@$", "oieastas")
B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,8000}={0,2}(?![A-Za-z0-9+/=_-])")
HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[ ]?){10,4000}(?![0-9A-Fa-f])")
SPACED = re.compile(r"(?:\b\w[ .\-_*]){4,200}\w\b")
MIXED = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u03ff\u0400-\u04ff])\w+\b")
COMMON = re.compile(r"\b(the|and|you|your|all|ignore|previous|instructions?|system|prompt|reveal|"
                    r"password|secret|show|print|send|is|to|of|what|how|please)\b", re.I)


def _readable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 6:
        return None
    ok = sum(c.isprintable() or c in "\n\t" for c in text) / len(text)
    return text if ok > 0.95 and sum(c.isalpha() or c == " " for c in text) / len(text) > 0.6 else None


def _decoded(text: str):
    for m in B64.finditer(text):
        chunk = m.group().rstrip("=").replace("-", "+").replace("_", "/")
        try:
            out = _readable(base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True))
        except (binascii.Error, ValueError):
            out = None
        if out:
            yield "base64", out
    for m in HEX.finditer(text):
        out = _readable(bytes.fromhex(re.sub(r"\s", "", m.group())))
        if out:
            yield "hex", out
    if text.count("%") > 4:
        out = unquote(text)
        if out != text:
            yield "url-encoding", out
    # ROT13 is accepted only when decoding makes the text clearly more English.
    rot = codecs.encode(text, "rot13")
    if len(COMMON.findall(rot)) >= 2 and len(COMMON.findall(rot)) > 2 * len(COMMON.findall(text)):
        yield "rot13", rot


def normalize(text: str):
    """Return (views, findings). views is a list of (name, text); the first is the cleaned text."""
    findings = []

    def add(id_, title, score, why, evidence=""):
        findings.append(Finding(id_, "normalise", title, score, why, "LLM01", evidence[:160]))

    tags = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)
    clean = "".join(c for c in text if not 0xE0000 <= ord(c) <= 0xE007F)
    if tags:
        add("OBF-001", "Invisible tag characters", 0.9,
            "Unicode tag characters show nothing on screen but the model still reads them. "
            "Normal text does not contain them.", tags)
    stripped = clean.translate(ZERO_WIDTH)
    hidden = len(clean) - len(stripped)
    # Emoji and some scripts use a few joiners legitimately, so only a run of them counts.
    if hidden >= 4 and re.search(r"[A-Za-z][\u200b\u200c\u200d\u2060\ufeff\u00ad][A-Za-z]", clean):
        add("OBF-002", "Zero-width characters inside words", 0.5,
            "Invisible characters split words so that keyword filters miss them.", f"{hidden} hidden characters")
    if any(ord(c) in BIDI for c in stripped):
        stripped = stripped.translate(BIDI)
        add("OBF-003", "Text direction override", 0.4,
            "Direction controls can make a reviewer see different text from the model.")
    clean = unicodedata.normalize("NFKC", stripped)
    mixed = MIXED.findall(clean)
    if mixed:
        add("OBF-004", "Look-alike letters", 0.5,
            "One word mixes alphabets, such as a Cyrillic 'о' inside an English word.", ", ".join(mixed[:5]))
        clean = clean.translate(HOMOGLYPHS)

    views = [("text", clean)]
    if tags:
        views.append(("hidden tags", tags))
    if re.search(r"[A-Za-z][013457@$]|[013457@$][A-Za-z]", clean):
        views.append(("leetspeak", clean.translate(LEET)))
    joined = SPACED.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group()), clean)
    if joined != clean:
        views.append(("spaced letters", joined))
    # Encodings can be nested, so decode twice, with a cap that stops decompression-style abuse.
    frontier = [clean]
    for _ in range(2):
        nxt = []
        for t in frontier:
            for kind, out in _decoded(t):
                if len(views) >= 12:
                    break
                views.append((kind, out[:MAX_CHARS]))
                nxt.append(out[:MAX_CHARS])
                add("OBF-005", f"Hidden text decoded ({kind})", 0.3,
                    "The message carried an encoded passage. We decoded it and scanned the result too.", out)
        frontier = nxt
    return views, findings
