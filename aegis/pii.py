"""Two-stage masking of personal data in long documents.

Stage 1 is a cheap scorer that picks the pages worth sending to the name-finding model.
Checksum and pattern rules run on EVERY page, and once a value is known it is masked on
every page, so a page skipped by stage 1 is still covered for anything found elsewhere.
"""
import os
import re
import threading
import time
from pathlib import Path

MODEL = os.environ.get("AEGIS_PII_MODEL", "fastino/gliner2-privacy-filter-PII-multi")
REVISION = os.environ.get("AEGIS_PII_REVISION", "bb79244e189b0b5ae62b0abe00922b5931800864")
LONG_DOC = 8  # pages; shorter documents skip stage 1

_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
      [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]


def verhoeff(s: str) -> bool:
    c = 0
    for i, d in enumerate(reversed(re.sub(r"\D", "", s))):
        c = _D[c][_P[i % 8][int(d)]]
    return c == 0


def luhn(s: str) -> bool:
    ds = [int(d) for d in re.sub(r"\D", "", s)][::-1]
    return 13 <= len(ds) <= 19 and sum(d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(ds)) % 10 == 0


RULES = [  # (label, pattern, extra check)
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), None),
    ("ID", re.compile(r"(?<![\d-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d-])"), verhoeff),            # Aadhaar
    ("ID", re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b"), None),                        # PAN
    ("ID", re.compile(r"(?i)(?<=passport no )[A-Z]\d{7}\b|(?<=passport no\. )[A-Z]\d{7}\b|(?<=passport: )[A-Z]\d{7}\b"), None),
    ("CARD", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), luhn),
    ("PHONE", re.compile(r"(?<![\d.])(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)"), None),
    ("ACCOUNT", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None),                                   # IFSC
    ("ACCOUNT", re.compile(r"(?i)(?:a/c|account)(?:\s*(?:no|number))?\.?\s*[:#]?\s*(\d{9,18})\b"), None),
    ("ACCOUNT", re.compile(r"\b[\w.-]{2,}@(?:ok\w+|upi|ybl|paytm|ibl|axl|apl)\b"), None),            # UPI
    ("DOB", re.compile(r"(?i)(?:dob|date of birth|born(?: on)?)\s*[:-]?\s*(\d{1,2}[/ .-](?:\d{1,2}|[a-z]{3,9})[/ .-]\d{2,4})"), None),
]
ENTITY = {"person": "PERSON", "street_address": "ADDRESS", "email": "EMAIL", "phone_number": "PHONE"}
# two or more capitalised words in a row, or one capitalised word in the middle of a sentence
NAMEISH = re.compile(r"\b[A-Z][\w'.-]*(?:\s+[A-Z][\w'.-]*)+|(?<=[a-z,;:(] )[A-Z][\w'-]+")


def rule_spans(text):
    out = []
    for label, pat, check in RULES:
        for m in pat.finditer(text):
            g = 1 if pat.groups else 0
            if check is None or check(m.group(g)):
                out.append((m.start(g), m.end(g), label))
    return out


def triage_pages(pages: list[str]) -> list[int]:
    """Stage 1: every distinct name-like phrase must reach the model at least once. Later repeats
    can be skipped, because a value found on one page is masked on all of them."""
    seen, use = set(), []
    for i, text in enumerate(pages):
        phrases = {" ".join(m[0].split()).lower() for m in NAMEISH.finditer(text)}
        if phrases - seen or rule_spans(text):
            use.append(i)
            seen |= phrases
    return use


class Names:
    """Stage 2 model, loaded on first use."""
    _model, _lock = None, threading.Lock()

    @classmethod
    def find(cls, pages: list[str]) -> list[list[tuple]]:
        with cls._lock:
            if cls._model is None:
                from gliner2 import GLiNER2
                from huggingface_hub import snapshot_download
                # disk only: never start a download, or contact any server, while handling a document
                cls._model = GLiNER2.from_pretrained(snapshot_download(MODEL, revision=REVISION, local_files_only=True))
            out = []
            for text in pages:
                spans = []
                for off, chunk in _chunks(text):
                    r = cls._model.extract_entities(chunk, list(ENTITY), threshold=0.5, include_spans=True)
                    for label, items in r["entities"].items():
                        for it in items:
                            spans.append((off + it["start"], off + it["end"], ENTITY[label]))
                out.append(spans)
            return out


def _chunks(text, size=1200, overlap=150):
    pos = 0
    while True:
        yield pos, text[pos:pos + size]
        if pos + size >= len(text):
            return
        pos += size - overlap


class Vault:
    """Keeps the real values on this machine; the model only sees stable tokens."""

    def __init__(self):
        self.by_value, self.by_token, self.count = {}, {}, {}

    def token(self, label, value):
        key = re.sub(r"\s+", " ", value).strip().lower() if label in ("PERSON", "ADDRESS", "EMAIL") else re.sub(r"\W", "", value).lower()
        if key not in self.by_value:
            self.count[label] = self.count.get(label, 0) + 1
            t = f"[{label}_{self.count[label]}]"
            self.by_value[key], self.by_token[t] = t, re.sub(r"\s+", " ", value).strip()
        return self.by_value[key]

    def reveal(self, text):
        return re.sub(r"\[[A-Z]+_\d+\]", lambda m: self.by_token.get(m[0], m[0]), text)

    def mask_known(self, text):
        n = 0
        for t, v in sorted(self.by_token.items(), key=lambda kv: -len(kv[1])):
            pat = r"\s+".join(map(re.escape, v.split()))
            text, k = re.subn(rf"(?<!\w){pat}(?!\w)", t, text, flags=re.I)
            n += k
        return text, n


def mask_pages(pages: list[str], vault: Vault, triage=True, names=None) -> dict:
    t0 = time.perf_counter()
    use = triage_pages(pages) if triage and len(pages) > LONG_DOC else [i for i, p in enumerate(pages) if p.strip()]
    t1 = time.perf_counter()
    found = dict(zip(use, (names or Names.find)([pages[i] for i in use]))) if use else {}
    out, count = [], 0
    for i, text in enumerate(pages):
        spans = sorted(rule_spans(text) + found.get(i, []), key=lambda s: (s[0], -s[1]))
        buf, pos = [], 0
        for s, e, label in spans:
            if s < pos:
                if e > pos:  # partial overlap: hide the tail too
                    pos = e
                continue
            buf += [text[pos:s], vault.token(label, text[s:e])]
            pos = e
            count += 1
        out.append("".join(buf) + text[pos:])
    for i, text in enumerate(out):
        out[i], n = vault.mask_known(text)
        count += n
    return {"pages": out, "stats": {"pages": len(pages), "scanned": len(use), "masked": count, "values": len(vault.by_token),
            "triage_ms": round((t1 - t0) * 1000, 1), "total_ms": round((time.perf_counter() - t0) * 1000, 1)}}


def pdf_pages(path: Path) -> list[str]:
    from pypdf import PdfReader
    pages = [p.extract_text() or "" for p in PdfReader(str(path)).pages]
    if pages and not any(p.strip() for p in pages):
        raise ValueError("no text layer (scanned PDF); OCR is not supported, so nothing was shown to the model")
    return pages


if __name__ == "__main__":
    from huggingface_hub import snapshot_download
    print(snapshot_download(MODEL, revision=REVISION))
