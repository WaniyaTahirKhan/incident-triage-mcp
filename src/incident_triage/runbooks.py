"""BM25 search over a folder of Markdown runbooks."""

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .config import files_in

K1, B = 1.5, 0.75
MAX_BODY = 3000
_STOP = frozenset(
    "a an and are as at be been by for from has have if in into is it its no not of on or that the "
    "then this to was were when which will with you your".split()
)


def tokenize(text: str) -> list[str]:
    text = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)
    words = re.findall(r"[a-z]+|\d{3}\b", text.lower())
    # Trim plural and verb endings so "timeouts" matches "timeout".
    return [
        re.sub(r"(?<=[a-z]{4})(?:ing|ed|es|s)$", "", w)
        for w in words
        if w not in _STOP and len(w) > 1
    ]


def load(root: Path) -> list[dict[str, str]]:
    docs = []
    for name, path in files_in(root, ".md").items():
        text = path.read_text(encoding="utf-8", errors="replace")
        meta = re.match(r"---\n(.*?)\n---\n", text, re.S)
        fields = dict(re.findall(r"^(\w+):\s*(.+)$", meta[1], re.M)) if meta else {}
        body = text[meta.end() :] if meta else text
        title = re.search(r"^# (.+)$", body, re.M)
        docs.append(
            {
                "runbook": name,
                "title": title[1] if title else name,
                "category": fields.get("category", ""),
                "body": body.strip(),
            }
        )
    return docs


def search(root: Path, query: str, limit: int = 3) -> dict[str, Any]:
    docs = load(root)
    bags = [Counter(tokenize(d["title"] + " " + d["body"])) for d in docs]
    average = sum(b.total() for b in bags) / len(bags) if bags else 1
    scored = []
    for doc, bag in zip(docs, bags, strict=True):
        score = 0.0
        for term in set(tokenize(query)):
            if tf := bag[term]:
                df = sum(term in b for b in bags)
                idf = math.log(1 + (len(bags) - df + 0.5) / (df + 0.5))
                score += idf * tf * (K1 + 1) / (tf + K1 * (1 - B + B * bag.total() / average))
        if score:
            scored.append((score, doc))
    scored.sort(key=lambda s: (-s[0], s[1]["runbook"]))
    return {
        "results": [
            {**d, "body": d["body"][:MAX_BODY], "score": round(s, 2)} for s, d in scored[:limit]
        ],
        "runbooks_searched": len(docs),
    }
