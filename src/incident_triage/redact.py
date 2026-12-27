"""Remove secrets and personal data from text before the model sees it.

Specific patterns run first, then an entropy check catches unlabelled tokens. This is
best effort: an unlabelled lowercase-hex secret looks exactly like a trace ID or a git SHA
and is left alone (see "Limitations" in the README).
"""

import math
import re
from collections import Counter
from typing import Any

_LABEL = (
    r"[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|credential)s?"
)

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
        ),
    ),
    ("jwt", re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("api_key", re.compile(r"\b(?:sk|pk|rk)[-_][\w-]{16,}")),
    ("api_key", re.compile(r"\b(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-)[\w-]{10,}")),
    ("api_key", re.compile(r"\bAIza[\w-]{30,}")),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
]
_URL_CREDS = re.compile(r"(\b[a-z][\w+.-]*://[^\s:/@]*:)([^\s@]+)(@)", re.I)
_BEARER = re.compile(r"\b(Bearer|Basic)\s+([\w.~+/=-]{8,})", re.I)
_LABELLED = re.compile(
    rf"""(?P<key>["']?\b{_LABEL}["']?\s*[:=]\s*)(?P<val>\[REDACTED:\w+\]|"[^"]*"|'[^']*'|[^\s,;&}}\]]+)""",
    re.I,
)
_CARD = re.compile(r"(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])")
_TOKEN = re.compile(r"[A-Za-z0-9+_=-]{20,}")
# Values that are plainly not secrets, so diffs such as `token = None` stay readable.
_HARMLESS = re.compile(
    r"^(?:none|null|true|false|expired|invalid|missing|\d{1,6}|\[REDACTED:\w+\])$", re.I
)


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _entropy(s: str) -> float:
    return -sum(c / len(s) * math.log2(c / len(s)) for c in Counter(s).values())


def _labelled(m: re.Match[str]) -> str:
    if _HARMLESS.match(m["val"].strip("\"'")):
        return m[0]
    quote = m["val"][0] if m["val"][0] in "\"'" else ""  # keep JSON parseable
    return f"{m['key']}{quote}[REDACTED:secret]{quote}"


def _card(m: re.Match[str]) -> str:
    return "[REDACTED:card]" if _luhn(re.sub(r"\D", "", m[0])) else m[0]


def _token(m: re.Match[str]) -> str:
    s = m[0]
    classes = sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    return "[REDACTED:high_entropy]" if classes == 3 and _entropy(s) >= 3.8 else s


def redact(text: str) -> str:
    text = _URL_CREDS.sub(r"\1[REDACTED:secret]\3", text)
    for kind, pattern in _PATTERNS:
        text = pattern.sub(f"[REDACTED:{kind}]", text)
    text = _BEARER.sub(r"\1 [REDACTED:secret]", text)
    text = _LABELLED.sub(_labelled, text)
    text = _CARD.sub(_card, text)
    return _TOKEN.sub(_token, text)


def redact_all(value: Any) -> Any:
    """Redact every string inside a JSON-like value."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: redact_all(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact_all(v) for v in value]
    return value
