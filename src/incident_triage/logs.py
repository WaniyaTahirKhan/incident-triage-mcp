"""Read JSON-lines and plain-text logs, filter them, and group repeated messages."""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import TriageError, files_in, iso, parse_time
from .redact import redact

LEVELS = {"DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40, "FATAL": 50}
_ALIASES = {"WARNING": "WARN", "CRITICAL": "FATAL", "ERR": "ERROR", "TRACE": "DEBUG"}
_PLAIN = re.compile(
    r"^\[?(\d{4}-\d\d-\d\d[T ][\d:.,]+(?:Z|[+-]\d\d:?\d\d)?)\]?\s+\[?([A-Za-z]+)\]?\s+"
)
_VARIABLE = re.compile(r"\[REDACTED:\w+\]|\b[0-9a-f]{8,}\b|\b\w*\d[\w.:-]*")
MAX_LINE = 600
MAX_GROUPS = 25


@dataclass
class Entry:
    ref: str
    service: str
    time: datetime
    level: str
    text: str


def _level(raw: Any) -> str:
    name = str(raw).upper()
    name = _ALIASES.get(name, name)
    return name if name in LEVELS else "INFO"


def _parse(line: str) -> tuple[datetime, str] | None:
    """Return (time, level), or None when the line does not start a new entry."""
    try:
        if line.startswith("{"):
            data = json.loads(line)
            return parse_time(str(data.get("ts") or data["timestamp"])), _level(data.get("level"))
        if m := _PLAIN.match(line):
            return parse_time(m[1].replace(",", ".")), _level(m[2])
    except (ValueError, KeyError, TriageError):
        pass
    return None


def read_entries(path: Path) -> Iterator[Entry]:
    """Yield entries; lines without a timestamp (stack traces) join the entry above them."""
    current: Entry | None = None
    with path.open(encoding="utf-8", errors="replace") as f:
        for number, raw in enumerate(f, 1):
            line = raw.rstrip("\n")
            if parsed := _parse(line):
                if current:
                    yield current
                current = Entry(f"{path.name}:{number}", path.stem, *parsed, line)
            elif current and line.strip():
                current.text += "\n" + line
    if current:
        yield current


def log_files(root: Path) -> dict[str, Path]:
    return files_in(root, ".jsonl", ".log")


def find_entry(root: Path, ref: str) -> Entry | None:
    name, _, _ = ref.rpartition(":")
    path = log_files(root).get(name)
    return next((e for e in read_entries(path) if e.ref == ref), None) if path else None


def _message(entry: Entry) -> str:
    if entry.text.startswith("{"):
        try:
            return str(json.loads(entry.text.split("\n")[0]).get("msg", entry.text))
        except ValueError:
            pass
    return _PLAIN.sub("", entry.text)


def _clip(text: str) -> str:
    return text if len(text) <= MAX_LINE else text[:MAX_LINE] + " ...[truncated]"


def query(
    root: Path,
    services: list[str] | None,
    start: str,
    end: str,
    min_level: str = "WARN",
    contains: str | None = None,
    limit: int = 40,
) -> dict[str, Any]:
    t0, t1 = parse_time(start), parse_time(end)
    if t0 >= t1:
        raise TriageError("start must be earlier than end")
    files = log_files(root)
    known = sorted({p.stem for p in files.values()})
    if unknown := set(services or []) - set(known):
        raise TriageError(f"No logs for {sorted(unknown)}. Services with logs: {known}")

    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    entries: list[Entry] = []
    total = 0
    for path in files.values():
        if services and path.stem not in services:
            continue
        for e in read_entries(path):
            if not t0 <= e.time <= t1 or LEVELS[e.level] < LEVELS[min_level]:
                continue
            # Redact before matching, so `contains` cannot be used to probe for a secret.
            e.text = redact(e.text)
            if contains and contains.lower() not in e.text.lower():
                continue
            total += 1
            message = _message(e)
            key = (e.service, e.level, _VARIABLE.sub("<*>", message.split("\n")[0]))
            if g := groups.get(key):
                g["count"] += 1
                g["first_seen"] = min(g["first_seen"], iso(e.time))
                g["last_seen"] = max(g["last_seen"], iso(e.time))
            else:
                groups[key] = {
                    "service": e.service,
                    "level": e.level,
                    "count": 1,
                    "first_seen": iso(e.time),
                    "last_seen": iso(e.time),
                    "example_ref": e.ref,
                    "example": _clip(message),
                }
            entries.append(e)

    entries.sort(key=lambda e: e.time)
    ranked = sorted(groups.values(), key=lambda g: (-LEVELS[g["level"]], -g["count"]))
    return {
        "total_matches": total,
        "groups": ranked[:MAX_GROUPS],
        "groups_omitted": max(0, len(ranked) - MAX_GROUPS),
        "entries": [
            {"ref": e.ref, "time": iso(e.time), "level": e.level, "text": _clip(e.text)}
            for e in entries[:limit]
        ],
        "entries_omitted": max(0, total - limit),
    }
