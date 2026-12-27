"""Where the server may read from. Paths are fixed at startup and never come from the model."""

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


class TriageError(Exception):
    """A problem the model can read and correct."""


@dataclass(frozen=True)
class Sources:
    logs: Path
    repo: Path
    runbooks: Path
    catalog: Path | None = None


def files_in(root: Path, *suffixes: str) -> dict[str, Path]:
    """Map file name to path for regular files directly inside root.

    Callers look names up in this mapping instead of joining them onto a path, so a
    model-supplied `../../etc/passwd` is just an unknown name. Symlinks leaving root are skipped.
    """
    base = root.resolve()
    return {
        p.name: p
        for p in sorted(root.iterdir())
        if p.suffix in suffixes and p.is_file() and p.resolve().is_relative_to(base)
    }


def parse_time(value: str) -> datetime:
    try:
        t = datetime.fromisoformat(value.strip())
    except ValueError:
        raise TriageError(
            f"{value!r} is not an ISO 8601 time. Example: 2026-03-03T14:00:00Z"
        ) from None
    return t.replace(tzinfo=UTC) if t.tzinfo is None else t.astimezone(UTC)


def iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
