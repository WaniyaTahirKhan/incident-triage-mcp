"""Look services up in a read-only SQLite catalog."""

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .config import TriageError


def lookup(path: Path | None, service: str) -> dict[str, Any]:
    if path is None:
        raise TriageError("No service catalog is configured")
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        row = db.execute("SELECT * FROM services WHERE name = ?", (service,)).fetchone()
        if row is None:
            names = [r["name"] for r in db.execute("SELECT name FROM services ORDER BY name")]
            raise TriageError(f"Unknown service {service!r}. Known services: {names}")
        calls = db.execute(
            "SELECT depends_on FROM dependencies WHERE service = ? ORDER BY 1", (service,)
        )
        callers = db.execute(
            "SELECT service FROM dependencies WHERE depends_on = ? ORDER BY 1", (service,)
        )
        return {
            **dict(row),
            "depends_on": [r[0] for r in calls],
            "called_by": [r[0] for r in callers],
        }
