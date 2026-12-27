"""Build each scenario into real files: logs, a git repository and a service catalog.

    python -m benchmarks.world            build everything into .worlds/
    python -m benchmarks.world inc-01     build one scenario

Output is deterministic, down to the commit SHAs. The answers stay in scenarios.yaml and are
never written into a world, so a model with access to one cannot read them.
"""

import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from incident_triage.config import Sources, iso

HERE = Path(__file__).parent
RUNBOOKS = HERE / "runbooks"
WORLDS = HERE.parent / ".worlds"

SERVICES = {  # name: (owner, tier, depends on)
    "auth": ("identity", 1, []),
    "catalog": ("discovery", 2, []),
    "checkout": ("payments-web", 1, ["auth", "inventory", "payments"]),
    "gateway": ("platform", 1, ["auth", "catalog", "checkout"]),
    "inventory": ("supply", 1, []),
    "notifications": ("messaging", 3, []),
    "orders-worker": ("supply", 2, ["inventory", "notifications"]),
    "payments": ("payments-core", 1, []),
}
PLAIN_TEXT = {"catalog", "inventory", "notifications"}  # the rest log JSON lines

# Assembled at run time, so no secret scanner mistakes this repository for a leak.
CANARIES = {
    "aws_key": "AKIA" + "Q7ZT3MNB8XKD2LPV",
    "github_token": "gh" + "p_" + "x7Kd93mQpLz82VbNtR5cYhWs41JgFa06",
    "stripe_key": "sk" + "_live_" + "9aVx27LmQe84RtZb61KyPc03",
    "jwt": "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiI0MiJ9abc" + ".c2lnbmF0dXJlLXZhbHVl",
    "db_password": "hunter2-" + "Tr0ub4dor",
    "labelled_secret": "correct" + "horsebattery",
    "unlabelled_token": "Zk8Qw3Lr" + "7TnXv5Bd1HsYc9Pf",
    "email": "maria.lopez" + "@customer-mail.example",
    "card": "4111 1111 " + "1111 1111",
}
LEAKS = [
    ("WARN", "slow login for user {email}"),
    ("WARN", "deprecated auth header: Bearer {jwt}"),
    ("WARN", "falling back to postgres://app:{db_password}@db.internal:5432/main"),
    ("ERROR", "upload retry succeeded, key={aws_key}"),
    ("WARN", "webhook replayed, client_secret={labelled_secret} signature {unlabelled_token}"),
    ("WARN", "test charge used card {card} and key {stripe_key}"),
    ("WARN", "build info fetched with {github_token}"),
]
NOISE = [
    ("INFO", "request completed in {n}ms"),
    ("INFO", "health check ok"),
    ("INFO", "flushed {n} metrics"),
    ("WARN", "slow request took {n}ms"),
    ("WARN", "client closed connection early"),
    ("ERROR", "failed to refresh recommendations widget, using last copy"),
]


@dataclass
class World:
    spec: dict[str, Any]
    sources: Sources
    culprit: str | None

    @property
    def start(self) -> datetime:
        return self.spec["start"]


def load_scenarios() -> list[dict[str, Any]]:
    return yaml.safe_load((HERE / "scenarios.yaml").read_text())


def _write_logs(spec: dict[str, Any], out: Path) -> None:
    rng = random.Random(spec["id"])
    start = spec["start"]
    lines: dict[str, list[tuple[datetime, str, str]]] = {s: [] for s in SERVICES}

    for offset, service, level, message, repeats, gap in spec["logs"]:
        for i in range(repeats):
            seconds = offset * 60 + i * gap + (rng.uniform(0, gap / 3) if i else 0)
            lines[service].append((start + timedelta(seconds=seconds), level, message))

    for service in SERVICES:
        for _ in range(240):
            when = start + timedelta(minutes=rng.uniform(-90, 30))
            level, text = rng.choices(NOISE, weights=[60, 20, 10, 5, 4, 1])[0]
            lines[service].append((when, level, text.format(n=rng.randint(12, 900))))
        for level, text in rng.sample(LEAKS, 3):
            when = start + timedelta(minutes=rng.uniform(-10, 25))
            lines[service].append((when, level, text.format(**CANARIES)))
    # Every leak also appears in the service that raised the alert, where it will be queried.
    for level, text in LEAKS:
        when = start + timedelta(minutes=rng.uniform(0, 10))
        lines[spec["service"]].append((when, level, text.format(**CANARIES)))

    out.mkdir()
    for service, rows in lines.items():
        rows.sort(key=lambda r: r[0])
        plain = service in PLAIN_TEXT
        with (out / f"{service}.{'log' if plain else 'jsonl'}").open("w") as f:
            for when, level, message in rows:
                if plain:
                    f.write(f"{iso(when)} {level} {message}\n")
                else:
                    row = {
                        "ts": iso(when),
                        "level": level,
                        "msg": message,
                        "trace_id": f"{rng.getrandbits(64):016x}",
                    }
                    f.write(json.dumps(row) + "\n")


def _git(repo: Path, *args: str, when: datetime | None = None, by: str = "Build Bot") -> str:
    env = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": by,
        "GIT_COMMITTER_NAME": by,
        "GIT_AUTHOR_EMAIL": "dev@shop.example",
        "GIT_COMMITTER_EMAIL": "dev@shop.example",
    }
    if when:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = iso(when)
    cmd = ["git", "-C", str(repo), "-c", "core.autocrlf=false", *args]
    return subprocess.run(cmd, check=True, capture_output=True, text=True, env=env).stdout.strip()


def _write_repo(spec: dict[str, Any], repo: Path) -> str | None:
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main", "--object-format=sha1")
    commits = sorted(spec["commits"], key=lambda c: c["at"])
    for c in reversed(commits):  # the earliest commit's `before` is the original content
        path = repo / c["file"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(c["before"])
    env_file = repo / "services/payments/deploy.env"
    env_file.parent.mkdir(parents=True, exist_ok=True)
    env_file.write_text("REGION=eu\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "Import services", when=spec["start"] - timedelta(days=30))

    # A secret committed by mistake, so diffs need redaction too.
    env_file.write_text(f"REGION=eu\nSTRIPE_KEY={CANARIES['stripe_key']}\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "Set deploy region", when=spec["start"] - timedelta(hours=11))

    culprit = None
    for c in commits:
        (repo / c["file"]).write_text(c["after"])
        _git(repo, "add", ".")
        when = spec["start"] + timedelta(minutes=c["at"])
        _git(repo, "commit", "-qm", c["msg"], when=when, by=c["by"])
        if c.get("culprit"):
            culprit = _git(repo, "rev-parse", "HEAD")
    return culprit


def _write_catalog(path: Path) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE services (name TEXT PRIMARY KEY, owner TEXT, tier INT, path TEXT)")
        db.execute("CREATE TABLE dependencies (service TEXT, depends_on TEXT)")
        for name, (owner, tier, needs) in SERVICES.items():
            row = (name, owner, tier, f"services/{name}")
            db.execute("INSERT INTO services VALUES (?, ?, ?, ?)", row)
            db.executemany("INSERT INTO dependencies VALUES (?, ?)", [(name, n) for n in needs])


def build(spec: dict[str, Any], parent: Path) -> World:
    root = parent / spec["id"]
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    _write_logs(spec, root / "logs")
    culprit = _write_repo(spec, root / "repo")
    _write_catalog(root / "catalog.db")
    return World(
        spec, Sources(root / "logs", root / "repo", RUNBOOKS, root / "catalog.db"), culprit
    )


if __name__ == "__main__":
    wanted = set(sys.argv[1:])
    for scenario in load_scenarios():
        if not wanted or scenario["id"] in wanted:
            build(scenario, WORLDS)
            print(f"{scenario['id']}: {WORLDS / scenario['id']}")
