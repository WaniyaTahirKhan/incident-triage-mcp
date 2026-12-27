"""Read git history without letting the repository or the model run anything."""

import os
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import TriageError, iso, parse_time

MAX_DIFF = 8000
_SHA = re.compile(r"[0-9a-f]{7,40}")
_SEP = "\x1f"
# A repository's own config can name programs for git to run. Switch each of those off.
_SAFE = [
    "--no-pager",
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "log.showSignature=false",
    "-c", "protocol.allow=never",
]  # fmt: skip


def _git(repo: Path, *args: str) -> str:
    git_dir = repo / ".git"
    if not git_dir.exists():
        # An explicit --git-dir also stops git from climbing into a parent repository.
        raise TriageError("The configured repository path is not the top of a git checkout.")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "LC_ALL": "C",
    }
    try:
        done = subprocess.run(  # noqa: S603 - fixed subcommands, validated arguments, no shell
            ["git", f"--git-dir={git_dir}", f"--work-tree={repo}", *_SAFE, *args],  # noqa: S607
            capture_output=True, text=True, errors="replace", timeout=15, env=env,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise TriageError("git timed out; ask for a narrower time range") from None
    if done.returncode:
        raise TriageError(f"git failed: {done.stderr.strip()[:300]}")
    return done.stdout


def _check_path(path: str) -> str:
    if path.startswith(("/", "-", ":")) or ".." in Path(path).parts:
        raise TriageError("path must be relative to the repository root, without '..'")
    return f":(literal){path}"


def history(
    repo: Path, since: str, until: str, path: str | None = None, limit: int = 15
) -> dict[str, Any]:
    args = [
        "log", f"--since={iso(parse_time(since))}", f"--until={iso(parse_time(until))}",
        f"--max-count={limit + 1}", "--no-ext-diff", "--no-textconv", "--name-only",
        f"--format=%x1e%H{_SEP}%cI{_SEP}%an{_SEP}%s",
    ]  # fmt: skip
    if path:
        args += ["--", _check_path(path)]
    commits = []
    for block in _git(repo, *args).split("\x1e")[1:]:
        header, *files = [line for line in block.splitlines() if line.strip()]
        sha, when, author, subject = header.split(_SEP, 3)
        commits.append(
            {
                "commit": sha[:12],
                "time": iso(parse_time(when)),
                "author": author,
                "subject": subject,
                "files": files[:20],
            }
        )
    return {"commits": commits[:limit], "more_available": len(commits) > limit}


def show(repo: Path, commit: str) -> dict[str, Any]:
    sha, when = resolve(repo, commit)
    out = _git(
        repo, "show", "--no-ext-diff", "--no-textconv", "--stat", "--patch",
        "--format=%an%n%B", sha, "--",
    )  # fmt: skip
    return {
        "commit": sha[:12],
        "time": iso(when),
        "diff": out[:MAX_DIFF],
        "diff_truncated": len(out) > MAX_DIFF,
    }


def resolve(repo: Path, commit: str) -> tuple[str, datetime]:
    """Return the full SHA and commit time. Accepts only hex, never a ref or an option."""
    if not _SHA.fullmatch(commit):
        raise TriageError("commit must be 7 to 40 lowercase hex characters")
    try:
        out = _git(repo, "log", "-1", f"--format=%H{_SEP}%cI", commit, "--")
    except TriageError:
        raise TriageError(f"commit {commit} does not exist in this repository") from None
    sha, when = out.strip().split(_SEP)
    return sha, parse_time(when)
