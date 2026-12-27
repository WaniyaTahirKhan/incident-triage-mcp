"""Hostile input: from the model, and from the repository and logs being read."""

import hashlib
import subprocess
from datetime import timedelta

import pytest

from incident_triage import commits, logs
from incident_triage.config import TriageError, iso

WIDE = {"start": "2026-01-01T00:00:00Z", "end": "2027-01-01T00:00:00Z"}


@pytest.mark.parametrize("name", ["../../etc/passwd", "/etc/passwd", "checkout/../auth", ""])
def test_service_names_cannot_leave_the_log_folder(world, name):
    with pytest.raises(TriageError, match="No logs for"):
        logs.query(world.sources.logs, [name], **WIDE)


@pytest.mark.parametrize("ref", ["../catalog.db:1", "/etc/passwd:1", "nope", ":", "auth.jsonl:x"])
def test_log_refs_cannot_leave_the_log_folder(world, ref):
    assert logs.find_entry(world.sources.logs, ref) is None


def test_symlinks_out_of_the_folder_are_ignored(tmp_path):
    (tmp_path / "secret.log").write_text("2026-03-03T14:00:00Z ERROR private\n")
    folder = tmp_path / "logs"
    folder.mkdir()
    (folder / "link.log").symlink_to(tmp_path / "secret.log")
    assert logs.log_files(folder) == {}


@pytest.mark.parametrize("bad", ["--output=/tmp/x", "HEAD", "main", "abc1234;id", "-p", "abc"])
def test_commit_must_be_a_sha(world, bad):
    with pytest.raises(TriageError, match="hex"):
        commits.show(world.sources.repo, bad)


@pytest.mark.parametrize("bad", ["../x", "/etc", "--output=x", ":(top)x", "a/../../b"])
def test_commit_paths_stay_inside_the_repository(world, bad):
    with pytest.raises(TriageError, match="relative"):
        commits.history(world.sources.repo, WIDE["start"], WIDE["end"], path=bad)


def test_repository_config_cannot_run_programs(tmp_path):
    repo, marker = tmp_path / "repo", tmp_path / "ran"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    script.chmod(0o755)

    def git(*args, stdin=None):
        base = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t.example"]
        done = subprocess.run(
            [*base, *args], check=True, capture_output=True, text=True, input=stdin
        )
        return done.stdout

    repo.mkdir()
    git("init", "-q")
    (repo / ".git/info/attributes").write_text("* diff=evil\n")
    (repo / "a.txt").write_text("one\n")
    git("add", ".")
    git("commit", "-qm", "one", "--no-gpg-sign")
    # Git only calls gpg.program for signed commits, so add a signature header.
    header, message = git("cat-file", "commit", "HEAD").split("\n\n", 1)
    signature = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----"
    signed = f"{header}\n{signature}\n\n{message}"
    sha = git("hash-object", "-t", "commit", "-w", "--stdin", stdin=signed).strip()
    git("update-ref", "HEAD", sha)
    for key in ("diff.external", "diff.evil.command", "diff.evil.textconv", "core.pager",
                "core.fsmonitor", "gpg.program", "pager.log", "pager.show"):  # fmt: skip
        git("config", key, str(script))
    git("config", "log.showSignature", "true")
    marker.unlink(missing_ok=True)

    found = commits.history(repo, "2000-01-01", "2090-01-01")["commits"]
    assert "one" in commits.show(repo, found[0]["commit"])["diff"]
    assert not marker.exists()


def test_does_not_climb_into_a_parent_repository(world):
    with pytest.raises(TriageError, match="top of a git checkout"):
        commits.history(world.sources.repo / "services", WIDE["start"], WIDE["end"])


def test_contains_cannot_probe_for_secrets(world):
    assert logs.query(world.sources.logs, None, **WIDE, contains="hunter2")["total_matches"] == 0


def test_reading_changes_nothing_on_disk(world):
    def digest():
        root = world.sources.logs.parent
        files = sorted(p for p in root.rglob("*") if p.is_file())
        return [(p, hashlib.sha256(p.read_bytes()).hexdigest()) for p in files]

    before = digest()
    logs.query(world.sources.logs, None, **WIDE)
    listed = commits.history(
        world.sources.repo, iso(world.start - timedelta(days=60)), iso(world.start)
    )
    commits.show(world.sources.repo, listed["commits"][0]["commit"])
    assert digest() == before
