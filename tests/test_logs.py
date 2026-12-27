import pytest

from incident_triage import logs
from incident_triage.config import TriageError

DAY = {"start": "2026-03-03T00:00:00Z", "end": "2026-03-04T00:00:00Z"}


def test_mixed_formats_and_stack_traces(tmp_path):
    (tmp_path / "api.log").write_text(
        "a stray line before anything\n"
        "2026-03-03 10:00:00,123 ERROR Boom 17\n"
        "  File x.py, line 3\n"
        "\n"
        "[2026-03-03T12:00:00+02:00] [warning] slow\n"
        "2026-03-03T10:05:00Z ERROR Boom 99\n"
    )
    (tmp_path / "web.jsonl").write_text(
        '{"ts": "2026-03-03T10:01:00Z", "level": "critical", "msg": "down"}\n{broken\n'
    )
    r = logs.query(tmp_path, None, **DAY)
    assert [e["ref"] for e in r["entries"]] == [
        "api.log:5",
        "api.log:2",
        "web.jsonl:1",
        "api.log:6",
    ]
    assert "x.py" in r["entries"][1]["text"]
    assert r["groups"][0]["level"] == "FATAL"
    boom = next(g for g in r["groups"] if "Boom" in g["example"])
    assert boom["count"] == 2


def test_limit_reports_what_it_left_out(world):
    r = logs.query(world.sources.logs, ["checkout"], **DAY, limit=5)
    assert len(r["entries"]) == 5
    assert r["entries_omitted"] == r["total_matches"] - 5


def test_bad_times_are_explained(world):
    with pytest.raises(TriageError, match="ISO 8601"):
        logs.query(world.sources.logs, None, "yesterday", DAY["end"])
    with pytest.raises(TriageError, match="earlier"):
        logs.query(world.sources.logs, None, DAY["end"], DAY["start"])
