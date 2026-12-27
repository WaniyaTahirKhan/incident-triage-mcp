"""Drive the server the way Claude does: as a subprocess speaking MCP over stdio."""

import json
import sys

import anyio
import pytest
from mcp import Client, StdioServerParameters

TOOLS = {
    "lookup_service", "query_error_logs", "list_recent_commits", "show_commit",
    "search_runbooks", "draft_incident_report",
}  # fmt: skip


def drive(world, fn):
    s = world.sources
    args = ["-m", "incident_triage.server", "--logs", str(s.logs), "--repo", str(s.repo)]
    args += ["--runbooks", str(s.runbooks), "--catalog", str(s.catalog)]

    async def go():
        with anyio.fail_after(30):
            async with Client(StdioServerParameters(command=sys.executable, args=args)) as client:
                return await fn(client)

    return anyio.run(go)


def text(result):
    return "".join(b.text for b in result.content)


def test_tools_are_listed_as_read_only(world):
    tools = drive(world, lambda c: c.list_tools()).tools
    assert {t.name for t in tools} == TOOLS
    assert all(t.annotations.read_only_hint and t.description for t in tools)


def test_errors_tell_the_model_what_to_do(world):
    r = drive(world, lambda c: c.call_tool("lookup_service", {"service": "nope"}))
    assert r.is_error
    assert "Known services" in text(r)


def report(world, **changes):
    base = {
        "title": "Checkout connection leak",
        "severity": "SEV2",
        "root_cause_service": "checkout",
        "root_cause_category": "connection_pool_exhaustion",
        "root_cause": "The export stopped returning connections to the pool.",
        "confidence": "high",
        "impact": "Checkout failed for many customers.",
        "impact_start": "2026-03-03T14:00:00Z",
        "suspect_commit": world.culprit[:12],
        "runbook": "connection-pool.md",
        "action_items": ["Roll back the export change."],
    }
    return {**base, **changes}


def submit(world, **changes):
    async def go(client):
        found = await client.call_tool(
            "query_error_logs",
            {
                "start": "2026-03-03T14:00:00Z",
                "end": "2026-03-03T14:30:00Z",
                "contains": "QueuePool",
            },
        )
        g = json.loads(text(found))["groups"][0]
        evidence = [{"log_ref": g["example_ref"], "quote": g["example"]}]
        body = report(world, **{"evidence": evidence, **changes})
        return await client.call_tool("draft_incident_report", {"report_input": body})

    return drive(world, go)


def test_a_true_report_is_accepted(world):
    r = submit(world)
    assert not r.is_error, text(r)
    assert "# Checkout connection leak" in json.loads(text(r))["markdown"]


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        (
            {"evidence": [{"log_ref": "checkout.jsonl:1", "quote": "invented text"}]},
            "does not appear",
        ),
        ({"evidence": [{"log_ref": "x.jsonl:1", "quote": "invented text"}]}, "does not exist"),
        ({"evidence": []}, "at least 1"),
        ({"impact_start": "2026-03-01T00:00:00Z"}, "cannot be the cause"),
        ({"suspect_commit": "deadbeef"}, "does not exist"),
        ({"runbook": "../README.md"}, "does not exist"),
        ({"root_cause_category": "gremlins"}, "Input should be"),
        ({"surprise": 1}, "Extra inputs"),
    ],
)  # fmt: skip
def test_unsupported_reports_are_refused(world, changes, message):
    r = submit(world, **changes)
    assert r.is_error
    assert message in text(r)
