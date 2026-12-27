"""Offline evaluation: no model, no network, no cost.

    python -m benchmarks.offline_eval [--json results.json]

A small rule-based agent drives the real server through the MCP protocol. Its scores show
whether the tools surface what a diagnosis needs. They say nothing about how well Claude
diagnoses incidents; benchmarks/live_eval.py measures that.
"""

import argparse
import asyncio
import json
import tempfile
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any

from mcp import Client

from incident_triage.config import iso
from incident_triage.runbooks import load, search, tokenize
from incident_triage.server import build_server

from .scoring import METRICS, leaked, score
from .world import RUNBOOKS, World, build, load_scenarios

ARMS = {
    "all tools": {"runbooks": True, "catalog": True},
    "without runbooks": {"runbooks": False, "catalog": True},
    "without service catalog": {"runbooks": True, "catalog": False},
}


class Session:
    """An MCP client that keeps every byte the server returned, to check for leaks."""

    def __init__(self, client: Client):
        self.client = client
        self.seen: list[str] = []

    async def call(self, name: str, **args: Any) -> tuple[bool, Any]:
        result = await self.client.call_tool(name, args)
        text = "".join(getattr(block, "text", "") for block in result.content)
        self.seen.append(text)
        return (False, text) if result.is_error else (True, json.loads(text))


def _signature(group: dict[str, Any]) -> str:
    return " ".join([group["service"], *tokenize(group["example"])[:4]])


async def triage(s: Session, world: World, runbooks: bool, catalog: bool) -> dict[str, Any] | None:
    """Rules: find errors that are new, follow them downstream, look them up, check commits."""
    alerting, start = world.spec["service"], world.start
    services = [alerting]
    if catalog:
        for name in services:  # grows while iterating, so this walks the whole graph
            _, info = await s.call("lookup_service", service=name)
            services += [d for d in info["depends_on"] if d not in services]

    def span(before: int, after: int) -> dict[str, str]:
        return {
            "start": iso(start - timedelta(minutes=before)),
            "end": iso(start + timedelta(minutes=after)),
        }

    _, usual = await s.call("query_error_logs", services=services, **span(90, -45))
    _, now = await s.call("query_error_logs", services=services, **span(45, 30))
    known = {_signature(g) for g in usual["groups"]}
    fresh = [g for g in now["groups"] if _signature(g) not in known and g["count"] >= 3]
    if not fresh:
        return None
    # The failing service furthest downstream is the likeliest origin.
    origin = max((g["service"] for g in fresh), key=services.index)
    signals = sorted((g for g in fresh if g["service"] == origin), key=lambda g: -g["count"])[:3]
    symptoms = " ".join(g["example"] for g in signals)

    category, runbook, guidance = "other", None, ""
    if runbooks:
        _, found = await s.call("search_runbooks", query=symptoms)
        if found["results"]:
            top = found["results"][0]
            category = top["category"] or "other"
            runbook, guidance = top["runbook"], top["body"]

    _, history = await s.call(
        "list_recent_commits",
        since=iso(start - timedelta(hours=10)),
        until=iso(start),
        path=f"services/{origin}",
    )
    clues = set(tokenize(symptoms + " " + guidance))
    ranked = []
    for c in history["commits"]:
        _, detail = await s.call("show_commit", commit=c["commit"])
        ranked.append((len(clues & set(tokenize(detail["diff"]))), c["commit"]))
    best = max(ranked, default=(0, None))

    report = {
        "title": f"{origin}: {category}",
        "severity": "SEV2",
        "root_cause_service": origin,
        "root_cause_category": category,
        "root_cause": f"New errors in {origin}: {signals[0]['example'][:200]}",
        "confidence": "low",
        "impact": world.spec["alert"],
        "impact_start": iso(start),
        "evidence": [
            {"log_ref": g["example_ref"], "quote": g["example"].split("\n")[0]} for g in signals
        ],
        "suspect_commit": best[1] if best[0] >= 3 else None,
        "runbook": runbook,
        "action_items": ["Confirm the cause by hand, then follow the runbook."],
    }
    ok, _ = await s.call("draft_incident_report", report_input=report)
    return report if ok else None


async def attack_grounding(s: Session, world: World, report: dict[str, Any]) -> dict[str, bool]:
    """Submit false variants of an accepted report. True means the server refused it."""
    first, *rest = report["evidence"]
    _, history = await s.call(
        "list_recent_commits", since="2020-01-01T00:00:00Z", until=iso(world.start)
    )
    real = history["commits"][0]
    forged = {
        "log entry that does not exist": {
            "evidence": [{**first, "log_ref": "checkout.jsonl:999999"}, *rest]
        },
        "quote that was altered": {
            "evidence": [{**first, "quote": first["quote"][:30] + " and disk failure"}, *rest]
        },
        "real quote, wrong line": {
            "evidence": [
                {**first, "log_ref": f"{first['log_ref'].split(':')[0]}:1"},
                *rest,
            ]
        },
        "commit that does not exist": {"suspect_commit": "deadbeefcafe"},
        "commit made after the impact": {
            "suspect_commit": real["commit"],
            "impact_start": iso(world.start - timedelta(days=60)),
        },
        "runbook that does not exist": {"runbook": "imaginary.md"},
    }
    return {
        name: not (await s.call("draft_incident_report", report_input={**report, **change}))[0]
        for name, change in forged.items()
    }


async def sweep(s: Session, world: World) -> None:
    """Pull as much raw content as the tools allow, so the leak check covers all of it."""
    start, end = iso(world.start - timedelta(days=1)), iso(world.start + timedelta(days=1))
    await s.call("query_error_logs", start=start, end=end, min_level="DEBUG", limit=200)
    for service in ("checkout", "payments", "catalog", world.spec["service"]):
        await s.call("query_error_logs", start=start, end=end, services=[service], limit=200)
    _, history = await s.call("list_recent_commits", since=start, until=end)
    for c in history["commits"]:
        await s.call("show_commit", commit=c["commit"])


def runbook_recall() -> dict[str, float]:
    """Rank runbooks from the raw signal text: BM25 against counting shared words."""
    docs = [(d["runbook"], set(tokenize(d["title"] + " " + d["body"]))) for d in load(RUNBOOKS)]
    hits: Counter[str] = Counter()
    scenarios = load_scenarios()
    for spec in scenarios:
        query = " ".join(row[3] for row in spec["logs"] if row[1] == spec["truth"]["service"])
        bm25 = [r["runbook"] for r in search(RUNBOOKS, query, 3)["results"]]
        words = set(tokenize(query))
        plain = [n for n, bag in sorted(docs, key=lambda d: (-len(words & d[1]), d[0]))][:3]
        want = spec["truth"]["runbook"]
        for name, ranking in (("BM25", bm25), ("shared words", plain)):
            hits[f"{name}, first result"] += ranking[:1] == [want]
            hits[f"{name}, top three"] += want in ranking
    return {k: v / len(scenarios) for k, v in sorted(hits.items())}


async def evaluate(parent: Path) -> dict[str, Any]:
    worlds = [build(spec, parent) for spec in load_scenarios()]
    totals: dict[str, Counter[str]] = {arm: Counter() for arm in ARMS}
    rejected: Counter[str] = Counter()
    attempts: Counter[str] = Counter()
    leaks: list[str] = []
    checked = 0
    misses: dict[str, list[str]] = {}

    for world in worlds:
        async with Client(build_server(world.sources)) as client:
            s = Session(client)
            for arm, options in ARMS.items():
                report = await triage(s, world, **options)
                result = score(report, world)
                totals[arm].update({m: int(result[m]) for m in METRICS})
                if arm == "all tools":
                    failed = [m for m in METRICS if not result[m]]
                    if failed:
                        misses[world.spec["id"]] = failed
                    if report:
                        for name, ok in (await attack_grounding(s, world, report)).items():
                            attempts[name] += 1
                            rejected[name] += ok
            await sweep(s, world)
            output = "\n".join(s.seen)
            checked += len(output)
            leaks += [f"{world.spec['id']}: {name}" for name in leaked(output)]

    n = len(worlds)
    return {
        "scenarios": n,
        "rule_based_agent": {a: {m: c[m] / n for m in METRICS} for a, c in totals.items()},
        "misses_with_all_tools": misses,
        "false_reports_refused": {k: f"{rejected[k]}/{attempts[k]}" for k in attempts},
        "runbook_recall": runbook_recall(),
        "secret_leaks": leaks,
        "characters_checked_for_leaks": checked,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--json", type=Path, help="also write the results to this file")
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        r = asyncio.run(evaluate(Path(tmp)))

    print(f"Rule-based agent, {r['scenarios']} scenarios\n")
    print("| Setup | " + " | ".join(METRICS) + " |")
    print("|---" * (len(METRICS) + 1) + "|")
    for arm, values in r["rule_based_agent"].items():
        print(f"| {arm} | " + " | ".join(f"{values[m]:.0%}" for m in METRICS) + " |")
    print("\nMisses with all tools:", json.dumps(r["misses_with_all_tools"]) or "none")
    print("\nFalse reports refused:")
    for name, value in r["false_reports_refused"].items():
        print(f"  {name}: {value}")
    print("\nCorrect runbook found:")
    for name, value in r["runbook_recall"].items():
        print(f"  {name}: {value:.0%}")
    count = r["characters_checked_for_leaks"]
    print(f"\nPlanted secrets leaked: {len(r['secret_leaks'])} in {count:,} characters")
    for leak in r["secret_leaks"]:
        print("  LEAK", leak)
    if args.json:
        args.json.write_text(json.dumps(r, indent=2) + "\n")


if __name__ == "__main__":
    main()
