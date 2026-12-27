"""Live evaluation: Claude Code diagnoses each incident, with and without this server.

    python -m benchmarks.live_eval --limit 1 --arm tools  a single session, to see what it costs
    python -m benchmarks.live_eval --limit 2              two scenarios, both arms (4 sessions)
    python -m benchmarks.live_eval --json live.json       all 20, both arms (40 sessions)

Needs a signed-in `claude` command. Sessions count against your Claude plan, or are billed if
you signed in with an API account.

  tools   the server's tools, and no built-in ones
  prompt  no tools; the same redacted logs and diffs pasted into one prompt, without runbooks
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import timedelta
from pathlib import Path
from typing import Any

from incident_triage import commits, logs
from incident_triage.config import iso
from incident_triage.redact import redact
from incident_triage.report import Report

from .scoring import METRICS, score
from .world import World, build, load_scenarios

PREFIX = "mcp__incident-triage__"
TASK = """Alert for {service} at {time}: "{alert}".
Find the root cause: the service where the fault began, and the commit that caused it if one did."""


def command(world: World, arm: str, claude: str, model: str | None) -> tuple[list[str], str]:
    task = TASK.format(time=iso(world.start), **world.spec)
    args = [claude, "-p", "--output-format", "stream-json", "--verbose", "--tools", ""]
    args += ["--strict-mcp-config", "--no-session-persistence", "--setting-sources", ""]
    if model:
        args += ["--model", model]
    if arm == "tools":
        s = world.sources
        server = {
            "command": sys.executable,
            "args": [
                "-m", "incident_triage.server", "--logs", str(s.logs), "--repo", str(s.repo),
                "--runbooks", str(s.runbooks), "--catalog", str(s.catalog),
            ],
        }  # fmt: skip
        config = json.dumps({"mcpServers": {"incident-triage": server}})
        args += ["--mcp-config", config, "--allowedTools", f"{PREFIX}*"]
        return args, task + "\nFinish by getting a report accepted by draft_incident_report."

    begin, end = world.start - timedelta(minutes=45), world.start + timedelta(minutes=30)
    found = logs.query(world.sources.logs, None, iso(begin), iso(end), limit=1500)
    lines = "\n".join(f"{e['ref']} {e['text']}" for e in found["entries"])
    recent = commits.history(
        world.sources.repo, iso(world.start - timedelta(hours=24)), iso(world.start)
    )
    diffs = "\n\n".join(
        json.dumps(commits.show(world.sources.repo, c["commit"])) for c in recent["commits"]
    )
    schema = json.dumps(Report.model_json_schema())
    return args, (
        f"{task}\n\nReply with only a JSON object matching this schema:\n{schema}\n\n"
        f"<logs>\n{lines}\n</logs>\n\n<commits>\n{redact(diffs)}\n</commits>"
    )


def read_stream(output: str, arm: str) -> tuple[dict[str, Any] | None, Counter[str], int]:
    """Return (final report, tool calls by name, reports the server refused)."""
    calls: Counter[str] = Counter()
    drafts: dict[str, dict[str, Any]] = {}
    report, refused, final = None, 0, ""
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("type") == "result":
            final = str(event.get("result") or "")
        content = (event.get("message") or {}).get("content")
        for block in content if isinstance(content, list) else []:
            if block.get("type") == "tool_use":
                name = block["name"].removeprefix(PREFIX)
                calls[name] += 1
                if name == "draft_incident_report":
                    drafts[block["id"]] = block["input"].get("report_input")
            elif block.get("type") == "tool_result" and block.get("tool_use_id") in drafts:
                if block.get("is_error"):
                    refused += 1
                else:
                    report = drafts[block["tool_use_id"]]
    if arm == "prompt":
        try:
            report = json.loads(final[final.index("{") : final.rindex("}") + 1])
        except ValueError:
            report = None
    return (report if isinstance(report, dict) else None), calls, refused


def run(world: World, arm: str, claude: str, model: str | None) -> dict[str, Any]:
    args, prompt = command(world, arm, claude, model)
    row: dict[str, Any] = {"scenario": world.spec["id"], "arm": arm}
    # An empty working directory keeps the answers in scenarios.yaml out of reach.
    with tempfile.TemporaryDirectory() as empty:
        try:
            done = subprocess.run(
                args, input=prompt, capture_output=True, text=True, cwd=empty, timeout=600
            )
        except subprocess.TimeoutExpired:
            return {**row, "error": "timed out"}
    events = [json.loads(x) for x in done.stdout.splitlines() if x.startswith("{")]
    last = next((e for e in reversed(events) if e.get("type") == "result"), {})
    if done.returncode or not last or last.get("is_error"):
        reason = last.get("result") or done.stderr or done.stdout
        return {**row, "error": str(reason).strip()[-400:]}
    report, calls, refused = read_stream(done.stdout, arm)
    return {
        **row,
        "model": next((e["model"] for e in events if e.get("model")), None),
        "seconds": round((last.get("duration_ms") or 0) / 1000),
        "score": score(report, world),
        "tool_calls": dict(calls),
        "refused": refused,
        "report": report,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--limit", type=int, help="run only the first N scenarios")
    p.add_argument("--arm", choices=ARMS, help="run only this arm (default: both)")
    p.add_argument("--model", help="model name or alias for Claude Code")
    p.add_argument("--claude", default="claude", help="path to the claude command")
    p.add_argument("--jobs", type=int, default=3, help="sessions to run at once")
    p.add_argument("--json", type=Path, help="save results here; rerun to resume")
    a = p.parse_args()
    if not shutil.which(a.claude):
        p.error(f"{a.claude!r} was not found. Install Claude Code, or pass --claude PATH.")

    arms = (a.arm,) if a.arm else ARMS
    rows: list[dict[str, Any]] = []
    if a.json and a.json.exists():  # resume: keep finished sessions, retry failed ones
        rows = [r for r in json.loads(a.json.read_text())["runs"] if "score" in r]
    finished = {(r["scenario"], r["arm"]) for r in rows}

    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(a.jobs) as pool:
        worlds = [build(s, Path(tmp)) for s in load_scenarios()[: a.limit]]
        jobs = [
            pool.submit(run, w, arm, a.claude, a.model)
            for w in worlds
            for arm in arms
            if (w.spec["id"], arm) not in finished
        ]
        for job in as_completed(jobs):
            if job.cancelled():
                continue
            rows.append(row := job.result())
            print(row["scenario"], row["arm"], row.get("error") or row["score"], flush=True)
            if a.json:
                rows.sort(key=lambda r: (r["scenario"], r["arm"]))
                a.json.write_text(json.dumps({"runs": rows}, indent=2) + "\n")
            if "error" in row:  # most likely a usage limit, so start nothing more
                for other in jobs:
                    other.cancel()

    print("\n| Setup | runs | " + " | ".join(METRICS) + " |")
    print("|---" * (len(METRICS) + 2) + "|")
    for arm in arms:
        good = [r for r in rows if r["arm"] == arm and "score" in r]
        if good:
            cells = [f"{sum(r['score'][m] for r in good)}/{len(good)}" for m in METRICS]
            print(f"| {arm} | {len(good)} | " + " | ".join(cells) + " |")
    if errors := sum("error" in r for r in rows):
        print(f"\n{errors} sessions failed and are not counted above.")
    if a.json:
        a.json.write_text(json.dumps({"model": a.model, "runs": rows}, indent=2) + "\n")
    sys.exit(1 if errors else 0)


ARMS = ("tools", "prompt")

if __name__ == "__main__":
    main()
