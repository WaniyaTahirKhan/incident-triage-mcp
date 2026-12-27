"""The incident report schema, and the checks that tie each claim to a real source."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from . import commits, logs, runbooks
from .config import Sources, TriageError, iso, parse_time
from .redact import redact

Category = Literal[
    "auth_failure", "bad_config", "cache_stampede", "clock_skew", "code_regression",
    "connection_pool_exhaustion", "dependency_upgrade", "disk_full", "dns_failure",
    "expired_certificate", "lock_contention", "memory_leak", "poison_message", "retry_storm",
    "schema_mismatch", "slow_query", "traffic_spike", "upstream_outage", "upstream_rate_limit",
    "other",
]  # fmt: skip
Text = Annotated[str, Field(min_length=10, max_length=3000)]


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    log_ref: str = Field(description="The `ref` or `example_ref` of a log entry, e.g. api.log:42")
    quote: str = Field(
        min_length=8, max_length=600, description="Text copied exactly from that log entry"
    )


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Annotated[str, Field(min_length=5, max_length=200)]
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"]
    root_cause_service: str = Field(description="Where the fault started, not where it was noticed")
    root_cause_category: Category
    root_cause: Text
    confidence: Literal["low", "medium", "high"]
    impact: Text
    impact_start: str = Field(description="ISO 8601 time of the first failure")
    evidence: Annotated[list[Evidence], Field(min_length=1, max_length=10)]
    suspect_commit: str | None = Field(
        default=None, description="SHA of the commit that caused this. Null if no commit did."
    )
    runbook: str | None = Field(default=None, description="File name of the runbook used")
    action_items: Annotated[list[Text], Field(min_length=1, max_length=10)]
    ruled_out: list[Text] = Field(
        default_factory=list, max_length=10, description="Other explanations, and why not"
    )


def _squash(text: str) -> str:
    return " ".join(text.replace('\\"', '"').split())


def check(report: Report, sources: Sources) -> list[str]:
    """Return every claim in the report that its source does not support."""
    problems = []
    for i, item in enumerate(report.evidence):
        entry = logs.find_entry(sources.logs, item.log_ref)
        if entry is None:
            problems.append(f"evidence[{i}]: log entry {item.log_ref!r} does not exist")
        elif _squash(item.quote) not in _squash(redact(entry.text)):
            problems.append(f"evidence[{i}]: that quote does not appear in {item.log_ref}")
    try:
        start = parse_time(report.impact_start)
        if report.suspect_commit:
            _, when = commits.resolve(sources.repo, report.suspect_commit)
            if when > start:
                problems.append(
                    f"suspect_commit: made at {iso(when)}, after impact began at {iso(start)}, "
                    "so it cannot be the cause"
                )
    except TriageError as e:
        problems.append(str(e))
    if report.runbook and report.runbook not in {
        d["runbook"] for d in runbooks.load(sources.runbooks)
    }:
        problems.append(f"runbook {report.runbook!r} does not exist")
    return problems


def render(r: Report) -> str:
    def bullets(items: list[str]) -> str:
        return "\n".join(f"- {i}" for i in items)

    evidence = bullets([f"`{e.log_ref}`: {_squash(e.quote)}" for e in r.evidence])
    actions = "\n".join(f"- [ ] {a}" for a in r.action_items)
    ruled_out = f"\n\n## Ruled out\n\n{bullets(r.ruled_out)}" if r.ruled_out else ""
    return f"""# {r.title}

- **Severity:** {r.severity}
- **Impact began:** {iso(parse_time(r.impact_start))}
- **Origin:** {r.root_cause_service} ({r.root_cause_category})
- **Confidence:** {r.confidence}
- **Suspect commit:** {r.suspect_commit or "none"}
- **Runbook:** {r.runbook or "none"}

## Impact

{r.impact}

## Root cause

{r.root_cause}

## Evidence

{evidence}

## Action items

{actions}{ruled_out}

_Draft. The citations were checked against their sources; the reasoning needs human review._
"""
