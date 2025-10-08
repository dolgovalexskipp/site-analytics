"""Generate analytic summaries from HTTP access logs."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, Iterable, List, Tuple

from .ip_enrichment import lookup_org
from .log_parser import LogEntry


@dataclass
class VisitorSummary:
    ip: str
    org: str | None
    country: str | None
    network: str | None
    hits: int
    first_seen: datetime
    last_seen: datetime


@dataclass
class Report:
    total_hits: int
    unique_visitors: int
    hits_per_day: Dict[str, int]
    top_paths: List[Tuple[str, int]]
    referrers: List[Tuple[str, int]]
    user_agents: List[Tuple[str, int]]
    visitors: List[VisitorSummary]


def _format_day(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d")


def build_report(entries: Iterable[LogEntry], top_n: int = 10) -> Report:
    entries = list(entries)
    total_hits = len(entries)

    if total_hits == 0:
        return Report(
            total_hits=0,
            unique_visitors=0,
            hits_per_day={},
            top_paths=[],
            referrers=[],
            user_agents=[],
            visitors=[],
        )

    hits_per_day_counter: Dict[str, int] = Counter()
    path_counter: Counter[str] = Counter()
    ref_counter: Counter[str] = Counter()
    agent_counter: Counter[str] = Counter()

    visitor_events: Dict[str, List[LogEntry]] = defaultdict(list)

    for entry in entries:
        hits_per_day_counter[_format_day(entry.timestamp)] += 1
        path_counter[entry.path] += 1
        if entry.referer and entry.referer != "-":
            ref_counter[entry.referer] += 1
        agent_counter[entry.user_agent] += 1
        visitor_events[entry.ip].append(entry)

    visitors: List[VisitorSummary] = []
    for ip, events in visitor_events.items():
        events.sort(key=lambda event: event.timestamp)
        enrich = lookup_org(ip)
        visitors.append(
            VisitorSummary(
                ip=ip,
                org=enrich.get("org"),
                country=enrich.get("country"),
                network=enrich.get("network"),
                hits=len(events),
                first_seen=events[0].timestamp,
                last_seen=events[-1].timestamp,
            )
        )

    visitors.sort(key=lambda visitor: visitor.hits, reverse=True)

    return Report(
        total_hits=total_hits,
        unique_visitors=len(visitor_events),
        hits_per_day=dict(sorted(hits_per_day_counter.items())),
        top_paths=path_counter.most_common(top_n),
        referrers=ref_counter.most_common(top_n),
        user_agents=agent_counter.most_common(top_n),
        visitors=visitors,
    )


def report_to_text(report: Report) -> str:
    lines: List[str] = []
    lines.append("Website analytics summary")
    lines.append("=" * 26)
    lines.append(f"Total hits: {report.total_hits}")
    lines.append(f"Unique visitors: {report.unique_visitors}")
    lines.append("")

    if report.hits_per_day:
        lines.append("Hits per day:")
        for day, count in report.hits_per_day.items():
            lines.append(f"  {day}: {count}")
        lines.append("")

    if report.top_paths:
        lines.append("Top content (by hits):")
        for path, count in report.top_paths:
            lines.append(f"  {path}: {count}")
        lines.append("")

    if report.referrers:
        lines.append("Top referrers:")
        for ref, count in report.referrers:
            lines.append(f"  {ref}: {count}")
        lines.append("")

    if report.user_agents:
        lines.append("Top user agents:")
        for agent, count in report.user_agents:
            lines.append(f"  {agent}: {count}")
        lines.append("")

    if report.visitors:
        lines.append("Visitor details:")
        for visitor in report.visitors:
            org = visitor.org or "Unknown organisation"
            country = visitor.country or "Unknown country"
            network = visitor.network or "Unknown network"
            lines.append(
                f"  {visitor.ip} ({org}, {country}, {network}) - "
                f"{visitor.hits} hits between "
                f"{visitor.first_seen.isoformat()} and {visitor.last_seen.isoformat()}"
            )

    return "\n".join(lines)
