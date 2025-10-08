"""Utilities for parsing common HTTP access logs."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
from typing import Iterable, Iterator, Optional

LOG_PATTERN = re.compile(
    r"(?P<ip>[0-9a-fA-F:.]+)"  # IPv4/IPv6 address
    r"\s+-\s+-\s+"  # remote logname/user typically '-'
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^\s]+)\s+(?P<protocol>[^"\s]+)"\s+'
    r"(?P<status>\d{3})\s+"
    r"(?P<bytes_sent>-|\d+)\s+"
    r'"(?P<referer>[^"\\]*)"\s+'
    r'"(?P<user_agent>[^"\\]*)"'
)


@dataclass
class LogEntry:
    """Represents a single access log entry."""

    ip: str
    timestamp: datetime
    method: str
    path: str
    protocol: str
    status: int
    bytes_sent: Optional[int]
    referer: str
    user_agent: str


class LogParseError(RuntimeError):
    """Raised when a log line cannot be parsed."""


def parse_log_line(line: str) -> LogEntry:
    """Parse a single line of a common/combined log file."""

    match = LOG_PATTERN.match(line.strip())
    if not match:
        raise LogParseError(f"Unable to parse log line: {line.strip()!r}")

    data = match.groupdict()
    bytes_field = data["bytes_sent"]
    try:
        bytes_sent: Optional[int] = int(bytes_field) if bytes_field != "-" else None
    except ValueError as exc:  # pragma: no cover - defensive
        raise LogParseError(f"Invalid byte size in log line: {line.strip()!r}") from exc

    timestamp = datetime.strptime(data["timestamp"], "%d/%b/%Y:%H:%M:%S %z")

    return LogEntry(
        ip=data["ip"],
        timestamp=timestamp,
        method=data["method"],
        path=data["path"],
        protocol=data["protocol"],
        status=int(data["status"]),
        bytes_sent=bytes_sent,
        referer=data["referer"],
        user_agent=data["user_agent"],
    )


def parse_log_lines(lines: Iterable[str]) -> Iterator[LogEntry]:
    """Yield :class:`LogEntry` objects from an iterable of log lines."""

    for line in lines:
        if not line.strip():
            continue
        try:
            yield parse_log_line(line)
        except LogParseError:
            continue


def parse_log_file(path: str, encoding: str = "utf-8") -> Iterator[LogEntry]:
    """Parse a log file returning an iterator over :class:`LogEntry`."""

    with open(path, "r", encoding=encoding) as log_file:
        yield from parse_log_lines(log_file)
