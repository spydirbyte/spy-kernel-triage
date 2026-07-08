"""
parses coccinelle report-mode output (R: rules using msg/msg_safe) -
file:line:col-col: LEVEL: message. patch-mode output (unified diffs)
isn't handled here, that's a different format entirely.
"""

import re

from .common import Finding, categorize

LINE_RE = re.compile(
    r"^(?P<file>[^\s:][^:]*):(?P<line>\d+):(?P<col_start>\d+)-(?P<col_end>\d+):\s+"
    r"(?P<level>ERROR|WARNING|INFO):\s+"
    r"(?P<message>.*)$"
)


def parse(text):
    findings = []
    for raw_line in text.splitlines():
        raw_line = raw_line.rstrip()
        if not raw_line.strip():
            continue
        match = LINE_RE.match(raw_line)
        if not match:
            continue
        message = match.group("message").strip()
        findings.append(Finding(
            tool="coccinelle",
            file=match.group("file"),
            line=int(match.group("line")),
            column=int(match.group("col_start")),
            message=message,
            category=categorize(message),
            raw=raw_line,
        ))
    return findings
