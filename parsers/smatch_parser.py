"""
parses smatch's format: file:line function() warn|error|info: message
"""

import re

from .common import Finding, categorize

LINE_RE = re.compile(
    r"^(?P<file>[^\s:][^:]*):(?P<line>\d+)\s+"
    r"(?P<function>\S+)\(\)\s+"
    r"(?P<level>warn|error|info):\s+"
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
            continue  # not a recognized smatch finding line - skip silently, don't fabricate a match
        message = match.group("message").strip()
        findings.append(Finding(
            tool="smatch",
            file=match.group("file"),
            line=int(match.group("line")),
            function=match.group("function"),
            message=message,
            category=categorize(message),
            raw=raw_line,
        ))
    return findings
