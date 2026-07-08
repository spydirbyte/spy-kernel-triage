"""
parses sparse's format: file:line:col: warning|error: message
sparse often follows a warning with indented detail lines at the same
file:line:col - those get folded into the primary finding instead of
becoming separate findings.
"""

import re

from .common import Finding, categorize

PRIMARY_RE = re.compile(
    r"^(?P<file>[^\s:][^:]*):(?P<line>\d+):(?P<column>\d+):\s+"
    r"(?P<level>warning|error):\s+"
    r"(?P<message>.*)$"
)
CONTINUATION_RE = re.compile(
    r"^(?P<file>[^\s:][^:]*):(?P<line>\d+):(?P<column>\d+):\s+"
    r"(?P<message>.*)$"
)


def parse(text):
    findings = []
    current = None

    for raw_line in text.splitlines():
        raw_line = raw_line.rstrip()
        if not raw_line.strip():
            continue

        primary = PRIMARY_RE.match(raw_line)
        if primary:
            if current:
                findings.append(current)
            message = primary.group("message").strip()
            current = Finding(
                tool="sparse",
                file=primary.group("file"),
                line=int(primary.group("line")),
                column=int(primary.group("column")),
                message=message,
                category=categorize(message),
                raw=raw_line,
            )
            continue

        # a continuation/detail line for the same file:line:col - fold into
        # the current finding's message and raw text rather than treating
        # it as a new finding
        cont = CONTINUATION_RE.match(raw_line)
        if cont and current and cont.group("file") == current.file and int(cont.group("line")) == current.line:
            current.message += " | " + cont.group("message").strip()
            current.raw += "\n" + raw_line
            continue

        # unrecognized line - if we have a finding in progress, close it out;
        # don't silently swallow lines that don't match anything
        if current:
            findings.append(current)
            current = None

    if current:
        findings.append(current)

    return findings
