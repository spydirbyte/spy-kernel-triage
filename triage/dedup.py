"""
groups findings that are probably the same underlying issue - same file,
same category, lines close together. never merges across categories even
at the same line, that's a good way to quietly lose information.
"""

from collections import defaultdict


class FindingGroup:
    def __init__(self, findings):
        self.findings = findings
        # representative values, taken from the first finding - all
        # findings in a group share file/category by construction, and
        # line is taken from the first as the group's anchor for display
        first = findings[0]
        self.file = first.file
        self.line = first.line
        self.category = first.category
        self.tools = sorted(set(f.tool for f in findings))

    def to_dict(self):
        return {
            "file": self.file,
            "line": self.line,
            "category": self.category,
            "tools": self.tools,
            "findings": [f.to_dict() for f in self.findings],
        }


def dedup(findings, line_window=3):
    """
    Groups findings by (file, category) first, then within each of those
    buckets, merges findings whose line numbers fall within `line_window`
    of each other using a simple sweep over sorted lines. Returns a list
    of FindingGroup objects.
    """
    by_file_category = defaultdict(list)
    for f in findings:
        by_file_category[(f.file, f.category)].append(f)

    groups = []
    for (_file, _category), bucket in by_file_category.items():
        bucket.sort(key=lambda f: f.line)
        current_group = [bucket[0]]
        for f in bucket[1:]:
            if f.line - current_group[-1].line <= line_window:
                current_group.append(f)
            else:
                groups.append(FindingGroup(current_group))
                current_group = [f]
        groups.append(FindingGroup(current_group))

    groups.sort(key=lambda g: (g.file, g.line))
    return groups
