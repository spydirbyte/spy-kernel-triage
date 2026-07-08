"""
common Finding shape every parser produces, so dedup/callgraph/reachability/
reporting all work off one representation regardless of which tool flagged it.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class Finding:
    tool: str                      # 'smatch' | 'sparse' | 'coccinelle'
    file: str                      # path as reported by the tool (may be relative)
    line: int
    column: Optional[int] = None
    function: Optional[str] = None  # best-effort - not all tools report this directly
    message: str = ""
    category: str = "uncategorized"  # coarse bucket derived from the message text
    raw: str = ""                    # original line(s), kept for the report/debugging

    def key(self):
        """Identity used for deduplication - see triage/dedup.py for the
        grouping logic that uses this as a starting point."""
        return (self.file, self.line, self.category)

    def to_dict(self):
        return asdict(self)


# Coarse category buckets derived from common keyword patterns in
# smatch/sparse/coccinelle messages. This is a starting heuristic, not an
# authoritative taxonomy - edit CATEGORY_KEYWORDS to fit the patterns your
# specific .cocci scripts and smatch checks actually emit.
CATEGORY_KEYWORDS = [
    ("null_deref", ["null dereference", "null pointer", "dereferenced before check"]),
    ("uninitialized", ["uninitialized", "not initialized"]),
    ("use_after_free", ["use after free", "use-after-free", "freed"]),
    ("double_free", ["double free"]),
    ("buffer_overflow", ["buffer overflow", "out of bounds", "overrun"]),
    ("integer_overflow", ["integer overflow", "overflow in", "signedness"]),
    ("locking", ["lock", "mutex", "spinlock", "deadlock", "held on"]),
    ("type_mismatch", ["incorrect type", "different address spaces", "cast"]),
    ("memory_leak", ["memory leak", "leaked", "not freed"]),
    ("missing_check", ["missing null check", "no check", "unchecked"]),
]


def categorize(message):
    lower = message.lower()
    for category, keywords in CATEGORY_KEYWORDS:
        if any(kw in lower for kw in keywords):
            return category
    return "uncategorized"
