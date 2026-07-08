"""
BFS backward from a flagged function toward known entry points.

verdicts (full breakdown in the README, worth reading before trusting
this): REACHABLE = resolved path found. POSSIBLY_REACHABLE = no resolved
path but an unresolved indirect call showed up nearby. NO_PATH_FOUND =
exhausted the graph, found nothing, no indirect calls either.
"""

from collections import deque


def trace_reachability(graph, registry, target_function, max_depth=15):
    reverse = graph.reverse_edges()

    visited = {target_function}
    queue = deque([(target_function, [target_function])])
    saw_unresolved_indirect = False

    while queue:
        current, path = queue.popleft()

        if len(path) > max_depth:
            continue

        # is `current` itself a recognized entry point?
        entry_meta = None
        if current.startswith("dispatch:"):
            entry_meta = registry.match_dispatch_field(current)
        else:
            entry_meta = registry.match_function(current)
            if graph.unresolved_indirect.get(current, 0) > 0:
                saw_unresolved_indirect = True

        if entry_meta:
            return {
                "verdict": "REACHABLE",
                "entry_point": current,
                "entry_type": entry_meta.get("entry_type", "unknown"),
                "default_privilege_note": entry_meta.get("default_privilege", ""),
                "path": list(reversed(path)),  # entry point first, finding last
            }

        for caller in reverse.get(current, ()):
            if caller not in visited:
                visited.add(caller)
                queue.append((caller, path + [caller]))

    return {
        "verdict": "POSSIBLY_REACHABLE" if saw_unresolved_indirect else "NO_PATH_FOUND",
        "entry_point": None,
        "entry_type": None,
        "default_privilege_note": (
            "An unresolved indirect call was seen near this finding - the real "
            "caller graph here is incomplete, so this isn't confirmed dead code."
            if saw_unresolved_indirect else
            "No unresolved indirect calls seen in the visited subgraph either - "
            "treat as a stronger (but still not certain) dead-code signal."
        ),
        "path": None,
        "functions_visited": len(visited),
    }


def find_privilege_checks(graph, path):
    """
    Scans the actual source text of each function along a resolved path
    for capable()/ns_capable() calls, extracting the CAP_* constant when
    present. This is a text scan, not an AST-level check tied to a
    specific branch - so a capability check that exists in the function
    but doesn't actually guard the path to the flagged line will still
    show up here. Treat this as "a privilege check exists somewhere in
    this function," not "this exact call path requires it."
    """
    import re
    cap_re = re.compile(r"\b(?:capable|ns_capable)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)")

    findings = []
    for fn_name in path:
        if fn_name.startswith("dispatch:"):
            continue
        loc = graph.function_locations.get(fn_name)
        if not loc:
            continue
        try:
            with open(loc["file"]) as f:
                lines = f.readlines()
        except (IOError, OSError):
            continue
        body = "".join(lines[loc["start_line"] - 1: loc["end_line"]])
        matches = cap_re.findall(body)
        if matches:
            findings.append({"function": fn_name, "capability_checks": matches})

    return findings
