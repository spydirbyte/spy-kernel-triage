"""
combines parsed findings + call graph + reachability + hardening into one
report.json. REACHABLE findings sort first since that's the actual fix-this-first order.
"""

import json

from reachability.trace import trace_reachability, find_privilege_checks
from hardening.config_check import relevant_hardening_for_category


def build_report(groups, graph, registry, hardening_results=None):
    report_items = []

    for group in groups:
        # use the group's representative function (first finding that has one,
        # falling back to a source lookup by file:line against the call graph's
        # known function locations if the tool itself didn't report a function name)
        function_name = None
        for f in group.findings:
            if f.function:
                function_name = f.function
                break
        if not function_name:
            function_name = _resolve_function_by_location(graph, group.file, group.line)

        if function_name:
            reach = trace_reachability(graph, registry, function_name)
        else:
            reach = {
                "verdict": "UNKNOWN",
                "entry_point": None,
                "entry_type": None,
                "default_privilege_note": "Could not determine which function contains this finding - "
                                           "no function name reported by the tool, and no match by file:line "
                                           "in the call graph (the file may be outside the analyzed subsystem).",
                "path": None,
            }

        privilege_checks = []
        if reach.get("path"):
            privilege_checks = find_privilege_checks(graph, reach["path"])

        hardening_for_this = {}
        if hardening_results:
            hardening_for_this = relevant_hardening_for_category(hardening_results, group.category)

        report_items.append({
            "file": group.file,
            "line": group.line,
            "category": group.category,
            "tools": group.tools,
            "function": function_name,
            "finding_count": len(group.findings),
            "messages": [f.message for f in group.findings],
            "reachability": reach,
            "privilege_checks_on_path": privilege_checks,
            "relevant_hardening": hardening_for_this,
        })

    # sort so REACHABLE findings surface first - that's the actual triage
    # priority order: fix what's confirmed reachable before anything else
    verdict_priority = {"REACHABLE": 0, "POSSIBLY_REACHABLE": 1, "UNKNOWN": 2, "NO_PATH_FOUND": 3}
    report_items.sort(key=lambda item: verdict_priority.get(item["reachability"]["verdict"], 99))

    return report_items


def _resolve_function_by_location(graph, file_path, line):
    for fn_name, loc in graph.function_locations.items():
        if loc["file"].endswith(file_path) or file_path.endswith(loc["file"]):
            if loc["start_line"] <= line <= loc["end_line"]:
                return fn_name
    return None


def write_report(report_items, output_path, meta=None):
    payload = {
        "meta": meta or {},
        "findings": report_items,
        "summary": _summarize(report_items),
    }
    with open(output_path, "w") as f:
        json.dump(payload, f, indent=2)
    return payload


def _summarize(report_items):
    counts = {"REACHABLE": 0, "POSSIBLY_REACHABLE": 0, "NO_PATH_FOUND": 0, "UNKNOWN": 0}
    for item in report_items:
        verdict = item["reachability"]["verdict"]
        counts[verdict] = counts.get(verdict, 0) + 1
    return {
        "total_findings_after_dedup": len(report_items),
        "by_verdict": counts,
    }
