#!/usr/bin/env python3
"""
spy-kernel-triage web GUI
Developed by SPYDIRBYTE

wraps the same pipeline cli.py uses (parsers -> dedup -> call graph ->
reachability -> hardening -> report) behind a one-page form: upload your
analyzer output, point at compile_commands.json and (optionally) a kernel
.config, hit run, see results immediately in the same trace-diagram UI -
no separate "now go load report.json by hand" step.

cli.py still exists and still works standalone for scripting/automation;
this doesn't replace it, it's an easier on-ramp for interactive use.
"""

import json
import os

from flask import Flask, jsonify, request, render_template

from parsers import smatch_parser, sparse_parser, coccinelle_parser
from triage.dedup import dedup
from callgraph import builder
from entrypoints.registry import EntryPointRegistry
from hardening import config_check
from report.generator import build_report

PARSERS = {
    "smatch": smatch_parser,
    "sparse": sparse_parser,
    "coccinelle": coccinelle_parser,
}

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # analyzer output can be sizable, kernel-wide runs especially


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/run", methods=["POST"])
def api_run():
    all_findings = []
    parse_summary = []

    for tool_name in PARSERS:
        uploaded = request.files.get(f"file_{tool_name}")
        if not uploaded or not uploaded.filename:
            continue
        try:
            text = uploaded.read().decode("utf-8", errors="replace")
        except Exception as e:
            return jsonify({"ok": False, "error": f"Could not read {tool_name} upload: {e}"}), 400
        parsed = PARSERS[tool_name].parse(text)
        all_findings.extend(parsed)
        parse_summary.append({"tool": tool_name, "filename": uploaded.filename, "count": len(parsed)})

    if not all_findings:
        return jsonify({"ok": False, "error": "No findings parsed - upload at least one analyzer output file."}), 400

    compile_commands = request.form.get("compile_commands", "").strip()
    if not compile_commands:
        return jsonify({"ok": False, "error": "compile_commands.json path is required."}), 400
    if not os.path.isfile(compile_commands):
        return jsonify({"ok": False, "error": f"File not found: {compile_commands}"}), 400

    subsystem = request.form.get("subsystem", "").strip() or None
    entrypoints_path = request.form.get("entrypoints", "").strip() or "entrypoints/default_entrypoints.yaml"
    kernel_config_path = request.form.get("kernel_config", "").strip() or None
    hardening_flags_path = request.form.get("hardening_flags", "").strip() or "hardening/hardening_flags.yaml"
    try:
        line_window = int(request.form.get("line_window", "3"))
    except ValueError:
        line_window = 3

    groups = dedup(all_findings, line_window=line_window)

    builder.configure_libclang(request.form.get("libclang_path", "").strip() or None)
    try:
        graph, build_meta = builder.build_graph(compile_commands, subsystem_path_filter=subsystem)
    except Exception as e:
        return jsonify({"ok": False, "error": f"Call graph build failed: {e}"}), 500

    if not os.path.isfile(entrypoints_path):
        return jsonify({"ok": False, "error": f"Entry-point registry not found: {entrypoints_path}"}), 400
    registry = EntryPointRegistry.from_yaml(entrypoints_path)

    hardening_results = None
    if kernel_config_path:
        if not os.path.isfile(kernel_config_path):
            return jsonify({"ok": False, "error": f"Kernel config not found: {kernel_config_path}"}), 400
        kconfig = config_check.parse_kernel_config(kernel_config_path)
        flags_config = config_check.load_hardening_flags(hardening_flags_path)
        hardening_results = config_check.check_hardening(kconfig, flags_config)

    report_items = build_report(groups, graph, registry, hardening_results)

    summary = {"REACHABLE": 0, "POSSIBLY_REACHABLE": 0, "NO_PATH_FOUND": 0, "UNKNOWN": 0}
    for item in report_items:
        v = item["reachability"]["verdict"]
        summary[v] = summary.get(v, 0) + 1

    return jsonify({
        "ok": True,
        "meta": {
            "parse_summary": parse_summary,
            "total_findings_parsed": len(all_findings),
            "groups_after_dedup": len(groups),
            "call_graph_stats": graph.stats(),
            "call_graph_build": build_meta,
            "hardening_checked": bool(hardening_results),
        },
        "findings": report_items,
        "summary": {"total_findings_after_dedup": len(report_items), "by_verdict": summary},
    })


if __name__ == "__main__":
    print("=" * 60)
    print(" spy-kernel-triage GUI")
    print(" http://127.0.0.1:5050")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5050, debug=True)
