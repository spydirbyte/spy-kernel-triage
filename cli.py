#!/usr/bin/env python3
"""
spy-kernel-triage
Developed by SPYDIRBYTE

cuts down the manual part of triaging smatch/sparse/coccinelle output -
parse it, dedup overlapping findings, trace each one back through the
real call graph to a known entry point, check privilege level, cross-ref
kernel hardening config. see README for setup and what the verdicts
actually mean before trusting them.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from parsers import smatch_parser, sparse_parser, coccinelle_parser
from triage.dedup import dedup
from callgraph import builder
from entrypoints.registry import EntryPointRegistry
from hardening import config_check
from report.generator import build_report, write_report

PARSERS = {
    "smatch": smatch_parser,
    "sparse": sparse_parser,
    "coccinelle": coccinelle_parser,
}


def cmd_trace(args):
    all_findings = []
    for tool_name, path in args.input:
        if tool_name not in PARSERS:
            print(f"Unknown tool '{tool_name}' - expected one of: {list(PARSERS)}", file=sys.stderr)
            sys.exit(1)
        with open(path) as f:
            text = f.read()
        parsed = PARSERS[tool_name].parse(text)
        print(f"Parsed {len(parsed)} findings from {path} ({tool_name})")
        all_findings.extend(parsed)

    if not all_findings:
        print("No findings parsed from any input file - nothing to trace.")
        return

    groups = dedup(all_findings, line_window=args.line_window)
    print(f"Deduped {len(all_findings)} findings into {len(groups)} groups")

    print(f"Building call graph from {args.compile_commands} "
          f"(subsystem filter: {args.subsystem or 'none - whole compile_commands.json'})...")
    builder.configure_libclang(args.libclang)  # auto-detects if args.libclang is None
    graph, build_meta = builder.build_graph(args.compile_commands, subsystem_path_filter=args.subsystem)
    print(f"  processed {build_meta['processed']} translation units, "
          f"{len(build_meta['skipped'])} failed to parse")
    if build_meta["skipped"] and args.verbose:
        for path, error in build_meta["skipped"]:
            print(f"    skipped {path}: {error}")
    print(f"  graph stats: {graph.stats()}")

    registry = EntryPointRegistry.from_yaml(args.entrypoints)

    hardening_results = None
    if args.kernel_config:
        kconfig = config_check.parse_kernel_config(args.kernel_config)
        flags_config = config_check.load_hardening_flags(args.hardening_flags)
        hardening_results = config_check.check_hardening(kconfig, flags_config)
        enabled_count = sum(1 for v in hardening_results.values() if v["enabled"])
        print(f"Checked {len(hardening_results)} known hardening flags against {args.kernel_config}: "
              f"{enabled_count} enabled")

    report_items = build_report(groups, graph, registry, hardening_results)
    payload = write_report(report_items, args.output, meta={
        "compile_commands": args.compile_commands,
        "subsystem_filter": args.subsystem,
        "call_graph_stats": graph.stats(),
        "call_graph_build": build_meta,
    })

    print()
    print("=== Summary ===")
    for verdict, count in payload["summary"]["by_verdict"].items():
        print(f"  {verdict}: {count}")
    print()
    print(f"Full report written to {args.output}")
    print(f"View it: cd webviewer && python3 -m http.server 8090 "
          f"--directory . , then open http://localhost:8090 and load {args.output}")


def parse_input_arg(value):
    """--input smatch:path/to/output.txt"""
    if ":" not in value:
        raise argparse.ArgumentTypeError("expected TOOL:PATH, e.g. smatch:output.txt")
    tool, path = value.split(":", 1)
    return (tool, path)


def main():
    parser = argparse.ArgumentParser(
        prog="spy-kernel-triage",
        description="Triage raw smatch/sparse/coccinelle output by tracing reachability to known entry points.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    trace_parser = subparsers.add_parser("trace", help="run the full pipeline end to end")
    trace_parser.add_argument(
        "--input", action="append", type=parse_input_arg, required=True,
        metavar="TOOL:PATH",
        help="e.g. --input smatch:smatch_output.txt --input sparse:sparse_output.txt (repeatable)",
    )
    trace_parser.add_argument("--compile-commands", required=True, help="path to compile_commands.json")
    trace_parser.add_argument("--subsystem", default=None,
                               help="substring filter - only files whose path contains this are analyzed")
    trace_parser.add_argument("--entrypoints", default="entrypoints/default_entrypoints.yaml")
    trace_parser.add_argument("--kernel-config", default=None, help="path to a kernel .config file (optional)")
    trace_parser.add_argument("--hardening-flags", default="hardening/hardening_flags.yaml")
    trace_parser.add_argument("--libclang", default=None,
                               help="path to libclang.so, if auto-detection fails (see README)")
    trace_parser.add_argument("--line-window", type=int, default=3,
                               help="merge findings within this many lines of each other (default 3)")
    trace_parser.add_argument("--output", default="report.json")
    trace_parser.add_argument("--verbose", action="store_true")
    trace_parser.set_defaults(func=cmd_trace)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
