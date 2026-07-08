"""
builds an approximate call graph via libclang, using the real compile
flags from compile_commands.json per file.

two edge types get recorded: direct calls (foo() calling bar(), high
confidence), and dispatch-table edges (.unlocked_ioctl = my_handler style
designated initializers - this is how the kernel actually wires
syscalls/ioctls down into driver code, so resolving these is the whole
game. recorded as dispatch:<field_name> -> function.

calls through a plain function pointer that aren't a recognized dispatch
pattern get counted per-function instead of dropped, so reachability can
tell 'no path' apart from 'path might exist through something we
couldn't resolve'.
"""

import json
import os

import clang.cindex


def configure_libclang(library_file=None):
    """
    Call once before building any graph. If library_file isn't given,
    tries to auto-detect the libclang shared library that ships inside
    the `libclang` PyPI package - the bindings don't do this
    automatically, which otherwise produces a confusing
    'libclang.so: cannot open shared object file' error with no hint
    about what's actually wrong (a version mismatch between `clang` and
    `libclang` looks the same at this point too - see the README if this
    raises LibclangError even after auto-detection).
    """
    if library_file:
        clang.cindex.Config.set_library_file(library_file)
        return

    try:
        import clang.native
        native_dir = os.path.dirname(clang.native.__file__)
        for candidate in ("libclang.so", "libclang.dylib", "libclang.dll"):
            candidate_path = os.path.join(native_dir, candidate)
            if os.path.exists(candidate_path):
                clang.cindex.Config.set_library_file(candidate_path)
                return
    except ImportError:
        pass
    # if nothing was found, leave it unconfigured - the bindings' own
    # error message will fire, and the README explains the --libclang flag


class CallGraph:
    def __init__(self):
        self.edges = {}              # caller_name -> set of callee_names
        self.dispatch_edges = {}     # 'dispatch:<field>' -> set of function_names assigned to that field
        self.unresolved_indirect = {}  # function_name -> count of unresolved indirect call sites
        self.function_locations = {}  # function_name -> (file, line) of its definition

    def add_edge(self, caller, callee):
        self.edges.setdefault(caller, set()).add(callee)

    def add_dispatch_edge(self, field_name, function_name):
        key = f"dispatch:{field_name}"
        self.dispatch_edges.setdefault(key, set()).add(function_name)

    def note_unresolved_indirect(self, function_name):
        self.unresolved_indirect[function_name] = self.unresolved_indirect.get(function_name, 0) + 1

    def reverse_edges(self):
        """callee -> set of callers, built from both direct and dispatch edges -
        this is what the reachability BFS actually walks (backward from a
        flagged site toward entry points)."""
        reverse = {}
        for caller, callees in self.edges.items():
            for callee in callees:
                reverse.setdefault(callee, set()).add(caller)
        for dispatch_key, functions in self.dispatch_edges.items():
            for fn in functions:
                reverse.setdefault(fn, set()).add(dispatch_key)
        return reverse

    def stats(self):
        return {
            "functions_with_outgoing_calls": len(self.edges),
            "total_direct_edges": sum(len(v) for v in self.edges.values()),
            "dispatch_fields_resolved": len(self.dispatch_edges),
            "total_dispatch_edges": sum(len(v) for v in self.dispatch_edges.values()),
            "functions_with_unresolved_indirect_calls": len(self.unresolved_indirect),
        }


def load_compile_commands(path):
    with open(path) as f:
        commands = json.load(f)
    return commands


def _find_member_ref_and_target(unexposed_node):
    """Given an UNEXPOSED_EXPR child of an INIT_LIST_EXPR (one designated
    initializer element), extract (field_name, target_function_name) if
    it's assigning a function reference to a struct field. Returns (None,
    None) if this element isn't that pattern (e.g. it's a plain value like
    `.flags = 0`)."""
    field_name = None
    target_function = None
    for child in unexposed_node.get_children():
        if child.kind == clang.cindex.CursorKind.MEMBER_REF:
            field_name = child.spelling
        else:
            # the value side may itself be wrapped in UNEXPOSED_EXPR before
            # reaching the DECL_REF_EXPR
            for sub in child.walk_preorder():
                if sub.kind == clang.cindex.CursorKind.DECL_REF_EXPR:
                    if sub.referenced and sub.referenced.kind == clang.cindex.CursorKind.FUNCTION_DECL:
                        target_function = sub.spelling
                    break
    return field_name, target_function


def _process_translation_unit(tu, graph):
    def walk(node):
        if node.kind == clang.cindex.CursorKind.FUNCTION_DECL and node.is_definition():
            fn_name = node.spelling
            graph.function_locations[fn_name] = {
                "file": str(node.location.file),
                "start_line": node.extent.start.line,
                "end_line": node.extent.end.line,
            }
            for descendant in node.walk_preorder():
                if descendant.kind == clang.cindex.CursorKind.CALL_EXPR:
                    if descendant.referenced and descendant.referenced.kind == clang.cindex.CursorKind.FUNCTION_DECL:
                        graph.add_edge(fn_name, descendant.referenced.spelling)
                    else:
                        # a call whose target didn't resolve to a known
                        # FUNCTION_DECL - almost always a call through a
                        # function pointer / callback we can't statically pin down
                        graph.note_unresolved_indirect(fn_name)

        if node.kind == clang.cindex.CursorKind.INIT_LIST_EXPR:
            for element in node.get_children():
                if element.kind == clang.cindex.CursorKind.UNEXPOSED_EXPR:
                    field_name, target_function = _find_member_ref_and_target(element)
                    if field_name and target_function:
                        graph.add_dispatch_edge(field_name, target_function)

        for child in node.get_children():
            walk(child)

    walk(tu.cursor)


def build_graph(compile_commands_path, subsystem_path_filter=None, extra_args=None):
    """
    subsystem_path_filter: if given, only translation units whose file path
    contains this substring get parsed - this is what keeps analysis scoped
    to "one subsystem" instead of attempting the whole kernel tree, which
    would be extremely slow and isn't what was asked for here.
    """
    graph = CallGraph()
    commands = load_compile_commands(compile_commands_path)
    extra_args = extra_args or []

    index = clang.cindex.Index.create()
    processed, skipped_errors = 0, []

    for entry in commands:
        file_path = entry.get("file", "")
        if subsystem_path_filter and subsystem_path_filter not in file_path:
            continue

        args = entry.get("arguments")
        if args:
            args = args[1:]  # drop the compiler invocation itself (e.g. 'gcc'/'clang')
        else:
            args = entry.get("command", "").split()[1:]

        file_basename = os.path.basename(file_path)
        cleaned_args = []
        skip_next = False
        for a in args:
            if skip_next:
                skip_next = False
                continue
            if a in ("-c",):
                continue
            if a == "-o":
                skip_next = True
                continue
            if a.endswith(".o"):
                continue
            if a == file_path or a == file_basename or os.path.basename(a) == file_basename:
                continue  # the source file itself - passed separately to index.parse()
            cleaned_args.append(a)
        args = cleaned_args + extra_args

        try:
            tu = index.parse(file_path, args=args)
        except clang.cindex.TranslationUnitLoadError as e:
            skipped_errors.append((file_path, str(e)))
            continue

        _process_translation_unit(tu, graph)
        processed += 1

    return graph, {"processed": processed, "skipped": skipped_errors}
