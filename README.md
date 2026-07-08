```
 ██╗  ██╗███████╗██████╗ ███╗   ██╗███████╗██╗   ████████╗██████╗ ██╗ █████╗ 
 ██║ ██╔╝██╔════╝██╔══██╗████╗  ██║██╔════╝██║   ╚══██╔══╝██╔══██╗██║██╔══██╗
 █████╔╝ █████╗  ██████╔╝██╔██╗ ██║█████╗  ██║█████╗██║   ██████╔╝██║███████║
 ██╔═██╗ ██╔══╝  ██╔══██╗██║╚██╗██║██╔══╝  ██║╚════╝██║   ██╔══██╗██║██╔══██║
 ██║  ██╗███████╗██║  ██║██║ ╚████║███████╗███████╗ ██║   ██║  ██║██║██║  ██║
 ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝ ╚═╝   ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝
  ██████╗ ███████╗
 ██╔════╝ ██╔════╝
 ██║  ███╗█████╗  
 ██║   ██║██╔══╝  
 ╚██████╔╝███████╗
  ╚═════╝ ╚══════╝
        R E A C H A B I L I T Y   T R A C E   C O N S O L E
```

**Developed by SPYDIRBYTE**

![Python](https://img.shields.io/badge/python-3.9%2B-0b0f1a?style=flat-square&labelColor=05070c)
![Flask](https://img.shields.io/badge/flask-3.0-0b0f1a?style=flat-square&labelColor=05070c)
![License](https://img.shields.io/badge/license-MIT-00e5ff?style=flat-square&labelColor=05070c)

Cuts down the manual work in triaging raw smatch/sparse/coccinelle output: parses the findings, dedups overlapping reports from different tools, traces each one backward through the real call graph toward known kernel entry points (syscalls, ioctls, netlink, procfs/sysfs), flags what privilege level looks required to reach it, and cross-references which enabled kernel hardening options are actually relevant to that finding's category. Ships with a CLI and a simple local web report viewer.

---

## Read this before trusting the output

**Reachability tracing here is best-effort, not a proof.** Fully resolving every indirect call in a codebase this size (function pointers, callback tables that aren't the common designated-initializer pattern this tool recognizes) is an open research problem. Real academic tools that attempt it (K-Miner, SUTURE, and similar) use custom LLVM passes and still don't fully solve it. This tool gives you three honestly-scoped verdicts instead of a false-confidence yes/no:

- **REACHABLE**: a fully resolved path (direct calls and/or a recognized dispatch-table assignment like `.unlocked_ioctl = my_handler`) connects the finding to a known entry point. High confidence.
- **POSSIBLY_REACHABLE**: no resolved path was found, but an unresolved indirect call (a function pointer call this tool couldn't statically pin down) showed up somewhere in the search. The real path might route through it. Needs a manual look, not a "probably fine."
- **NO_PATH_FOUND**: the call graph was exhausted up to the depth limit with no unresolved calls seen nearby either. The strongest "likely dead code" signal this tool can give, but bounded by how complete your entry-point registry is for this subsystem, and by the depth limit. Not a proof of unreachability.

Privilege-check detection is a text scan for `capable()`/`ns_capable()` calls inside each function along a resolved path. It tells you a check *exists in the function*, not that it actually guards the specific line that was flagged. Verify manually before treating "no check found" as "unprivileged."

## Setup

```bash
git clone https://github.com/spydirbyte/spy-kernel-triage.git
cd spy-kernel-triage
python3 -m venv venv
source venv/bin/activate
python3 -m pip install -r requirements.txt
```

### A version-matching gotcha that will bite you if you deviate from requirements.txt

The `clang` (Python bindings) and `libclang` (the actual shared library) packages version independently on PyPI. If they don't match, you get `undefined symbol` errors that look like a broken install rather than a version mismatch. `requirements.txt` pins a known-matching pair (`clang==18.1.8` + `libclang==18.1.1`) that's been tested end to end. If you need a different version (e.g. to match your system's actual clang), check `pip index versions clang` and `pip index versions libclang` and pick a matching major.minor.patch, then pass the resulting `.so` path via `--libclang` if auto-detection doesn't find it:

```bash
python3 -c "import clang.native, os; print(os.path.dirname(clang.native.__file__))"
```

### Generating compile_commands.json for your kernel subsystem

```bash
# from your kernel source tree
make defconfig   # or your actual .config
make CC=clang -j$(nproc) compile_commands.json
```

Or use `bear` (`bear -- make ...`) if your kernel's build system doesn't have a native target for it.

## Usage

### Option A: the GUI (easiest way to run this)

```bash
python3 app.py
```

Open **http://127.0.0.1:5050**. Upload your smatch/sparse/coccinelle output (any combination), point it at your `compile_commands.json` and optionally a kernel `.config`, hit **RUN TRACE**. Results render immediately in the same trace-diagram view, no separate step to generate then load a report file.

The **LOAD EXISTING REPORT.JSON** button in the top corner still works if you generated a report elsewhere (e.g. via the CLI on a build server) and just want to view it here.

### Option B: the CLI (for scripting/automation)

```bash
python3 cli.py trace \
  --input smatch:smatch_output.txt \
  --input sparse:sparse_output.txt \
  --compile-commands /path/to/kernel/compile_commands.json \
  --subsystem drivers/net/wireless/my_driver \
  --kernel-config /path/to/kernel/.config \
  --output report.json
```

Then view it the same way as above (load it via the GUI's file picker), or with the older standalone viewer that needs no Flask:

```bash
cd webviewer && python3 -m http.server 8090
```

`--subsystem` (both interfaces) is a plain substring filter against each file's path in compile_commands.json, keeps analysis scoped to what you're actually triaging instead of attempting the whole kernel tree (slow, and this tool wasn't built to boil the ocean).

## Extending the entry-point registry

`entrypoints/default_entrypoints.yaml` covers a broad set of common entry mechanisms out of the box: syscalls (native, compat, and arch-specific wrappers), netlink (both raw and generic netlink doit/dumpit), ioctl (regular + compat), sysfs show/store, procfs (proc_ops-style), seq_file, network device ops (tx, ioctl, ethtool), block device ops, V4L2 ioctls, USB probe/disconnect/URB completion, and device probe.

It is still **not** a complete map of every way into every kernel subsystem. Add `name_patterns` for anything syscall/init-related and `dispatch_fields` for any struct field your subsystem uses to register callbacks that this list doesn't already cover. An incomplete registry is the single biggest source of false NO_PATH_FOUND verdicts.

## Extending the hardening flag list

`hardening/hardening_flags.yaml` is a curated starting set mapped to the finding categories this tool's parsers recognize (null_deref, use_after_free, buffer_overflow, locking, etc). For a much more complete reference list of kernel hardening options generally, cross-check against the standalone [kernel-hardening-checker](https://github.com/a13xp0p0v/kernel-hardening-checker) project.

## Structure

```
.
├── app.py                  # Flask GUI: configure, run, and view, all in one page
├── cli.py                  # scriptable CLI, same pipeline as the GUI
├── parsers/                 # smatch/sparse/coccinelle -> normalized Finding
├── triage/                  # dedup/grouping across tools
├── callgraph/                # libclang-based call graph builder
├── entrypoints/               # known entry-point patterns (edit this)
├── reachability/              # BFS tracing + privilege-check scanning
├── hardening/                   # .config parsing + hardening flag cross-reference
├── report/                       # combines everything into report.json
├── templates/, static/             # the GUI's frontend (served by app.py)
├── webviewer/                        # standalone report viewer, no Flask needed
└── samples/                            # synthetic test fixtures used during development
```

## A note on coccinelle

This parses **report-mode** coccinelle output (`R:` rules using `msg`/`msg_safe` reporting), the standard way to write a triage-oriented `.cocci` script. It does not parse patch-mode output (unified diffs); that's a fundamentally different format a line-based parser can't meaningfully turn into findings. If your script emits patches, switch it to report mode first.

## License

MIT, see [LICENSE](LICENSE).
