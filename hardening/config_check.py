"""
parses a kernel .config and checks it against hardening_flags.yaml. small
curated list, not meant to be exhaustive - see kernel-hardening-checker
for a much bigger reference list if you want to cross-check this.
"""

import re
import yaml


def parse_kernel_config(path):
    """
    Returns {option_name: value} for a kernel .config file. Handles the
    standard 'CONFIG_X=y' / 'CONFIG_X=m' / 'CONFIG_X="string"' forms and
    the '# CONFIG_X is not set' form (recorded as value 'n').
    """
    settings = {}
    set_re = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.*)$")
    unset_re = re.compile(r"^#\s*(CONFIG_[A-Z0-9_]+)\s+is not set\s*$")

    with open(path) as f:
        for line in f:
            line = line.strip()
            m = set_re.match(line)
            if m:
                settings[m.group(1)] = m.group(2).strip('"')
                continue
            m = unset_re.match(line)
            if m:
                settings[m.group(1)] = "n"

    return settings


def load_hardening_flags(path):
    with open(path) as f:
        return yaml.safe_load(f)


def check_hardening(kernel_config, hardening_flags_config):
    """
    Returns {flag_name: {enabled: bool, value: str, description: str,
    relevant_categories: [...]}} for every flag defined in the hardening
    flags config, regardless of whether it's present in the parsed
    kernel config (absent means effectively disabled/default).
    """
    results = {}
    for flag_def in hardening_flags_config.get("flags", []):
        name = flag_def["option"]
        value = kernel_config.get(name, "n")
        enabled = value not in ("n", "")
        results[name] = {
            "enabled": enabled,
            "value": value,
            "description": flag_def.get("description", ""),
            "relevant_categories": flag_def.get("relevant_categories", []),
        }
    return results


def relevant_hardening_for_category(hardening_results, category):
    """Filters the full hardening check results down to just the flags
    relevant to a specific finding category, for annotating a single
    finding in the report."""
    return {
        name: info
        for name, info in hardening_results.items()
        if category in info.get("relevant_categories", [])
    }
