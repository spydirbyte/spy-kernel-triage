"""
matches functions against known entry-point patterns from
default_entrypoints.yaml - edit that file for your subsystem, this is
just the matching logic.
"""

import re
import yaml


class EntryPointRegistry:
    def __init__(self, config):
        self.name_patterns = [
            (re.compile(p["pattern"]), p)
            for p in config.get("name_patterns", [])
        ]
        self.dispatch_fields = {
            f["field"]: f for f in config.get("dispatch_fields", [])
        }

    @classmethod
    def from_yaml(cls, path):
        with open(path) as f:
            config = yaml.safe_load(f)
        return cls(config)

    def match_function(self, function_name):
        """Returns entry-point metadata dict if function_name matches a
        known name pattern, else None."""
        for pattern, meta in self.name_patterns:
            if pattern.search(function_name):
                return meta
        return None

    def match_dispatch_field(self, dispatch_key):
        """dispatch_key looks like 'dispatch:unlocked_ioctl' - strips the
        prefix and checks against known field names."""
        if not dispatch_key.startswith("dispatch:"):
            return None
        field_name = dispatch_key[len("dispatch:"):]
        return self.dispatch_fields.get(field_name)
