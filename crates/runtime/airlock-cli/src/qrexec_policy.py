"""Evaluate a single offline request with the installed Qubes policy engine."""
import json
import sys
from pathlib import Path

from qrexec.exc import AccessDenied
from qrexec.policy import parser, parser_compat

etc, managed, inventory, source, service, argument = sys.argv[1:]
etc = Path(etc)


class InstalledPolicy(parser.FilePolicy):
    def handle_compat40(self, *, filepath, lineno):
        # NixOS copies these installed entries into the writable legacy directory at boot.
        legacy = etc / "qubes-rpc/policy.static"
        parser_compat.Compat40Loader(master=self, legacy_path=legacy).execute(
            filepath=filepath, lineno=lineno
        )


class ActiveTags:
    def __contains__(self, tag):
        # Retirement removes the VM from the active topology. Other tags can change at runtime.
        if tag == "airlock-retired":
            return False
        raise ValueError(f"policy depends on runtime tag {tag}")


class Domain(dict):
    def __missing__(self, key):
        # Qubes treats a missing UUID as a non-match; an unknown UUID cannot establish that.
        raise ValueError(f"policy depends on runtime {key} of {self['name']}")


classes = json.loads(inventory)
classes["dom0"] = "AdminVM"
domains = {
    name: Domain(name=name, type=kind, tags=ActiveTags(), power_state="Running")
    for name, kind in classes.items()
}
domains["dom0"]["uuid"] = "00000000-0000-0000-0000-000000000000"
try:
    policy = InstalledPolicy(policy_path=Path(managed))
    request = parser.Request(service, "+" + argument, source, "dom0", system_info={"domains": domains})
    decision = policy.evaluate(request)
except (AccessDenied, ValueError) as error:
    sys.exit(str(error))
# For dom0 the daemon dispatches locally. The policy's user parameter applies to VM targets.
if not (isinstance(decision, parser.AllowResolution) and parser.is_dom0(decision.target)):
    rule = decision.rule
    sys.exit(f"{rule.filepath}:{rule.lineno} resolves to {rule.action}")
