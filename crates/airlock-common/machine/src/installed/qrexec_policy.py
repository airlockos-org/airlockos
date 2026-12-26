"""Evaluate the installed policy once for every checked route and policy-selected argument."""
import copy
import json
import sys
from pathlib import Path
from functools import lru_cache

from qrexec.exc import AccessDenied
from qrexec.policy import parser, parser_compat

etc, managed, inventory, protected, service, argument, roles_json = sys.argv[1:]
etc = Path(etc)


class InstalledPolicy(parser.FilePolicy):
    def handle_compat40(self, *, filepath, lineno):
        # NixOS copies these installed entries into the writable legacy directory at boot.
        legacy = etc / "qubes-rpc/policy.static"
        parser_compat.Compat40Loader(master=self, legacy_path=legacy).execute(
            filepath=filepath, lineno=lineno
        )


class DomainTags:
    def __init__(self):
        self.retired = False

    def __contains__(self, tag):
        # Retirement removes the VM from the active topology. Other tags can change at runtime.
        if tag == "airlock-retired":
            return self.retired
        raise ValueError(f"policy depends on runtime tag {tag}")


class Domain(dict):
    def __missing__(self, key):
        # Qubes treats a missing UUID as a non-match; an unknown UUID cannot establish that.
        raise ValueError(f"policy depends on runtime {key} of {self['name']}")


classes = json.loads(inventory)
classes["dom0"] = "AdminVM"
domains = {
    name: Domain(name=name, type=kind, tags=DomainTags(), power_state="Running")
    for name, kind in classes.items()
}
domains["dom0"]["uuid"] = "00000000-0000-0000-0000-000000000000"
policy = InstalledPolicy(policy_path=Path(managed))


@lru_cache(maxsize=None)
def service_policy(method):
    # Preserve the daemon's first-match order and matcher while skipping unrelated services.
    selected = copy.copy(policy)
    selected.rules = list(policy.find_rules_for_service(method))
    return selected


def check_route(source, target, method, arg, allow):
    request = parser.Request(method, arg, source, target, system_info={"domains": domains})
    # Only an explicit deny or absence of a matching rule establishes denial. An ask,
    # broken redirect or unknown runtime attribute cannot establish it.
    try:
        rule = service_policy(method).find_matching_rule(request)
    except AccessDenied:
        rule = None
    if allow:
        if rule and isinstance(rule.action, parser.Allow):
            decision = rule.action.evaluate(request)
            if isinstance(decision, parser.AllowResolution) and parser.is_dom0(decision.target):
                return
    elif rule is None or isinstance(rule.action, parser.Deny):
        return
    expected = "allow to dom0" if allow else "deny"
    actual = f"{rule.filepath}:{rule.lineno} {rule.action}" if rule else "no matching rule"
    sys.exit(f"{source} -> {target} {method}{arg}: expected {expected}, got {actual}")


def policy_arguments(method, declared=()):
    # Literal arguments and one value matching only wildcards cover the Qubes argument grammar.
    args = {rule.argument for rule in policy.find_rules_for_service(method) if rule.argument}
    args.update(declared)
    args.add("+")
    if method == service:
        args.update(("+" + argument, "+recovery", "+maintenance"))
    other = "+airlock-check"
    while other in args:
        other += "x"
    return args | {other}


reads = {"admin.Events", "admin.vm.Stats", "admin.vm.List", "admin.vm.CurrentState",
         "admin.vmclass.List", "admin.vm.device.pci.Available", "admin.vm.device.mic.Available"}
for prefix, names in {
    "admin.vm.property": ("List", "Get", "GetAll", "Help", "GetDefault"),
    "admin.property": ("List", "Get", "GetAll", "GetDefault"),
    "admin.vm.feature": ("List", "Get", "CheckWithTemplate", "CheckWithNetvm", "CheckWithAdminVM"),
    "admin.vm.volume": ("List", "Info", "ListSnapshots"),
    "admin.vm.tag": ("List",), "admin.vm.firewall": ("Get",),
    "admin.pool": ("List", "Info", "UsageDetails", "ListDrivers"),
    "admin.label": ("List", "Index", "Get"),
}.items():
    reads.update(f"{prefix}.{name}" for name in names)

def declared_patterns(contract, roles):
    """Read the installed declarations independently of the Rust rule emitter."""
    guests = contract["domains"]
    gui = contract.get("gui")
    if gui is not None:
        for method, arg in roles["global"]:
            yield gui, "dom0", method, arg
        for target, provider in guests.items():
            if provider == gui:
                for method, arg in roles["desktop"]:
                    yield gui, target, method, arg

    for grant in contract["grants"]:
        reader, target, read = grant["reader"], grant["target"], grant["read"]
        if read == "manager":
            for method, arg in roles["manager"]:
                yield reader, target, method, arg
        elif read == "current-state":
            yield reader, target, "admin.vm.CurrentState", "+"
        elif "property" in read:
            yield reader, target, "admin.vm.property.Get", "+" + read["property"]
        else:
            yield reader, target, "admin.vm.feature.Get", "+" + read["feature"]

    for connection in contract["clipboards"]:
        reader, service = connection["gui"], connection["service"]
        if reader in guests and service in guests:
            for target in (set(connection["participants"]) | {service}).intersection(guests):
                yield reader, target, "admin.vm.property.Get", "+xid"
            yield reader, service, "admin.vm.CurrentState", "+"


expected = {}
contract = json.loads((etc / "airlock/settings-reads.json").read_text())
for reader, target, method, arg in declared_patterns(contract, json.loads(roles_json)):
    expected.setdefault(method, {}).setdefault((reader, target), set()).add(arg)

for method in sorted(reads | expected.keys()):
    pairs = expected.get(method, {})
    args = policy_arguments(method, {a for fields in pairs.values() for a in fields if a != "*"})
    # No positive rule for a future VM, tag, class or disposable target may precede
    # the catch-all denial. Only dom0 itself is outside guest permission checks.
    for rule in service_policy(method).rules:
        if isinstance(rule.action, parser.Deny):
            if rule.argument is None and str(rule.source) == "@anyvm" and str(rule.target) == "*":
                break
            continue
        if parser.is_dom0(str(rule.source)):
            continue
        if str(rule.source) not in classes or not (
            parser.is_dom0(str(rule.target)) or str(rule.target) in classes
        ):
            sys.exit(f"{method}: unbounded settings rule at {rule.filepath}:{rule.lineno}")
    for source in classes.keys() - {"dom0"}:
        for target in [*classes, "@default", "@dispvm"]:
            grants = pairs.get((source, target), set())
            for arg in args:
                check_route(source, target, method, arg, "*" in grants or arg in grants)
    if protected == "deployment":
        for (reader, target), fields in pairs.items():
            for endpoint in {reader, target} - {"dom0"}:
                domains[endpoint]["tags"].retired = True
                for arg in args if "*" in fields else fields:
                    check_route(reader, target, method, arg, False)
                domains[endpoint]["tags"].retired = False


observers = {"sys-ctrl", "usr-assistant"}
for source in observers.intersection(classes):
    check_route(source, "dom0", service, "+" + argument, True)

if protected == "deployment":
    clipboards = etc / "airlock/clipboards.json"
    lifecycle = {(c["gui"], c["service"]) for c in json.loads(clipboards.read_text())} if clipboards.exists() else set()
    local = {"qubes.VMShell", "qubes.VMExec", "qubes.VMExecGUI",
             "airlock.DevDom0Shell", "airlock.Config.Apply", "airlock.Config.Rollback", service}
    mutations = {"admin.property.Set", "admin.property.Reset"}
    mutations.update("admin.vm." + name for name in (
        "property.Set", "property.Reset", "feature.Set", "feature.Remove", "tag.Set",
        "tag.Remove", "volume.Resize", "volume.Revert", "volume.Import", "volume.ImportWithSize",
        "volume.Set.rw", "volume.Set.revisions_to_keep", "firewall.Set", "Remove",
        "Start", "Shutdown", "Kill", "Pause", "Unpause",
    ))
    mutations.update(f"admin.vm.{verb}.{kind}" for verb in ("Create", "CreateInPool")
                     for kind in ("AppVM", "StandaloneVM", "TemplateVM", "DispVM"))
    # Unrecognized Admin API grants must fail the build even if Qubes introduces a
    # new method. A service mentioned only in an empty !include has no effective rule.
    mutations.update(rule.service for rule in policy.rules
                     if rule.service and rule.service.startswith("admin.") and rule.service not in reads)
    unknown = "admin.AirlockCheck"
    while any(rule.service == unknown for rule in policy.rules):
        unknown += "X"
    mutations.update({unknown, "policy.Replace", "policy.Remove", "policy.include.Replace", "policy.include.Remove"})
    reviewed = {"airlock.Ctrl.ReviewControl", "airlock.Ctrl.GuestPlan", "airlock.Ctrl.GuestApply",
                "airlock.Ctrl.MachinePlan", "airlock.Ctrl.MachineApply", "airlock.Ctrl.MachinePrepare",
                "airlock.Ctrl.BuildPrepare", "airlock.Pool.AdmitCandidate", "airlock.Pool.AdmitBuild"}
    if "sys-ctrl" in classes:
        # A disconnected NetVM must not leave a usable qrexec network proxy.
        for method in ("qubes.UpdatesProxy", "qubes.ConnectTCP", "qubes.ConnectUDP"):
            for target in [*classes, "@default", "@dispvm"]:
                for arg in policy_arguments(method):
                    check_route("sys-ctrl", target, method, arg, False)
        for method in reviewed:
            check_route("sys-ctrl", "dom0", method, "+", True)
    local.update(reviewed)
    for method in sorted(local | mutations):
        args = policy_arguments(method)
        for source in classes.keys() - {"dom0"}:
            for target in (["dom0"] if method in local else [*classes, "@default", "@dispvm"]):
                for arg in args:
                    if method in reviewed and source == "sys-ctrl":
                        continue
                    allow = ((method == service and source in observers and arg == "+" + argument)
                             or (method in {"admin.vm.Start", "admin.vm.Kill"} and arg == "+"
                                 and (source, target) in lifecycle))
                    check_route(source, target, method, arg, allow)

    for source in classes.keys() - {"dom0"}:
        domains[source]["tags"].retired = True
        for method in reviewed | {service}:
            for arg in policy_arguments(method):
                check_route(source, "dom0", method, arg, False)
        domains[source]["tags"].retired = False
