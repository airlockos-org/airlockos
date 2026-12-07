"""Evaluate the installed policy once for every checked route and policy-selected argument."""
import json
import sys
from pathlib import Path

from qrexec.exc import AccessDenied
from qrexec.policy import parser, parser_compat

etc, managed, inventory, protected, service, argument = sys.argv[1:]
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


def check_route(source, target, method, arg, allow):
    request = parser.Request(method, arg, source, target, system_info={"domains": domains})
    # Only an explicit deny or absence of a matching rule establishes denial. An ask,
    # broken redirect or unknown runtime attribute cannot establish it.
    try:
        rule = policy.find_matching_rule(request)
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


def policy_arguments(method):
    # Literal arguments and one value matching only wildcards cover the Qubes argument grammar.
    args = {rule.argument for rule in policy.find_rules_for_service(method) if rule.argument}
    args.add("+")
    if method == service:
        args.update(("+" + argument, "+recovery", "+maintenance"))
    other = "+airlock-check"
    while other in args:
        other += "x"
    return args | {other}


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
        for method in reviewed:
            check_route("sys-ctrl", "dom0", method, "+", True)
    if "sys-gui" in classes and (Path(managed) / "50-airlock-sys-gui.policy").exists():
        for target in classes:
            check_route("sys-gui", target, "admin.vm.CurrentState", "+", True)
            check_route("sys-gui", target, "admin.vm.property.Get", "+netvm", True)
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
