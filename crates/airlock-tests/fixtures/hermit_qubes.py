"""Construct real upstream Qubes objects without a live hypervisor or daemon.

Rust owns the scenario and assertions; this fixture exposes Qubes' Python API.
"""

import asyncio
import importlib.util
import inspect
import json
import pathlib
import sys
import tempfile
import xml.etree.ElementTree as ET

import qubes
import qubes.config
import qubes.ext
import qubes.vm.appvm
import qubes.vm.standalonevm

request = json.load(sys.stdin)
spec = importlib.util.spec_from_file_location("airlock_qubes", request["module"])
module = importlib.util.module_from_spec(spec)
sys.modules["airlock_qubes"] = module
spec.loader.exec_module(module)

with tempfile.TemporaryDirectory() as directory, asyncio.Runner() as runner:
    root = pathlib.Path(directory)
    qubes.ext.get_extensions = set
    qubes.config.qubes_base_dir = str(root)
    qubes.config.defaults["pool_configs"] = {
        "varlibqubes": {"name": "varlibqubes", "driver": "file", "dir_path": str(root)},
        "linux-kernel": {
            "name": "linux-kernel", "driver": "linux-kernel",
            "dir_path": str(root / "kernels"),
        },
    }
    app = qubes.Qubes.create_empty_store(str(root / "qubes.xml"), offline_mode=True)
    try:
        app.events_enabled = False
        app.default_kernel = ""
        app.default_template = None
        vm = app.add_new_vm(module.HermitVM, name="sys-clipboard", label="black")
        vm.events_enabled = False
        for name, value in request["domain"]["prefs"].items():
            setattr(vm, name, value)
        vm.netvm = None
        for name, value in request["domain"]["features"].items():
            vm.features[name] = value
        vm.features["airlock-hermit-artifact"] = json.dumps(request["domain"]["backend"]["artifact"])
        vm.features["airlock-hermit-generation"] = "/test-generation"
        if request["domain"]["backend"]["artifact"]["authority"] == "normal":
            # Model the live GUI incarnation without opening a hypervisor connection.
            class FixtureGui(qubes.vm.standalonevm.StandaloneVM):
                def is_running(self):
                    return True

                @property
                def xid(self):
                    return 42 if request.get("gui_restarted") else 41

            app.add_new_vm(FixtureGui, name=vm.features["airlock-clipboard-authority"], label="black")
            vm._airlock_hermit_authority = 41
        vm._airlock_hermit_nonce = request["nonce"]
        reply = {"class": type(vm).__name__, "volumes": list(vm.volumes)}
        try:
            disk = request["domain"]["backend"].get("scratch")
            vm._airlock_hermit_scratch = json.dumps(disk, separators=(",", ":"))
            if disk is not None:
                vm.features["airlock-hermit-scratch"] = json.dumps(disk)
                if request.get("fail_save"):
                    save = app.save
                    def fail_save():
                        raise OSError("injected save failure")
                    app.save = fail_save
                    try:
                        vm._prepare_scratch()
                    except OSError:
                        reply["save_failed"] = True
                    finally:
                        app.save = save
                vm._prepare_scratch()
                vm._airlock_hermit_scratch = json.dumps(disk, separators=(",", ":"))
                volume = vm.volumes["volatile"]
                if request.get("fail_encryption"):
                    async def fail_cryptsetup(*args):
                        raise FileNotFoundError("injected encryption helper failure")
                    qubes.utils.cryptsetup = fail_cryptsetup
                    assert inspect.iscoroutinefunction(module.HermitVM.on_start_failed)
                    for attempt in range(2):
                        try:
                            runner.run(vm.storage.start())
                        except FileNotFoundError:
                            vm.events_enabled = True
                            runner.run(vm.fire_event_async("domain-start-failed", reason="injected encryption failure"))
                            vm.events_enabled = False
                        else:
                            raise AssertionError("encryption failure was not propagated")
                        assert not pathlib.Path(volume.path).exists()
                    reply["cleanup_retry"] = True
                # Exercise upstream volatile-file initialization in the disposable
                # directory; cryptsetup itself belongs to the privileged Xen test.
                runner.run(volume.start())
                for key, value in request.get("volume_overrides", {}).items():
                    setattr(volume, key, value)
                reply["volumes"] = list(vm.volumes)
            if "scratch_after_stop" in request:
                if not request.get("keep_active"):
                    runner.run(volume.stop())
                disk = request["scratch_after_stop"]
                vm.features["airlock-hermit-scratch"] = json.dumps(disk) if disk else ""
                vm._prepare_scratch()
                vm._airlock_hermit_scratch = json.dumps(disk, separators=(",", ":"))
                reply["volumes"] = list(vm.volumes)
                if disk is not None:
                    volume = vm.volumes["volatile"]
                    runner.run(volume.start())
            if "scratch" in request["domain"]["backend"]:
                saved = ET.parse(root / "qubes.xml")
                reply["saved_sizes"] = [
                    int(volume.get("size")) for volume in saved.findall(
                        ".//domain[@class='HermitVM']/volume-config/volume[@name='volatile']"
                    )
                ]
            if "scratch_before_xml" in request:
                vm.features["airlock-hermit-scratch"] = json.dumps(request["scratch_before_xml"])
            reply["xml"] = vm.create_config_file()
            if disk is not None:
                reply["scratch"] = {"size": volume.size, "ephemeral": volume.ephemeral,
                    "save_on_stop": volume.save_on_stop, "snap_on_start": volume.snap_on_start,
                    "vid": volume.vid}
        except qubes.exc.QubesException as error:
            reply["error"] = str(error)
        print(json.dumps(reply))
    finally:
        app.close()
