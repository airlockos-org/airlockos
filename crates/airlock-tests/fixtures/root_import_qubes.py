"""Exercise the native import guard and persistent start prohibition on an upstream StandaloneVM."""

import asyncio
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import uuid

import qubes
import qubes.config
import qubes.exc
import qubes.ext
import qubes.vm.appvm
from qubes.vm.standalonevm import StandaloneVM

request = json.load(sys.stdin)
pending = request["pending"]
begin = request["begin"]
finish = request["finish"]
boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
first = f"{boot}/{uuid.uuid4()}"
retry = f"{boot}/{uuid.uuid4()}"

spec = importlib.util.spec_from_file_location("airlock_qubes", request["module"])
module = importlib.util.module_from_spec(spec)
sys.modules["airlock_qubes"] = module
spec.loader.exec_module(module)
qubes.ext.get_extensions = lambda: {module.RootImport()}

with tempfile.TemporaryDirectory() as directory, asyncio.Runner() as runner:
    database = str(Path(directory) / "qubes.xml")
    qubes.config.qubes_base_dir = directory
    qubes.config.defaults["pool_configs"] = {
        "varlibqubes": {"name": "varlibqubes", "driver": "file", "dir_path": directory},
        "linux-kernel": {
            "name": "linux-kernel", "driver": "linux-kernel",
            "dir_path": str(Path(directory) / "kernels"),
        },
    }
    app = qubes.Qubes.create_empty_store(database, offline_mode=True)
    try:
        app.default_kernel = ""
        app.default_template = None
        vm = app.add_new_vm(StandaloneVM, name="work", label="black")
        vm.features["prohibit-start"] = "maintenance"
        try:
            vm.features[begin] = first
        except qubes.exc.QubesException:
            assert vm.features["prohibit-start"] == "maintenance"
        else:
            raise AssertionError("overwrote an independent start prohibition")
        del vm.features["prohibit-start"]
        runner.run(vm.startup_lock.acquire())
        try:
            vm.features[begin] = first
        except qubes.exc.QubesException:
            assert "prohibit-start" not in vm.features
        else:
            raise AssertionError("permitted import while Qubes was starting the VM")
        finally:
            vm.startup_lock.release()
        vm.features[begin] = first
        root = vm.volumes["root"]
        staging = Path(root.import_data(4096))
        staging.write_bytes(b"partial")
        vm.features[begin] = retry
        assert staging.read_bytes() == b"partial"
        app.save()
    finally:
        app.close()

    # Represent a new dom0 boot with the abandoned writer's UUID in the persisted database.
    db = Path(database)
    db.write_bytes(db.read_bytes().replace(retry.encode(), retry.replace(boot, str(uuid.uuid4())).encode()))
    app = qubes.Qubes(database, offline_mode=True)
    try:
        vm = app.domains["work"]
        assert vm.features["prohibit-start"] == pending
        try:
            vm.features["prohibit-start"] = ""
        except qubes.exc.QubesException:
            pass
        else:
            raise AssertionError("an ordinary setting cleared the pending import")
        try:
            runner.run(vm.start())
        except qubes.exc.QubesException as error:
            assert pending in str(error), error
        else:
            raise AssertionError("Qubes accepted the pending VM start")
        vm.features[begin] = retry
        assert not staging.exists()
        root = vm.volumes["root"]
        staging = Path(root.import_data(4096))
        staging.write_bytes(b"selected root")
        root.import_data_end(True)
        try:
            vm.features[finish] = first
        except qubes.exc.QubesException:
            assert vm.features["prohibit-start"] == pending
        else:
            raise AssertionError("a delayed completion released a different attempt")
        vm.features[finish] = retry
        assert begin not in vm.features and "prohibit-start" not in vm.features
        assert Path(root.path).read_bytes() == b"selected root"
        app.save()
    finally:
        app.close()
