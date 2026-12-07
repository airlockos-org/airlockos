"""Subscribe the Qubes widget to statistics only for named managed VMs."""
import asyncio
from pathlib import Path

from qubesadmin.events import EventsDispatcher


async def listen_for_managed_stats(app, events, update):
    targets = set(Path("/etc/airlock/manager-targets").read_text().splitlines())
    tasks = {}

    def refresh(*_args, **_kwargs):
        visible = {vm.name: vm for vm in app.domains if vm.name in targets}
        for name in tasks.keys() - visible.keys():
            tasks.pop(name).cancel()
        for name in visible.keys() - tasks.keys():
            stats = EventsDispatcher(app, api_method="admin.vm.Stats", enable_cache=False)
            stats.add_handler("vm-stats", update)
            tasks[name] = asyncio.create_task(stats.listen_for_events(visible[name]))

    triggers = ("connection-established", "domain-add", "domain-delete")
    for trigger in triggers:
        events.add_handler(trigger, refresh)
    try:
        refresh()
        await asyncio.Future()
    finally:
        for trigger in triggers:
            events.remove_handler(trigger, refresh)
        for task in tasks.values():
            task.cancel()
        await asyncio.gather(*tasks.values(), return_exceptions=True)
