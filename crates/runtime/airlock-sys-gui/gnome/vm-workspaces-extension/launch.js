// Each enabled session owns its exported D-Bus object and its reservation timers.
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

const WORKSPACE_BUS = 'org.airlock.Workspaces';
const WORKSPACE_PATH = '/org/airlock/Workspaces';
const WORKSPACE_XML = `<node><interface name="org.airlock.Workspaces">
<method name="Prepare"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
<method name="Cancel"><arg type="s" direction="in"/></method>
<method name="State"><arg type="s" direction="out"/></method>
</interface></node>`;

export class LaunchService {
    constructor({reserve, owners, activate, changed}) {
        this._active = true;
        this._pending = new Map();
        this._dbus = Gio.DBusExportedObject.wrapJSObject(WORKSPACE_XML, {
            Prepare: uuid => {
                if (!this._active)
                    throw new Error('The workspace session has ended');
                const {workspace, owner} = reserve(uuid);
                const token = GLib.uuid_string_random();
                const timeout = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 90000, () => {
                    if (this._pending.delete(token))
                        changed();
                    return GLib.SOURCE_REMOVE;
                });
                this._pending.set(token, {owner, workspace, timeout});
                try {
                    activate(workspace);
                } catch (error) {
                    this._release(token);
                    changed();
                    throw error;
                }
                return token;
            },
            Cancel: token => {
                if (!this._active)
                    return;
                this._release(token);
                changed();
            },
            State: () => this._active ? this._state(owners()) : '[]',
        });
        this._dbus.export(Gio.DBus.session, WORKSPACE_PATH);
        this._busName = Gio.bus_own_name_on_connection(Gio.DBus.session, WORKSPACE_BUS,
            Gio.BusNameOwnerFlags.NONE, null, null);
    }

    values() {
        return this._pending.values();
    }

    latest(key) {
        let pending;
        for (const launch of this.values()) {
            if (launch.owner.key === key)
                pending = launch;
        }
        return pending;
    }

    placed(workspace, key) {
        for (const [token, launch] of this._pending) {
            if (launch.workspace === workspace && launch.owner.key === key)
                this._release(token);
        }
    }

    _state(owners) {
        const counts = new Map();
        for (const {workspace} of this.values())
            counts.set(workspace, (counts.get(workspace) ?? 0) + 1);
        return JSON.stringify([...owners].map(([workspace, owner]) => ({
            workspace: workspace.index() + 1, uuid: owner.key, name: owner.name,
            pending: counts.get(workspace) ?? 0,
        })));
    }

    _release(token) {
        const launch = this._pending.get(token);
        if (launch) {
            GLib.Source.remove(launch.timeout);
            this._pending.delete(token);
        }
    }

    destroy() {
        this._active = false;
        this._dbus.unexport();
        if (this._busName)
            Gio.bus_unown_name(this._busName);
        for (const token of this._pending.keys())
            this._release(token);
    }
}
