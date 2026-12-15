import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Pango from 'gi://Pango';
import St from 'gi://St';

import * as Animation from 'resource:///org/gnome/shell/ui/animation.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import {elapsedText, LaunchActivity, parseSnapshot} from './model.js';

const STATUS_READER = '@statusReader@';
const now = () => GLib.get_monotonic_time() / 1_000_000;

// The console collector retains this identifier. Never log guest labels or window contents.
function record(item, stage) {
    GLib.log_structured('Airlock', GLib.LogLevelFlags.LEVEL_MESSAGE, {
        SYSLOG_IDENTIFIER: 'airlock-app-launch-status',
        MESSAGE: `AIRLOCK_APP_LAUNCH target=${item.target} app=${item.id} request=${item.sender} stage=${stage}`,
    });
}

// Keep each VM or launch in one compact row, even while the time changes.
function addRow(section, name, detail, failed) {
    const row = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
    const column = new St.BoxLayout({orientation: Clutter.Orientation.VERTICAL,
        x_expand: true, style_class: 'airlock-startup-guest'});
    column.add_child(new St.Label({text: name, style_class: 'airlock-startup-guest-name'}));
    const status = new St.Label({text: detail,
        style_class: failed ? 'airlock-startup-error' : 'airlock-startup-detail'});
    status.clutter_text.set({line_wrap: true, line_wrap_mode: Pango.WrapMode.WORD_CHAR});
    column.add_child(status);
    row.add_child(column);
    section.addMenuItem(row);
    return status;
}

export default class StartupProgressExtension extends Extension {
    enable() {
        this._generation = (this._generation ?? 0) + 1;
        this._active = true;
        this._started = GLib.get_monotonic_time();
        this._snapshot = null;
        this._observedWorking = false;
        this._lastError = null;
        this._activity = new LaunchActivity(record);
        this._ready = false;
        this._button = new PanelMenu.Button(0.0, 'Airlock activity');
        const box = new St.BoxLayout({style_class: 'airlock-startup-panel'});
        this._spinner = new Animation.Spinner(16, {hideOnStop: true});
        this._warning = new St.Icon({icon_name: 'dialog-warning-symbolic',
            style_class: 'system-status-icon', visible: false});
        this._label = new St.Label({text: 'Starting Airlock',
            y_align: Clutter.ActorAlign.CENTER});
        box.add_child(this._spinner);
        box.add_child(this._warning);
        box.add_child(this._label);
        this._button.add_child(box);
        this._summary = new PopupMenu.PopupMenuItem('Preparing applications and services',
            {reactive: false, can_focus: false});
        this._summary.label.add_style_class_name('airlock-startup-summary');
        this._summary.label.clutter_text.set({line_wrap: true,
            line_wrap_mode: Pango.WrapMode.WORD_CHAR});
        this._elapsed = new PopupMenu.PopupMenuItem('', {reactive: false, can_focus: false});
        this._apps = new PopupMenu.PopupMenuSection();
        this._boot = new PopupMenu.PopupMenuSection();
        this._button.menu.addMenuItem(this._apps);
        this._button.menu.addMenuItem(this._boot);
        this._boot.addMenuItem(this._summary);
        this._boot.addMenuItem(this._elapsed);
        this._boot.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        this._rows = new PopupMenu.PopupMenuSection();
        this._boot.addMenuItem(this._rows);
        Main.panel.addToStatusArea('airlock-startup-progress', this._button, 0, 'right');
        this._button.observeWindow = (owner, classes) => {
            if (!this._active || !this._activity.confirm(owner, classes))
                return false;
            this._refresh();
            return true;
        };
        const generation = this._generation;
        this._subscription = Gio.DBus.session.signal_subscribe(null, 'org.airlock.Activity',
            'Launch', '/org/airlock/Activity', null, Gio.DBusSignalFlags.NONE,
            (_connection, sender, _path, _iface, _name, parameters) => {
                if (this._active && generation === this._generation &&
                    parameters.get_type_string() === '(ssssssu)' &&
                    this._activity.receive(sender, parameters.deep_unpack(), now()))
                    this._refresh();
            });
        this._refresh();
        this._poll();
    }

    _refresh() {
        const time = now();
        this._activity.expire(time);
        const items = [...this._activity.entries.values()];
        const pending = items.filter(item => !item.failure);
        const failed = pending.length !== items.length;
        const booting = !this._snapshot?.complete;
        const bootWarning = this._lastError !== null || this._snapshot?.attention;
        this._apps.removeAll();
        this._apps.actor.visible = items.length > 0;
        this._boot.actor.visible = booting || (this._ready && !items.length);
        if (!items.length && !booting && !this._ready) {
            this._button.menu.close();
            this._button.hide();
        } else {
            this._button.show();
        }

        let title = this._lastError !== null ? 'Startup status unavailable' :
            bootWarning ? 'Startup needs attention' : booting ? 'Starting Airlock' : 'Ready';
        if (pending.length > 1)
            title = `Opening ${pending.length} applications`;
        else if (pending.length) {
            const item = pending[0];
            title = item.phase === 'readiness' ? `Waiting for ${item.target}` :
                item.phase === 'workspace' ? `Preparing ${item.target}` : `Opening “${item.label}”`;
        } else if (failed) {
            title = 'Launch needs attention';
        }
        this._label.text = title;
        this._warning.visible = Boolean(failed || bootWarning);
        if (pending.length || (booting && !this._snapshot?.attention))
            this._spinner.play();
        else
            this._spinner.stop();

        const clocks = [];
        const descriptions = [];
        for (const item of items) {
            const stage = {readiness: 'Waiting for VM session', workspace: 'Preparing workspace',
                window: 'Waiting for a window'}[item.phase];
            const text = `${item.target} · ${item.label}`;
            const detail = item.failure ?? stage;
            descriptions.push(`${text}: ${detail}`);
            const status = addRow(this._apps, text, detail, item.failure);
            const update = current => {
                status.text = `${detail} · ${elapsedText(current - item.started)}`;
            };
            update(item.ended ?? time);
            if (item.failure) {
                this._apps.addAction('Dismiss', () => {
                    this._activity.entries.delete(item.sender);
                    this._refresh();
                });
            } else {
                clocks.push(update);
            }
        }
        if (booting) {
            descriptions.push(this._summary.label.text);
            for (const guest of this._snapshot?.guests ?? [])
                descriptions.push(`${guest.name}: ${guest.detail}`);
        }
        this._button.accessible_name = [title, ...descriptions].join('. ');
        this._scheduleElapsed(pending, clocks);
    }

    _scheduleElapsed(pending, clocks) {
        if (this._ticker)
            GLib.Source.remove(this._ticker);
        this._ticker = 0;
        if (pending.length) {
            this._ticker = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 1, () => {
                const current = now();
                if (pending.some(item => current >= item.deadline)) {
                    this._ticker = 0;
                    this._refresh();
                    return GLib.SOURCE_REMOVE;
                }
                for (const update of clocks)
                    update(current);
                return GLib.SOURCE_CONTINUE;
            });
        }
    }

    _schedule() {
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 5, () => {
            this._timer = 0;
            this._poll();
            return GLib.SOURCE_REMOVE;
        });
    }

    _poll() {
        if (!this._active)
            return;
        const generation = this._generation;
        const cancellable = new Gio.Cancellable();
        this._cancellable = cancellable;
        try {
            const process = Gio.Subprocess.new([STATUS_READER],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE);
            process.communicate_utf8_async(null, cancellable, (source, result) => {
                try {
                    const [, stdout, stderr] = source.communicate_utf8_finish(result);
                    if (!this._active || generation !== this._generation)
                        return;
                    if (!source.get_successful()) {
                        const status = source.get_if_exited()
                            ? `exit ${source.get_exit_status()}`
                            : `signal ${source.get_term_sig()}`;
                        throw new Error(`Startup reader ${status}: ${stderr.slice(0, 1024)}`);
                    }
                    if (stdout.length > 128 * 1024)
                        throw new Error('Startup reader response exceeds 128 KiB');
                    const snapshot = parseSnapshot(JSON.parse(stdout));
                    if (this._snapshot && this._snapshot.bootId !== snapshot.bootId)
                        this._started = GLib.get_monotonic_time();
                    this._snapshot = snapshot;
                    this._lastError = null;
                    this._render(snapshot);
                    if (!snapshot.complete)
                        this._schedule();
                } catch (error) {
                    if (this._active && generation === this._generation)
                        this._unavailable(error);
                }
            });
        } catch (error) {
            this._unavailable(error);
        }
    }

    _unavailable(error) {
        // Keep journal evidence without flooding it on every identical five-second retry.
        const detail = String(error).replace(/[\u0000-\u001f\u007f-\u009f]/gu, ' ').slice(0, 1024);
        if (detail !== this._lastError) {
            console.warn(`Airlock startup observer: ${detail}`);
            this._lastError = detail;
        }
        // Keep the last per-VM observations visible; lost transport cannot mean completion.
        this._summary.label.text = 'Startup status unavailable; retrying. Showing the last known VM status.';
        this._updateElapsed();
        this._refresh();
        this._schedule();
    }

    _updateElapsed() {
        this._elapsed.label.text = elapsedText((GLib.get_monotonic_time() - this._started) / 1_000_000);
    }

    _render(snapshot) {
        this._summary.label.text = snapshot.detail;
        this._updateElapsed();
        this._rows.removeAll();
        for (const guest of snapshot.guests)
            addRow(this._rows, guest.name, guest.detail, guest.phase === 'failed');
        if (!snapshot.complete) {
            this._observedWorking = true;
            this._refresh();
            return;
        }

        // Once publication is complete, stop polling. Keep a brief, quiet completion indication.
        this._ready = this._observedWorking;
        this._refresh();
        if (!this._ready)
            return;
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 5, () => {
            this._timer = 0;
            this._ready = false;
            this._refresh();
            return GLib.SOURCE_REMOVE;
        });
    }

    disable() {
        this._active = false;
        this._generation++;
        Gio.DBus.session.signal_unsubscribe(this._subscription);
        if (this._ticker)
            GLib.Source.remove(this._ticker);
        this._ticker = 0;
        this._activity.entries.clear();
        delete this._button.observeWindow;
        if (this._timer)
            GLib.Source.remove(this._timer);
        this._timer = 0;
        // The native observer owns a bounded helper process group. Let its deadline
        // clean up Qubes transport rather than force-killing it and orphaning a child.
        this._cancellable?.cancel();
        this._cancellable = null;
        this._spinner.stop();
        this._button.destroy();
        this._button = null;
        this._snapshot = null;
    }
}
