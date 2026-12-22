// Adapt native Shell move and drop entry points to one workspace policy.
// Hover only previews a move. Drop and explicit moves recheck before claiming a slot.
import Clutter from 'gi://Clutter';
import Meta from 'gi://Meta';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as DND from 'resource:///org/gnome/shell/ui/dnd.js';
import * as Workspace from 'resource:///org/gnome/shell/ui/workspace.js';
import * as WorkspaceThumbnail from 'resource:///org/gnome/shell/ui/workspaceThumbnail.js';

function installInsertion(injections, wm, policy) {
    const prototype = WorkspaceThumbnail.ThumbnailsBox.prototype;
    injections.overrideMethod(prototype, '_updateShouldShow', original => function (...args) {
        // A single occupied workspace still needs a thumbnail during a window drag.
        if (policy.dragging()) {
            if (!this._shouldShow) {
                this._shouldShow = true;
                this.notify('should-show');
            }
        } else {
            original.apply(this, args);
        }
    });
    injections.overrideMethod(prototype, 'handleDragOver', original => function (source, actor, x, y, time) {
        if (!source.metaWindow)
            return original.call(this, source, actor, x, y, time);
        const owner = policy.owner(source.metaWindow);
        const rtl = Clutter.get_default_text_direction() === Clutter.TextDirection.RTL;
        const spacing = this.get_theme_node().get_length('spacing');
        // Reuse GNOME's native cut regions, expanding insertion placeholder and cursor.
        for (let index = 0; index < this._thumbnails.length; index++) {
            const [start, end] = this._getPlaceholderTarget(index, spacing, rtl);
            if (x <= start || x > end)
                continue;
            if (!policy.canInsert(this, index, owner)) {
                this._dropWorkspace = -1;
                this._clearDragPlaceholder();
                return DND.DragMotionResult.NO_DROP;
            }
            this._dropWorkspace = -1;
            if (this._dropPlaceholderPos !== index) {
                this._dropPlaceholderPos = index;
                this.queue_relayout();
            }
            return DND.DragMotionResult.MOVE_DROP;
        }
        return original.call(this, source, actor, x, y, time);
    });
    injections.overrideMethod(prototype, 'acceptDrop', original => function (source, ...args) {
        if (!source.metaWindow || this._dropWorkspace !== -1 || this._dropPlaceholderPos === -1)
            return original.call(this, source, ...args);
        const position = this._dropPlaceholderPos;
        const owner = policy.owner(source.metaWindow);
        if (!policy.canInsert(this, position, owner))
            return false;
        const index = this._thumbnails[position].metaWorkspace.index();
        this._clearDragPlaceholder();
        // Move workspace objects, never shuffle foreign windows between owned slots.
        const workspace = wm.append_new_workspace(false, global.get_current_time());
        policy.claim(workspace, owner);
        wm.reorder_workspace(workspace, index);
        Main.moveWindowToMonitorAndWorkspace(source.metaWindow, this._monitorIndex, workspace.index());
        workspace.activate(global.get_current_time());
        policy.sync();
        return true;
    });
}

export function installMoves(injections, wm, policy) {
    installInsertion(injections, wm, policy);
    injections.overrideMethod(Meta.Window.prototype, 'change_workspace', original => function (workspace) {
        if (policy.canMove(this, workspace, true))
            return original.call(this, workspace);
        return undefined;
    });
    injections.overrideMethod(Meta.Window.prototype, 'change_workspace_by_index', original => function (index, append) {
        if (policy.unrestricted(this))
            return original.call(this, index, append);
        if (index === -1)
            return this.stick();
        let workspace = wm.get_workspace_by_index(index);
        if (!workspace && append && index >= 0)
            workspace = wm.append_new_workspace(false, global.get_current_time());
        if (workspace && policy.canMove(this, workspace, true))
            return this.change_workspace(workspace);
        return undefined;
    });
    injections.overrideMethod(Meta.Window.prototype, 'stick', original => function (...args) {
        if (policy.unrestricted(this) ||
            policy.local(this))
            return original.apply(this, args);
        return undefined;
    });
    injections.overrideMethod(Main.wm, 'actionMoveWindow', original => function (window, workspace) {
        if (policy.canMove(window, workspace, true))
            return original.call(this, window, workspace);
        return undefined;
    });
    for (const [prototype, over, drop] of [
        [Workspace.Workspace.prototype, 'handleDragOver', 'acceptDrop'],
        [WorkspaceThumbnail.WorkspaceThumbnail.prototype, 'handleDragOverInternal', 'acceptDropInternal'],
    ]) {
        injections.overrideMethod(prototype, over, original => function (source, ...args) {
            const workspace = this.metaWorkspace ?? wm.get_active_workspace();
            if (source.metaWindow && !policy.canMove(source.metaWindow, workspace))
                return DND.DragMotionResult.NO_DROP;
            return original.call(this, source, ...args);
        });
        injections.overrideMethod(prototype, drop, original => function (source, ...args) {
            const workspace = this.metaWorkspace ?? wm.get_active_workspace();
            if (source.metaWindow && !policy.canMove(source.metaWindow, workspace, true))
                return false;
            return original.call(this, source, ...args);
        });
    }
}
