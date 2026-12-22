import Clutter from 'gi://Clutter';
import St from 'gi://St';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as Workspace from 'resource:///org/gnome/shell/ui/workspace.js';
import * as WorkspaceThumbnail from 'resource:///org/gnome/shell/ui/workspaceThumbnail.js';
import {InjectionManager} from 'resource:///org/gnome/shell/extensions/extension.js';

// Own all injected drawing methods, signal subscriptions and original styles
// together. Workspace placement and drag permissions stay in the controller.
export class OverviewDecorations {
    constructor(manager, {describe, show, hide}) {
        this._wm = manager;
        this._describe = describe;
        this._showTooltip = show;
        this._hideTooltip = hide;
        this._active = true;
        this._overviewActors = new Map();
        this._thumbnailBoxes = new Map();
        this._injections = new InjectionManager();
        const extension = this;
        for (const [prototype, small] of [[Workspace.Workspace.prototype, false],
            [WorkspaceThumbnail.WorkspaceThumbnail.prototype, true]]) {
            this._injections.overrideMethod(prototype, '_init', original => function (...args) {
                original.apply(this, args);
                extension._decorateOverview(this, small);
            });
        }
        this._injections.overrideMethod(Workspace.WorkspaceBackground.prototype,
            '_updateBorderRadius', original => function (...args) {
                original.apply(this, args);
                const record = extension._overviewActors.get(this.get_parent());
                if (record)
                    extension._paintOverview(record);
            });
        // Keep GNOME's moving selector, but give it the selected VM's colour.
        for (const method of ['_init', '_updateIndicator', 'addThumbnails']) {
            this._injections.overrideMethod(WorkspaceThumbnail.ThumbnailsBox.prototype,
                method, original => function (...args) {
                    const result = original.apply(this, args);
                    extension._decorateThumbnailBox(this);
                    return result;
                });
        }
        // Also cover previews created before this extension was enabled.
        const controls = Main.overview._overview.controls;
        this._decorateThumbnailBox(controls._thumbnailsBox);
        for (const actor of controls._thumbnailsBox?._thumbnails ?? [])
            this._decorateOverview(actor, true);
        for (const view of controls._workspacesDisplay?._workspacesViews ?? []) {
            this._decorateThumbnailBox(view._thumbnails);
            for (const actor of view._workspaces ?? view._workspacesView?._workspaces ?? [])
                this._decorateOverview(actor, false);
            for (const actor of view._thumbnails?._thumbnails ?? [])
                this._decorateOverview(actor, true);
        }
    }

    _decorateThumbnailBox(box) {
        if (!this._active || !box?._indicator || !box._scrollAdjustment)
            return;
        if (!this._thumbnailBoxes.has(box)) {
            const record = {style: box._indicator.get_style()};
            record.destroySignal = box.connect('destroy', () => this._thumbnailBoxes.delete(box));
            this._thumbnailBoxes.set(box, record);
            box.add_style_class_name('airlock-workspace-thumbnails');
        }
        this._paintSelector(box);
    }

    _paintSelector(box) {
        // Follow the nearest thumbnail as the native selector animates/swipes.
        const index = Math.round(box._scrollAdjustment.value);
        const workspace = this._wm.get_workspace_by_index(index) ?? this._wm.get_active_workspace();
        const description = this._describe(workspace);
        const previous = this._thumbnailBoxes.get(box).style;
        const style = previous ? `${previous}; ` : '';
        box._indicator.style = `${style}border-color: ${description?.color ?? '#888888'}; border-radius: 0;`;
    }

    _decorateOverview(actor, small) {
        if (!this._active || !actor.metaWorkspace || this._overviewActors.has(actor))
            return;
        // Large outlines sit above the wallpaper and below every window preview.
        const border = new St.Widget({reactive: false, can_focus: false,
            style_class: small ? 'airlock-overview-thumbnail-border' : 'airlock-overview-workspace-border'});
        border.add_constraint(new Clutter.BindConstraint({
            source: small ? actor : actor._background,
            coordinate: small ? Clutter.BindCoordinate.SIZE : Clutter.BindCoordinate.ALL,
        }));
        if (small)
            actor.add_child(border);
        else
            actor.insert_child_above(border, actor._background);
        const record = {actor, border, small, workspace: actor.metaWorkspace, button: actor,
            tooltipAbove: !small, reactive: actor.reactive, trackHover: actor.track_hover};
        if (!small) {
            record.backgroundStyle = actor._background.get_style();
            record.geometrySource = actor._background._bin;
            // Allocation completes after the radius update during the zoom animation.
            record.geometrySource?.connectObject('notify::allocation',
                () => this._paintOverview(record), border);
        }
        actor.reactive = true;
        actor.track_hover = true;
        record.hoverSignal = actor.connect('notify::hover', () => {
            if (actor.hover && record.group && Main.overview.visible)
                this._showTooltip(record);
            else
                this._hideTooltip();
        });
        record.destroySignal = actor.connect('destroy', () => {
            this._hideTooltip();
            this._overviewActors.delete(actor);
        });
        this._overviewActors.set(actor, record);
        this._paintOverview(record);
    }

    _paintOverview(record) {
        const {workspace, border} = record;
        record.group = this._describe(workspace);
        const active = workspace === this._wm.get_active_workspace();
        // GNOME's selector alone outlines the active small thumbnail.
        const color = record.small && active ? 'transparent' : record.group?.color ?? 'transparent';
        let radius = 0;
        if (!record.small) {
            const background = record.actor._background;
            const scale = St.ThemeContext.get_for_stage(global.stage).scaleFactor;
            const wallpaperScale = background._bin?.width > 0 && background._workarea?.width > 0
                ? background._bin.width / background._workarea.width : 1;
            radius = (background._bgManager?.backgroundActor?.content?.rounded_clip_radius ?? 0)
                * wallpaperScale / scale;
            const original = record.backgroundStyle ? `${record.backgroundStyle}; ` : '';
            const backgroundStyle = `${original}border-radius: ${radius}px;`;
            if (background.get_style() !== backgroundStyle)
                background.style = backgroundStyle;
            border.opacity = Math.round(255 * (background._stateAdjustment?.value ?? 1) * (active ? 1 : 0.7));
        }
        // Selected and unselected outlines share exactly the same outer and inner contours.
        border.style = `border-color: ${color}; border-width: 2px; border-radius: ${radius}px;`;
    }

    refreshDragTargets(dragging) {
        for (const box of this._thumbnailBoxes.keys()) {
            box._updateShouldShow();
            if (!dragging)
                box._clearDragPlaceholder();
        }
    }

    refresh() {
        for (const record of this._overviewActors.values())
            this._paintOverview(record);
        for (const box of this._thumbnailBoxes.keys())
            this._paintSelector(box);
    }

    destroy() {
        this._active = false;
        this._injections.clear();
        for (const [box, record] of this._thumbnailBoxes) {
            box.disconnect(record.destroySignal);
            box._indicator.style = record.style;
            box.remove_style_class_name('airlock-workspace-thumbnails');
        }
        this._thumbnailBoxes.clear();
        for (const record of this._overviewActors.values()) {
            record.actor.disconnect(record.hoverSignal);
            record.actor.disconnect(record.destroySignal);
            record.actor.reactive = record.reactive;
            record.actor.track_hover = record.trackHover;
            if (!record.small) {
                record.geometrySource?.disconnectObject(record.border);
                record.actor._background.style = record.backgroundStyle;
            }
            record.border.destroy();
        }
        this._overviewActors.clear();
    }
}
