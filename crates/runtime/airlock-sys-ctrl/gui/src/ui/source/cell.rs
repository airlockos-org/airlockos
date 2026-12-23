//! Draw one aligned line and map its pointer interactions back to source bytes.

use super::*;

pub(super) fn copy_selection(
    ui: &mut egui::Ui,
    selection: &SourceSelection,
    source: &str,
    side: usize,
) {
    let selected = selection.text(source, side);
    if ui
        .add_enabled(selected.is_some(), egui::Button::new("Copy selection"))
        .clicked()
    {
        ui.ctx().copy_text(selected.unwrap().to_owned());
        ui.close();
    }
}

pub(super) fn code_cell(
    ui: &mut egui::Ui,
    line: Option<&CodeLine>,
    width: f32,
    side: usize,
    focus: (egui::Id, bool),
    file: &FileChange,
    selection: &mut SourceSelection,
) {
    let (focus_id, active) = focus;
    let (rect, response) = ui.allocate_exact_size(
        Vec2::new(width, syntax::LINE_HEIGHT),
        egui::Sense::click_and_drag(),
    );
    paint_gutter(ui, rect, line, active, side);
    let Some(line) = line else {
        return;
    };

    let mut galley = ui.painter().layout_job(line.job.clone());
    let origin = rect.left_top() + Vec2::new(syntax::TEXT_LEFT, 0.0);
    let source = if side == 0 { &file.before } else { &file.after };
    let raw_line = source[line.source_start..].split('\n').next().unwrap_or("");
    let pointer = ui.input(|input| input.pointer.interact_pos());
    let pointer_byte = pointer.map(|position| {
        line.source_start
            + selection::source_byte(raw_line, galley.cursor_from_pos(position - origin).index)
    });
    let at_vertical_edge = pointer.is_some_and(|position| {
        position.x >= rect.left()
            && position.x <= rect.right()
            && ((position.y < ui.clip_rect().top()
                && rect.contains(egui::pos2(position.x, ui.clip_rect().top())))
                || (position.y > ui.clip_rect().bottom()
                    && rect.contains(egui::pos2(position.x, ui.clip_rect().bottom()))))
    });

    if response.contains_pointer() || selection.dragging && at_vertical_edge {
        if response.contains_pointer() && ui.input(|input| input.pointer.primary_pressed()) {
            let byte = pointer_byte.unwrap_or(line.source_start);
            if !ui.input(|input| input.modifiers.shift) || selection.side != side {
                selection.anchor = byte;
            }
            selection.side = side;
            selection.cursor = byte;
            selection.dragging = true;
            selection.focus = Some(focus_id);
            ui.memory_mut(|memory| memory.request_focus(focus_id));
        }
        if selection.dragging && selection.side == side {
            selection.cursor = pointer_byte.unwrap_or(selection.cursor);
            ui.ctx().request_repaint();
        }
    }

    if response.triple_clicked() {
        selection.anchor = line.source_start;
        selection.cursor = (line.source_start + raw_line.len() + 1).min(source.len());
    } else if response.double_clicked() {
        let range = selection::word_range(source, pointer_byte.unwrap_or(line.source_start));
        selection.anchor = range.start;
        selection.cursor = range.end;
    }

    response.clone().on_hover_cursor(egui::CursorIcon::Text);
    response.context_menu(|ui| {
        cell_menu(ui, selection, file, side, raw_line, focus_id);
    });

    if selection.side == side {
        let range = selection.range();
        let start = range
            .start
            .saturating_sub(line.source_start)
            .min(raw_line.len());
        let end = range
            .end
            .saturating_sub(line.source_start)
            .min(raw_line.len());
        if start < end {
            egui::text_selection::visuals::paint_text_selection(
                &mut galley,
                ui.visuals(),
                &egui::text::CCursorRange::two(
                    egui::text::CCursor::new(selection::displayed_cursor(raw_line, start)),
                    egui::text::CCursor::new(selection::displayed_cursor(raw_line, end)),
                ),
                None,
            );
        }
        if range.start <= line.source_start + raw_line.len()
            && range.end > line.source_start + raw_line.len()
        {
            ui.painter().rect_filled(
                egui::Rect::from_min_size(
                    origin + Vec2::new(galley.size().x, 0.0),
                    Vec2::new(7.9, galley.size().y.max(13.0)),
                ),
                0.0,
                ui.visuals().selection.bg_fill,
            );
        }
    }

    ui.painter().galley(origin, galley, Color32::WHITE);
}

fn paint_gutter(
    ui: &egui::Ui,
    rect: egui::Rect,
    line: Option<&CodeLine>,
    active: bool,
    side: usize,
) {
    let background = match line.map(|line| line.kind) {
        Some(ChangeTag::Delete) => Color32::from_rgb(58, 31, 40),
        Some(ChangeTag::Insert) => Color32::from_rgb(23, 49, 40),
        _ => BACKGROUND,
    };
    ui.painter().rect_filled(rect, 0.0, background);
    if active {
        ui.painter().rect_filled(
            egui::Rect::from_min_size(rect.min, Vec2::new(2.0, rect.height())),
            0.0,
            ACCENT,
        );
    }
    if side == 1 {
        ui.painter().line_segment(
            [rect.left_top(), rect.left_bottom()],
            Stroke::new(1.0_f32, BORDER),
        );
    }
    ui.painter().line_segment(
        [rect.right_top(), rect.right_bottom()],
        Stroke::new(1.0_f32, BORDER),
    );

    let Some(line) = line else {
        return;
    };
    ui.painter().text(
        rect.left_center() + Vec2::new(34.0, 0.0),
        egui::Align2::RIGHT_CENTER,
        line.number.to_string(),
        FontId::monospace(12.0),
        MUTED,
    );
    let (marker, marker_color) = match line.kind {
        ChangeTag::Delete => ("−", RED),
        ChangeTag::Insert => ("+", GREEN),
        ChangeTag::Equal => ("", MUTED),
    };
    ui.painter().text(
        rect.left_center() + Vec2::new(46.0, 0.0),
        egui::Align2::CENTER_CENTER,
        marker,
        FontId::monospace(12.0),
        marker_color,
    );
}

fn cell_menu(
    ui: &mut egui::Ui,
    selection: &mut SourceSelection,
    file: &FileChange,
    side: usize,
    raw_line: &str,
    focus_id: egui::Id,
) {
    let source = if side == 0 { &file.before } else { &file.after };
    copy_selection(ui, selection, source, side);
    if ui.button("Copy line").clicked() {
        ui.ctx().copy_text(raw_line.to_owned());
        ui.close();
    }
    if ui
        .button(if side == 0 {
            "Copy baseline"
        } else {
            "Copy candidate"
        })
        .clicked()
    {
        ui.ctx().copy_text(source.clone());
        ui.close();
    }
    if ui.button("Select all").clicked() {
        selection.select_all(source, side, focus_id);
        ui.memory_mut(|memory| memory.request_focus(focus_id));
        ui.close();
    }
    ui.separator();
    if ui.button("Copy file path").clicked() {
        ui.ctx().copy_text(file.path.clone());
        ui.close();
    }
}
