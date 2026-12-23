//! Align source changes, navigate hunks and render selectable diff panes.

mod cell;

use super::*;
use cell::{code_cell, copy_selection};

/// One syntax-highlighted source line with its original identity and diff status.
struct CodeLine {
    /// One-based source line number displayed in the gutter.
    number: usize,
    /// UTF-8 byte offset of this line in its original source.
    source_start: usize,
    /// Syntax-highlighted text layout prepared for the source line.
    job: egui::text::LayoutJob,
    /// Diff tag controlling added, removed or unchanged line styling.
    kind: ChangeTag,
}

/// Aligned baseline and candidate cells occupying one row in the source view.
pub(super) struct DiffRow {
    /// Baseline line, absent for an unpaired addition.
    left: Option<CodeLine>,
    /// Candidate line, absent for an unpaired deletion.
    right: Option<CodeLine>,
}

/// Build syntax and inline emphasis only for the selected file, using
/// the exact line alignment that produced its review counts.
pub(super) fn rows(file: &FileChange) -> Vec<DiffRow> {
    let starts = |source: &str| {
        let mut offset = 0;
        source
            .split_inclusive('\n')
            .map(|line| {
                let start = offset;
                offset += line.len();
                start
            })
            .collect::<Vec<_>>()
    };

    let before_starts = starts(&file.before);
    let after_starts = starts(&file.after);
    let before_syntax = syntax::highlight(&file.path, &file.before);
    let after_syntax = syntax::highlight(&file.path, &file.after);
    let diff = TextDiff::configure()
        .timeout(std::time::Duration::from_millis(250))
        .diff_lines(&file.before, &file.after);

    let mut result = Vec::new();
    for op in &file.operations {
        let mut deleted = Vec::new();
        let mut inserted = Vec::new();
        for change in diff.iter_inline_changes(op) {
            let segments = change
                .iter_strings_lossy()
                .map(|(emphasized, value)| {
                    (
                        emphasized,
                        value.trim_end_matches('\n').replace('\t', "    "),
                    )
                })
                .collect::<Vec<_>>();
            let highlighted = if let Some(index) = change.old_index() {
                &before_syntax[index]
            } else {
                &after_syntax[change.new_index().unwrap()]
            };
            let line = CodeLine {
                number: change.old_index().or(change.new_index()).unwrap_or(0) + 1,
                source_start: if let Some(index) = change.old_index() {
                    before_starts[index]
                } else {
                    after_starts[change.new_index().unwrap()]
                },
                job: syntax::diff_line(highlighted, &segments, change.tag()),
                kind: change.tag(),
            };
            match change.tag() {
                ChangeTag::Equal => {
                    let right = CodeLine {
                        number: change.new_index().unwrap_or(0) + 1,
                        source_start: after_starts[change.new_index().unwrap()],
                        job: after_syntax[change.new_index().unwrap()].clone(),
                        kind: ChangeTag::Equal,
                    };
                    result.push(DiffRow {
                        left: Some(line),
                        right: Some(right),
                    });
                }
                ChangeTag::Delete => deleted.push(line),
                ChangeTag::Insert => inserted.push(line),
            }
        }

        let count = deleted.len().max(inserted.len());
        let mut deleted = deleted.into_iter();
        let mut inserted = inserted.into_iter();
        for _ in 0..count {
            result.push(DiffRow {
                left: deleted.next(),
                right: inserted.next(),
            });
        }
    }

    result
}

impl Controller {
    pub(super) fn select_file(&mut self, index: usize) {
        if self.selected != index {
            self.selected = index;
            self.source_selection = SourceSelection::default();
            self.diff_rows = rows(&self.review.files[index]);
        }

        self.active_section = self.sections.iter().position(|(file, _)| *file == index);
        self.scroll_to_section = None;
        self.tab = Tab::Source;
    }

    pub(super) fn navigate_section(&mut self, forward: bool) {
        let Some(index) =
            adjacent_section(&self.sections, self.active_section, self.selected, forward)
        else {
            return;
        };

        let (file, section) = self.sections[index];
        if file != self.selected {
            self.select_file(file);
            // Navigation covers the complete review, including filtered files.
            self.filter.clear();
            self.file_tree
                .reveal(&self.review.files, file, &mut self.collapsed_folders);
            self.scroll_to_selection = true;
        }

        self.active_section = Some(index);
        self.scroll_to_section = Some(section.first_change);
    }

    pub(super) fn section_toolbar(&mut self, ui: &mut egui::Ui) {
        icons::row(ui, |ui| {
            let previous =
                adjacent_section(&self.sections, self.active_section, self.selected, false)
                    .is_some();
            let next = adjacent_section(&self.sections, self.active_section, self.selected, true)
                .is_some();
            if icons::button(
                ui,
                Icon::Previous,
                "Previous diff section (Shift+F7)",
                previous,
            )
            .clicked()
            {
                self.navigate_section(false);
            }
            if icons::button(ui, Icon::Next, "Next diff section (F7)", next).clicked() {
                self.navigate_section(true);
            }

            let counter = self.active_section.map_or_else(
                || format!("{count} diff sections", count = self.sections.len()),
                |index| {
                    format!(
                        "Section {number} of {count}",
                        number = index + 1,
                        count = self.sections.len()
                    )
                },
            );
            ui.label(RichText::new(counter).size(12.0).color(MUTED));

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if icons::button(ui, Icon::CollapseAll, "Reset to 3 lines of context", true)
                    .clicked()
                {
                    self.context_views[self.selected].reset();
                    self.source_selection = SourceSelection::default();
                    self.scroll_to_section = self
                        .active_section
                        .map(|index| self.sections[index].1.first_change);
                }
                if icons::button(ui, Icon::ExpandAll, "Show entire file", true).clicked() {
                    self.context_views[self.selected].show_all();
                }
            });
        });
    }

    pub(super) fn source(&mut self, ui: &mut egui::Ui) {
        if !self.review.files.is_empty() {
            self.section_toolbar(ui);
        }

        let Some(file) = self.review.files.get(self.selected) else {
            ui.centered_and_justified(|ui| {
                ui.label("No source changes between these commits.");
            });
            return;
        };

        if !file_header(ui, file, &self.source_selection) {
            return;
        }
        let view = &self.context_views[self.selected];
        let column_width = column_width(ui, view, &self.diff_rows);

        // Keep selection focus alive when its starting row scrolls out of the virtual list.
        let focus_ids = [0, 1].map(|side| ui.id().with(("source-selection", self.selected, side)));
        for id in focus_ids {
            ui.interact(
                egui::Rect::NOTHING,
                id,
                egui::Sense::focusable_noninteractive(),
            );
        }
        self.source_selection
            .keyboard(ui, [&file.before, &file.after]);

        let entries = &view.entries;
        let active_range = self.active_section.map(|index| {
            let section = self.sections[index].1;
            section.start..section.end
        });
        let target = self.scroll_to_section.take().and_then(|row| {
            entries
                .iter()
                .position(|entry| *entry == DisplayRow::Source(row))
        });

        let mut expansion = None;
        let scroll = ui
            .scope(|ui| {
                // show_rows includes item spacing in its row stride. Code has no gaps.
                ui.spacing_mut().item_spacing.y = 0.0;
                let mut area = egui::ScrollArea::both()
                    .id_salt(("source", self.selected))
                    .auto_shrink([false, false]);
                if let Some(index) = target {
                    area = area.vertical_scroll_offset(
                        (index as f32 * syntax::LINE_HEIGHT - ui.available_height() / 3.0).max(0.0),
                    );
                }
                area.show_rows(ui, syntax::LINE_HEIGHT, entries.len(), |ui, range| {
                    ui.set_min_width(column_width * 2.0);
                    for index in range {
                        let source_index = match entries[index] {
                            DisplayRow::Gap { start, end } => {
                                if let Some(all) = ui
                                    .push_id((self.selected, start, end), |ui| {
                                        context_gap(ui, start, end, column_width * 2.0)
                                    })
                                    .inner
                                {
                                    expansion = Some((start, end, all));
                                }
                                continue;
                            }
                            DisplayRow::Source(row) => row,
                        };
                        let row = &self.diff_rows[source_index];
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            let active = active_range
                                .as_ref()
                                .is_some_and(|range| range.contains(&source_index));
                            for (side, line) in [row.left.as_ref(), row.right.as_ref()]
                                .into_iter()
                                .enumerate()
                            {
                                ui.push_id((self.selected, source_index, side), |ui| {
                                    code_cell(
                                        ui,
                                        line,
                                        column_width,
                                        side,
                                        (focus_ids[side], active),
                                        file,
                                        &mut self.source_selection,
                                    );
                                });
                            }
                        });
                    }
                })
            })
            .inner;

        if let Some((start, end, all)) = expansion {
            self.context_views[self.selected].expand(start, end, all);
            ui.ctx().request_repaint();
        }

        finish_drag(ui, &mut self.source_selection, scroll);
    }
}

/// An opaque file has object identities to inspect but no selectable diff.
fn file_header(ui: &mut egui::Ui, file: &FileChange, selection: &SourceSelection) -> bool {
    ui.horizontal(|ui| {
        copyable_label(
            ui,
            RichText::new(visible_path(&file.path)).strong().monospace(),
            &file.path,
        );
        ui.label(RichText::new(format!("+{count}", count = file.additions)).color(GREEN));
        ui.label(RichText::new(format!("−{count}", count = file.deletions)).color(RED));
    });
    if file.old_mode != file.new_mode {
        ui.label(
            RichText::new(format!(
                "File mode: {before} -> {after}",
                before = file.old_mode.as_deref().unwrap_or("absent"),
                after = file.new_mode.as_deref().unwrap_or("absent")
            ))
            .color(ACCENT),
        );
    }

    if let Some(reason) = &file.opaque {
        ui.label(RichText::new(reason).color(RED));
        ui.monospace(format!(
            "Before object: {object}",
            object = file.old_oid.as_deref().unwrap_or("absent")
        ));
        ui.monospace(format!(
            "After object:  {object}",
            object = file.new_oid.as_deref().unwrap_or("absent")
        ));
        return false;
    }

    ui.separator();
    for (label, content) in [("Baseline", &file.before), ("Candidate", &file.after)] {
        if !content.is_empty() && !content.ends_with('\n') {
            ui.label(
                RichText::new(format!("{label} has no final newline"))
                    .color(MUTED)
                    .size(12.0),
            );
        }
    }

    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.columns(2, |columns| {
            for (side, (label, color)) in [("Baseline", MUTED), ("Candidate", ACCENT)]
                .into_iter()
                .enumerate()
            {
                column_header(&mut columns[side], label, color, file, side, selection);
            }
        });
    });

    true
}

fn column_width(ui: &mut egui::Ui, view: &ContextView, rows: &[DiffRow]) -> f32 {
    let available = ui.available_width();
    let max_chars = view.max_width(|index| {
        let row = &rows[index];
        [&row.left, &row.right]
            .into_iter()
            .flatten()
            .map(|line| line.job.text.chars().count())
            .max()
            .unwrap_or_default()
    });
    let character_width =
        ui.fonts_mut(|fonts| fonts.glyph_width(&FontId::monospace(syntax::FONT_SIZE), ' '));

    (available / 2.0).max(max_chars as f32 * character_width + syntax::TEXT_LEFT + 16.0)
}

fn finish_drag(
    ui: &egui::Ui,
    selection: &mut SourceSelection,
    scroll: egui::scroll_area::ScrollAreaOutput<()>,
) {
    if selection.dragging
        && let Some(pointer) = ui.input(|input| input.pointer.interact_pos())
        && pointer.x >= scroll.inner_rect.left()
        && pointer.x <= scroll.inner_rect.right()
    {
        let edge = 18.0;
        let delta = if pointer.y < scroll.inner_rect.top() + edge {
            pointer.y - (scroll.inner_rect.top() + edge)
        } else if pointer.y > scroll.inner_rect.bottom() - edge {
            pointer.y - (scroll.inner_rect.bottom() - edge)
        } else {
            0.0
        };
        if delta != 0.0 {
            let mut state = scroll.state;
            let elapsed = ui.input(|input| input.stable_dt).min(0.05);
            state.offset.y = (state.offset.y + delta.clamp(-60.0, 60.0) * elapsed * 12.0).clamp(
                0.0,
                (scroll.content_size.y - scroll.inner_rect.height()).max(0.0),
            );
            state.store(ui.ctx(), scroll.id);
            ui.ctx().request_repaint();
        }
    }

    if !ui.input(|input| input.pointer.primary_down()) {
        selection.dragging = false;
    }
}

fn column_header(
    ui: &mut egui::Ui,
    label: &str,
    color: Color32,
    file: &FileChange,
    side: usize,
    selection: &SourceSelection,
) {
    let source = if side == 0 { &file.before } else { &file.after };
    icons::row(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(
            RichText::new(label.to_uppercase())
                .color(color)
                .size(11.0)
                .strong(),
        );
        let (response, _) =
            egui::containers::menu::MenuButton::from_button(icons::control()).ui(ui, |ui| {
                copy_selection(ui, selection, source, side);
                if ui.button("Copy file contents").clicked() {
                    ui.ctx().copy_text(source.clone());
                    ui.close();
                }
                ui.separator();
                if ui.button("Copy file path").clicked() {
                    ui.ctx().copy_text(file.path.clone());
                    ui.close();
                }
            });
        icons::decorate(ui, response, Icon::More, &format!("{label} file actions"));
    });
}

fn context_gap(ui: &mut egui::Ui, start: usize, end: usize, width: f32) -> Option<bool> {
    let mut expand = None;
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(width, syntax::LINE_HEIGHT), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, PANEL);
    ui.painter()
        .hline(rect.x_range(), rect.top(), Stroke::new(1.0_f32, BORDER));
    ui.painter()
        .hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, BORDER));

    // Keep controls inside the visible viewport even when long code scrolls horizontally.
    let visible = rect.intersect(ui.clip_rect());
    ui.scope_builder(egui::UiBuilder::new().max_rect(visible), |ui| {
        ui.spacing_mut().interact_size.y = syntax::LINE_HEIGHT;
        ui.spacing_mut().button_padding.y = 0.0;
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.add_space(8.0);
            if ui
                .add(
                    egui::Button::new(
                        RichText::new(format!(
                            "{count} unchanged {unit}",
                            count = end - start,
                            unit = if end - start == 1 { "line" } else { "lines" }
                        ))
                        .color(MUTED)
                        .size(12.0),
                    )
                    .frame(false),
                )
                .on_hover_text("Reveal up to 20 more lines next to each surrounding change")
                .clicked()
            {
                expand = Some(false);
            }
            let response = ui.add(icons::control().min_size(Vec2::splat(syntax::LINE_HEIGHT)));
            if icons::decorate(
                ui,
                response,
                Icon::ExpandAll,
                "Show this entire unchanged section",
            )
            .clicked()
            {
                expand = Some(true);
            }
        });
    });

    expand
}
