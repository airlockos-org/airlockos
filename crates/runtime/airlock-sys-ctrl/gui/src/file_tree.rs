//! Presentation of changed paths; indices always refer to the original review.
use crate::model::FileChange;
use std::collections::{BTreeMap, BTreeSet};

/// Ordered hierarchy of changed paths used to filter and navigate the review.
#[derive(Default)]
pub struct FileTree {
    /// Immutable hierarchy shared by all queries for this review.
    root: Folder,
    /// Filter that produced the cached traversal.
    query: String,
    /// Matching rows in tree order, including children hidden by folding.
    rows: Vec<TreeRow>,
    /// File indices for keyboard navigation, independent of folder expansion.
    matching: Vec<usize>,
}

#[derive(Default)]
struct Folder {
    /// Child directories ordered by their visible path component.
    folders: BTreeMap<String, Folder>,
    /// Leaf labels paired with indices in the review file list.
    files: Vec<(String, usize)>,
    /// Review file indices under this directory, used for filtering and counts.
    descendants: Vec<usize>,
}

/// Folder expansion state or file selection target represented by a tree row.
#[derive(Clone, Copy)]
pub enum RowKind {
    Folder {
        /// Whether this folder is expanded in the current tree view.
        open: bool,
        /// Number of matching descendant files displayed beside the folder.
        count: usize,
    },
    File {
        /// Index in the immutable review file list selected by this row.
        index: usize,
    },
}

/// Flattened tree entry carrying its path, nesting and interaction target.
pub struct TreeRow {
    /// Path component displayed for this file or folder.
    pub label: String,
    /// Full repository-relative path used as stable UI identity.
    pub path: String,
    /// Nesting level controlling indentation in the file tree.
    pub depth: usize,
    /// File selection or folder expansion state represented by this row.
    pub kind: RowKind,
}

impl FileTree {
    /// Build an ordered hierarchy retaining indices into the original review file list.
    pub fn new(files: &[FileChange]) -> Self {
        let mut root = Folder::default();
        for (index, file) in files.iter().enumerate() {
            let mut parts = file.path.split('/').peekable();
            let mut node = &mut root;
            node.descendants.push(index);
            while let Some(part) = parts.next() {
                if parts.peek().is_none() {
                    node.files.push((part.to_owned(), index));
                } else {
                    node = node.folders.entry(part.to_owned()).or_default();
                    node.descendants.push(index);
                }
            }
        }

        root.sort();
        let mut tree = Self {
            root,
            ..Default::default()
        };
        tree.refresh(files, "");
        tree
    }

    /// The review is immutable. Only a changed search needs another traversal.
    pub fn filter(&mut self, files: &[FileChange], query: &str) {
        if self.query != query {
            self.refresh(files, query);
        }
    }

    fn refresh(&mut self, files: &[FileChange], query: &str) {
        self.query.clear();
        self.query.push_str(query);
        let terms: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
        let matching: Vec<_> = files
            .iter()
            .map(|file| {
                if terms.is_empty() {
                    return true;
                }
                let path = file.path.to_lowercase();
                terms.iter().all(|term| path.contains(term))
            })
            .collect();
        self.rows.clear();
        self.root.append("", 0, &matching, &mut self.rows);
        self.matching.clear();
        self.matching
            .extend(self.rows.iter().filter_map(|row| match row.kind {
                RowKind::File { index } => Some(index),
                RowKind::Folder { .. } => None,
            }));
    }

    /// Visit all matching files, even if the next selection will need revealing.
    pub fn matching(&self) -> &[usize] {
        &self.matching
    }

    /// Include nested folders so expanding one parent leaves its children closed.
    pub fn folders(&self) -> BTreeSet<String> {
        self.rows
            .iter()
            .filter_map(|row| match row.kind {
                RowKind::Folder { .. } => Some(row.path.clone()),
                RowKind::File { .. } => None,
            })
            .collect()
    }

    /// Search expands ancestors temporarily. Folding hides a contiguous subtree
    /// without cloning labels or recalculating filter results.
    pub fn visible(&mut self, collapsed: &BTreeSet<String>) -> Vec<&TreeRow> {
        let searching = !self.query.trim().is_empty();
        let mut hidden_below = None;
        let mut visible = Vec::with_capacity(self.rows.len());
        for row in &mut self.rows {
            if hidden_below.is_some_and(|depth| row.depth > depth) {
                continue;
            }
            hidden_below = None;
            if let RowKind::Folder { open, .. } = &mut row.kind {
                *open = searching || !collapsed.contains(&row.path);
                if !*open {
                    hidden_below = Some(row.depth);
                }
            }
            visible.push(&*row);
        }
        visible
    }

    /// Expand ancestors of a selected file without changing other folder states.
    pub fn reveal(&self, files: &[FileChange], index: usize, collapsed: &mut BTreeSet<String>) {
        let path = &files[index].path;
        collapsed.retain(|folder| !path.starts_with(&format!("{folder}/")));
    }
}

impl Folder {
    fn sort(&mut self) {
        self.files.sort_by(|left, right| left.0.cmp(&right.0));
        for folder in self.folders.values_mut() {
            folder.sort();
        }
    }

    fn append(&self, prefix: &str, depth: usize, matching: &[bool], rows: &mut Vec<TreeRow>) {
        for (name, child) in &self.folders {
            let mut path = join(prefix, name);
            let mut label = name.clone();
            let mut folder = child;

            // Compact chains with no files/siblings, as in a source-code explorer.
            while folder.files.is_empty() && folder.folders.len() == 1 {
                let (name, child) = folder.folders.first_key_value().unwrap();
                path = join(&path, name);
                label = join(&label, name);
                folder = child;
            }

            let count = folder
                .descendants
                .iter()
                .filter(|index| matching[**index])
                .count();
            if count == 0 {
                continue;
            }

            rows.push(TreeRow {
                label,
                path: path.clone(),
                depth,
                kind: RowKind::Folder { open: true, count },
            });
            folder.append(&path, depth + 1, matching, rows);
        }

        for (name, index) in &self.files {
            if matching[*index] {
                rows.push(TreeRow {
                    label: name.clone(),
                    path: join(prefix, name),
                    depth,
                    kind: RowKind::File { index: *index },
                });
            }
        }
    }
}

fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Review;

    #[test]
    fn folding_preserves_navigation_and_search_only_temporarily_reveals_children() {
        let mut files = Review::demo().files.clone();
        files.truncate(2);
        files[0].path = "src/z.rs".into();
        files[1].path = "src/a.rs".into();
        let mut tree = FileTree::new(&files);
        let mut collapsed = tree.folders();
        assert_eq!(tree.visible(&collapsed).len(), 1);
        assert_eq!(tree.matching(), [1, 0]);
        tree.filter(&files, "SRC z");
        assert_eq!(tree.visible(&collapsed).len(), 2);
        assert_eq!(tree.matching(), [0]);
        tree.filter(&files, "");
        assert_eq!(tree.visible(&collapsed).len(), 1);
        tree.reveal(&files, 0, &mut collapsed);
        assert_eq!(tree.visible(&collapsed).len(), 3);
    }
}
