//! Classify reviewed authoring inputs before generating any files. Nix remains
//! the evaluator. A module outside this small, closed language can observe peer
//! files, the checkout path or its revision, so it disables reuse for the machine.
use super::{Inventory, Result};
use airlock_nix_core::identity::{GuestName, LockHash};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path};

pub(super) const FILE: &str = "generated/evaluation-inputs.json";

/// Relative to a fixed compiler, platform, flake lock and image input set.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inputs {
    /// Every authored file except Git provenance and independently classified VM modules.
    pub shared: LockHash,
    /// Local module inputs, including the distinction between present and missing files.
    pub guests: BTreeMap<GuestName, Module>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Module {
    /// All tokens except the optional, independent personal application list.
    pub system: LockHash,
    /// Exact module contents. Only Nix resolves the actual package values.
    file: LockHash,
}

impl Module {
    pub(super) fn empty() -> Self {
        Self {
            system: hash(b"[]"),
            file: hash(b""),
        }
    }
}

fn hash(bytes: &[u8]) -> LockHash {
    format!("{digest:x}", digest = Sha256::digest(bytes))
        .parse()
        .expect("SHA-256 hex")
}

pub(super) fn capture(directory: &Path) -> Result<Option<Inputs>> {
    let inventory = Inventory::read(directory)?;
    let mut shared = BTreeMap::new();
    let mut guests = BTreeMap::new();
    for name in inventory.files.keys() {
        if name == "airlock-source.json" {
            continue;
        }
        let path = directory.join(name);
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(path)?;
        if let Some(module) = name.strip_prefix("vms/") {
            let Some(guest) = module
                .strip_suffix(".nix")
                .and_then(|s| s.parse::<GuestName>().ok())
            else {
                return Ok(None);
            };
            let Some(inputs) = std::str::from_utf8(&bytes).ok().and_then(classify) else {
                return Ok(None);
            };
            guests.insert(guest, inputs);
        } else {
            // Nix observes the executable bit, independent of the checkout's umask.
            shared.insert(name, (metadata.permissions().mode() & 0o100, hash(&bytes)));
        }
    }
    let directories: Vec<_> = inventory
        .directories
        .iter()
        .filter(|dir| dir.as_str() != "vms")
        .collect();
    Ok(Some(Inputs {
        shared: hash(&serde_json::to_vec(&(shared, directories))?),
        guests,
    }))
}

/// Recognize plain option assignments only. In particular, no imports, paths,
/// interpolation, functions, config references or computed package expressions.
/// Whitespace and comments may separate tokens but never join them.
fn tokens(mut source: &str) -> Option<Vec<&str>> {
    let mut result = Vec::new();
    while !source.is_empty() {
        let n = match source.as_bytes()[0] {
            b' ' | b'\n' | b'\r' | b'\t' => {
                source = &source[1..];
                continue;
            }
            b'#' => {
                source = source.split_once('\n').map_or("", |(_, rest)| rest);
                continue;
            }
            b'"' => {
                let end = source[1..].find('"')? + 1;
                if source[1..end].contains(['$', '\\', '\n']) {
                    return None;
                }
                end + 1
            }
            b'{' | b'}' | b'[' | b']' | b'=' | b';' | b',' | b':' => 1,
            _ if source.starts_with("...") => 3,
            _ => {
                let length = source
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
                    .count();
                if length == 0 {
                    return None;
                }
                length
            }
        };
        result.push(&source[..n]);
        source = &source[n..];
    }
    Some(result)
}

fn identifier(word: &str) -> bool {
    word.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

/// Do not mistake Nix keywords, primops or expressions for package names.
fn package(name: &str) -> bool {
    name.split('.').all(|word| {
        identifier(word)
            && !word.starts_with("__")
            && !matches!(
                word,
                "assert"
                    | "if"
                    | "then"
                    | "else"
                    | "with"
                    | "let"
                    | "in"
                    | "rec"
                    | "inherit"
                    | "or"
                    | "import"
                    | "builtins"
                    | "true"
                    | "false"
                    | "null"
            )
    })
}

fn literal(word: &str) -> bool {
    matches!(word, "true" | "false")
        || word.starts_with('"')
        || word.bytes().all(|b| b.is_ascii_digit())
}

fn classify(source: &str) -> Option<Module> {
    let tokens = tokens(source)?;
    let mut rest = tokens.strip_prefix(&["{", "pkgs", ",", "...", "}", ":", "{"])?;
    let mut system = Vec::new();
    let mut saw_applications = false;
    let mut depth = 0;
    while rest != ["}"] {
        if let Some(tail) = rest.strip_prefix(&["}", ";"]) {
            if depth == 0 {
                return None;
            }
            depth -= 1;
            system.extend_from_slice(&rest[..2]);
            rest = tail;
            continue;
        }
        let [key, "=", tail @ ..] = rest else {
            return None;
        };
        if !key.split('.').all(identifier) {
            return None;
        }
        let mut value = tail;
        let application = depth == 0 && *key == "airlock.applications";
        if application || *key == "environment.systemPackages" {
            let scoped = value.starts_with(&["with", "pkgs", ";"]);
            let list = value
                .strip_prefix(&["with", "pkgs", ";"])
                .unwrap_or(value)
                .strip_prefix(&["["])?;
            let end = list.iter().position(|t| *t == "]")?;
            for item in &list[..end] {
                let name = if scoped {
                    *item
                } else {
                    item.strip_prefix("pkgs.")?
                };
                if !package(name) {
                    return None;
                }
            }
            value = list[end + 1..].strip_prefix(&[";"])?;
            if application && std::mem::replace(&mut saw_applications, true) {
                return None;
            }
        } else {
            // No other option may define or merge the independent application list.
            if !matches!(
                key.split('.').next()?,
                "services" | "networking" | "environment"
            ) && depth == 0
            {
                return None;
            }
            value = match value {
                ["{", more @ ..] => {
                    depth += 1;
                    more
                }
                ["[", items @ ..] => {
                    let end = items.iter().position(|t| *t == "]")?;
                    if !items[..end].iter().all(|item| literal(item)) {
                        return None;
                    }
                    items[end + 1..].strip_prefix(&[";"])?
                }
                [v, ";", more @ ..] if literal(v) => more,
                _ => return None,
            };
        }
        if !application {
            system.extend_from_slice(&rest[..rest.len() - value.len()]);
        }
        rest = value;
    }
    (depth == 0).then(|| Module {
        system: hash(&serde_json::to_vec(&system).expect("token array")),
        file: hash(source.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_selection_preserves_other_options() {
        let module = |body: &str| classify(&format!("{{ pkgs, ... }}: {{ {body} }}")).unwrap();
        let base = module("services.foo = { enable = true; };");
        let installed = module(
            "airlock.applications = with pkgs; [ firefox ]; # ok\n services.foo = { enable = true; };",
        );
        assert_eq!(base.system, installed.system);
        assert_ne!(installed, base);
        assert_ne!(base.system, module("services.foo.enable = false;").system);
        assert_ne!(
            base.system,
            module("environment.systemPackages = with pkgs; [ firefox ];").system
        );
    }

    #[test]
    fn arbitrary_or_ambiguous_modules_require_full_evaluation() {
        for body in [
            "imports = [ ./other.nix ];",
            "services.x = config.y;",
            r#"services.x = "${builtins.readFile ./value}";"#,
            "airlock.applications = with pkgs; [ (import ./x.nix) ];",
            "airlock.applications = with pkgs; [ ]; airlock.applications = with pkgs; [ ];",
            "services.foo = { enable = true;",
            "/* */",
            "services.x = [ ../x ];",
            "airlock.applications = with pkgs; [ firefox or chromium ];",
            "airlock.applications = with pkgs; [ __curPos ];",
        ] {
            assert!(
                classify(&format!("{{ pkgs, ... }}: {{ {body} }}")).is_none(),
                "{body}"
            );
        }
    }

    #[test]
    fn only_known_local_inputs_are_separable() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let shared = root.join("machine.rs");
        fs::write(&shared, "content")?;
        let base = capture(root)?.unwrap();
        fs::write(root.join("airlock-source.json"), "new revision")?;
        fs::create_dir(root.join("vms"))?;
        let guest = root.join("vms/usr-home.nix");
        fs::write(
            &guest,
            "{ pkgs, ... }: { airlock.applications = [ pkgs.firefox ]; }",
        )?;
        let selected = capture(root)?.unwrap();
        assert_eq!(selected.shared, base.shared);
        assert_ne!(selected.guests, base.guests);
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755))?;
        assert_ne!(capture(root)?.unwrap().shared, base.shared);
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o644))?;
        fs::write(&shared, "different")?;
        assert_ne!(capture(root)?.unwrap().shared, base.shared);

        fs::write(&guest, "{ pkgs, ... }: { imports = [ ./other.nix ]; }")?;
        assert!(capture(root)?.is_none());
        fs::remove_file(&guest)?;
        fs::write(root.join("vms/extra"), "input")?;
        assert!(capture(root)?.is_none());
        fs::remove_file(root.join("vms/extra"))?;
        std::os::unix::fs::symlink(shared, guest)?;
        assert!(capture(root)?.is_none());
        Ok(())
    }
}
