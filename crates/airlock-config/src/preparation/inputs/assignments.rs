//! Recognize independent assignments without interpreting any package.
//! Unsupported syntax always delegates the complete snapshot to Nix.
//! Keep the scan iterative so nested sets never consume the call stack.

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

type Tokens<'list, 'source> = &'list [&'source str];

/// Consume a closed list and its terminator. An expression inside a list
/// invalidates the entire module, even when the expression is unchanged.
fn list<'a, 's>(tokens: Tokens<'a, 's>, allowed: impl Fn(&str) -> bool) -> Option<Tokens<'a, 's>> {
    let items = tokens.strip_prefix(&["["])?;
    let end = items.iter().position(|t| *t == "]")?;
    items[..end]
        .iter()
        .all(|word| allowed(word))
        .then_some(())?;
    items[end + 1..].strip_prefix(&[";"])
}

fn packages<'a, 's>(tokens: Tokens<'a, 's>) -> Option<Tokens<'a, 's>> {
    match tokens.strip_prefix(&["with", "pkgs", ";"]) {
        Some(items) => list(items, package),
        None => list(tokens, |item| {
            item.strip_prefix("pkgs.").is_some_and(package)
        }),
    }
}

/// Exclude only a single, top-level application assignment. Keep every token
/// of all other options, including both delimiters of each nested set.
pub(super) fn system_tokens(source: &str) -> Option<Vec<&str>> {
    let tokens = tokens(source)?;
    let mut rest = tokens.strip_prefix(&["{", "pkgs", ",", "...", "}", ":", "{"])?;
    let mut system = Vec::new();
    let mut saw_applications = false;
    let mut depth = 0usize;
    while rest != ["}"] {
        let start = rest;
        match rest {
            ["}", ";", tail @ ..] => {
                depth = depth.checked_sub(1)?;
                rest = tail;
            }
            ["airlock.applications", "=", tail @ ..] if depth == 0 && !saw_applications => {
                rest = packages(tail)?;
                saw_applications = true;
                continue;
            }
            [key, "=", value @ ..] if key.split('.').all(identifier) => {
                if depth == 0
                    && !matches!(
                        key.split('.').next()?,
                        "services" | "networking" | "environment"
                    )
                {
                    return None;
                }
                rest = match value {
                    _ if *key == "environment.systemPackages" => packages(value)?,
                    ["{", tail @ ..] => {
                        depth += 1;
                        tail
                    }
                    ["[", ..] => list(value, literal)?,
                    [word, ";", tail @ ..] if literal(word) => tail,
                    _ => return None,
                };
            }
            _ => return None,
        }
        system.extend_from_slice(&start[..start.len() - rest.len()]);
    }
    (depth == 0).then_some(system)
}
