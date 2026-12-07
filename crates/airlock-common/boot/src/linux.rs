//! Boot settings written by dom0 and decoded by Linux guest PID 1.

mod words;

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use vstd::{prelude::*, string::StrSliceExecFns};
use words::{join, tokenize};

verus! {

broadcast use vstd::seq_lib::group_seq_properties;

/// The kernel's init selection and Airlock's four early-boot arguments.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    /// First userspace executable selected by the kernel.
    Init,
    /// NixOS system inside the guest store.
    System,
    /// Preferred metadata block device.
    Device,
    /// Mount filesystem type.
    Format,
    /// External data block device.
    Blob,
}

impl Field {
    /// Literal assignment prefix on the kernel command line.
    pub open spec fn spelling(self) -> Seq<char> {
        match self {
            Self::Init => "init="@,
            Self::System => "airlock.system="@,
            Self::Device => "airlock.storedev="@,
            Self::Format => "airlock.storefmt="@,
            Self::Blob => "airlock.storeblobdev="@,
        }
    }

    /// Exact assignment prefix, including the equals sign.
    fn prefix(self) -> (out: &'static str)
        ensures
            out@ == self.spelling(),
    {
        match self {
            Self::Init => "init=",
            Self::System => "airlock.system=",
            Self::Device => "airlock.storedev=",
            Self::Format => "airlock.storefmt=",
            Self::Blob => "airlock.storeblobdev=",
        }
    }
}

spec fn begins(word: Seq<char>, prefix: Seq<char>) -> bool {
    prefix.len() <= word.len() && word.take(prefix.len() as int) == prefix
}

fn strip<'a>(word: &'a str, prefix: &str) -> (out: Option<&'a str>)
    ensures
        out.is_some() == begins(word@, prefix@),
        out.is_some() ==> out.unwrap()@ == word@.skip(prefix@.len() as int),
{
    let n = prefix.unicode_len();
    let len = word.unicode_len();
    if len < n || word.substring_char(0, n) != prefix {
        return None;
    }
    Some(word.substring_char(n, len))
}

/// All occurrences before the first "--", retaining duplicates in command-line order.
spec fn settings(tokens: Seq<Seq<char>>, f: Field) -> Seq<Seq<char>>
    decreases tokens.len(),
{
    if tokens.len() == 0 {
        seq![]
    } else {
        let prev = tokens.drop_last();
        let key = f.spelling();
        if !prev.contains("--"@) && begins(tokens.last(), key) {
            settings(prev, f).push(tokens.last().skip(key.len() as int))
        } else {
            settings(prev, f)
        }
    }
}

proof fn combined(left: Seq<Seq<char>>, right: Seq<Seq<char>>, f: Field)
    ensures
        settings(left + right, f) == settings(left, f) + (if left.contains("--"@) {
            seq![]
        } else {
            settings(right, f)
        }),
    decreases right.len(),
{
    if right.len() > 0 {
        let prev = right.drop_last();
        combined(left, prev, f);
        assert((left + right).drop_last() =~= left + prev);
        assert((left + right).last() == right.last());
        assert((left + prev).contains("--"@) == (left.contains("--"@) || prev.contains("--"@))) by {
            vstd::seq_lib::lemma_seq_concat_contains_all_elements(left, prev, "--"@);
        }
        let value = right.last().skip(f.spelling().len() as int);
        assert((settings(left, f) + settings(prev, f)).push(value) =~= settings(left, f) + settings(
            prev,
            f,
        ).push(value));
    }
}

fn occurrences(tokens: &[String], f: Field) -> (out: (Vec<&str>, bool))
    ensures
        out.0.deep_view() == settings(tokens.deep_view(), f),
        out.1 == tokens.deep_view().contains("--"@),
{
    let mut found = Vec::new();
    let mut stopped = false;
    for token in cursor: tokens.iter()
        invariant
            found.deep_view() == settings(tokens.deep_view().take(cursor.index()), f),
            stopped == tokens.deep_view().take(cursor.index()).contains("--"@),
    {
        let word = token.as_str();
        proof {
            let next = tokens.deep_view().take(cursor.index() + 1);
            assert(next.drop_last() =~= tokens.deep_view().take(cursor.index()));
            assert(next.last() == word@);
            assert(next =~= next.drop_last().push(word@));
        }
        if !stopped {
            if let Some(value) = strip(word, f.prefix()) {
                found.push(value);
            }
            stopped = word == "--";
        }
    }
    assert(tokens.deep_view().take(tokens.len() as int) =~= tokens.deep_view());
    (found, stopped)
}

spec fn values(line: Seq<char>, f: Field) -> Seq<Seq<char>> {
    settings(words::words(line), f)
}

spec fn all_equal(items: Seq<Seq<char>>, value: Seq<char>) -> bool {
    forall|i: int| 0 <= i < items.len() ==> #[trigger] items[i] == value
}

spec fn safe_value(value: Seq<char>) -> bool {
    value.len() > 0 && words::unbroken(value) && !value.contains('\0')
}

fn valid(value: &str) -> (yes: bool)
    ensures
        yes == safe_value(value@),
{
    if value.is_empty() {
        return false;
    }
    for c in it: value.chars()
        invariant
            forall|j: int|
                0 <= j < it.index@ ==> !words::separator(#[trigger] value@[j]) && value@[j] != '\0',
    {
        if words::is_separator(c) || c == '\0' {
            return false;
        }
    }
    true
}

proof fn assignment(key: Field, value: Seq<char>, field: Field)
    requires
        safe_value(value),
    ensures
        ({
            let text = key.spelling() + value;
            &&& words::words(text) == seq![text]
            &&& text != "--"@
            &&& settings(seq![text], field) == if field == key {
                seq![value]
            } else {
                seq![]
            }
        }),
{
    reveal_strlit("init=");
    reveal_strlit("airlock.system=");
    reveal_strlit("airlock.storedev=");
    reveal_strlit("airlock.storefmt=");
    reveal_strlit("airlock.storeblobdev=");
    reveal_strlit("--");
    let prefix = key.spelling();
    let text = prefix + value;
    assert(words::unbroken(prefix));
    assert forall|i: int| 0 <= i < text.len() implies !words::separator(#[trigger] text[i]) by {
        if i >= prefix.len() {
            assert(text[i] == value[i - prefix.len()]);
        }
    }
    words::single(text);
    assert(text.skip(prefix.len() as int) =~= value);
    assert(text.take(prefix.len() as int) =~= prefix);
    assert(text[0] != '-');
    reveal_with_fuel(settings, 2);
    if key != field {
        assert(!begins(text, field.spelling())) by {
            if begins(text, field.spelling()) {
                let other = field.spelling();
                let n = if prefix.len() < other.len() {
                    prefix.len()
                } else {
                    other.len()
                };
                assert(prefix[n - 1] == other[n - 1]);
                assert(prefix.last() == '=' && other.last() == '=');
                assert forall|i: int| 0 <= i < prefix.len() - 1 implies prefix[i] != '=' by {}
                assert forall|i: int| 0 <= i < other.len() - 1 implies other[i] != '=' by {}
                assert(prefix.len() == other.len());
                assert(prefix =~= other);
            }
        }
    }
}

/// Boot arguments specified by dom0 after resolving the guest's store layout.
pub struct Selection<'a> {
    /// Exact system to activate from the mounted Nix store.
    pub system: &'a str,
    /// Metadata device presented to the guest.
    pub device: &'a str,
    /// Filesystem named in the boot declaration.
    pub format: &'a str,
    /// Block device carrying the filesystem's external data.
    pub blob_device: &'a str,
}

impl Selection<'_> {
    spec fn expected(&self, key: Field) -> Seq<char> {
        match key {
            Field::Init => "/sbin/init"@,
            Field::System => self.system@,
            Field::Device => self.device@,
            Field::Format => self.format@,
            Field::Blob => self.blob_device@,
        }
    }

    /// Each required setting has a representable value and every existing occurrence agrees.
    spec fn compatible(&self, base: Seq<char>, f: Field) -> bool {
        safe_value(self.expected(f)) && all_equal(values(base, f), self.expected(f))
    }

    /// Conditions under which the host can encode this selection without overriding a user option.
    pub closed spec fn accepts(&self, base: Seq<char>) -> bool {
        begins(self.system@, "/nix/store/"@) && self.compatible(base, Field::Init)
            && self.compatible(base, Field::System) && self.compatible(base, Field::Device)
            && self.compatible(base, Field::Format) && self.compatible(base, Field::Blob)
    }

    /// Every emitted boot setting is present and can only select the declared value.
    pub closed spec fn selects(&self, line: Seq<char>) -> bool {
        begins(self.system@, "/nix/store/"@) && forall|key: Field| #[trigger]
            values(line, key).len() > 0 && self.compatible(line, key)
    }
}

/// Bind one field, preserving all other decoded values and unrelated command-line text.
fn bind(base: String, key: Field, value: &str) -> (result: Result<String, Field>)
    ensures
        result.is_ok() == (safe_value(value@) && all_equal(values(base@, key), value@)),
        result.is_ok() ==> values(result.unwrap()@, key).len() > 0 && all_equal(
            values(result.unwrap()@, key),
            value@,
        ),
        result.is_ok() ==> forall|other: Field|
            other != key ==> #[trigger] values(result.unwrap()@, other) == values(base@, other),
{
    if !valid(value) {
        return Err(key);
    }
    let tokens = tokenize(&base);
    let (existing, delimiter) = occurrences(&tokens, key);
    assert(existing.deep_view() == values(base@, key));
    for entry in cursor: existing.iter()
        invariant
            existing.deep_view() == values(base@, key),
            forall|j: int| 0 <= j < cursor.index() ==> (#[trigger] existing@[j])@ == value@,
    {
        if *entry != value {
            assert(values(base@, key)[cursor.index()] != value@);
            return Err(key);
        }
    }
    assert(all_equal(values(base@, key), value@));
    if !existing.is_empty() {
        return Ok(base);
    }
    let mut word = key.prefix().to_owned();
    word.push_str(value);
    proof {
        assignment(key, value@, key);
    }
    if base.is_empty() {
        proof {
            words::single(seq![]);
        }
        assert forall|other: Field| other != key implies #[trigger] values(word@, other) == values(
            base@,
            other,
        ) by {
            assignment(key, value@, other);
        }
        return Ok(word);
    }
    // Keep init's arguments untouched. Place missing kernel options before a
    // pre-existing "--"; otherwise append, preserving the usual boot property.

    let out = if delimiter {
        join(&word, &base)
    } else {
        join(&base, &word)
    };
    assert forall|other: Field| #[trigger]
        values(out@, other) == (if other == key {
            seq![value@]
        } else {
            values(base@, other)
        }) by {
        assignment(key, value@, other);
        if delimiter {
            combined(words::words(word@), words::words(base@), other);
        } else {
            combined(words::words(base@), words::words(word@), other);
        }
    }
    Ok(out)
}

impl Selection<'_> {
    /// Complete a guest kernel command line, or identify the first invalid or conflicting setting.
    pub fn encode(&self, base: &str) -> (out: Result<String, Field>)
        ensures
            out.is_ok() == self.accepts(base@),
            out.is_ok() ==> self.selects(out.unwrap()@),
    {
        if strip(self.system, "/nix/store/").is_none() {
            return Err(Field::System);
        }
        let text = bind(base.to_owned(), Field::Init, "/sbin/init")?;
        let text = bind(text, Field::System, self.system)?;
        let text = bind(text, Field::Device, self.device)?;
        let text = bind(text, Field::Format, self.format)?;
        let text = bind(text, Field::Blob, self.blob_device)?;
        assert forall|key: Field| #[trigger]
            values(text@, key).len() > 0 && self.compatible(text@, key) by {
            match key {
                Field::Init => {},
                Field::System => {},
                Field::Device => {},
                Field::Format => {},
                Field::Blob => {},
            }
        }
        Ok(text)
    }
}

/// Guest view of boot settings, including the defaults used by older boot images.
pub struct GuestBoot {
    /// NixOS system directory whose activation and init executables should run.
    pub system: String,
    /// Preferred store metadata device; omission enables ordinary device discovery.
    pub device: Option<String>,
    /// Requested store filesystem.
    pub format: String,
    /// Device carrying the external filesystem data.
    pub blob_device: String,
}

spec fn first_value(tokens: Seq<Seq<char>>, key: Field) -> Option<Seq<char>> {
    let items = settings(tokens, key);
    if items.len() == 0 {
        None
    } else {
        Some(items[0])
    }
}

proof fn selected(s: Selection, line: Seq<char>, key: Field)
    requires
        s.selects(line),
    ensures
        first_value(words::words(line), key) == Some(s.expected(key)),
        safe_value(s.expected(key)),
{
    assert(values(line, key).len() > 0);
    assert(s.compatible(line, key));
}

fn first(tokens: &[String], key: Field) -> (out: Option<String>)
    ensures
        out.deep_view() == first_value(tokens.deep_view(), key),
{
    let (found, _) = occurrences(tokens, key);
    if found.is_empty() {
        None
    } else {
        Some(found[0].to_owned())
    }
}

impl GuestBoot {
    /// Read the options available to PID 1. For legacy lines the first occurrence wins.
    pub fn parse(line: &str) -> (out: Result<Self, &'static str>)
        ensures
            forall|s: Selection| #[trigger]
                s.selects(line@) ==> out.is_ok() && out.unwrap().system@ == s.system@
                    && out.unwrap().device.deep_view() == Some(s.device@) && out.unwrap().format@
                    == s.format@ && out.unwrap().blob_device@ == s.blob_device@,
    {
        let tokens = tokenize(line);
        assert forall|s: Selection| #[trigger] s.selects(line@) implies first_value(
            tokens.deep_view(),
            Field::System,
        ) == Some(s.system@) && first_value(tokens.deep_view(), Field::Device) == Some(s.device@)
            && first_value(tokens.deep_view(), Field::Blob) == Some(s.blob_device@) && first_value(
            tokens.deep_view(),
            Field::Format,
        ) == Some(s.format@) && s.device@.len() > 0 && begins(s.system@, "/nix/store/"@) by {
            selected(s, line@, Field::System);
            selected(s, line@, Field::Device);
            selected(s, line@, Field::Format);
            selected(s, line@, Field::Blob);
        }
        let Some(system) = first(&tokens, Field::System) else {
            return Err("missing airlock.system");
        };
        if strip(&system, "/nix/store/").is_none() {
            return Err("airlock.system must point into /nix/store");
        }
        let device = match first(&tokens, Field::Device) {
            Some(value) if !value.is_empty() => Some(value),
            _ => None,
        };
        let format = first(&tokens, Field::Format).unwrap_or("erofs".to_owned());
        let blob_device = first(&tokens, Field::Blob).unwrap_or("/dev/xvdf".to_owned());
        Ok(Self { system, device, format, blob_device })
    }
}

} // verus!

impl core::fmt::Display for Field {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.prefix().trim_end_matches('='))
    }
}
