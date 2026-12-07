//! Exact Qubes settings-read permissions for one installed machine profile.
//! The fixed tables define role permissions. Source declarations and route patterns
//! stay separate so Verus can compare the compiler output to the declared reads.

use vstd::prelude::*;
use vstd::string::StrSliceExecFns;

verus! {

broadcast use {vstd::string::group_string_axioms, vstd::seq_lib::group_seq_properties};

/// Audited Qubes method and argument for a role.
pub type RoleMethod = (&'static str, &'static str);

/// Operations for one explicitly managed VM. Qubes filters the global list and events by target.
pub const MANAGER: [RoleMethod; 19] = [
    ("admin.vm.List", "+"),
    ("admin.Events", "*"),
    ("admin.vm.Stats", "+"),
    ("admin.vm.CurrentState", "+"),
    ("admin.vm.property.List", "+"),
    ("admin.vm.property.Get", "*"),
    ("admin.vm.property.GetAll", "+"),
    ("admin.vm.property.Help", "*"),
    ("admin.vm.property.GetDefault", "*"),
    ("admin.vm.feature.List", "+"),
    ("admin.vm.feature.Get", "*"),
    ("admin.vm.feature.CheckWithTemplate", "*"),
    ("admin.vm.feature.CheckWithNetvm", "*"),
    ("admin.vm.feature.CheckWithAdminVM", "*"),
    ("admin.vm.tag.List", "+"),
    ("admin.vm.volume.List", "+"),
    ("admin.vm.volume.Info", "*"),
    ("admin.vm.volume.ListSnapshots", "*"),
    ("admin.vm.firewall.Get", "+"),
];

/// Desktop-wide Qubes Manager queries addressed to dom0, separate from guest targets.
pub const GLOBAL: [RoleMethod; 24] = [
    ("admin.vm.List", "+"),
    ("admin.Events", "*"),
    ("admin.label.Get", "*"),
    ("admin.label.Index", "*"),
    ("admin.label.List", "+"),
    ("admin.vm.feature.Get", "+internal"),
    ("admin.vm.feature.Get", "+servicevm"),
    ("admin.vm.property.Get", "*"),
    ("admin.vm.property.GetAll", "+"),
    ("admin.vm.property.List", "+"),
    ("admin.vm.property.GetDefault", "*"),
    ("admin.vm.CurrentState", "+"),
    ("admin.vm.volume.List", "+"),
    ("admin.vm.device.pci.Available", "+"),
    ("admin.vm.device.mic.Available", "+"),
    ("admin.property.List", "+"),
    ("admin.property.Get", "*"),
    ("admin.property.GetAll", "+"),
    ("admin.property.GetDefault", "*"),
    ("admin.pool.List", "+"),
    ("admin.pool.Info", "*"),
    ("admin.pool.UsageDetails", "*"),
    ("admin.pool.ListDrivers", "+"),
    ("admin.vmclass.List", "+"),
];

/// Operations used by the Airlock app menu and session readiness for an assigned display.
pub const DESKTOP: [RoleMethod; 10] = [
    ("admin.vm.List", "+"),
    ("admin.vm.CurrentState", "+"),
    ("admin.vm.tag.List", "+"),
    ("admin.vm.property.Get", "+guivm"),
    ("admin.vm.property.Get", "+label"),
    ("admin.vm.property.Get", "+uuid"),
    ("admin.vm.property.Get", "+auto_cleanup"),
    ("admin.vm.feature.Get", "+internal"),
    ("admin.vm.feature.Get", "+menu-items"),
    (
        "admin.vm.feature.Get",
        "+supported-rpc.airlock.AppSessionReady",
    ),
];

/// Read authority for one named guest target.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord))]
#[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), serde(rename_all = "kebab-case", deny_unknown_fields))]
pub enum SettingsRead {
    /// One Qubes property by its literal name.
    Property(String),
    /// One Qubes feature by its literal name.
    Feature(String),
    /// Current power and runtime state.
    CurrentState,
    /// Qubes Manager's bulk read, inventory and event operations for this target.
    Manager,
}

impl SettingsRead {
    /// Exact field grammar for literal Qubes arguments.
    pub open spec fn admissible(&self) -> bool {
        match self {
            Self::Property(key) | Self::Feature(key) =>
                key@.len() <= 127 && crate::ipc_policy::literal(key@, false),
            _ => true,
        }
    }

    /// Reject wildcard, empty, non-ASCII and overlong fields before rendering any rules.
    pub fn valid(&self) -> (yes: bool)
        ensures yes == self.admissible(),
    {
        match self {
            Self::Property(key) | Self::Feature(key) => {
                let text = key.as_str();
                text.unicode_len() <= 127 && crate::ipc_policy::literal_exec(text, false)
            }
            _ => true,
        }
    }
}

/// Direct projections of the machine's profile. A clipboard retains its entire participant list.
pub enum Declaration<'a> {
    /// Queries sent to dom0 by the primary desktop.
    Global,
    /// Guest name and its effective GUI provider.
    Display(&'a str, Option<&'a str>),
    /// Declared reader, guest target and scope.
    Grant(&'a str, &'a str, &'a SettingsRead),
    /// GUI, service and the complete declared clipboard membership.
    Clipboard(&'a str, &'a str, Vec<&'a str>),
}

/// An exact Qubes pattern. The adapter sorts and deduplicates these for publication.
#[cfg_attr(not(verus_keep_ghost), derive(Debug, PartialEq, Eq, PartialOrd, Ord))]
#[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), derive(serde::Serialize))]
pub struct ReadRoute<'a> {
    /// Authenticated source guest.
    pub reader: &'a str,
    /// Destination in the original request, before redirect to dom0.
    pub target: &'a str,
    /// Full read-only service name.
    pub method: &'static str,
    /// Literal '+field', empty '+', or a role's explicit whole-method wildcard.
    pub argument: String,
}

/// Wire-level meaning compared by content, independent of Rust addresses and insertion order.
pub type Pattern = (Seq<char>, Seq<char>, Seq<char>, Seq<char>);

impl View for ReadRoute<'_> {
    type V = Pattern;

    open spec fn view(&self) -> Pattern {
        (self.reader@, self.target@, self.method@, self.argument@)
    }
}

impl ReadRoute<'_> {
    /// Render an allow using exactly the verified pattern, with the fixed Qubes admin redirect.
    pub fn allow_line(&self) -> (text: String)
        ensures text@ == self.method@ + " "@ + self.argument@ + " "@ + self.reader@
            + " "@ + self.target@ + " allow target=dom0\n"@,
    {
        proof {
            reveal_strlit(" ");
            assert(" "@ =~= seq![' ']);
        }
        let mut text = self.method.to_string();
        text.push(' ');
        text.push_str(self.argument.as_str());
        text.push(' ');
        text.push_str(self.reader);
        text.push(' ');
        text.push_str(self.target);
        text.push_str(" allow target=dom0\n");
        text
    }
}

/// Active guest membership in this installed profile.
pub open spec fn present(names: Seq<&str>, name: &str) -> bool {
    exists |i:int| 0 <= i < names.len() && #[trigger] names[i]@ == name@
}

fn contains(names: &[&str], name: &str) -> (yes: bool)
    ensures yes == present(names@, name),
{
    let mut i = 0;
    while i < names.len()
        invariant i <= names.len(), forall |j:int| 0 <= j < i ==> #[trigger] names@[j]@ != name@,
        decreases names.len() - i,
    {
        if names[i] == name { return true; }
        i += 1;
    }
    false
}

/// Number of possible rules contributed by a declaration, including inactive profile rows.
pub open spec fn width(declaration: Declaration) -> nat {
    match declaration {
        Declaration::Global => GLOBAL@.len(),
        Declaration::Display(..) => DESKTOP@.len(),
        Declaration::Grant(_, _, SettingsRead::Manager) => MANAGER@.len(),
        Declaration::Grant(..) => 1,
        Declaration::Clipboard(_, _, members) => members@.len() + 2,
    }
}

fn table_pattern<'a>(reader: &'a str, target: &'a str, pair: RoleMethod) -> (out: ReadRoute<'a>)
    ensures out@ == (reader@, target@, pair.0@, pair.1@),
{
    ReadRoute { reader, target, method: pair.0, argument: pair.1.to_string() }
}

/// Authority of a single declaration, independent of the emitter. A field grant has
/// just one slot and binds both endpoints, the service, and the literal wire argument.
pub open spec fn declared(declaration: Declaration, names: Seq<&str>,
    gui: Option<&str>, i: int) -> Option<Pattern>
    recommends 0 <= i < width(declaration),
{
    match declaration {
        Declaration::Global => match gui {
            Some(desktop) => Some((desktop@, "dom0"@, GLOBAL[i].0@, GLOBAL[i].1@)),
            None => None,
        },
        Declaration::Display(target, provider) => match (gui, provider) {
            (Some(desktop), Some(provider)) if desktop@ == provider@ => Some((desktop@, target@, DESKTOP[i].0@, DESKTOP[i].1@)),
            _ => None,
        },
        Declaration::Grant(reader, target, read) => Some(match read {
            SettingsRead::Property(field) => (reader@, target@, "admin.vm.property.Get"@, "+"@ + field@),
            SettingsRead::Feature(field) => (reader@, target@, "admin.vm.feature.Get"@, "+"@ + field@),
            SettingsRead::CurrentState => (reader@, target@, "admin.vm.CurrentState"@, "+"@),
            SettingsRead::Manager => (reader@, target@, MANAGER[i].0@, MANAGER[i].1@),
        }),
        Declaration::Clipboard(desktop, service, members) => {
            if !present(names, desktop) || !present(names, service) { None }
            else if i == members.len() + 1 { Some((desktop@, service@, "admin.vm.CurrentState"@, "+"@)) }
            else {
                let target = if i == members.len() { service } else { members[i] };
                if present(names, target) { Some((desktop@, target@, "admin.vm.property.Get"@, "+xid"@)) } else { None }
            }
        }
    }
}

/// Which normalized profile declarations can be compiled.
pub open spec fn admitted(declaration: Declaration, names: Seq<&str>, gui: Option<&str>) -> bool {
    match declaration {
        Declaration::Global => match gui { None => true, Some(desktop) => present(names, desktop) },
        Declaration::Display(..) => true,
        Declaration::Grant(reader, target, read) => present(names, reader) && present(names, target) && read.admissible(),
        Declaration::Clipboard(_, _, members) => members@.len() <= 32,
    }
}

/// Validate endpoint and field declarations once and discard inactive display/clipboard rows as a group.
fn active_width(declaration: &Declaration, names: &[&str], gui: Option<&str>) -> (out: Option<usize>)
    ensures out.is_some() == admitted(*declaration, names@, gui),
        out.is_some() ==> out.unwrap() == width(*declaration) ||
        (out.unwrap() == 0 && forall |i: int| 0 <= i < width(*declaration) ==> declared(*declaration, names@, gui, i) is None),
{
    match declaration {
        Declaration::Global => match gui {
            None => Some(0),
            Some(desktop) => if contains(names, desktop) { Some(GLOBAL.len()) } else { None },
        },
        Declaration::Display(_, provider) => match (gui, *provider) {
            (Some(desktop), Some(provider)) if desktop == provider => Some(DESKTOP.len()), _ => Some(0),
        },
        Declaration::Grant(reader, target, read) => {
            if !contains(names, reader) || !contains(names, target) || !read.valid() {
                return None;
            }
            Some(if matches!(read, SettingsRead::Manager) { MANAGER.len() } else { 1 })
        }
        Declaration::Clipboard(desktop, service, members) => {
            if members.len() > 32 { return None; }
            Some(if contains(names, desktop) && contains(names, service) { members.len() + 2 } else { 0 })
        }
    }
}

fn emit<'a>(declaration: &Declaration<'a>, names: &[&str], gui: Option<&'a str>, i: usize) -> (out: Option<ReadRoute<'a>>)
    requires i < width(*declaration),
    ensures (match out { Some(route) => Some(route@), None => None }) == declared(*declaration, names@, gui, i as int),
{
    match declaration {
        Declaration::Global => {
            let desktop = gui?;
            Some(table_pattern(desktop, "dom0", GLOBAL[i]))
        }
        Declaration::Display(target, provider) => match (gui, *provider) {
            (Some(desktop), Some(provider)) if desktop == provider => Some(table_pattern(desktop, target, DESKTOP[i])),
            _ => None,
        },
        Declaration::Grant(reader, target, read) => match read {
            SettingsRead::Property(field) | SettingsRead::Feature(field) => {
                let mut argument = "+".to_string();
                argument.push_str(field.as_str());
                let method = if matches!(read, SettingsRead::Property(_)) {
                    "admin.vm.property.Get"
                } else {
                    "admin.vm.feature.Get"
                };
                Some(ReadRoute { reader, target, method, argument })
            }
            SettingsRead::CurrentState => Some(table_pattern(reader, target, ("admin.vm.CurrentState", "+"))),
            SettingsRead::Manager => Some(table_pattern(reader, target, MANAGER[i])),
        },
        Declaration::Clipboard(desktop, service, members) => {
            if !contains(names, desktop) || !contains(names, service) { return None; }
            if i > members.len() {
                return Some(table_pattern(desktop, service, ("admin.vm.CurrentState", "+")));
            }
            let target = if i == members.len() { *service } else { members[i] };
            if !contains(names, target) { return None; }
            Some(table_pattern(desktop, target, ("admin.vm.property.Get", "+xid")))
        }
    }
}

/// Set union over the first n slots of a declaration.
pub open spec fn contribution(declaration: Declaration, names: Seq<&str>, gui: Option<&str>, n: nat) -> ISet<Pattern> {
    ISet::new(|p: Pattern| exists |i: int| 0 <= i < n && #[trigger] declared(declaration, names, gui, i) == Some(p))
}

/// A Qubes wildcard applies only to the argument of its exact method and endpoints.
pub open spec fn matches_call(pattern: Pattern, call: Pattern) -> bool {
    pattern.0 == call.0 && pattern.1 == call.1 && pattern.2 == call.2
        && (pattern.3 == "*"@ || pattern.3 == call.3)
}

/// An admitted field permission matches exactly one concrete call, even when other
/// declarations in the profile grant Manager access to the same guest.
pub proof fn literal_grant(reader: &str, target: &str, read: &SettingsRead, call: Pattern,
    names: Seq<&str>, gui: Option<&str>)
    requires read.admissible(), read is Property || read is Feature,
    ensures ({
        let declaration = Declaration::Grant(reader, target, read);
        let (method, key) = match read {
            SettingsRead::Property(k) => ("admin.vm.property.Get"@, k@),
            SettingsRead::Feature(k) => ("admin.vm.feature.Get"@, k@),
            _ => arbitrary(),
        };
        (exists |p: Pattern| contribution(declaration, names, gui, width(declaration)).contains(p)
            && #[trigger] matches_call(p, call))
            <==> call == (reader@, target@, method, "+"@ + key)
    })
{
    let declaration = Declaration::Grant(reader, target, read);
    let pattern = declared(declaration, names, gui, 0).unwrap();
    reveal_strlit("+");
    reveal_strlit("*");
    assert(pattern.3[0] == '+');
    assert("*"@[0] == '*');
    assert(contribution(declaration, names, gui, width(declaration)) =~= ISet::empty().insert(pattern));
    if matches_call(pattern, call) {
        assert(contribution(declaration, names, gui, width(declaration)).contains(pattern));
    }
}

/// All and only the patterns authorized by any declaration in this profile.
pub open spec fn permissions(declarations: Seq<Declaration>, names: Seq<&str>, gui: Option<&str>, n: nat) -> ISet<Pattern> {
    ISet::new(|p: Pattern| exists |j: int| 0 <= j < n && #[trigger] contribution(declarations[j], names, gui, width(declarations[j])).contains(p))
}

/// Discard duplicates and ordering when comparing the meaning of emitted patterns.
pub open spec fn patterns(rows: Seq<ReadRoute>) -> ISet<Pattern> {
    ISet::new(|p: Pattern| exists |i: int| 0 <= i < rows.len() && #[trigger] rows[i]@ == p)
}

/// Compile the admitted profile. Equality of sets gives both soundness and completeness,
/// including duplicate and overlapping permissions and the empty default.
pub fn compile<'a>(declarations: &[Declaration<'a>], names: &[&str], gui: Option<&'a str>) -> (result: Option<Vec<ReadRoute<'a>>>)
    ensures result.is_some() ==> patterns(result.unwrap()@) == permissions(declarations@, names@, gui, declarations@.len()),
        result.is_some() == (forall |j: int| 0 <= j < declarations.len() ==> #[trigger] admitted(declarations@[j], names@, gui)),
{
    let mut rows = Vec::new();
    let mut j = 0;
    while j < declarations.len()
        invariant j <= declarations.len(), patterns(rows@) == permissions(declarations@, names@, gui, j as nat),
            forall |k: int| 0 <= k < j ==> #[trigger] admitted(declarations@[k], names@, gui),
        decreases declarations.len() - j,
    {
        let declaration = &declarations[j];
        let n = active_width(declaration, names, gui)?;
        let ghost before = patterns(rows@);
        let mut i = 0;
        while i < n
            invariant i <= n, n == width(*declaration) || (n == 0 && forall |k: int| 0 <= k < width(*declaration) ==> declared(*declaration, names@, gui, k) is None),
                patterns(rows@) == before.union(contribution(*declaration, names@, gui, i as nat)),
            decreases n - i,
        {
            let ghost previous = rows@;
            if let Some(rule) = emit(declaration, names, gui, i) {
                rows.push(rule);
                assert forall |p: Pattern| patterns(rows@).contains(p) <==>
                    patterns(previous).insert(rule@).contains(p) by {
                    if patterns(rows@).contains(p) {
                        let k = choose |k: int| 0 <= k < rows@.len() && rows@[k]@ == p;
                        if k < previous.len() { assert(previous[k]@ == p); }
                    } else if patterns(previous).contains(p) {
                        let k = choose |k: int| 0 <= k < previous.len() && previous[k]@ == p;
                        assert(rows@[k]@ == p);
                    } else if p == rule@ { assert(rows@[previous.len() as int]@ == p); }
                }
                assert(patterns(rows@) =~= patterns(previous).insert(rule@));
            }
            assert(contribution(*declaration, names@, gui, (i + 1) as nat) =~= match declared(*declaration, names@, gui, i as int) {
                Some(p) => contribution(*declaration, names@, gui, i as nat).insert(p),
                None => contribution(*declaration, names@, gui, i as nat),
            });
            i += 1;
        }
        assert(contribution(*declaration, names@, gui, n as nat) =~= contribution(*declaration, names@, gui, width(*declaration)));
        assert(permissions(declarations@, names@, gui, (j + 1) as nat) =~= before.union(contribution(*declaration, names@, gui, width(*declaration))));
        j += 1;
    }
    Some(rows)
}

}
