In first-party Airlock Rust, grant each component and caller only the
authority needed for its documented responsibilities. Limit each grant to
the operations, targets and lifetime it requires. Keep permissions with
different security consequences independently representable and enforceable.

Minimize privileged interfaces, ambient authority and transferable
permissions. Preserve Qubes policy and service boundaries. Delegation,
configuration changes, recovery and fallback paths must not implicitly
broaden access. Where broader authority is necessary, document the specific
requirement and its scope beside the implementation.

## Example

A guest that displays deployment status needs permission to read status.
Keep permission to resume or roll back a deployment separate, even when
the same dom0 service handles all three operations.

## Review

Identify the recipient, its responsibility and the effective permissions
after accounting for Qubes policy and service restrictions. Show which
additional operation, target or lifetime the grant permits and how a
narrower grant would preserve the required behavior. A shared handler
alone does not establish excess authority.