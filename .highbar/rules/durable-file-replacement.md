When replacing a file that Airlock relies on after restart, use the shared
persistence routine to publish a complete replacement atomically. Report
durable success only after the file and directory synchronization required
by the storage contract have both succeeded.

## Example

Airlock stores the active policy in `policy.json`. On a POSIX filesystem
that requires both syncs, write the complete new policy to a temporary file
in the same directory, sync the file, rename it over `policy.json`, then
sync the parent directory. Readers opening `policy.json` during the update
must see either the complete old policy or the complete new one.

If the rename succeeds but the directory sync fails, the new policy may
already be visible. Report that durability is uncertain. Claiming success
or telling the caller that the old policy is still active would both be
incorrect.
