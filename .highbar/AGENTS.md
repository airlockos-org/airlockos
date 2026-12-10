# Highbar

Highbar reviews this repository against its written rules. It records review coverage and issues in `.highbar/`.

Run these commands from the repository root.

- `highbar status` shows review coverage, and `highbar review` checks outstanding work.
- `highbar issue list` lists open issues. Use `highbar issue list --resolved` for resolved issues, most recently resolved first. Use `highbar issue show <id>` to inspect an issue’s source and evidence.
- After fixing an issue, run `highbar issue resolve <id> --reason "Describe the fix and any checks"` to record the resolution directly.
