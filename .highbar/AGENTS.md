# Working with Highbar in Airlock

The [rule index](rules.jsonl) lists Airlock’s rules in review order. Each title
points to a Markdown file under [rules/](rules/) containing the requirement
and its examples. Use `highbar rule` to add, rename, reorder, or remove rules
so their UUIDs and references stay intact. Edit the Markdown to clarify a rule.

Run `highbar status` to check coverage. To review one rule, run
`highbar review --rule <rule-id>` from the Airlock checkout. The parent review
excludes the `airlock-machine` submodule’s working tree.

Use `highbar violation list` to find an issue and `highbar violation show <id>`
to inspect its evidence. After a fix, use `highbar violation resolve <id>` to
request a focused reassessment. Let Highbar write the review, violation, and
exception records. Register a waiver only with explicit developer approval,
and record the approving developer and the reason.
