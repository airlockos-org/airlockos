# Highbar

Highbar reviews this repository against its written rules. It records review coverage and violations in `.highbar/`.

Run these commands from the repository root.

- `highbar status` shows review coverage, and `highbar review` checks outstanding work.
- `highbar violation list` lists findings. Use `highbar violation show <id>` to inspect the source and evidence for one finding.
- After fixing a violation, run `highbar violation resolve <id>`. Highbar reviews the fix and marks the violation resolved if the review confirms it.
