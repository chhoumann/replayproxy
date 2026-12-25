# Agent Instructions

This project uses **bd** (beads) for issue tracking. Run `bd onboard` to get started.

## Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --status in_progress  # Claim work
bd close <id>         # Complete work
bd dolt pull          # Pull beads updates from remote
bd dolt push          # Push beads updates to remote
```

## Session handoff

Run checks relevant to the changes, update the issues you worked on, and
summarize the results and any remaining work. Publish commits or sync issues
when the task calls for it and you have authority to do so.

For an authorized autocodex shutdown, `scripts/autocodex-closeout.sh` logs
the handoff and closes the selected tmux session. Use `--dry-run` to check
the target without terminating it.
