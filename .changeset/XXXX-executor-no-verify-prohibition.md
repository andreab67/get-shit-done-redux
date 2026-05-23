---
type: Fixed
pr: XXXX
---
**Executor agent `<destructive_git_prohibition>` block now lists `git commit --no-verify`** — closing a doc-vs-prose gap left over from #3542. The changeset for #3542 advertised that the prohibition block "now lists the full `git stash` family alongside `--no-verify`, `--hard`, and `git update-ref`", but the `--no-verify` bullet was never actually added to `agents/gsd-executor.md`. As a result, the agent prompt did not explicitly forbid the flag even though the workflow documentation does. The bullet now appears alongside `git push --force` and `git stash`, with explicit cross-references to the `workflow.worktree_skip_hooks` opt-in and a directive against invoking raw `git commit --no-verify` to work around the runtime refusal. Defense-in-depth complement to the runtime gate landed in the matching PR for #XXXX (security). Closes #XXXX.
