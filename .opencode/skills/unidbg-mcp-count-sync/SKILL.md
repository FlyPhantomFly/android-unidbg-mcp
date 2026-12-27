---
name: unidbg-mcp-count-sync
description: Keep the number of tools that android-unidbg-mcp states in step with its code, in the docs, the skills and the GitHub description. Use after any change in this repo that adds, removes or renames a tool, and before a push, a merge or a release. Read-only until something is stale.
---

# Counts of android-unidbg-mcp

1. Run `python3 .opencode/skills/unidbg-mcp-count-sync/scripts/check_counts.py` from the repo. It counts the tools in `McpTools.java` and the runner `McpServer.java` and compares every place that states the number, including the GitHub description. `--no-github` leaves the description out, which is how CI runs it.
2. Fix each place it names. A new or renamed tool also needs its row or entry in `docs/tools.md`: the script checks numbers, not text.
3. Read the GitHub description too: `gh repo view FlyPhantomFly/android-unidbg-mcp --json description`. It should still say what the project does. It shows what is published, so change it when the change reaches the default branch, not before: `gh repo edit FlyPhantomFly/android-unidbg-mcp --description "..."`. That is public, so it needs the user's go-ahead, like a push.
4. After a release, read the release notes and the version numbers in the docs once more, then run the script again.
