---
name: android-unidbg-mcp-code-review
description: Code review for android-unidbg-mcp. Use whenever the user asks for a code review, a review before merge or push, a review of the current diff or latest release, a dated review summary, or a check that the unidbg pin, vendored MCP sources, docs, or deployed slots are still current. Inspects the working tree and recent commits, verifies pin currency and that every difference from upstream is a marked bug fix, runs the build and the documented smoke test, audits tool-catalog/docs/deployment drift, and writes reports/SUMMARY-YYYY-MM-DD.md with the run date in the filename and title. Read-only unless the user explicitly asks for fixes; commit or push only when explicitly instructed.
---

# android-unidbg-mcp Code Review

A review judges whether a change is correct, safe, tested, and consistent with this repo's unusual architecture — not a summary of the diff. The deliverable is a dated report under `reports/`, not a patch, unless the user explicitly asks you to fix what you find.

## Standing facts about this repo (verify, don't assume)

- **Two layers, two owners.** The MCP protocol layer `com.github.unidbg.mcp` (`McpServer`, `McpTools`, `McpSession`, `DebuggerLoop`) is vendored from upstream unidbg, where it is upstream-owned code. Since 2026-12-21 it **deliberately differs** from upstream: every local change is a bug fix marked `LOCAL UB-nn` and recorded for upstream PRs in `docs/UPSTREAM-BUGS.md`, which is local-only and gitignored. `TraceFile`, the classes that read its files (`TraceLog`, `TraceLine`, `TraceCode`, `TraceSummary`, `TraceCompare`, `TraceOrigin`, `TraceConstants`), `CallHooks`, `Snapshot` and `MemoryFile` are this repo's own additions, and `LOCAL EXTENSION` marks additions inside upstream's classes. The shade filter in `pom.xml` strips the artifact's copies. This repo's own code is the runner `src/main/java/McpServer.java` (CLI/env config, APK and library loading, emulator boot, queued tool-call poll loop) and `src/main/java/JavaAnswers.java` (a `Jni` proxy for `set_java_answer`), the unit tests in `src/test/java`, plus the build, systemd deployment and docs.
- **Pin.** unidbg arrives from JitPack at commit `${unidbg.version}` (groupId `com.github.zhkl0228.unidbg`). JitPack's generated POMs are invalid, so every transitive dependency is pinned explicitly in `pom.xml`; those versions must match what unidbg declares at the pinned commit, not at some older tag.
- **59 tools**, implemented in `src/main/java/com/github/unidbg/mcp/McpTools.java` (`list_jni_natives`, `set_java_answer`, `remove_java_answer` and `list_java_calls` in the runner, as host tools), documented in `docs/tools.md`.
- **Deployment.** systemd user template `unidbg-mcp@N.service`, slot configs under `~/.config/unidbg/slot-N.conf`. Slot 1 (port 9239) runs the standalone fat jar (`target/unidbg-mcp.jar`, Main-Class `McpServer`) since 2026-12-21; rebuilding replaces the jar under it, so review builds belong in a separate copy of the tree. Overlay mode from the `~/github/unidbg` checkout is the alternative. `master` in that checkout must stay a pristine upstream mirror so pulls fast-forward.
- Java 11+ required; the deployed service pins Java 21 (`/usr/lib/jvm/java-21-openjdk-amd64`). Maven wrapper 3.9.9 — no system Maven needed.
- **Skills.** Real files live in `.opencode/skills/`; `.claude/skills/` holds relative symlinks to them. Edit only the former, and add a symlink for each new skill.
- Local-only and gitignored: `docs/UPSTREAM-BUGS.md`, `reports/`, `target/`, `dependency-reduced-pom.xml`, `mcp_consideration.md`, `mcp-playbook.md`.

## Workflow

### 1. Snapshot the change

```bash
git status --short
git diff --stat
git log --oneline -5
```

Other sessions sometimes edit or release this repo during a review. Review a frozen copy (`git archive HEAD | tar -x -C <scratch>`), and compare HEAD and `git status` again before writing the report.

Record branch, HEAD, dirty/untracked files, and the exact diff reviewed. A review of a dirty tree describes that tree — say so explicitly.

### 2. Pin and upstream currency

```bash
grep -n 'unidbg.version' pom.xml
git -C ~/github/unidbg ls-remote origin master        # no fetch needed if network-shy
git -C ~/github/unidbg log --oneline <pinned-sha>..origin/master
```

Classify each newer commit: Android-affecting, iOS-only, or CI/docs-only. A pin that lags only iOS or CI commits is still current for this Android server (the standalone build does not include `unidbg-ios`); state which is which rather than a bare "behind by N". Verify the JitPack artifact exists before trusting any build claim:

```text
https://jitpack.io/com/github/zhkl0228/unidbg/unidbg-api/<sha>/unidbg-api-<sha>.pom
```

### 3. Vendored-source differences

Compare against the **pinned** commit, not whatever the local checkout has checked out:

```bash
diff -r src/main/java/com/github/unidbg/mcp \
        ~/github/unidbg/unidbg-api/src/main/java/com/github/unidbg/mcp
# if the checkout is at another commit, extract the pin first:
git -C ~/github/unidbg archive <pin> unidbg-api/src/main/java/com/github/unidbg/mcp | tar -x -C /tmp/<dir>
```

The contract is that **every difference is a recorded one**. Match each hunk to a `LOCAL UB-nn` entry in the local `docs/UPSTREAM-BUGS.md` (without that file, check the marker comment itself); an unrecorded difference is a finding. For each entry, also check whether upstream has fixed it since the pin: if so, the local fix should be dropped at the next bump.

### 4. Build and smoke test

Build in the frozen copy: slot 1 runs the jar in this repo's `target/`.

```bash
JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -B clean package   # clean: otherwise shade repackages the old fat jar; runs the unit tests
UNIDBG_PORT=9299 UNIDBG_LIB=/home/dragon/targets/libb794.so \
  timeout 40 java -jar target/unidbg-mcp.jar
```

Expect `[McpServer] loaded ... at 0x12000000 (size 0x179000)` and `listening on http://localhost:9299/mcp`, then a clean shutdown. Use a port no deployed slot uses (9239/9240 are live). If `libb794.so` is missing, use another target library and record that the base/size differ from the documented example. A green compile without the smoke test does not prove the runner boots — never report it as passed.

The unit tests (`src/test/java`) cover the runner's checks without an emulator; a failure there is a finding. The smoke test only proves the server boots. Then run the behavioural probe (two to three minutes per backend, private ports, no slot touched):

```bash
python3 .opencode/skills/android-unidbg-mcp-code-review/scripts/mcp_probe.py target/unidbg-mcp.jar \
    <unidbg checkout at the pin>/unidbg-android/src/test/resources/example_binaries/arm64-v8a/libjnidispatch.so \
    --apk-sample <unidbg checkout at the pin>/unidbg-android/src/test/resources/apk/with_resources.apk
```

The target must be `libjnidispatch.so`: `snapshot_maps` and `java_answers` rely on it and report `DEFECT` with any other library.

The `apk` case builds APKs from that sample's manifest and the `--jna` libraries; without the sample it reports `SKIP` in its detail.

Run it for both `--backend unicorn2` and `--backend dynarmic`. Every case must print `OK` (`SKIP` means a test library is missing: report it as skipped); a `DEFECT` or `ERROR` is a finding. On a busy machine timeouts are not: check the load, then rerun those cases with `--only NAME --jobs 2`. With `UNIDBG_SDK=36` in the environment, these cannot pass: the 32-bit cases, `arm32`, `assemble_thumb`, `apk` and `load_other` (32-bit libraries are refused), `lock_left`, `reset` and `snapshot` (their lock check stops `malloc` in `pthread_mutex_unlock`, which Android 16's does not call), `step_out_late` (offsets in Android 6's `strtol`) and `memory_trace` (Android 16's `memset` writes twice, so it pauses twice).

### 5. Catalog, docs, and deployment drift

- Count tool registrations in `McpTools.java` and compare with the "59 tools" and the parameters in `docs/tools.md`, and with the count in `README.md` and `docs/getting-started.md`. When a slot is connected, `check_connection` + the tool list is the live cross-check.
- Claims in `README.md` and `docs/` are falsifiable; check the load-bearing ones: pin sha, base address/size example, backend capability matrix, Java version, setup commands, `~/.m2`/JitPack behavior.
- Repo copies (`systemd/`, `slots/`, and the `mcp/` copies in `~/github/unidbg`) versus deployed `~/.config/systemd/user/` and `~/.config/unidbg/`. Unit `WorkingDirectory`, override Java pin, unique ports, existing library paths.
- Deployment evidence is `systemctl --user status` plus journal lines (`loaded ...`, `listening ...`), not the description in the docs.

### 6. Review the change itself

Read `references/review-checklist.md` first. Focus on changed files, then the contracts they touch. For every finding record: `file:line`, what is wrong and its impact, the evidence (command output or quoted code), severity (High / Medium / Low) and confidence, and the smallest correct fix. Do not report style preferences as defects; separate code bugs from environment and harness causes before calling a test failure a defect.

### 7. Write the dated report

Use `references/report-template.md`. Name the file `reports/SUMMARY-YYYY-MM-DD.md`, with `-2`, `-3` and so on for further reviews on the same day; never overwrite an earlier summary. Proposals for improvements and extensions go into `reports/IMPROVEMENTS-YYYY-MM-DD.md`. Read the earlier ones first, so that known and new findings can be told apart. Add `reports/` to `.gitignore` if it is not already there.

### 8. Fixes (only when asked)

1. Fix only findings you agree with; say why for any you decline.
2. Re-run the build **and** the smoke test after any behavioral fix, then re-check the affected deployment evidence.
3. Update the same dated report with **Changes made** and **Verification** sections, including exact command output and remaining risks.
4. Do not commit, tag, or push on your own; do it only when the user explicitly asks.

## Verdicts

- **APPROVE** — no blocking findings; at most informational notes.
- **APPROVE WITH NITS** — Low findings or documentation drift only.
- **REQUEST CHANGES** — a Medium/High correctness, safety, or test-coverage finding.
- **BLOCK** — a change that breaks the runner or emulator boot, silently diverges the vendored layer, pins an artifact that does not resolve, or leaves a deployed slot broken.

## Honesty rules

- "Skipped" is not "passed"; list skips separately (no slot connected, no target library, no network).
- Pin-currency claims need `git ls-remote`/`git log` evidence, not memory.
- Deployment claims need systemctl/journal/port evidence, and stale `~/.m2` snapshots count as stale code.
- A finding without a `file:line` or a command is an opinion, not a review result.
- Never push, tag, or publish as part of a review.
