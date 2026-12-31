---
name: android-unidbg-mcp-dev
description: Change the android-unidbg-mcp server itself. Use when the user wants to fix a bug in this repo, add or change an MCP tool or parameter, extend the runner or the probe, prepare or publish a release, or send one of the local fixes to upstream unidbg. For reviewing without changing, use android-unidbg-mcp-code-review; for using the tools on a target, unidbg-emulation; for services, slots and pin bumps, unidbg-slot-ops.
---

# Developing android-unidbg-mcp

## Before editing

- `git status --short` and `git log -3`. If files change that you did not touch, another session is working here: agree with the user who edits.
- Read the newest `reports/SUMMARY-*.md` and `reports/IMPROVEMENTS-*.md` (local-only). They hold known problems, and fixes that were already tried.
- Slot 1 runs `target/unidbg-mcp.jar`. **Build in a copy**, or you replace the jar under a running server:

```bash
D=$(mktemp -d) && git ls-files -zco --exclude-standard | xargs -0 cp --parents -Pt "$D" && cd "$D"
JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 ./mvnw -B -q -DskipTests clean package   # without clean, the old jar is packed into the new one
```

## How a tool call runs

`callTool` checks the arguments, then queues the work for the debugger thread, which is the only thread that may touch the emulator. The tools in `isExecutionTool` run on the HTTP thread instead, so that they work while a call is running; they must not touch the emulator directly.
While a call is paused at a breakpoint, queued work runs nested inside that call. Test every change to `McpServer.java` in three states: idle, paused, and over the 30 s limit.

## Add or change a tool

1. Schema in `getToolSchemas`, a `case` in `dispatchTool`, and the method.
2. **A parameter is required unless its description contains the word "optional" or "default".** The schema and the check are both derived from that text.
3. Hex values are `string` parameters. JSON numbers are refused there, because `16` would be read as `0x16`.
4. Check everything that reaches native code: sizes, null, mapped, executable. Unicorn, Dynarmic and Keystone abort the whole JVM on bad input.
5. Refuse with `errorResult` what a backend cannot do. Dynarmic has no `next_block`. The probe holds both backends to the same results; add an exception only for that.
6. Anything set for one call (hooks, step breakpoints, traces) is removed in the `finally` of `doCallFunction`.
7. Write to code only through `writeCode`; it drops translated code. Since unidbg `a8147f6c`, writes go under Dynarmic's breakpoints and reads hide them, so nothing has to lift them.
8. A tool that needs classes from unidbg-android (the VM) belongs in the runner, through `server.addHostTool`: the `mcp` package must also compile inside unidbg-api, for overlay mode. A host tool refuses bad arguments by throwing `IllegalArgumentException`, which becomes an error result. The runner is `McpServer.java` plus `JavaAnswers.java`, both in the default package; overlay mode copies both.
9. If the number of tools changes, use the `unidbg-mcp-count-sync` skill; it also covers the GitHub description. Update together: `docs/tools.md`, the tool count there, in `README.md` and in `docs/getting-started.md`, `catalog` in the probe, `buildInstructions` in `McpServer.java`, and the `unidbg-emulation` skill if its use changes.

A fix in `com/github/unidbg/mcp` for something upstream also has gets a `LOCAL UB-nn` comment and an entry in `docs/UPSTREAM-BUGS.md` (local-only). An addition gets `LOCAL EXTENSION`.

## Test

Unit tests for code that needs no emulator go in `src/test/java` (JUnit 5: 6 needs Java 17); `./mvnw test`, and `clean package` runs them too. `TraceAnalysisTest` works on recorded traces in `src/test/resources/traces`; `functions.c` there is their source, and new ones must be recorded, not written by hand. After a pin bump, check that unidbg still prints trace lines the same way: the `trace_analysis` probe case shows it. Add a probe case that **fails on the previous release**, and confirm that it does. Then run all cases on both backends:

```bash
P=.opencode/skills/android-unidbg-mcp-code-review/scripts/mcp_probe.py
L=~/github/unidbg/unidbg-android/src/test/resources/example_binaries/arm64-v8a/libjnidispatch.so   # snapshot_maps and java_answers need this one
python3 $P target/unidbg-mcp.jar $L --jobs 5
python3 $P target/unidbg-mcp.jar $L --jobs 4 --backend dynarmic
```

A case gets its own server. Do not hard-code addresses, which depend on the target: use `s.sym(name)` and `s.libc()`. Case names go into the list in `main`. For timing bugs, repeat the case under load; one pass proves little.

GitHub runs the unit tests and the same probe on every push to `main` and every PR (`.github/workflows/test.yml`): Java 11 and 21, both backends, with unidbg's sample libraries and `apk/with_resources.apk` from the pinned commit. So a case must not need a private library. Locally, pass `--apk-sample` (that file at the pin) if your unidbg checkout is older.

## Bump the unidbg pin

Reflection into unidbg internals breaks at run time, not at compile time: run the whole probe. At `b1371a6881` that hit `BaseVM.deleteLocalRefs` (gone: JNI references are per-thread frames now) and the scheduler's `taskList` (copied with `toArray()` each round, which bypassed the deadlock check). At `4e31951656`, `Snapshot` had to handle `MemoryMap.reserved`/`anonymous` (and `getPageAlign()` became `getPageSize()`), and the new `RunLimiter` needed UB-34's `AbstractARMDebugger.debugging` workaround around guest calls. At `7ce5a0a01b`, `setEnableThreadDispatcher` is gone (threads always run), failed calls return `EndedCall` instead of `-1`, `getTaskList()` returns a copy, lock waiters are `FutexWaiter`/`FutexLockWaiter` with private `endNanos`, `MemoryMap` gained file/shared/name/charged metadata and `AbstractLoader` keeps `stackMaps`, and upstream's `AbstractJni` now answers `System.getProperty` (changing the `libjnidispatch.so` Java-answer example). At `ad4004cc6c`, `mprotect`/`munmap` with a length of 0 follow Linux (no page touched, EINVAL for munmap and for an unaligned mprotect), `AbstractLoader.memoryMap`/`stackMaps` are `NavigableMap`, and callbacks on every backend may call the guest again (`Backend.isReentrant` is gone; a nested `emulate` throws `IllegalStateException`). No local change was needed. Check upstream's own `mcp` diff and `AbstractARMDebugger`, which calls this server, mirror changed dependency versions in `pom.xml`, and drop local fixes upstream now has.

## Release (only when the user asks)

1. Set `<version>` in `pom.xml`: patch for fixes, minor for new abilities or a new pin. Update the version in `docs/getting-started.md`, `docs/how-it-works.md` and the `unidbg-emulation` skill too.
2. Build from clean in a copy of the commit. Run the probe on both backends, and also on Java 11, the oldest supported (`--java`). `jni_refs` and `sse_leak` need `jmap` and `jstack` and show `ERROR` if that Java lacks them.
3. Commit, push, then an annotated tag: `git tag -a vX.Y.Z -m "vX.Y.Z - short summary"`. No AI attribution anywhere.
4. The GitHub release has two assets: `unidbg-mcp-X.Y.Z.jar` and `SHA256SUMS`. Notes: Fixed, Changed (what now behaves differently), Run.
5. Download the asset again and compare its checksum with the tested jar.
6. Update the slot as described in `unidbg-slot-ops`. That discards its state, so ask first.

## Send a fix upstream (only when the user asks)

Take one entry from `docs/UPSTREAM-BUGS.md`, search upstream for duplicates, and branch from upstream `master`, never from a local branch that carries this repo's changes. Leave out `LOCAL UB` comments and everything that serves only this repo. Record the PR in the table. After a merge, the local version goes at the next pin bump.
