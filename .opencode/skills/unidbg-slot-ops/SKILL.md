---
name: unidbg-slot-ops
description: Operate the unidbg MCP systemd slots. Use when the user wants to start, stop, restart, add or retarget a slot, load a different .so into unidbg, switch between overlay and standalone mode, bump the unidbg pin, or diagnose an unidbg server that is down, hung, crash-looping, refusing connections or returning "timed out". For using the emulator tools themselves, use unidbg-emulation.
---

# Operating unidbg MCP slots

A slot is `unidbg-mcp@N.service` (systemd user unit) plus `~/.config/unidbg/slot-N.conf` (`UNIDBG_PORT`, `UNIDBG_LIB`, optional `UNIDBG_BACKEND=unicorn2|dynarmic`, `UNIDBG_APK` since v1.12.0, and `UNIDBG_SDK=23|36` / `UNIDBG_TIME_SLICE_MS` since v1.13.0). **Restarting a slot discards all emulator state.** Unless the user asked for the restart, confirm it first.

## Diagnose (read-only)

```bash
systemctl --user list-units 'unidbg-mcp@*' --all --no-pager
systemctl --user cat unidbg-mcp@1.service            # overlay (mvnw exec:java) or standalone (java -jar)
journalctl --user -u unidbg-mcp@1.service -n 40 --no-pager
ss -ltnp 'sport = :9239'                             # who listens, and on which address
ss -tnH state close-wait 'sport = :9239' | wc -l     # leaked SSE clients
```

| Symptom | Cause | Action |
|---|---|---|
| `check_connection` answers, every other tool hangs | A looping function: use `stop_execution`. Before v1.11.0 that does not work on Dynarmic; builds without the local fixes also hang at a breakpoint or after ~820 queued calls | If it does not stop, restart the slot |
| Calls fail with "waits for a lock that nothing can release" | A call was stopped or crashed while it held a lock | `reset_emulator`, or restart the slot |
| `CLOSE-WAIT` count keeps growing | A build without the local fixes: disconnected clients are never reaped | Update the slot |
| Unit is `failed` with exit code 2 | Bad config: missing or invalid library, APK, port, backend, `UNIDBG_SDK` or `UNIDBG_TIME_SLICE_MS`. The journal names it | Fix the slot config, then start the unit |
| `Address already in use` | A second instance on that port | Find it with `ss -ltnp`; do not kill a process you did not start |
| ClassNotFound `McpServer` or `JavaAnswers` (overlay) | `mvn clean` removed the runner, or only `McpServer.java` was copied (v1.12.0 and newer need `JavaAnswers.java` too) | Copy both into `unidbg-android/src/test/java`, then `../mvnw test-compile -Dmaven.test.skip=false` in `unidbg-android` |
| ClassNotFound `addHostTool` / `TargetLoader` (overlay) | `unidbg-api` was not rebuilt after copying `com/github/unidbg/mcp` into it | `cd ~/github/unidbg && ./mvnw -pl unidbg-api install -DskipTests -Dgpg.skip=true`, then the `unidbg-android` test-compile above |
| Tools missing in the client | The MCP entry is disabled, or the client started first | Enable it and restart the client |

`ss` should show the port on `127.0.0.1` only. `*:PORT` means the slot runs a build without the local fixes, which accepts anyone who can reach it: do not open that port in the firewall.

## Retarget or add a slot

To try another library for a while, use the `load_library` tool (v1.5.0 and newer). The steps below change it for good.

1. `file target.so`: it must be an ARM or ARM aarch64 ELF; the word size is detected. Loading it executes `JNI_OnLoad`. For a library of an app (v1.12.0), prefer `UNIDBG_APK=/abs/app.apk` with `UNIDBG_LIB=libfoo.so`: unidbg then answers package, version and signatures and loads the app's dependencies; the ABI follows the APK's `lib/` directory. Keep split APKs beside the main one.
2. Edit or create `slot-N.conf` with an unused port. For long traces and for `save_memory` / `load_memory`, which use only that directory, add `UNIDBG_TRACE_DIR=/a/directory/on/disk`: the default is `/tmp`, which may be in memory.
3. `systemctl --user restart unidbg-mcp@N.service` (or `enable --now` for a new slot).
4. Check the journal for `loaded <path> at 0x...` and `listening on ...`.
5. Register a new slot in **both** clients: `~/.config/opencode/opencode.json` and `~/.claude/mcp/<name>.json`, each running `npx -y mcp-remote http://127.0.0.1:PORT/mcp`.

## Update a slot to a new version

1. Get the jar: a release asset, checked against its `SHA256SUMS`, or a clean build made in a copy of the repo.
2. Keep the old one: `cp target/unidbg-mcp.jar /tmp/unidbg-mcp-old.jar`.
3. Put the new jar at `target/unidbg-mcp.jar` and restart the slot straight away. Every running standalone slot uses this file, so restart them all.
4. If the unit changed (`diff systemd/unidbg-mcp@.service ~/.config/systemd/user/`), copy it and run `systemctl --user daemon-reload` before the restart.
5. Check the journal for `loaded` and `listening`, then call a libc function such as `atoi`.

## Bump the unidbg pin

1. List the commits: `git -C ~/github/unidbg log --oneline <old>..origin/master`. iOS-only or CI-only changes need no bump.
2. Check that the JitPack POMs resolve for `unidbg-api`, `unidbg-android` and `unidbg-dynarmic`. Try the 10-character sha: JitPack may know only that form.
3. Set `unidbg.version` in `pom.xml`, merge upstream changes to `com/github/unidbg/mcp` between the two commits into the local copy, and match the explicit dependency versions. Do **not** overwrite the local copy: it carries fixes marked `LOCAL UB-nn` (details in the local-only `docs/UPSTREAM-BUGS.md`, if present). For each bug upstream has fixed, drop the local fix and update that file. Our server replaces unidbg's, so it needs every method that the debugger calls on it, and a missing one only shows when it runs: compare `grep -n "mcpServer\." unidbg-api/src/main/java/com/github/unidbg/arm/AbstractARMDebugger.java` at the new commit with our `McpServer`, and copy `DebuggerLoop.java` unchanged.
4. A standalone slot runs from `target/unidbg-mcp.jar`, so build in a separate copy, or restart the slot right after building. Build from clean (`./mvnw -B clean package`); without `clean`, shade repackages the previous fat jar.
5. Run `.opencode/skills/android-unidbg-mcp-code-review/scripts/mcp_probe.py target/unidbg-mcp.jar <libjnidispatch.so>` with each `--backend` (the `arm64-v8a` one of the unidbg checkout; two cases rely on it). Every case must print `OK`. The server reaches into unidbg internals by reflection (JNI references, the scheduler's task list, the debugger's `mcpServer` field), so a rename upstream fails only at run time: a whole-probe run is the check, not the compile.
6. Update every mention of the old sha: `grep -rn <old> README.md pom.xml .opencode docs`. The README names two: the commit the MCP sources were first copied from, which stays, and the one the project builds against.
7. Replay the examples in `docs/guides.md` on a private port with `libjnidispatch.so`, and refresh the values that moved (addresses, sizes, handles) there and in `README.md`, `docs/getting-started.md`, `docs/how-it-works.md` and `docs/tools.md`.
