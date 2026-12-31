---
name: unidbg-emulation
description: Drive the unidbg MCP server to run Android ARM and ARM64 native code off-device. Use whenever unidbg tools (check_connection, call_function, call_symbol, add_breakpoint_by_offset, patch, trace_code, poll_events, set_java_answer) are available and the user wants to call or emulate a function in a .so or an APK's library, dump or patch emulated memory, supply Java values a library asks for, replay a device capture, or compare emulation with a device. Also use when an unidbg tool hangs, a breakpoint never fires, a call fails on a Java method, or a patch has no effect. For starting, restarting or retargeting a slot, use unidbg-slot-ops.
---

# Emulating with the unidbg MCP server

Behaviour below is that of v1.16.0 (2026-12-30). `check_connection` shows the server's version; if it does not, the build is v1.3.2 or older (or, if it says `unknown`, runs from an unidbg source tree). Before v1.11.0, Dynarmic had no tracing and only `step_out`, could not stop a loop, and a bad pointer ended the server. Before v1.14.0 there are no tools that read traces. Before v1.12.0 there are no Java answers and no `apk` for `load_library`. Signs of a much older build: `add_breakpoint` is refused on Dynarmic (before 1.3.0), or there is no `stop_execution` tool (before 1.2.0). If in doubt, ask for the slot to be updated.

## Start

1. `check_connection`: confirm the backend. `Unicorn2Backend (FULL)` supports everything; Dynarmic (`PARTIAL`) supports all but `next_block`.
2. `list_modules`: take the target's base from here. Only offsets carry over between unidbg, IDA and a device.
3. Work strictly one call at a time.

The default SDK is 23 (Android 6.0). Start the slot with `UNIDBG_SDK=36` for Android 16 (64-bit targets only; 32-bit libraries are refused at startup). `libc.so`, `libm.so` and `libdl.so` come from that version even if the library's directory has others (before v1.14.1 those were used, and `malloc` then failed or waited forever); other libraries beside it are loaded. `UNIDBG_TIME_SLICE_MS` sets the thread time slice (default 1 ms; `0` disables preemption).

## Breakpoint loop

1. `add_breakpoint_by_offset` (IDA offset) or `add_breakpoint_by_symbol`.
2. `call_function` / `call_symbol`. It returns the result, or `PAUSED at 0x...` if a breakpoint was hit.
3. While paused: `get_registers`, `read_memory`, `get_callstack`, `patch`, `trace_code`. `call_*` is refused until the current call finishes.
4. `continue_execution`, `step_into`, `step_over`, `step_out`, `next_block` or `step_until_mnemonic`. `next_block` needs Unicorn2.
5. `poll_events` until `breakpoint_hit` (back to 3) or `call_completed`, which holds the return value. One poll may return only the first few events, so repeat it.

Older `breakpoint_hit` events stay queued until polled, so poll once after `PAUSED` before resuming.

## Traps

| Trap | Do instead |
|---|---|
| `STILL RUNNING` after 30 s: the function is slow or endless | Keep polling for `call_completed`, or `stop_execution`. Before v1.11.0, a loop on Dynarmic cannot be interrupted: restart the slot. |
| "Nothing is paused at a breakpoint" | The call already finished. Set a breakpoint and call again. |
| "not in debug idle state" | Emulation is running. `poll_events` first. |
| Dynarmic shows `brk` at an address | Before v1.11.0: a breakpoint or hook is set there. Remove it to see the real instruction. |
| Tracing a wide range | Every instruction is an event. Trace one function; the trace ends with the call. Beyond 10,000 unpolled events, later ones are dropped and counted. A poll returns 200 events (`max_events`) and says how many are waiting; poll on until `call_completed`. |
| `Call FAILED` | The native code crashed or needed a Java method unidbg lacks. The message names the method (v1.12.0: with "has no answer"); see Java answers below. Older versions: the slot journal names it. |
| `read_memory` over 1 MiB is refused | Use `save_memory` (v1.8.0 and newer), or read in chunks. |
| A call returns nonsense, or an option has no effect | v1.3.1 and older ignore misspelt parameters without a word; newer versions refuse them. The list is called `args`, not `arguments`. |
| Dynarmic: the server is gone after a call | Before v1.11.0: native code used a bad pointer. Update, or use Unicorn2, where the same mistake is just an error. |
| A stop where you set no breakpoint | v1.3.2 and older: `step_over` or `step_out` was interrupted by a breakpoint, and its own stop was still waiting. Continue. |
| "No call is in progress", yet something is paused | v1.3.2 and older: `allocate_memory` or `free_memory` hit a breakpoint inside `malloc` or `free`. Use `continue_execution`. |
| A breakpoint stopped only once | v1.4.0 and older: a temporary breakpoint at the same address replaced it. Set it again. |
| An event or `call_completed` never arrives | v1.4.0 and older: an earlier `poll_events` that the client gave up on took it. Check the state with `check_connection`; the result itself is lost. |
| "waits for a lock that nothing can release", or (v1.4.1 and older) a call or `allocate_memory` that hangs | An earlier call was stopped or crashed while it held a lock, often inside `malloc`. `reset_emulator` (before v1.5.0: restart the slot). Until then, `allocate_memory` with `runtime: true` works. Better: let a call finish with `continue_execution` rather than stop it inside `malloc`. |
| Dynarmic: "restart the server" at a pause | Before v1.11.0: it cannot run that instruction. Read what you need, then restart the slot. Newer versions just fail the call. |
| The result of a call you cancelled | It arrives as `call_completed` in `poll_events`. v1.4.1 and older lost it. |
| A thread the library started has done nothing yet | Threads run in turns of a time slice (default 1 ms), also while another thread spins; with `UNIDBG_TIME_SLICE_MS=0` they run only while a call waits, e.g. in `pthread_join`. `get_threads` lists them. |

## Arguments

Every element of `args` is a string, and bare numbers are **hex**: `"10"` is 16. JSON numbers are refused.
`"f:1.5"` is a float and `"d:1.5"` a double. Add `return_type: "float"` or `"double"` if the function returns one: without it the result is a meaningless integer. `get_register` also reads S, D and Q registers.
`"s:text"` is a C string, `"b:48656c"` is bytes, `"null"` is NULL.

For an output buffer: `allocate_memory` → pass its address → `read_memory` → `free_memory`.
JNI functions: `["env", "jclass:com/example/Foo", "js:text", "jb:48656c"]` pass `JNIEnv*`, a class, a string and a byte array. Returned objects are described after the handle. A handle is valid only in the next call: pass it there again or it is freed.
32-bit targets: an odd code address means Thumb, and a `jlong` / `long long` argument is `"l:0x..."`.

## Starting afresh or switching library (v1.5.0 and newer)

- `reset_emulator` loads the same library again from disk, in well under a second. It discards breakpoints, patches, allocations and Java objects, for every client. Not while a call is paused.
- `load_library` with an absolute path on the server's machine switches to another library, 32 or 64-bit. If it fails, nothing changes. A restart of the slot goes back to its configured library.
- A library of an app (v1.12.0): `load_library` with `apk` (absolute) and `path: "libfoo.so"`. unidbg then answers package name, version and signatures, serves assets, and loads the app's own dependencies from the APK and its splits beside it. 64-bit if the APK has `lib/arm64-v8a`. `reset_emulator` keeps the APK; `load_library` without `apk` drops it. Prefer this over an extracted `.so` whenever the APK is at hand.
- Afterwards take addresses from `list_modules` again. A `WARNING` in the reply means that part of the library's setup did not run.

## Java answers (v1.12.0 and newer)

unidbg answers many common Android and Java calls itself, including `System.getProperty` (so `libjnidispatch.so` now loads without a warning). Native code that calls a Java method or reads a field it does not implement fails the call (or `JNI_OnLoad`), naming the signature, e.g. `com/example/AppConfig->getChannel()Ljava/lang/String;`.

1. `list_java_calls`: the signatures without an answer since this emulator started, with counts and the last first argument.
2. Get the device's value for exactly that call: Frida (`Java.use("com.example.AppConfig").getChannel()`), `adb shell getprop`, or the APK. Ask the user if you cannot.
3. `set_java_answer` with `signature`, `value` and, when the method takes arguments, `first_arg` for the argument seen. Values: `void`, `true`/`false`, numbers (decimal or `0x`), text for a String, `null`, `jb:hex`, `new` / `new:some/Class` for an object, `new` for a constructor.
4. `reset_emulator` if it was `JNI_OnLoad` that failed, then call again. Repeat with the next signature: each answer can lead the code somewhere new.

Rules, as in upstream's harness skill (`unidbg-harness` in the unidbg repo):
- **Answer only what a failure asks for.** No pre-filled "usual" methods: an unused answer is a false claim about the app. `list_java_calls` shows how often each answer was used.
- **Unknown stays loud.** Prefer `first_arg` over a blanket answer, so a new argument fails instead of getting the old value.
- **Values come from the device.** A plausible invented value (serial, signature, time) silently changes the result. Say so if a value could not be captured, and report which answers a result depended on.
- Answers are fixed values: no code, no state between calls. When a method needs that, the job needs a Java harness (upstream's skill shows how), not this server.

Answers stay across `reset_emulator` and `load_library` until `remove_java_answer` (`signature: "all"` clears them). A warning that unidbg cannot read the APK's version means the APK's resource table defeats its parser, often deliberately; only Java calls asking for the version fail.

## Watching calls without pausing (v1.7.0 and newer)

- `add_hook` on a function, make the call, then `read_hook_log`: one line per call with arguments, caller and return value. Use it instead of a breakpoint for anything called more than a few times.
- Give `arg_types`, e.g. `["str", "bytes:16", "int"]`. For a buffer the function fills, such as a hash output, use `out:N`: it is read at the return.
- Hook the first instruction of a function. Elsewhere set `return_type` to `none`, as LR holds no return address there.
- The log keeps the last 10000 calls, also after `remove_hook` and `restore_snapshot`. `reset_emulator` and `load_library` discard hooks and log.
- `(did not return)`: the call was stopped, failed, or left by longjmp or an exception. "outside" as caller is your own call.
- `step_into`, `next_block` and `step_until_mnemonic` stop at a hook they meet, and where a hooked function returns.

## Many inputs from the same state (v1.6.0 and newer)

- `save_snapshot` once, then for each input: call, read the result, `restore_snapshot`. A restore takes milliseconds and undoes memory, patches, allocations, mappings, new threads and locks. Breakpoints stay.
- One snapshot is kept. Neither tool works while a call is paused; `reset_emulator` and `load_library` discard the snapshot.
- Not restored: Java objects, open files and their positions, signal handlers. If the code keeps state there, use `reset_emulator`.
- Refused if the library has threads of its own when saving, or loaded or unloaded libraries since. Set up everything first, then save.

## Finding and following code (v1.4.0 and newer)

- A Java native method with no `Java_...` export: `list_jni_natives` gives its address, class and signature.
- A long run: `trace_to_file` before the call, instead of `trace_code`, whose events are dropped after 10,000. The call's result names the file and the hottest code. Then `summarize_trace` (loops, calls, dispatchers, tables, crypto constants), `compare_traces` (two inputs) and `find_value_origin` (where a result came from, 64-bit; "UNSURE" or "outside of the trace" means: record a larger range). They take the file's name. Search the file with `grep` rather than reading it whole: a line is 100 to 150 bytes. Delete the file afterwards; unless the slot sets `UNIDBG_TRACE_DIR`, it is in the temporary directory, which may be in memory.

## Memory to and from files (v1.8.0 and newer)

- More than a few KB: `save_memory` / `load_memory` instead of hex in the conversation. Analyse the file with host tools.
- A library that decrypts itself: `save_memory` with `module_name` once it is loaded. The file starts at the module's base, so file position = offset. It is raw memory, not a valid ELF file. The code under breakpoints and hooks is saved as the original, also on Dynarmic.
- A device dump: put the file into the slot's `UNIDBG_TRACE_DIR` (temporary directory if unset), `allocate_memory`, then `load_memory`. Files elsewhere are refused; do not work around that by linking.
- `load_memory` needs mapped memory and writes nothing if the data does not fit. `offset` is hex, `size` decimal. It cannot map memory at an address of your choice.
- `save_memory` never overwrites, and saves unmapped parts as zeros: read the reply. Delete the files afterwards; they may hold keys.

## Reporting

Quote `lib.so+0xOFFSET`, the library's SHA-256 or build-id, and the backend. Label results *emulated*, never *observed*. If a device capture disagrees, that is a finding. Say when a result depended on a patch, and how you confirmed the patch was live.
