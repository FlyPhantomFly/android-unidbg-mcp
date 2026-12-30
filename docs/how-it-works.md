# How it works

This page explains what happens between your AI agent asking a question and a
piece of Android code running on your computer. You don't need it to get started,
but it helps when something pauses, times out or gives a result you didn't
expect.

It describes version 1.15.1. To install the server, see
[Getting started](getting-started.md). For a list of every tool, see
[Tools](tools.md).

- [The short version](#the-short-version)
- [A few terms](#a-few-terms)
- [What happens at startup](#what-happens-at-startup)
- [Java that the library calls](#java-that-the-library-calls)
- [The life of a tool call](#the-life-of-a-tool-call)
- [Pausing at a breakpoint](#pausing-at-a-breakpoint)
- [Slow and endless calls](#slow-and-endless-calls)
- [Events](#events)
- [Idle, paused and running](#idle-paused-and-running)
- [Addresses and offsets](#addresses-and-offsets)
- [Memory and patches](#memory-and-patches)
- [Starting over](#starting-over)
- [Hooks](#hooks)
- [Tracing](#tracing)
- [The two backends](#the-two-backends)
- [What the emulator is not](#what-the-emulator-is-not)

## The short version

Many Android apps keep their most interesting code in native libraries, the
`.so` files inside an APK. That code is compiled for ARM processors, so a normal
PC cannot run it directly.

[unidbg](https://github.com/zhkl0228/unidbg) can. It emulates an ARM processor
and enough of Android for a library to load and run. This project puts an MCP
server in front of unidbg, so an AI agent can operate it:

```
AI agent (Claude Code, OpenCode, ...)
   |   MCP over HTTP, on your own machine only
   v
android-unidbg-mcp
   |   checks each request and runs it
   v
unidbg
   |   emulates the processor and parts of Android
   v
libfoo.so, libc.so, ...
```

One server holds one emulator with one target library. The emulator stays
alive between requests, so a breakpoint or patch is still there when the agent
asks its next question. The agent can also swap the library for another one, which
starts a new emulator.

## A few terms

| Term | Meaning |
|---|---|
| MCP | Model Context Protocol, a standard way for AI agents to use outside tools |
| Native library | Compiled code in a `.so` file, usually written in C or C++ |
| JNI | The interface that lets Java code and native code call each other |
| Module | A library that has been loaded into the emulator |
| Register | A small storage slot inside the processor. On 64-bit ARM, function arguments start in `X0`, `X1`, `X2` and so on |
| Breakpoint | A marked address where execution pauses so you can look around |
| Backend | The engine that emulates the processor: Unicorn2 or Dynarmic |

## What happens at startup

When you run `java -jar unidbg-mcp-<version>.jar /path/to/libfoo.so`, the server:

1. Checks that the file is a complete ARM library, sees whether it is 32-bit or
   64-bit, and creates a matching emulator. With an APK (`UNIDBG_APK`), it reads
   the package name, finds the library inside the APK, and names the process after
   the package, as Android does.
2. Loads your library, along with the Android system libraries it needs, such as
   `libc.so`. By default these come with unidbg, in their Android 6.0 (API 23)
   versions. `UNIDBG_SDK=36` selects Android 16 (API 36) system libraries for
   64-bit libraries. With an APK, the app's own libraries it needs come from the APK.
   Other libraries in the same directory as yours are used too, but `libc.so`,
   `libm.so` and `libdl.so` are always those of the chosen version.
3. Runs `JNI_OnLoad` if the library has one. Android does the same when an app
   loads a library, and many libraries use it to set themselves up.
4. Starts listening on `127.0.0.1`, port 9239 unless you chose another.

`JNI_OnLoad` sometimes fails because it wants a Java method that unidbg does not
provide. The server prints a warning, which names the method, and starts anyway.
You can still call functions, but any that depend on that setup may misbehave.

## Java that the library calls

Native code reaches Java through JNI: it looks up a class and a method, and calls
it. There is no real Java app here, so unidbg answers these calls itself. It has
answers for common Android and Java ones, such as the package manager and system
properties (`System.getProperty`), and with an APK it takes the package name,
version and signatures from the APK. Any other call fails, and with it the native
call that made it.

The agent can then give that one method a fixed value with `set_java_answer`, and
`list_java_calls` shows which calls had none. A call without an answer still fails:
it never gets a made-up default, because the library would go on with it and the
result would be wrong without any sign of it. The answers stay when the emulator is
reset, as they describe the app, not one emulator.

## The life of a tool call

Suppose the agent wants to know what `atoi("42")` returns:

```
call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  ret=0x2a (42)
```

Behind that one line:

1. The server checks the request. Unknown parameters, missing values and wrong
   types are refused with an explanation, before anything reaches the emulator.
2. The request joins a queue. The emulator can only do one thing at a time, so a
   single worker takes requests from the queue in order.
3. The worker finds `atoi` in `libc.so`. The `s:` in `"s:42"` means "text", so it
   copies `42` into the emulator's memory and passes its address to the function.
4. The emulated processor runs `atoi` until it returns.
5. The server reads the return value and sends it back, in hex and, for small
   numbers, in decimal too.

Most tools go through this queue. A few skip it, because they must work while
the emulator is busy: `check_connection`, `poll_events`, `read_hook_log` and
`stop_execution`.

The other forms an argument can take are listed under
[Arguments](tools.md#arguments). The one that catches most people out is
that plain numbers are hexadecimal: `"10"` means 16.

## Pausing at a breakpoint

Without a breakpoint, a call runs to the end and you see only the result. With
one, you can stop halfway and see how the code got there.

`atoi` uses another function, `strtol`, to do the real work. Set a breakpoint on
it and make the same call:

```
add_breakpoint_by_symbol { module_name: "libc.so", symbol_name: "strtol" }
  Breakpoint added at strtol (0x12095ccc, libc.so+0x65ccc)

call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  PAUSED at 0x12095ccc before returning. [...]
```

This time there is no result, because `atoi` has not finished. It is frozen at
the first instruction of `strtol`. The processor's registers and memory hold
exactly what they held at that moment, so the agent can look at them:

```
get_register { name: "X0" }
  X0 = 0xe4fff6d0

read_string { address: "0xe4fff6d0" }
  "42" (2B)
```

`X0` holds the first argument, and it points to our text. When you have seen
enough, let the call finish and collect its result:

```
continue_execution
  Resumed.

poll_events
  {"event":"call_completed","result":{"content":[{"type":"text","text":"ret=0x2a (42)\n"}]}}
```

`continue_execution` does not wait for the outcome. It says "Resumed" at once,
and `poll_events` tells you what happened next: either another breakpoint was
hit or the call completed. The step tools, which move forward a little at a
time, work the same way.

Two details to remember:

- Only one call can be in progress. While it is paused, the server refuses to
  start another, with the message "Cannot call function while emulator is
  running". Finish the first with `continue_execution` or `stop_execution`.
- Breakpoints stay until you remove them, unless you set them with
  `temporary: true`.

## Slow and endless calls

A tool that takes minutes to answer looks broken to most MCP clients. So if a
call is still going after 30 seconds, the server replies anyway:

```
STILL RUNNING after 30s. The result will arrive as a call_completed event via
poll_events. stop_execution ends the call.
```

Nothing has gone wrong at this point. The code is still running, and you can
either keep polling or give up on it with `stop_execution`.

If you do stop a call, know that it ends wherever it happens to be. It may have
been holding a lock, a marker that says "wait, I'm using this". `malloc`, which
hands out memory, uses locks. Nobody is left to release that lock, so later
calls that need it fail with "waits for a lock that nothing can release". To get
rid of it, use `reset_emulator`, or go back to a [snapshot](#starting-over) from
before the call. When a call can finish by itself, let it.

## Events

Some things happen when nobody is waiting for an answer. The server puts them in
a list, and `poll_events` takes them out.

| Event | Meaning |
|---|---|
| `execution_started` | The emulator began running a function |
| `breakpoint_hit` | Execution paused, at a breakpoint or after a step |
| `call_completed` | A call that had paused or was still running has ended. Its result is inside |
| `trace_code`, `trace_read`, `trace_write` | One entry from a [trace](#tracing) |

You only get `call_completed` if the call did not give you its result directly,
for example because it paused, took too long, or your client stopped waiting.

Each event is delivered once. If two clients share a server, whichever polls
first gets it. One poll returns up to 200 events and says if more are waiting.
You may also see older events first, such as the `breakpoint_hit` for a pause you
already know about, so keep polling until you find the one you want.

## Idle, paused and running

Which tools you can use depends on what the emulator is doing:

| State | What it means | What you can do |
|---|---|---|
| Idle | No call is in progress | Everything except continuing and stepping |
| Paused | A call is frozen partway through | Everything except starting another call, using snapshots, resetting or switching library |
| Running | Native code is executing | `check_connection`, `poll_events`, `read_hook_log` and `stop_execution` |

`check_connection` reports the state as two flags:

| Flags | State |
|---|---|
| `idle=true running=false` | Idle |
| `idle=true running=true` | Paused |
| `idle=false` | Running |

There is one exception, which matters only if several clients share a server.
During the first 30 seconds of a new call, the server has not yet replied to the
client that made it, and the flags still say `idle=true`. If another client sends
a request in that time, it waits in the queue. After 30 seconds without its turn,
it fails with "Operation timed out waiting for debugger thread". Try again once
the call has finished or paused.

## Addresses and offsets

An address such as `0x12095ccc` is a position in the emulator's memory. It
depends on where the library was loaded, and that can differ between setups. An
offset is counted from the start of the library, so it stays the same everywhere:

```
address = start of the library + offset
```

For the breakpoint above, `libc.so` starts at `0x12030000`, and
`0x12030000 + 0x65ccc = 0x12095ccc`. `list_modules` shows where each library
starts.

This is what connects the emulator to a disassembler such as IDA or Ghidra. If
the disassembler has the library based at 0, the address it shows is the offset,
and `add_breakpoint_by_offset` takes it as it is. If it uses another base,
subtract that first. When you write down a finding, use the offset:
`libc.so+0x65ccc` means the same thing to everyone with that file.

Functions can be found by name only if the library exports them. For Java
methods implemented in native code, try `list_jni_natives`. It lists the ones the
library registered while loading, which often have no exported name.

On 32-bit ARM there is one more thing to know. Code comes in two styles, ARM and
Thumb, and an odd address means Thumb. For Thumb code at `0x1234`, use `0x1235`.

## Memory and patches

You can read and write the emulator's memory, and `patch` replaces instructions
with new ones. Changes to code take effect the next time that code runs, even if
it has run before.

All of this happens in the emulator only. Your `.so` file is never modified.

If a function needs a buffer to write to, create one with `allocate_memory`, pass
its address as an argument, and read it afterwards. When the emulator is idle,
the memory comes from Android's own `malloc`. During a pause it comes from `mmap`
instead, because calling `malloc` would disturb the paused code. Blocks from
`malloc` can only be freed while the emulator is idle.

Everything `read_memory` shows passes through the conversation with your agent, which
is slow and costly for large data. `save_memory` and `load_memory` copy between the
emulator and a file instead. They only use one directory, because the server has no
login and should not give access to the rest of your files.

## Starting over

Calls leave things behind. A library may count how often it was used, fill a cache
or remember a key, so the same call can give a different result the second time.
There are three ways to get back to a known state:

- **A snapshot** is like a saved game. `save_snapshot` stores the emulator's memory
  and registers, and `restore_snapshot` goes back to that point as often as you like,
  in a fraction of a second. Your breakpoints and hooks stay.
- **A reset** starts from the beginning. `reset_emulator` loads the library again into
  a new emulator and runs `JNI_OnLoad` again. Breakpoints, hooks, patches and
  memory are gone.
- **Another library**: `load_library` does the same with a different file, or a
  library from an APK. If that fails, you keep the emulator you had.

A snapshot covers what is inside the emulated memory. unidbg keeps some things outside
it: Java objects, open files and signal handlers. If the code you study depends on
those, use a reset. [Tools](tools.md#snapshots-reset-and-switching-library) lists what
each one undoes.

Restarting the server also clears everything. You need that only if the server itself
is stuck.

## Hooks

A breakpoint is awkward for a function that is called hundreds of times, because each
call pauses. A hook writes a line to a log and lets the code go on:

```
#1 strtol(0xe4fff6d0 "42", 0x0, 10) from libc.so+0x6520c = 42
```

This says that `strtol` was called from offset `0x6520c` in `libc.so`, with the text
"42", an empty pointer and the number 10, and returned 42. The server cannot know what
kind of arguments a function takes, so you tell it when you add the hook.

Use a hook to see how a function is used, a breakpoint to look around at one moment,
and a trace to see what happens inside.

## Tracing

A breakpoint shows one moment. A trace shows everything that happened in a
range of addresses. Start the trace, then make the call. The trace ends with it.

- `trace_code`, `trace_read` and `trace_write` deliver each instruction or memory
  access as an event. They suit a single function. The server holds at most
  10,000 unread events; beyond that it drops new trace entries and tells you how
  many.
- `trace_to_file` writes the instructions to a file. Use it for anything longer.
  `summarize_trace`, `compare_traces` and `find_value_origin` then read the file
  for you.
  The result of the call names the file and shows which code ran most:

```
ret=0x2a (42)
Trace: /tmp/unidbg-trace-10654516276551906171.txt (133 instructions at 111 addresses, 14356 bytes)
Most executed:
  libc.so+0x65ccc <strtol>: 16 instruction(s), 1 time(s)
  [...]
```

Even a tiny function like `atoi` runs 133 instructions, so larger ones fill a
file quickly. By default it stops recording after a million instructions, while
the call itself goes on. The server never deletes these files.

## The two backends

The backend is the part that emulates the processor. You choose it when you
start the server, with the `UNIDBG_BACKEND` variable.

| | Unicorn2 (default) | Dynarmic |
|---|---|---|
| Calls, memory, patches, breakpoints, hooks | Yes | Yes |
| Tracing | Yes | Yes |
| Step tools | Yes | All but `next_block` |
| Stopping an endless loop | Yes | Yes |
| Native code uses a bad address | The call fails | The call fails |

Start with Unicorn2. Dynarmic is built for speed, so it is worth trying when a
function you already understand takes too long. See
[Choosing a backend](configuration.md#choosing-a-backend).

## What the emulator is not

**It is not a phone.** There is no app, no screen and no complete Java
environment. A library that asks for something unidbg does not provide will fail,
or take a different path than it would on a device. Answers you give to Java
methods are fixed values, not the app's code. Treat results as "this is what
the code did in the emulator", and check important ones on real hardware.

**It is not a sandbox.** Emulated code has not been locked away from your
computer in any dependable way, and loading a library already runs some of it.
Use a disposable virtual machine for malware.

**It has no login.** The server accepts connections only from your own machine
and rejects requests from web pages, but any program you run can use it.

**Threads take turns.** If the library starts a thread, the threads share the
emulator in turns of a time slice (default 1 ms). A thread that spins without
waiting is preempted, so another thread or a pending timer signal can run. With
`UNIDBG_TIME_SLICE_MS=0` a thread runs only while a call is waiting for something.
Between calls, nothing runs at all.

**Guest files live in `~/.unidbg`.** unidbg keeps the emulated filesystem in
`~/.unidbg/rootfs` (the `unidbg.home` Java system property changes the directory).
Files that guest code writes can remain there between server runs.
