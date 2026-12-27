# Tools

This is the reference for all 59 tools. Your agent already knows their names and
parameters, because the server tells it. Use this page to see what is possible,
or to check what the agent is doing.

- [Before you read the tables](#before-you-read-the-tables)
- [Arguments](#arguments)
- [Status](#status)
- [Calling functions](#calling-functions)
- [Continuing and stepping](#continuing-and-stepping)
- [Breakpoints](#breakpoints)
- [Hooks](#hooks)
- [Tracing](#tracing)
- [Modules and symbols](#modules-and-symbols)
- [Java answers](#java-answers)
- [Memory](#memory)
- [Registers and stack](#registers-and-stack)
- [Assembly](#assembly)
- [Snapshots, reset and switching library](#snapshots-reset-and-switching-library)

## Before you read the tables

- Parameters in *italics* are optional. A value in brackets is the default.
- Addresses, offsets and register values are hex strings: `"0x1234"` or `"1234"`.
- Sizes and counts are ordinary decimal numbers: `64`.
- The server refuses parameters it does not know and values of the wrong type,
  and tells you what it expected.
- On 32-bit targets, an odd address means Thumb code.
- Some tools need the emulator to be idle or paused. See
  [Idle, paused and running](how-it-works.md#idle-paused-and-running).
- `next_block`, marked **U**, needs the Unicorn2 backend, which is the default.

## Arguments

`call_function` and `call_symbol` take `args`, a list of strings. The start of
each string says what it is:

| Write | To pass |
|---|---|
| `"0x1234"` or `"1234"` | A number. Both are hex, so `"10"` is 16 and `"128"` is 296 |
| `"s:hello world"` | A C string |
| `"b:48656c6c6f"` | Bytes, in hex |
| `"null"` | NULL |
| `"f:1.5"` | A `float`, in decimal. `nan` and `inf` work too |
| `"d:1.5"` | A `double`, likewise |
| `"l:0x1234"` | A 64-bit number (`long long`, `jlong`) on a 32-bit target |
| `"env"` | The `JNIEnv*` that native Java methods expect first |
| `"jclass:com/example/Foo"` | A Java class |
| `"js:text"` | A Java string |
| `"jb:48656c6c6f"` | A Java byte array, in hex |

Strings and bytes are copied into the emulator, and the function receives their
address. On 64-bit targets, a call can have at most 8 floating-point arguments.

Java objects that a function returns are described after their handle:

```
ret=0x268f106e jobject class java/lang/String: 4.0.1
```

You can pass that handle, `"0x268f106e"`, to the next call. If you don't, the
object is freed when that call starts.

## Status

| Tool | Parameters | What it does |
|---|---|---|
| `check_connection` | none | Shows the architecture, backend, server version, state, and number of breakpoints, waiting events and modules |
| `poll_events` | *`timeout_ms`* (10000), *`max_events`* (200) | Waits for events: pauses, results and trace entries. Use a timeout of 0 to return at once |
| `get_threads` | none | Lists the library's threads and their status |

[Events](how-it-works.md#events) lists the kinds of event and what they mean.

## Calling functions

| Tool | Parameters | What it does |
|---|---|---|
| `call_symbol` | `module_name`, `symbol_name`, *`args`*, *`return_type`*, *`preview_size`* (64) | Calls an exported function by name |
| `call_function` | `address`, *`args`*, *`return_type`*, *`preview_size`* (64) | Calls the function at an address |
| `stop_execution` | none | Ends the current call, which then has no return value |

The result is shown in hex. If it points to readable text, you see the text too:

```
call_symbol { module_name: "libc.so", symbol_name: "strdup", args: ["s:copy me"] }
  ret=0x12218000 "copy me"
```

`preview_size` is how many bytes to check for text; 0 turns that off.

If the function returns a floating-point number, set `return_type` to `float` or
`double`. Otherwise you get a number that means nothing:

```
call_symbol { module_name: "libm.so", symbol_name: "sqrt", args: ["d:2"], return_type: "double" }
  ret=1.4142135623730951 (d0=0x3ff6a09e667f3bcd)
```

On 32-bit targets, the result also shows `r1`. It is the upper half of a 64-bit
return value. For a function that returns 32 bits, ignore it.

## Continuing and stepping

These work only while a call is paused. They return at once, so use
`poll_events` to see where the code stopped.

| Tool | Parameters | What it does |
|---|---|---|
| `continue_execution` | none | Runs to the next breakpoint or the end of the call |
| `step_into` | *`count`* (1) | Runs that many instructions |
| `step_over` | none | Runs one instruction. If it calls a function, runs that whole function |
| `step_out` | none | Runs until the current function returns |
| `next_block` **U** | none | Runs to the next basic block, a stretch of code without branches |
| `step_until_mnemonic` | `mnemonic` | Runs to the next instruction of that kind, such as `bl` or `ret` |

## Breakpoints

| Tool | Parameters | What it does |
|---|---|---|
| `add_breakpoint_by_symbol` | `module_name`, `symbol_name`, *`temporary`* (false) | Pauses at an exported function |
| `add_breakpoint_by_offset` | `module_name`, `offset`, *`temporary`* (false) | Pauses at an offset from the start of a library, as shown in IDA or Ghidra |
| `add_breakpoint` | `address`, *`temporary`* (false) | Pauses at an address |
| `remove_breakpoint` | `address` | Removes a breakpoint |
| `list_breakpoints` | none | Lists breakpoints with the instruction at each |

A temporary breakpoint disappears after its first hit. It never replaces a
permanent one at the same address.

## Hooks

A hook logs every call of a function: its arguments, where it was called from and what
it returned. Unlike a breakpoint, it doesn't pause.

| Tool | Parameters | What it does |
|---|---|---|
| `add_hook` | `address`, or `module_name` with `symbol_name` or `offset`; *`arg_types`*, *`return_type`* (`ptr`) | Starts logging a function. The address must be its first instruction |
| `read_hook_log` | *`after`* (0), *`limit`* (200) | Shows the hooks and the calls they logged. `after` skips calls up to that number. Works while code is running |
| `remove_hook` | *`address`* | Removes one hook, or all of them without an address. The log is kept |

`arg_types` is a list with one type for each argument. Without it, you see the first
four as pointers.

| Type | Shows |
|---|---|
| `ptr` | An address or other number, in hex |
| `int`, `int64` | A 32-bit or 64-bit number, in decimal |
| `str` | A C string, up to 200 bytes |
| `float`, `double` | A floating-point number |
| `bytes:16` | The 16 bytes the argument points to. Any size from 1 to 256 |
| `out:16` | The same, but read when the function returns. For buffers that it fills |

`return_type` takes the same types except `out`. Use `none` to skip the return value,
for example to hook an address in the middle of a function.

A line in the log looks like this:

```
#1 strtol(0xe4fff700 "42", 0x0, 10) from libc.so+0x6520c = 42
```

| In place of | You may see | Meaning |
|---|---|---|
| The caller | `from outside` | You made this call yourself, with `call_function` or `call_symbol` |
| The result | `(not returned yet)` | The function is still running or paused |
| The result | `(did not return)` | The call was stopped or failed, or the function was left in an unusual way, such as by an exception |

The log holds the last 10,000 calls. Hooks don't appear in `list_breakpoints`.
[Guides](guides.md#watch-every-call-of-a-function) has a full example.

## Tracing

Start a trace, then make the call. The trace ends when the call does.

| Tool | Parameters | What it does |
|---|---|---|
| `trace_code` | `begin`, `end`, *`break_on`* | Reports every instruction executed in the range, with register values |
| `trace_read` | `begin`, `end`, *`break_on`* | Reports reads of that memory, with the instruction responsible |
| `trace_write` | `begin`, `end`, *`break_on`* | Reports writes to that memory, likewise |
| `trace_to_file` | `module_name`, or `begin` and `end`; *`format`* (`text`), *`max_instructions`* (1000000) | Writes every instruction executed to a file |
| `summarize_trace` | `file_name` | Finds the loops, calls, dispatchers, lookup tables and known crypto constants in a trace |
| `compare_traces` | `file_a`, `file_b` | Shows where two traces take different paths, and where different data comes in |
| `find_value_origin` | `file_name`, `register` or `address`; *`size`* (8), *`line`* (the last), *`follow_addresses`* (`false`), *`max_steps`* (40) | Follows a value back to the input, constants and calls it was made from. 64-bit only |

`trace_code`, `trace_read` and `trace_write` deliver events through
`poll_events`. `break_on` also pauses the call when that address is executed, read or
written. At most 10,000 unread events are held. After that, new trace entries are
dropped, and `poll_events` says how many.

`trace_to_file` has no such limit, up to 100 million instructions. When the call
ends, its result gives the path of the file and the code that ran most. There are
two formats:

| Format | Size per instruction | Use |
|---|---|---|
| `text` | 100 to 150 bytes | One line per instruction, easy to search with `grep` |
| `ktr` | About 45 bytes | For KernelTrace's viewer Cortex. Needs a 64-bit target and `module_name` |

`summarize_trace`, `compare_traces` and `find_value_origin` read `text` files, and
only from the directory that `trace_to_file` writes to. `find_value_origin` does not
follow branches: a value that only decided which way the code went is not listed.

The server never deletes these files. By default they go to the temporary
directory, which many systems keep in memory. For long traces, set
[`UNIDBG_TRACE_DIR`](configuration.md#settings) to a directory on disk.

## Modules and symbols

| Tool | Parameters | What it does |
|---|---|---|
| `list_modules` | *`filter`* | Lists loaded libraries with their address and size |
| `get_module_info` | `module_name` | Shows address, size, number of exports and dependencies |
| `list_exports` | `module_name`, *`filter`* | Lists exported functions and variables. Without a filter, the first 200 |
| `list_jni_natives` | *`filter`* | Lists the native Java methods the library registered itself, with address, class and signature |
| `find_symbol` | `module_name` and `symbol_name`, or `address` | Finds the address of a name, or the name nearest to an address |

Native Java methods reach Java in one of two ways. Some are exported under a long
name that starts with `Java_`; find those with `list_exports`. Others are
registered while the library loads; find those with `list_jni_natives`.

Only exported names can be looked up. For any other function, use its offset from
a disassembler.

## Java answers

Native code calls Java methods and reads Java fields through JNI. unidbg answers
common Android ones itself. Any other fails the call, or `JNI_OnLoad`, and the
message names the signature. JNA's `libjnidispatch.so`, for example:

```
load_library { path: "/path/to/libjnidispatch.so" }
  loaded /path/to/libjnidispatch.so at 0x12000000 (size 0x30000)
  WARNING: JNI_OnLoad failed (... java.lang.UnsupportedOperationException: java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;),
  so functions it registers or prepares may not work. The Java method java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;
  has no answer: set_java_answer can supply the device's value. Then reset_emulator runs JNI_OnLoad again.
```

A failed `call_function` ends with the same advice.

| Tool | Parameters | What it does |
|---|---|---|
| `list_java_calls` | none | Lists the Java methods and fields that had no answer since this emulator started, how often, and the last first argument; and the answers you set, with how often each was used |
| `set_java_answer` | `signature`, `value`, *`first_arg`* | Gives the value that a Java method returns or a field holds. With `first_arg`, only for calls whose first argument is that |
| `remove_java_answer` | `signature`, *`first_arg`* | Removes an answer. `signature: "all"` removes every one |

The `value` depends on the type at the end of the signature:

| Type | Write |
|---|---|
| `V` (returns nothing) | `void`: the call does nothing and returns |
| `Z` | `true` or `false` |
| `B`, `C`, `S`, `I`, `J` | A number, decimal or hex with `0x`: `42`, `-1`, `0xff` |
| `F`, `D` | A decimal number: `1.5` |
| `Ljava/lang/String;` | The text itself. `null` is no string; `js:null` is the text "null" |
| `[B` | `jb:` and hex bytes: `jb:48656c6c6f` |
| Another object | `null`; `new` for an object of the declared class; `new:some/Class` for one of that class; `js:text` for a string |
| A constructor, `<init>` | `new` |

`first_arg` is the text of a string, a decimal number, `true` or `false`, the hex
of a byte array, or `null`. An answer with `first_arg` is used before one without.

Answers apply from the next call. They stay until removed, also after
`reset_emulator` and `load_library`, because they describe the app. `JNI_OnLoad`
has run by the time you answer, so use `reset_emulator` to run it again:

```
set_java_answer { signature: "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;", value: "UTF-8", first_arg: "file.encoding" }
reset_emulator {}
list_java_calls {}
  No Java call went unanswered since this emulator started.
  1 answer(s):
    java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String; when the first argument is file.encoding -> UTF-8  used 1 time
```

Take each value from the device, with Frida or `adb`. A value that only looks
right goes into the result unnoticed. Answer only what a failure asks for: an
answer nobody uses claims something about the app that may not be true.
`list_java_calls` shows how often each answer was used.

Answers return fixed values. They cannot run code, keep state between calls, or
depend on more than the first argument. For that, write a unidbg harness in Java.

## Memory

| Tool | Parameters | What it does |
|---|---|---|
| `read_memory` | `address`, *`size`* (112) | Shows memory as hex and text, up to 1 MiB |
| `write_memory` | `address`, `hex_bytes` | Writes bytes |
| `save_memory` | `module_name`, or `address` and `size`; *`file_name`* | Copies memory to a new file, up to 256 MiB |
| `load_memory` | `file_name`, `address`, *`offset`* (0), *`size`* | Copies a file, or part of it, into memory |
| `read_string` | `address`, *`max_length`* (256) | Reads a C string |
| `read_std_string` | `address` | Reads a C++ `std::string` (libc++, which Android uses) |
| `read_typed` | `address`, `type`, *`count`* (1) | Reads numbers: `int8` to `int64`, `uint8` to `uint64`, `float`, `double` or `pointer` |
| `read_pointer` | `address`, *`depth`* (1), *`offset`* (0) | Follows a chain of pointers, up to 256 steps |
| `search_memory` | `pattern`, and the options below | Finds bytes or text |
| `list_memory_map` | none | Lists the memory in use |
| `allocate_memory` | `size` or `data`, *`runtime`* | Reserves memory, and fills it if you give `data` in hex |
| `free_memory` | `address` | Frees memory from `allocate_memory` |
| `list_allocations` | none | Lists what `allocate_memory` reserved and you have not freed |

`allocate_memory` uses `malloc` when idle and `mmap` during a pause.
`runtime: true` always uses `mmap`.
With libc `malloc` (the default when idle), a 2 GiB allocation such as
`size: 2147483647` succeeds and can be released with `free_memory`; the
`runtime: true` path still goes through the 32-bit-sized `mmap` helper and fails near
2 GiB.

`save_memory` and `load_memory` only work in one directory: the one set with
[`UNIDBG_TRACE_DIR`](configuration.md#settings), or else the temporary directory.

- `save_memory` never overwrites a file. Without `file_name` it chooses an unused name.
  Parts of the range that are not mapped are saved as zeros, and the reply says how
  many bytes that is.
- `load_memory` needs memory that is already mapped, for example from
  `allocate_memory`. If the data does not fit, nothing is written. `offset` is hex,
  `size` is decimal.
- The server never deletes these files.

`search_memory` looks for bytes such as `"48 65 ?? 6c"`, where `??` matches
anything. Its options are:

| Option | Meaning |
|---|---|
| *`type`* | `hex` (default) or `string`, for text |
| *`module_name`* | Search one library |
| *`start`*, *`end`* | Search a range, up to 4 GiB. Give both |
| *`scope`* | `stack`, or `heap` for all memory with a given permission |
| *`permission`* | For `heap`: `write` (default), `read` or `execute` |
| *`max_results`* | Stop after this many (50) |

Without any of these, it searches all readable memory.

## Registers and stack

| Tool | Parameters | What it does |
|---|---|---|
| `get_registers` | none | Shows all general-purpose registers |
| `get_register` | `name` | Shows one: `X0`, `W0`, `SP`, `PC`, `LR`; on 32-bit `R0` and so on. Also `S0`, `D0`, `Q0` for floating point |
| `set_register` | `name`, `value` | Changes one. The value is hex, or `f:1.5` for an S and `d:1.5` for a D register |
| `get_callstack` | none | Shows which functions led to this point |

They are most useful during a pause. Floating-point registers have limits on
32-bit targets, listed under
[Limitations](configuration.md#limitations).

## Assembly

| Tool | Parameters | What it does |
|---|---|---|
| `disassemble` | `address`, *`count`* (10) | Shows machine code as instructions |
| `assemble` | `assembly`, *`address`* (0) | Shows the machine code for an instruction without writing it |
| `patch` | `address`, `assembly` | Replaces code in the emulator's memory |

Separate several instructions with a semicolon: `"mov w0, #7; ret"`. For branches,
give `assemble` the address where the code will go, because the encoding depends
on it. `patch` does that by itself.

Patches affect the emulator only, never your file. `restore_snapshot`,
`reset_emulator` or a restart undoes them.

## Snapshots, reset and switching library

None of these work while a call is paused. Finish or stop it first.

| Tool | Parameters | What it does |
|---|---|---|
| `save_snapshot` | none | Saves the emulator's memory and registers. There is one snapshot, so saving again replaces it |
| `restore_snapshot` | none | Goes back to the snapshot. You can do this as often as you like |
| `reset_emulator` | none | Loads the same library again, from disk, into a new emulator |
| `load_library` | `path`, *`apk`* | Loads another library, 32-bit or 64-bit, into a new emulator. `path` is absolute, or with `apk` the name of a library inside the APK, such as `libfoo.so` |

They differ in what they undo:

| | `restore_snapshot` | `reset_emulator` and `load_library` |
|---|---|---|
| Memory, patches and allocations | As they were when saved | Discarded |
| Locks left by a stopped call | As they were when saved | Gone |
| Breakpoints and hooks | Kept | Discarded |
| The hook log | Kept | Discarded |
| Java objects, open files, signal handlers | Not restored | Discarded |
| The snapshot | Kept | Discarded |
| Answers set with `set_java_answer` | Kept | Kept |

`save_snapshot` is refused if the library has threads of its own, or if the emulator
has more than 512 MB of backed memory mapped (`PROT_NONE` address reservations do
not count). `restore_snapshot` is refused if libraries were loaded or unloaded since
you saved.

A snapshot needs about as much Java memory as the emulator uses. If there is not
enough, the save is refused and the previous snapshot stays. Start Java with a larger
`-Xmx` to make room.

If `load_library` fails, the emulator you had is still there, unchanged. After a
restart, the server goes back to the library it was started with.

### Loading from an APK

Give `load_library` the app's APK as `apk`, or start the server with
[`UNIDBG_APK`](configuration.md#settings). Then:

- unidbg answers the package name, version and signatures from the APK, and serves
  its assets, when the library asks for them through JNI;
- `path` can name a library inside the APK: `libfoo.so`, `foo` or
  `lib/arm64-v8a/libfoo.so`. An absolute path to a `.so` file still works;
- the app's own libraries that this one needs are loaded from the APK, its
  `config.arm64_v8a.apk` or `config.armeabi_v7a.apk` split, or any APK beside it
  with the same package and version;
- the library is 64-bit if the APK has it in `lib/arm64-v8a`, else 32-bit;
- the process name, which `/proc/self/cmdline` gives, is the package name, as on
  a device.

`reset_emulator` keeps the APK. `load_library` without `apk` drops it.

```
load_library { apk: "/home/me/app.apk", path: "libfoo.so" }
  loaded libfoo.so from APK /home/me/app.apk (package com.example.app, version 1.2) at 0x12000000 (size 0x3c000)
```

unidbg's APK parser fails on some resource tables, notably ones made to break
such tools. The library then still loads, with a warning that the version cannot
be read.

[Guides](guides.md#try-many-inputs-from-the-same-state) shows how to use them.
