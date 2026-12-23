# Tools

This is the reference for all 44 tools. Your agent already knows their names and
parameters, because the server tells it. Use this page to see what is possible,
or to check what the agent is doing.

- [Before you read the tables](#before-you-read-the-tables)
- [Arguments](#arguments)
- [Status](#status)
- [Calling functions](#calling-functions)
- [Continuing and stepping](#continuing-and-stepping)
- [Breakpoints](#breakpoints)
- [Tracing](#tracing)
- [Modules and symbols](#modules-and-symbols)
- [Memory](#memory)
- [Registers and stack](#registers-and-stack)
- [Assembly](#assembly)

## Before you read the tables

- Parameters in *italics* are optional. A value in brackets is the default.
- Addresses, offsets and register values are hex strings: `"0x1234"` or `"1234"`.
- Sizes and counts are ordinary decimal numbers: `64`.
- The server refuses parameters it does not know and values of the wrong type,
  and tells you what it expected.
- On 32-bit targets, an odd address means Thumb code.
- Some tools need the emulator to be idle or paused. See
  [Idle, paused and running](how-it-works.md#idle-paused-and-running).
- Tools marked **U** need the Unicorn2 backend, which is the default.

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
| `step_into` **U** | *`count`* (1) | Runs that many instructions |
| `step_over` **U** | none | Runs one instruction. If it calls a function, runs that whole function |
| `step_out` | none | Runs until the current function returns |
| `next_block` **U** | none | Runs to the next basic block, a stretch of code without branches |
| `step_until_mnemonic` **U** | `mnemonic` | Runs to the next instruction of that kind, such as `bl` or `ret` |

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

## Tracing

Start a trace, then make the call. The trace ends when the call does.

| Tool | Parameters | What it does |
|---|---|---|
| `trace_code` **U** | `begin`, `end`, *`break_on`* | Reports every instruction executed in the range, with register values |
| `trace_read` **U** | `begin`, `end`, *`break_on`* | Reports reads of that memory, with the instruction responsible |
| `trace_write` **U** | `begin`, `end`, *`break_on`* | Reports writes to that memory, likewise |
| `trace_to_file` **U** | `module_name`, or `begin` and `end`; *`format`* (`text`), *`max_instructions`* (1000000) | Writes every instruction executed to a file |

The first three deliver events through `poll_events`. `break_on` also pauses the
call when that address is executed, read or written. At most 10,000 unread events
are held. After that, new trace entries are dropped, and `poll_events` says how
many.

`trace_to_file` has no such limit, up to 100 million instructions. When the call
ends, its result gives the path of the file and the code that ran most. There are
two formats:

| Format | Size per instruction | Use |
|---|---|---|
| `text` | 100 to 150 bytes | One line per instruction, easy to search with `grep` |
| `ktr` | About 45 bytes | For KernelTrace's viewer Cortex. Needs a 64-bit target and `module_name` |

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

## Memory

| Tool | Parameters | What it does |
|---|---|---|
| `read_memory` | `address`, *`size`* (112) | Shows memory as hex and text, up to 1 MiB |
| `write_memory` | `address`, `hex_bytes` | Writes bytes |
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

Patches affect the emulator only, never your file. A restart undoes them.
