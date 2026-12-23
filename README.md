# android-unidbg-mcp

An [MCP](https://modelcontextprotocol.io) server that lets an AI agent debug
Android native libraries in [unidbg](https://github.com/zhkl0228/unidbg). Point
it at a `.so` and the agent can call its functions, set breakpoints, step,
trace, patch code and read memory, with no phone or Android emulator involved.

It works with Claude Code, OpenCode and other MCP clients, and handles 64-bit
and 32-bit ARM libraries.

- [Quick start](#quick-start)
- [What a session looks like](#what-a-session-looks-like)
- [Connecting a client](#connecting-a-client)
- [Configuration](#configuration)
- [How calls and breakpoints work](#how-calls-and-breakpoints-work)
- [Tools](#tools)
- [Backends and limitations](#backends-and-limitations)
- [Running it as a service](#running-it-as-a-service)
- [Building against your own unidbg](#building-against-your-own-unidbg)
- [Development](#development)

## Quick start

You need Java 11 or newer. Download the jar from the
[latest release](https://github.com/FlyPhantomFly/android-unidbg-mcp/releases/latest)
and give it a library:

```bash
java -jar unidbg-mcp-<version>.jar /path/to/libfoo.so
```

```
[McpServer] loaded /path/to/libfoo.so at 0x12000000 (size 0x17c000)
[McpServer] listening on http://localhost:9239/sse
```

Loading the library also runs its `JNI_OnLoad`. unidbg runs the library's code
in an emulator, but that is not a security sandbox, so be careful with malware.

To build the jar yourself:

```bash
git clone https://github.com/FlyPhantomFly/android-unidbg-mcp.git
cd android-unidbg-mcp
./mvnw -B -DskipTests clean package     # creates target/unidbg-mcp.jar
```

You don't need Maven or an unidbg checkout. The first build downloads unidbg
from JitPack. Keep the `clean`: without it, a rebuild packs the old jar into the
new one.

## What a session looks like

Here the agent calls `atoi("42")`, then does it again with a breakpoint on
`strtol`, which `atoi` uses internally:

```
call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  ret=0x2a (42)

add_breakpoint_by_symbol { module_name: "libc.so", symbol_name: "strtol" }
  Breakpoint added at strtol (0x121e5ccc, libc.so+0x65ccc)

call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  PAUSED at 0x121e5ccc before returning. [...]

get_register { name: "X0" }
  X0 = 0xe4fff700

read_string { address: "0xe4fff700" }
  "42" (2B)

continue_execution
  Resumed.

poll_events
  {"event":"call_completed","result":{"content":[{"type":"text","text":"ret=0x2a (42)\n"}]}}
```

## Connecting a client

The endpoint is `http://127.0.0.1:9239/sse`.

**Claude Code** connects to it directly:

```bash
claude mcp add --transport http unidbg http://127.0.0.1:9239/sse
```

**OpenCode** needs the `mcp-remote` bridge, which requires Node.js. When this
was set up, OpenCode's own `remote` type connected but registered no tools
([issue 9425](https://github.com/anomalyco/opencode/issues/9425), since closed).
Add this to the `mcp` block of `~/.config/opencode/opencode.json` and restart
OpenCode:

```json
"unidbg": {
  "type": "local",
  "command": ["npx", "-y", "mcp-remote", "http://127.0.0.1:9239/sse"],
  "enabled": true,
  "timeout": 60000
}
```

The same `npx` command should work in any client that only supports stdio
servers.

To check the connection, ask the agent to run `check_connection` and
`list_modules`. Your library should be listed next to `libc.so` and the other
Android system libraries it uses.

## Configuration

Command-line arguments win over environment variables.

| Argument | Variable | Default | |
|---|---|---|---|
| 1st | `UNIDBG_LIB` | none | Library to load. The server starts without one, but then there is nothing to call, not even `libc.so` |
| 2nd | `UNIDBG_PORT` | `9239` | |
| | `UNIDBG_BACKEND` | `unicorn2` | `unicorn2` or `dynarmic`, see [Backends](#backends-and-limitations) |
| | `UNIDBG_TRACE_DIR` | temporary directory | Where `trace_to_file` puts its files |

The library cannot be changed while the server runs. Restart it with another
path, or run several servers on different ports.

If the library, port number or backend is invalid, the server exits with code 2.

The server only listens on 127.0.0.1 and rejects requests from web pages. It has
no login, so any program on your machine can use it.

## How calls and breakpoints work

`call_function` and `call_symbol` normally wait and return the result. There are
two exceptions:

- The call hits a breakpoint. You get `PAUSED at 0x...` and can look around.
- The call takes longer than 30 seconds. You get `STILL RUNNING`.

Either way, the result comes later as a `call_completed` event, so keep calling
`poll_events` until it appears. `stop_execution` ends a call you no longer want.

`continue_execution` and the step tools return immediately. Call `poll_events`
to find out where execution stopped.

What you can do depends on the state shown by `check_connection`:

| State | Shown as | What works |
|---|---|---|
| Idle | `idle=true running=false` | Everything except continue and step |
| Paused | `idle=true running=true` | Everything except starting another call |
| Running | `idle=false running=true` | `check_connection`, `poll_events`, `stop_execution` |

If the native code crashes, the call returns `Call FAILED` and the server log
has the details.

### Arguments

Arguments are a list of strings:

| Format | Meaning |
|---|---|
| `"0x1234"` or `"1234"` | A number. Both are hexadecimal, so `"128"` is 296 |
| `"f:1.5"`, `"d:1.5"` | `float` and `double`. Decimal, also `nan` and `inf` |
| `"s:hello world"` | C string |
| `"b:48656c6c6f"` | Bytes, in hex |
| `"null"` | NULL |
| `"l:0x1234"` | 64-bit number (`long long`, `jlong`) on a 32-bit target |
| `"env"` | `JNIEnv*` |
| `"jclass:com/example/Foo"` | Java class |
| `"js:text"` | Java string |
| `"jb:48656c6c6f"` | Java byte array, in hex |

A native Java method takes the environment and the class first:
`["env", "jclass:com/example/Foo", "js:hello"]`. Java objects that come back are
printed after their handle. They are freed when the next call starts, unless you
pass the handle to that call.

If the function returns a floating-point number, say so with `return_type`:
`call_symbol { module_name: "libm.so", symbol_name: "sqrt", args: ["d:2"], return_type: "double" }`
returns `ret=1.4142135623730951`.

## Tools

There are 44. Addresses are hex strings, sizes and counts are integers, and
parameters in *italics* are optional. A parameter the tool does not know is
refused with a list of those it takes, and so is a value of the wrong type.

### Status

| Tool | Parameters | |
|---|---|---|
| `check_connection` | | Architecture, backend, server version, state and number of modules |
| `poll_events` | *`timeout_ms`* (10000), *`max_events`* (200) | Wait for breakpoints, results and trace output |
| `get_threads` | | Threads and their status |

### Calling and stepping

| Tool | Parameters | |
|---|---|---|
| `call_function` | `address`, *`args`*, *`return_type`*, *`preview_size`* (64) | Call the function at an address. If the result points to text, the text is shown |
| `call_symbol` | `module_name`, `symbol_name`, *`args`*, *`return_type`*, *`preview_size`* | Call an exported function by name |
| `stop_execution` | | End the current call |
| `continue_execution` | | Run until the next breakpoint or the end of the call |
| `step_into` | *`count`* (1) | Run that many instructions |
| `step_over` | | Run one instruction, treating a function call as one |
| `step_out` | | Run until the current function returns |
| `next_block` | | Run to the start of the next basic block |
| `step_until_mnemonic` | `mnemonic` | Run to the next `bl`, `ret` or other instruction |

### Breakpoints

| Tool | Parameters | |
|---|---|---|
| `add_breakpoint_by_symbol` | `module_name`, `symbol_name`, *`temporary`* | Break on an exported function |
| `add_breakpoint_by_offset` | `module_name`, `offset`, *`temporary`* | Break at an offset from IDA or Ghidra |
| `add_breakpoint` | `address`, *`temporary`* | Break at an absolute address |
| `remove_breakpoint` | `address` | |
| `list_breakpoints` | | |

A temporary breakpoint disappears after its first hit. It never replaces a
permanent one at the same address.

### Tracing

| Tool | Parameters | |
|---|---|---|
| `trace_code` | `begin`, `end`, *`break_on`* | Every instruction executed in the range, with register values |
| `trace_read` | `begin`, `end`, *`break_on`* | Memory reads in the range |
| `trace_write` | `begin`, `end`, *`break_on`* | Memory writes in the range |
| `trace_to_file` | `module_name`, or `begin` and `end`; *`format`*, *`max_instructions`* (1000000) | Every instruction executed, written to a file |

Start a trace before the call, then collect it with `poll_events`. It ends with
the call. `break_on` pauses at that address.

For anything longer than a few thousand instructions, use `trace_to_file`. The
result of the call then ends with the path of the file, the number of
instructions and the code that ran most. The format is `text`, or `ktr` for
KernelTrace's viewer Cortex (64-bit, whole modules only). A text trace takes 100
to 150 bytes per instruction, a `ktr` trace about 45. The server never deletes
these files. They go to the temporary directory, which many systems keep in
memory: for long traces, set `UNIDBG_TRACE_DIR` to a directory on disk.

### Modules and symbols

| Tool | Parameters | |
|---|---|---|
| `list_modules` | *`filter`* | Loaded libraries with address and size |
| `get_module_info` | `module_name` | Address, size, number of exports, dependencies |
| `list_exports` | `module_name`, *`filter`* | Exported symbols |
| `list_jni_natives` | *`filter`* | Native methods the library bound with `RegisterNatives`: address, offset, class, method, signature |
| `find_symbol` | `module_name` and `symbol_name`, or `address` | Address of a symbol, or the symbol nearest to an address |

Only exported symbols can be found by name. For anything else, use the offset
from your disassembler.

### Memory

| Tool | Parameters | |
|---|---|---|
| `read_memory` | `address`, *`size`* (0x70) | Hex dump, up to 1 MiB |
| `write_memory` | `address`, `hex_bytes` | |
| `read_string` | `address`, *`max_length`* (256) | C string |
| `read_std_string` | `address` | C++ `std::string` (libc++) |
| `read_typed` | `address`, `type`, *`count`* (1) | `int8` to `int64`, `uint8` to `uint64`, `float`, `double` or `pointer` |
| `read_pointer` | `address`, *`depth`* (1), *`offset`* (0) | Follow a chain of pointers, up to 256 deep |
| `search_memory` | `pattern`, *`type`*, *`module_name`*, *`start`*, *`end`*, *`scope`*, *`permission`*, *`max_results`* (50) | Find bytes (`??` matches any byte), or text with `type: "string"`. `scope` is `stack` or `heap` |
| `list_memory_map` | | Mapped regions and their permissions |
| `allocate_memory` | `size` or `data`, *`runtime`* | Uses `malloc` when idle and `mmap` when paused |
| `free_memory` | `address` | Free a block from `allocate_memory` |
| `list_allocations` | | Blocks not freed yet |

### Registers and stack

| Tool | Parameters | |
|---|---|---|
| `get_registers` | | All general-purpose registers |
| `get_register` | `name` | Also `S0`, `D0`, `Q0` and so on |
| `set_register` | `name`, `value` | Hex. For S and D registers also `f:1.5` and `d:1.5` |
| `get_callstack` | | Backtrace |

### Assembly

| Tool | Parameters | |
|---|---|---|
| `disassemble` | `address`, *`count`* (10) | |
| `assemble` | `assembly`, *`address`* | Show the machine code without writing it |
| `patch` | `address`, `assembly` | Assemble and write to memory |

On 32-bit targets, an odd address means Thumb code.

The code also contains four tools for iOS targets. This server only runs Android
libraries, so they don't show up.

## Backends and limitations

**Unicorn2**, the default, supports every tool. **Dynarmic** can call functions,
work with memory, patch code and stop at breakpoints. It has no tracing, and of
the stepping tools only `step_out` works.

Dynarmic has a few more catches:

- While a breakpoint is set, reading or disassembling its address shows the
  `brk` instruction that Dynarmic puts there, not the original code.
- Native code that uses a bad address, such as `strlen(NULL)`, can take down the
  whole server. `call_function` itself refuses addresses that are not code.
- An endless loop cannot be stopped. Restart the server.
- An instruction that Dynarmic cannot run pauses the call for good. You can still
  read memory and registers, but the only way on is to restart the server.

On either backend:

- A call that is stopped or crashes while it holds a lock leaves it locked. The
  usual case is a stop inside `malloc`. Later calls that need the lock fail with
  "waits for a lock that nothing can release" until you restart the server.
- On 64-bit targets, a call takes at most 8 floating-point arguments.
- On 32-bit targets, `D16` to `D31` cannot be read or set. On Dynarmic, no
  floating-point register can; arguments and results work.
- Threads started by the library take turns instead of running at the same time.
  A new thread only runs once a call waits for something, such as in
  `pthread_join`. Between calls, nothing runs. A thread that spins without ever
  waiting blocks the call; `stop_execution` ends it.
- Java methods that unidbg doesn't implement make the call fail. If `JNI_OnLoad`
  needs one, the server still starts, but logs a warning.
- At most 10,000 trace events are kept until you poll. The rest are dropped, and
  `poll_events` tells you how many. Trace one function, or use `trace_to_file`.
- Several clients can share a server, but they share one emulator too. They see
  each other's breakpoints and patches, and an event goes to whoever polls first.
- Restarting the server resets everything, including patches.

Tested on Linux x86_64 only, with Java 11, 17, 21 and 25.

## Running it as a service

The repo includes a systemd user unit that can run several servers at once.
Each one is a "slot" with its own port and library.

The unit expects the repo in `~/github/android-unidbg-mcp` and a built jar in
`target/`. Change the paths in the unit if yours differ.

```bash
mkdir -p ~/.config/systemd/user/unidbg-mcp@.service.d ~/.config/unidbg
cp systemd/unidbg-mcp@.service ~/.config/systemd/user/
cp systemd/override.conf ~/.config/systemd/user/unidbg-mcp@.service.d/
cp slots/slot-1.conf ~/.config/unidbg/
```

Then edit two files:

- `~/.config/unidbg/slot-1.conf`: set `UNIDBG_LIB` to your library. You can also
  change the port or add `UNIDBG_BACKEND=dynarmic`.
- `~/.config/systemd/user/unidbg-mcp@.service.d/override.conf`: set the path of
  your Java installation. You can leave this file out if your default `java` is
  11 or newer.

```bash
systemctl --user daemon-reload
systemctl --user enable --now unidbg-mcp@1.service
journalctl --user -u unidbg-mcp@1.service -n 20    # look for "loaded" and "listening"
loginctl enable-linger $USER                       # optional: start at boot, not at login
```

To add a slot, create `slot-2.conf` with another port, enable
`unidbg-mcp@2.service`, and add the new address to your client.

| To | Run |
|---|---|
| Follow the log | `journalctl --user -u unidbg-mcp@1.service -f` |
| Switch to another library | Edit `slot-1.conf`, then `systemctl --user restart unidbg-mcp@1.service` |
| Update | `git pull`, build, then restart the slot straight away, because the build replaces the jar it is using |
| See all slots | `systemctl --user list-units 'unidbg-mcp@*' --all` |
| Turn a slot off | `systemctl --user disable --now unidbg-mcp@1.service` |

The service restarts itself if it crashes, but not after a configuration error
(exit code 2). In that case the log says what is wrong.

## Building against your own unidbg

If you have changed unidbg itself, you can run the server from that source tree
instead of the jar:

```bash
# in your unidbg checkout, assumed to be ~/github/unidbg
./mvnw install -DskipTests -Dgpg.skip=true

# in this repo
cp -r src/main/java/com/github/unidbg/mcp ~/github/unidbg/unidbg-api/src/main/java/com/github/unidbg/
cp src/main/java/McpServer.java ~/github/unidbg/unidbg-android/src/test/java/

# in ~/github/unidbg/unidbg-android
../mvnw test-compile -Dmaven.test.skip=false
```

Don't skip the copy step. unidbg ships its own version of the MCP server, which
lacks the fixes made here. Copy again after every update of this repo.

To run it as a service, install `systemd/overlay-mode/unidbg-mcp@.service`
instead of the normal unit. [docs/unidbg-mcp-setup.md](docs/unidbg-mcp-setup.md)
describes the first version of this setup and is kept for reference.

## Development

| Path | |
|---|---|
| `src/main/java/McpServer.java` | Startup: reads the configuration, loads the library, handles JNI arguments |
| `src/main/java/com/github/unidbg/mcp/` | The MCP server and its tools |
| `systemd/`, `slots/` | Service units and example slot configs |
| `.opencode/skills/` | Agent skills for using, deploying, reviewing and changing the server; `.claude/skills/` links to them |

The MCP server started as a copy of the one in unidbg, at commit `30911d7e`.
This project now builds against unidbg `8e30928395`. A number of bugs have been
fixed since. The fixes are marked `LOCAL UB-nn` in the code. Two are also in
unidbg by now: [local connections only](https://github.com/zhkl0228/unidbg/pull/803)
and [assembling at the right address](https://github.com/zhkl0228/unidbg/pull/804).

`pom.xml` lists unidbg's dependencies one by one because the POMs that JitPack
generates for it are invalid, and Maven would silently skip them.

After a change, run the test script against a 64-bit library, once per backend.
It starts its own servers and takes a minute or two:

```bash
P=.opencode/skills/android-unidbg-mcp-code-review/scripts/mcp_probe.py
python3 $P target/unidbg-mcp.jar /path/to/libfoo.so
python3 $P target/unidbg-mcp.jar /path/to/libfoo.so --backend dynarmic
```

It expects Java 21 in `/usr/lib/jvm/java-21-openjdk-amd64`; use `--java` for
another path. The 32-bit and JNI tests need sample libraries from an unidbg
checkout and are skipped without one (`--jna`). `arm64-v8a/libjnidispatch.so`
from the same place also works as the 64-bit library.

## Credits and license

unidbg and the original MCP server are by
[zhkl0228](https://github.com/zhkl0228/unidbg). This project is licensed under
Apache-2.0, like unidbg. See [LICENSE](LICENSE).
