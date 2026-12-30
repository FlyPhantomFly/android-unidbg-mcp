# android-unidbg-mcp

<img src="docs/banner.svg" width="100%" alt="android-unidbg-mcp: a breakpoint session on an emulated Android library, beside a winged android phantom with purple eyes">

An [MCP](https://modelcontextprotocol.io) server that lets an AI agent debug
Android native libraries in [unidbg](https://github.com/zhkl0228/unidbg). Point
it at a `.so` and the agent can call its functions, set breakpoints, step,
trace, patch code and read memory, with no phone or Android emulator involved.

It works with Claude Code, OpenCode and other MCP clients, and handles 64-bit
and 32-bit ARM libraries.

## Documentation

| Page | Read it to |
|---|---|
| [Getting started](docs/getting-started.md) | Set up the server and try it on a sample library |
| [How it works](docs/how-it-works.md) | Understand calls, pauses, events and offsets |
| [Guides](docs/guides.md) | Do common jobs, from calling a Java method to tracing |
| [Tools](docs/tools.md) | Look up a tool, its parameters or the argument formats |
| [Configuration](docs/configuration.md) | Change settings, connect other clients, compare backends, see the limitations |
| [Running it as a service](docs/unidbg-mcp-setup.md) | Keep one or more servers running with systemd |
| [Troubleshooting](docs/troubleshooting.md) | Solve a problem |

## Quick start

You need Java 11 or newer. Download the jar from the
[latest release](https://github.com/FlyPhantomFly/android-unidbg-mcp/releases/latest)
and give it a library:

```bash
java -jar unidbg-mcp-<version>.jar /path/to/libfoo.so
```

```
[McpServer] loaded /path/to/libfoo.so at 0x12000000 (size 0x17c000)
[McpServer] listening on http://localhost:9239/mcp
```

If the library belongs to an app, give the APK too. unidbg then answers package
name, version and signatures from it, and loads the app's other libraries from it:

```bash
UNIDBG_APK=/path/to/app.apk java -jar unidbg-mcp-<version>.jar libfoo.so
```

Loading the library also runs its `JNI_OnLoad`. unidbg runs the library's code
in an emulator, but that is not a security sandbox, so be careful with malware.

Then connect your client. For Claude Code:

```bash
claude mcp add --transport http unidbg http://127.0.0.1:9239/mcp
```

[Getting started](docs/getting-started.md) goes through this step by step, with a
sample library to try it on. For OpenCode and other clients, see
[Connecting a client](docs/configuration.md#connecting-a-client). To build the jar
yourself, see [Building from source](docs/configuration.md#building-from-source).

## What a session looks like

Here the agent calls `atoi("42")`, then does it again with a breakpoint on
`strtol`, which `atoi` uses internally:

```
call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  ret=0x2a (42)

add_breakpoint_by_symbol { module_name: "libc.so", symbol_name: "strtol" }
  Breakpoint added at strtol (0x12095ccc, libc.so+0x65ccc)

call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  PAUSED at 0x12095ccc before returning. [...]

get_register { name: "X0" }
  X0 = 0xe4fff6d0

read_string { address: "0xe4fff6d0" }
  "42" (2B)

continue_execution
  Resumed.

poll_events
  {"event":"call_completed","result":{"content":[{"type":"text","text":"ret=0x2a (42)\n"}]}}
```

If a call pauses or takes more than 30 seconds, its result arrives through
`poll_events`. [How it works](docs/how-it-works.md) explains why.

## Tools

There are 59, all described in [Tools](docs/tools.md):

| Group | What you can do |
|---|---|
| Calling | Call functions by name or address, with numbers, text, bytes or Java objects |
| Breakpoints and stepping | Pause anywhere, then go on by instruction, block or function |
| Hooks | Log each call of a function, with its arguments and result, without pausing |
| Tracing | Record executed instructions and memory accesses, as events or to a file; summarize a recording, compare two, or follow a result back to its input |
| Modules and symbols | List libraries, exports and native Java methods |
| Java answers | See which Java methods the library called that unidbg cannot answer, and give them the device's values |
| Memory and registers | Read, write, search and allocate memory; copy it to and from files; read and change registers |
| Assembly | Disassemble, assemble and patch code |
| Starting over | Save and restore the emulator's state, reset it, or switch to another library or APK |

## Good to know

- The server only listens on 127.0.0.1. It has no login, so any program on your
  machine can use it.
- The default backend, Unicorn2, supports every tool. Dynarmic is the alternative,
  and has all of them but `next_block`.
- Threads take turns with a time slice (`UNIDBG_TIME_SLICE_MS`, default 1 ms), so a
  spinning thread yields to other threads and timer signals; `0` disables preemption.
- `UNIDBG_SDK=36` selects Android 16 system libraries for 64-bit targets; the default is
  SDK 23.
- One server works on one library at a time. The agent can switch to another, or you
  can run several servers on different ports.
- Resetting or restarting undoes everything, including patches. Your `.so` file is
  never changed.
- Tested on Linux x86_64 only, with Java 11, 17, 21 and 25.

The full list is under [Limitations](docs/configuration.md#limitations).

## Development

| Path | |
|---|---|
| `src/main/java/McpServer.java` | Startup: reads the configuration, loads the library or APK, handles JNI arguments |
| `src/main/java/JavaAnswers.java` | The answers to Java methods, for `set_java_answer` and `list_java_calls` |
| `src/test/java/` | Unit tests that need no emulator: `./mvnw test` |
| `src/main/java/com/github/unidbg/mcp/` | The MCP server and its tools |
| `systemd/`, `slots/` | Service units and example slot configs |
| `docs/` | The documentation |
| `.opencode/skills/` | Agent skills for using, deploying, reviewing and changing the server; `.claude/skills/` links to them |

The MCP server started as a copy of the one in unidbg, at commit `30911d7e`.
This project now builds against unidbg `7ce5a0a01b`. A number of bugs have been
fixed since. The fixes are marked `LOCAL UB-nn` in the code. Some are also in
unidbg by now, such as [local connections only](https://github.com/zhkl0228/unidbg/pull/803),
[assembling at the right address](https://github.com/zhkl0228/unidbg/pull/804) and
[running code patched after it ran](https://github.com/zhkl0228/unidbg/pull/806),
[system libraries from the chosen Android version](https://github.com/zhkl0228/unidbg/pull/807)
and [Dynarmic pending stops](https://github.com/zhkl0228/unidbg/commit/22b3a975).

`pom.xml` lists unidbg's dependencies one by one because the POMs that JitPack
generates for it are invalid, and Maven would silently skip them.

After a change, run the unit tests (`./mvnw test`) and the test script against
`arm64-v8a/libjnidispatch.so` from an unidbg checkout, once per backend. The
script starts its own servers and takes several minutes:

```bash
P=.opencode/skills/android-unidbg-mcp-code-review/scripts/mcp_probe.py
L=/path/to/unidbg/unidbg-android/src/test/resources/example_binaries/arm64-v8a/libjnidispatch.so
python3 $P target/unidbg-mcp.jar $L
python3 $P target/unidbg-mcp.jar $L --backend dynarmic
```

It expects Java 21 in `/usr/lib/jvm/java-21-openjdk-amd64`; use `--java` for
another path. With another target library, `snapshot_maps` and `java_answers`
fail, as they rely on that one. The 32-bit and JNI tests need sample libraries
from the same checkout and are skipped without one (`--jna`). The APK test needs
`apk/with_resources.apk` from the same checkout (`--apk-sample`).

## Community

<p align="center">
  <a href="https://t.me/+WeB9czfzI54zNWY5">
    <img src="https://img.shields.io/badge/Telegram-Reverse%20Engineering%20Discussion-2CA5E0?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: Reverse Engineering Discussion" />
  </a><br />
  <a href="https://t.me/Fly_Phantom_Fly">
    <img src="https://img.shields.io/badge/Telegram-%40Fly__Phantom__Fly-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: @Fly_Phantom_Fly" />
  </a>
</p>

## Credits and license

unidbg and the original MCP server are by
[zhkl0228](https://github.com/zhkl0228/unidbg). This project is licensed under
Apache-2.0, like unidbg. See [LICENSE](LICENSE).
