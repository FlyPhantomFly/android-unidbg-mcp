# Configuration

- [Settings](#settings)
- [Connecting a client](#connecting-a-client)
- [Choosing a backend](#choosing-a-backend)
- [Limitations](#limitations)
- [Security](#security)
- [Building from source](#building-from-source)
- [Building against your own unidbg](#building-against-your-own-unidbg)

## Settings

You can give the library and port on the command line:

```bash
java -jar unidbg-mcp-<version>.jar /path/to/libfoo.so 9240
```

Or use environment variables. If you set both, the command line wins.

| Argument | Variable | Default | Meaning |
|---|---|---|---|
| 1st | `UNIDBG_LIB` | none | The library to load: an absolute path, or with `UNIDBG_APK` also the name of a library inside the APK, such as `libfoo.so` |
| 2nd | `UNIDBG_PORT` | `9239` | The port to listen on |
| | `UNIDBG_APK` | none | The app's APK, an absolute path. unidbg then answers package name, version and signatures from it and loads the app's libraries from it, see [Loading from an APK](tools.md#loading-from-an-apk) |
| | `UNIDBG_BACKEND` | `unicorn2` | `unicorn2` or `dynarmic`, see [Choosing a backend](#choosing-a-backend) |
| | `UNIDBG_SDK` | `23` | Android API level of the system libraries: `23` (Android 6.0) or `36` (Android 16, 64-bit libraries only) |
| | `UNIDBG_TIME_SLICE_MS` | `1` | Milliseconds a thread runs before another thread or a pending timer signal may run; `0` turns preemption off |
| | `UNIDBG_TRACE_DIR` | temporary directory | Where `trace_to_file` and `save_memory` put their files, and the only place `load_memory` and the trace tools read from. Created if missing |

For example:

```bash
UNIDBG_BACKEND=dynarmic java -jar unidbg-mcp-<version>.jar /path/to/libfoo.so
```

The server detects by itself whether the library is 32-bit or 64-bit.

With an APK:

```bash
UNIDBG_APK=/path/to/app.apk java -jar unidbg-mcp-<version>.jar libfoo.so
```

Without a library it still starts, but there is nothing to call, not even
`libc.so`, until the agent loads one with `load_library`.

The agent can switch to another library while the server runs, but a restart goes
back to the one configured here. To work on several at once, run several servers on
different ports. The
[service guide](unidbg-mcp-setup.md) shows how to manage several.

If the library, APK, port number, backend, SDK level or time slice is not valid, the
server exits with code 2 and prints the reason. `UNIDBG_SDK=36` refuses 32-bit
libraries because SDK 36 system libraries are 64-bit only.

## Connecting a client

The address is `http://127.0.0.1:9239/mcp`, with your own port if you changed it.
It speaks Streamable HTTP, in the protocol versions 2024-11-05 to 2025-11-25.

Before 1.10.0 the address ended in `/sse`. That one still works, both for existing
settings and for clients that only know the older HTTP+SSE transport.

**Claude Code** connects directly:

```bash
claude mcp add --transport http unidbg http://127.0.0.1:9239/mcp
```

**OpenCode** uses `mcp-remote`, a small bridge that needs Node.js. Add this to the
`mcp` block of `~/.config/opencode/opencode.json` and restart OpenCode:

```json
"unidbg": {
  "type": "local",
  "command": ["npx", "-y", "mcp-remote", "http://127.0.0.1:9239/mcp"],
  "enabled": true,
  "timeout": 60000
}
```

OpenCode also has a `remote` type of its own. When this project was set up, it
connected but offered no tools
([issue 9425](https://github.com/anomalyco/opencode/issues/9425), since closed).

**Other clients** that support HTTP can use the address as it is. For those that
only start local programs (stdio), use the same `npx` command as above.

To check the connection, ask the agent to run `check_connection` and
`list_modules`.

Several clients can use one server, but they share a single emulator. They see
each other's breakpoints and patches, and each event goes to whichever client
asks first. To work independently, give each its own server.

## Choosing a backend

The backend emulates the processor. **Unicorn2** is the default and supports every
tool. Use it unless you have a reason not to.

**Dynarmic** supports every tool but `next_block`. Consider it when a function you
already understand runs too slowly.

Before 1.11.0, Dynarmic could not trace or take single steps, and an endless loop or
a bad address in native code meant restarting the server.

## Limitations

These apply to both backends unless noted.

**Calls**

- One call at a time.
- A call that is stopped or crashes while it holds a lock leaves it locked, for
  example inside `malloc`. Later calls that need the lock fail until you use
  `reset_emulator` or restore a snapshot from before.
- On 64-bit targets, a call takes at most 8 floating-point arguments.

**Hooks**

- A hook must be on the first instruction of a function. Anywhere else, set
  `return_type` to `none`.
- The log keeps the last 10,000 calls.
- `step_into`, `next_block` and `step_until_mnemonic` also stop at a hook
  they meet, and where a hooked function returns.

**Java**

- unidbg answers common Android and Java calls itself; methods it does not
  implement make the call fail. If `JNI_OnLoad` needs one, the server prints a
  warning and starts anyway. `set_java_answer` gives such a method a fixed value;
  see [Java answers](tools.md#java-answers).
- Answers are fixed values. They cannot run code or keep state between calls.

**Threads**

- Threads started by the library take turns: one runs at a time for a time slice
  (`UNIDBG_TIME_SLICE_MS`, default 1 ms), then another thread or a pending timer
  signal can run, also while it spins without making a system call. With
  `UNIDBG_TIME_SLICE_MS=0`, a new thread runs only once a call waits for something,
  such as in `pthread_join`.
- A thread that loops forever with no other thread or timer to run blocks the call.
  `stop_execution` ends it. Between calls, nothing runs.

**Registers on 32-bit targets**

- `D16` to `D31` cannot be read or changed.

**State**

- Everything is lost on a restart: breakpoints, hooks, patches, memory and
  the snapshot.
- There is one snapshot at a time. It does not include Java objects, open files or
  signal handlers, and cannot be saved while the library has threads of its own or
  the emulator has more than 512 MB of backed memory mapped. `PROT_NONE` address
  reservations count only in the mapping metadata, not toward the 512 MB.

The project is tested on Linux x86_64 only, with Java 11, 17, 21 and 25.

## Security

- The server listens on 127.0.0.1 only and rejects requests from web pages. Other
  computers cannot reach it.
- It has no login. Any program on your machine can use it.
- unidbg is not a sandbox. Loading a library already runs some of its code. Use a
  disposable virtual machine for anything you don't trust.
- `load_memory` and the tools that read traces take files only from the directory in `UNIDBG_TRACE_DIR`, or the
  temporary directory if that is not set, and `save_memory` writes only there.
  `load_library` can load a library from anywhere.
- Trace files and saved memory can contain keys and other secrets from the emulated memory. Only
  your user can read them, but nothing deletes them for you.
- Guest code can write files under unidbg's guest filesystem, by default
  `~/.unidbg/rootfs` (the `unidbg.home` Java system property changes it). Files
  can remain there between server runs.

## Building from source

You need Java 11 or newer and git. You don't need Maven or a copy of unidbg.

```bash
git clone https://github.com/FlyPhantomFly/android-unidbg-mcp.git
cd android-unidbg-mcp
./mvnw -B -DskipTests clean package
```

The result is `target/unidbg-mcp.jar`. The first build downloads unidbg from
JitPack, so it takes longer.

Keep the `clean`. Without it, a rebuild packs the old jar into the new one.

## Building against your own unidbg

This is only for people who change unidbg itself. You can run the server from an
unidbg source tree, without the jar. These commands assume that unidbg is in
`~/github/unidbg` and this repo in `~/github/android-unidbg-mcp`.

The server is written for unidbg commit `7ce5a0a01b`, so base your changes on that
one. With older or newer versions, it may not compile.

Build unidbg once:

```bash
cd ~/github/unidbg
git checkout 7ce5a0a01b   # or your own branch, based on it
./mvnw install -DskipTests -Dgpg.skip=true
```

Copy the server into it, rebuild unidbg's API module, and compile the runner:

```bash
cd ~/github/android-unidbg-mcp
cp -r src/main/java/com/github/unidbg/mcp ~/github/unidbg/unidbg-api/src/main/java/com/github/unidbg/
cp src/main/java/McpServer.java src/main/java/JavaAnswers.java ~/github/unidbg/unidbg-android/src/test/java/

cd ~/github/unidbg
./mvnw -pl unidbg-api install -DskipTests -Dgpg.skip=true

cd ~/github/unidbg/unidbg-android
../mvnw test-compile -Dmaven.test.skip=false
```

Don't skip the copy. unidbg has its own version of the MCP server, which lacks the
fixes made here. Copy again after every update of this repo.
`check_connection` shows the version as `unknown` when the server runs this way.

To run it as a service, see
[Run from an unidbg source tree](unidbg-mcp-setup.md#run-from-an-unidbg-source-tree).
