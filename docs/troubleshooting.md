# Troubleshooting

Find what you see, then read the matching entry. If nothing fits, look at the
server's log. That is the terminal you started it in or, for a service,
`journalctl --user -u unidbg-mcp@1.service -n 50`.

- [The server doesn't start](#the-server-doesnt-start)
- [The client can't connect or has no tools](#the-client-cant-connect-or-has-no-tools)
- [A call fails](#a-call-fails)
- [A call hangs or takes too long](#a-call-hangs-or-takes-too-long)
- [A breakpoint is never hit](#a-breakpoint-is-never-hit)
- [The result is wrong](#the-result-is-wrong)
- [Events or trace entries are missing](#events-or-trace-entries-are-missing)
- [The server disappeared](#the-server-disappeared)
- [Reporting a bug](#reporting-a-bug)

## The server doesn't start

| Message | Meaning |
|---|---|
| "cannot start with this configuration" | The rest of the line says what is wrong: the library, the APK, the port, the backend, `UNIDBG_SDK` or `UNIDBG_TIME_SLICE_MS` |
| "`UNIDBG_SDK=36` needs a 64-bit library" | SDK 36 (Android 16) system libraries exist only for 64-bit targets; use the default SDK 23 for a 32-bit library |
| "`UNIDBG_SDK` must be 23 or 36" / "`UNIDBG_TIME_SLICE_MS` must be a non-negative whole number" | Fix the environment variable value; invalid values are refused at startup |
| `the file is cut off` | The file is incomplete. Copy or extract it again |
| `not an ARM library` | It was built for another processor, such as x86. Use the one from `arm64-v8a` or `armeabi-v7a` |
| `not an ELF file` | The file is not a native library. For an APK, give it as `UNIDBG_APK` and the library's name as the library. See [Use your own library](getting-started.md#8-use-your-own-library) |
| `not an APK` | The file given as the APK is no zip file, or has no `AndroidManifest.xml` |
| `is in neither lib/arm64-v8a nor lib/armeabi-v7a` | The APK has no such library. `unzip -l app.apk 'lib/*'` lists those it has; a split APK must be in the same folder |
| `unidbg cannot read the APK` | unidbg's APK parser failed on it. Extract the library and give its path, without the APK |
| `Address already in use` | Another program, perhaps an earlier server, uses the port. Stop it, or choose another port |
| `UnsupportedClassVersionError` | Your Java is older than 11 |

"WARNING: JNI_OnLoad failed" is not one of these. The server is running, but the
library could not finish its own setup. Functions that depend on that setup may
fail or give wrong results. If the warning names a Java method, see
[Answer a Java method](guides.md#answer-a-java-method).

"WARNING: unidbg cannot read the version from the manifest" is not one either. The
APK's resource table defeats unidbg's parser, often on purpose. The library loads;
only Java calls that ask for the app's version fail.

## The client can't connect or has no tools

1. Test the server without the client, with the `curl` command from
   [Check that it answers](getting-started.md#4-check-that-it-answers).
2. If that works, compare the port in your client's configuration with the one in
   the server's "listening on" line.
3. Restart the client. Many read their configuration and list of tools only once.

"Forbidden: local clients only" means the request came from a web page or used a
name other than `localhost` or `127.0.0.1`.

## A call fails

| Message | Meaning |
|---|---|
| "Call FAILED: the emulated code raised an exception" | The code used a bad address, or needed a Java method that unidbg lacks. The message says which. Check your arguments first |
| "Call ENDED: the emulated code called exit with status N" | The code called `exit` or `exit_group`; the emulator stays usable for the next call |
| "has no answer: set_java_answer can supply the device's value" | The code called a Java method that unidbg cannot answer. See [Answer a Java method](guides.md#answer-a-java-method) |
| "waits for a lock that nothing can release" | An earlier call was stopped or crashed while holding a lock. Use `reset_emulator`, or `restore_snapshot` if you saved one before that call. Until then, `allocate_memory` works with `runtime: true`. If the first call already fails and the library's directory has a `libc.so`, update to 1.14.1 or newer |
| "NOTE: libc.so ... beside the library not used" | Not an error. `libc.so`, `libm.so` and `libdl.so` always come from the chosen Android version, because copies from another version do not work there. For a library from a newer phone, try `UNIDBG_SDK=36` |
| "Cannot call function while emulator is running" | An earlier call is paused. Finish it with `continue_execution`, or end it with `stop_execution` |
| "Emulator is not in debug idle state" | Code is running. Use `poll_events` until it pauses or completes |
| "Nothing is paused at a breakpoint" | You tried to continue or step, but the call had already ended |
| "Symbol ... not found" | The library does not export that name. Use its [offset](guides.md#call-a-function-that-has-no-name) |
| "A call is paused" | Snapshots, `reset_emulator` and `load_library` need the emulator to be idle. Use `continue_execution` or `stop_execution` first |
| "only a hook: use remove_hook" | There is no breakpoint at that address, but there is a hook |
| "There is no snapshot" | Save one first. `reset_emulator` and `load_library` discard it |
| "there is no file ... in ..." | `load_memory` and the tools that read traces only read files in the directory that the message names. Copy the file there, or set [`UNIDBG_TRACE_DIR`](configuration.md#settings) |
| "is not mapped ... nothing was written" | There is less memory at that address than the file needs. Reserve enough with `allocate_memory` |
| "Loading failed" | The rest of the line says why. The library you had is still loaded |
| "Unknown parameter" | A misspelt parameter. The message lists the right ones |
| "takes hex strings such as "0x10", not JSON numbers" | Put numbers in quotes, and remember that they are hex |

To find out where a call crashes, note the address in the message and pass it to
`find_symbol`. Then set a breakpoint shortly before it and look at the registers.

## A call hangs or takes too long

After 30 seconds you get `STILL RUNNING`. The code goes on, and its result will
arrive through `poll_events`.

If you think it will never end:

1. Use `stop_execution`, then `poll_events`. The call's result, "STOPPED by
   stop_execution at 0x...", gives the address where the code was.
2. Look at that place with `find_symbol` and `disassemble`.
3. If it is a loop waiting for something, find out what: a thread, a time or a value
   that Java code would normally set.

"Operation timed out waiting for debugger thread" means that another client's call
was still running. Try again later.

## A breakpoint is never hit

- **The code didn't get there.** Set a breakpoint at the start of the function that
  should lead to it, then step or use `trace_code`.
- **The offset is wrong.** Compare `disassemble` at that address with your
  disassembler. If they differ, it probably uses a base address other than 0. See
  [Addresses and offsets](how-it-works.md#addresses-and-offsets).
- **It is in the middle of an instruction.** `disassemble` shows where instructions
  begin.
- **It is 32-bit Thumb code.** Use an odd address: add 1.
- **It is a different file.** Check that the emulator and the disassembler have the
  same version of the library.

`list_breakpoints` shows what is set. Hooks follow the same rules, and `read_hook_log`
lists them.

## The result is wrong

- **Numbers in `args` are hex.** `"10"` is 16.
- **The function returns a `float` or `double`.** Set `return_type`.
- **It is a native Java method.** Its first two arguments must be `"env"` and a
  class.
- **It takes a 64-bit number on a 32-bit target.** Write it as `"l:0x1234"`.
- **An earlier patch or call left something behind.** Use `reset_emulator` to be sure.
- **`JNI_OnLoad` failed at startup**, so something was never set up.
- **A Java answer is not the device's value.** `list_java_calls` lists the answers
  and how often each was used. Remove one with `remove_java_answer`.
- **The library needs its app.** Load it with its APK, so that unidbg can answer
  package name, version and signatures.
- **The code behaves differently in an emulator.** See
  [Compare with a real device](guides.md#compare-with-a-real-device).

## Events or trace entries are missing

- One poll returns at most 200 events and says if more are waiting. Poll again.
- Each event is delivered once. Another client may have taken it.
- Beyond 10,000 unread events, new trace entries are dropped. Trace a smaller range,
  or use `trace_to_file`.
- The hook log keeps the last 10,000 calls. `reset_emulator` and `load_library` clear it.
- A trace covers one call and must be started before it, or during a pause.

## The server disappeared

Before 1.11.0, native code that used a bad address could end the whole server on
Dynarmic. Update to a newer version.

If it still happens, that is a bug worth reporting. Java usually leaves a file
named `hs_err_pid<number>.log` in the folder where the server was started.

## Reporting a bug

Open an [issue](https://github.com/FlyPhantomFly/android-unidbg-mcp/issues) with:

- the first line of `check_connection`, which shows the version and backend;
- the tool calls that lead to the problem, and what you expected;
- the relevant part of the server log.

Check the log for private paths or data before you post it. If you can, reproduce the
problem with a public library such as the one in
[Getting started](getting-started.md).
