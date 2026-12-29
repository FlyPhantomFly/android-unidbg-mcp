# Getting started

This page takes you from nothing to a first debugging session. It uses a small
sample library, so you don't need one of your own yet. Allow about ten minutes.

1. [What you need](#1-what-you-need)
2. [Download the server and a library](#2-download-the-server-and-a-library)
3. [Start it](#3-start-it)
4. [Check that it answers](#4-check-that-it-answers)
5. [Connect your agent](#5-connect-your-agent)
6. [Make your first call](#6-make-your-first-call)
7. [Stop at a breakpoint](#7-stop-at-a-breakpoint)
8. [Use your own library](#8-use-your-own-library)

## 1. What you need

- Java 11 or newer. Check with `java -version`.
- An MCP client, such as Claude Code or OpenCode.
- Linux on an x86_64 PC. That is the only system the project is tested on.

You don't need a phone, an Android emulator or the Android SDK.

## 2. Download the server and a library

```bash
mkdir unidbg-demo && cd unidbg-demo
curl -fLO https://github.com/FlyPhantomFly/android-unidbg-mcp/releases/download/v1.15.0/unidbg-mcp-1.15.0.jar
curl -fLO https://raw.githubusercontent.com/zhkl0228/unidbg/7ce5a0a01b/unidbg-android/src/test/resources/example_binaries/arm64-v8a/libjnidispatch.so
```

There may be a newer version on the
[releases page](https://github.com/FlyPhantomFly/android-unidbg-mcp/releases).
To build the jar yourself, see
[Building from source](configuration.md#building-from-source).

`libjnidispatch.so` is part of JNA, an open-source Java library. unidbg uses it
as a test file.

## 3. Start it

```bash
java -jar unidbg-mcp-1.15.0.jar "$PWD/libjnidispatch.so"
```

The library loads cleanly. You will see the lines that matter:

```
[McpServer] loaded /home/you/unidbg-demo/libjnidispatch.so at 0x12000000 (size 0x26000)
[McpServer] listening on http://localhost:9239/mcp
[McpServer] press Ctrl+C to stop
```

`JNI_OnLoad` asks Java for `System.getProperty("file.encoding")`, which unidbg
answers itself. If another library asks for a Java method unidbg does not
provide, the server prints a `WARNING: JNI_OnLoad failed` naming the signature
and starts anyway; [Answer a Java method](guides.md#answer-a-java-method) shows
how to give it a value.

Leave the server running and open a second terminal for the next steps.
`Ctrl+C` stops it.

## 4. Check that it answers

You can test the server before involving an agent:

```bash
curl -s http://127.0.0.1:9239/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_connection","arguments":{}}}'
```

The reply should contain this text:

```
Android64 ARM64 | Unicorn2Backend (FULL) | unidbg-mcp 1.15.0
```

If there is no reply, see [Troubleshooting](troubleshooting.md).

## 5. Connect your agent

For Claude Code, run this in the folder where you will use it:

```bash
claude mcp add --transport http unidbg http://127.0.0.1:9239/mcp
```

Then start Claude Code. For OpenCode and others, see
[Connecting a client](configuration.md#connecting-a-client).

Ask the agent:

> Use the unidbg tools to list the loaded modules.

It should find four: `libjnidispatch.so`, and the system libraries `libc.so`,
`libm.so` and `libdl.so`, which come with unidbg.

## 6. Make your first call

You talk to the agent in plain language, and it picks the tools. The examples in
this documentation show the tool calls themselves, so you can follow what it
does or ask for something specific.

Try:

> Call atoi in libc.so with the text "42".

```
call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  ret=0x2a (42)
```

`atoi` turns text into a number. You just ran real ARM code from Android's C
library on your PC. The result is shown in hex, `0x2a`, and in decimal.

Now one from the sample library. This function belongs to a Java class, so it
expects two extra arguments, which Java would normally supply:

> Call Java_com_sun_jna_Native_getNativeVersion in libjnidispatch.so.

```
call_symbol { module_name: "libjnidispatch.so",
              symbol_name: "Java_com_sun_jna_Native_getNativeVersion",
              args: ["env", "jclass:com/sun/jna/Native"] }
  ret=0x268f106e jobject class java/lang/String: 4.0.1
```

It returned a Java string, "4.0.1". The number before it will differ for you.

## 7. Stop at a breakpoint

A breakpoint pauses the code so you can look inside. Ask:

> Set a breakpoint on strtol in libc.so and call atoi with "42" again. When it
> pauses, show me the text that X0 points to. Then let it finish.

```
add_breakpoint_by_symbol { module_name: "libc.so", symbol_name: "strtol" }
  Breakpoint added at strtol (0x12095ccc, libc.so+0x65ccc)

call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  PAUSED at 0x12095ccc before returning. [...]

get_register { name: "X0" }
  X0 = 0xe4fff700

read_string { address: "0xe4fff700" }
  "42" (2B)

continue_execution
  Resumed.

poll_events
  {"event":"call_completed","result":{"content":[{"type":"text","text":"ret=0x2a (42)\n"}]}}
```

`atoi` hands its work to `strtol`, and you caught it there with the text still in
its first argument, the register `X0`. After `continue_execution`, the result
arrives through `poll_events`. The agent may see a few older events first.

## 8. Use your own library

An APK is a zip file, and its native libraries are in the `lib` folder:

```bash
unzip -l app.apk 'lib/*'
unzip app.apk 'lib/arm64-v8a/*' -d app
```

If there is no `lib` folder, the app has no native code or keeps it in a separate
"split" APK, usually with `arm64_v8a` in its name.

The easiest way is to give the server the whole APK and the name of the library.
Stop the server with `Ctrl+C` and start it like this:

```bash
UNIDBG_APK=$PWD/app.apk java -jar unidbg-mcp-1.15.0.jar libfoo.so
```

The server takes the 64-bit library from `lib/arm64-v8a` if the APK has one, else
the 32-bit one from `lib/armeabi-v7a`. With the APK, unidbg can also answer the
library's questions about the app, such as its package name and signature, and
loads the app's other libraries that this one needs. If the libraries are in a
split APK, keep it in the same folder as the main one.

You can also extract a file from `arm64-v8a` (64-bit) or `armeabi-v7a` (32-bit)
and give its path instead. The `x86` versions don't work here:

```bash
java -jar unidbg-mcp-1.15.0.jar "$PWD/app/lib/arm64-v8a/libfoo.so"
```

Or leave the server running and ask the agent to load the library, giving the full
path of the APK or the file. See [Switch to another library](guides.md#switch-to-another-library).

Loading a library runs some of its code, and unidbg is not a security sandbox.
Open anything you don't trust in a disposable virtual machine.

## Where to go next

- [How it works](how-it-works.md) explains pauses, events and offsets.
- [Guides](guides.md) shows how to do common jobs.
- [Tools](tools.md) describes all 59 tools.
- [Running it as a service](unidbg-mcp-setup.md) keeps the server running for you.
