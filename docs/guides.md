# Guides

Each guide solves one common problem. The examples use `libjnidispatch.so` and
`libc.so` from [Getting started](getting-started.md), so you can try them as they
are. Your addresses may differ from the ones shown.

You can ask your agent for any of these in your own words. The tool calls show
what should happen.

- [Call a native Java method](#call-a-native-java-method)
- [Answer a Java method](#answer-a-java-method)
- [Call a function that has no name](#call-a-function-that-has-no-name)
- [Read what a function writes to a buffer](#read-what-a-function-writes-to-a-buffer)
- [Change a value halfway through](#change-a-value-halfway-through)
- [Replace a function's behaviour](#replace-a-functions-behaviour)
- [Watch every call of a function](#watch-every-call-of-a-function)
- [Find the code that touches some memory](#find-the-code-that-touches-some-memory)
- [Record everything a function does](#record-everything-a-function-does)
- [Copy memory to and from files](#copy-memory-to-and-from-files)
- [Try many inputs from the same state](#try-many-inputs-from-the-same-state)
- [Switch to another library](#switch-to-another-library)
- [Compare with a real device](#compare-with-a-real-device)

## Call a native Java method

First find it. Many are exported with a name that starts with `Java_`:

```
list_exports { module_name: "libjnidispatch.so", filter: "Java_" }
  Showing 71 of 140 symbols (filter: 'Java_')
  +0x7464 Java_com_sun_jna_Native_freeNativeCallback
  [...]
```

If yours is not there, try `list_jni_natives`. It lists methods that the library
registered while loading.

A native method always receives two arguments before its own: the JNI environment,
and the class (for a static method) or the object it was called on. So for
`static String getNativeVersion()` in the class `com.sun.jna.Native`:

```
call_symbol { module_name: "libjnidispatch.so",
              symbol_name: "Java_com_sun_jna_Native_getNativeVersion",
              args: ["env", "jclass:com/sun/jna/Native"] }
  ret=0x1000a5 jobject class java/lang/String: 4.0.1
```

Add the method's own arguments after those two. For example, a method that takes
a `String` and a `byte[]` would get
`["env", "jclass:com/example/Foo", "js:hello", "jb:48656c6c6f"]`.

The method may call back into Java. unidbg provides many common Java methods, but
not those of the app itself. If one is missing, the call returns `Call FAILED` with
the method's signature. [Answer a Java method](#answer-a-java-method) shows what
to do then.

## Answer a Java method

unidbg answers many common Android and Java calls itself. For example,
`libjnidispatch.so` asks Java for `System.getProperty("file.encoding")` in its
`JNI_OnLoad`; unidbg returns `UTF-8`, so that library loads without a warning.

When a library calls a Java method or reads a field that unidbg has no answer
for, the call fails (or `JNI_OnLoad` prints a warning) and names the signature.
For example, suppose a library asks for an app method:

```
Call FAILED: the emulated code raised an exception at 0x...,
for example a bad memory access or an unimplemented JNI function.
java.lang.UnsupportedOperationException: com/example/AppConfig->getChannel()Ljava/lang/String;
...
The Java method com/example/AppConfig->getChannel()Ljava/lang/String; has no answer: set_java_answer can supply the device's value.
```

The signature is illustrative; yours comes from the error. `list_java_calls`
shows every signature that had no answer since this emulator started:

```
list_java_calls {}
  1 Java method(s) or field(s) without an answer since this emulator started (each failed the call):
    com/example/AppConfig->getChannel()Ljava/lang/String;  x1
  [...]
```

Find out what the device returns for that call, for example with Frida (with an
app method, match its class and method):

```js
Java.perform(() => console.log(Java.use("com.example.AppConfig").getChannel()));
```

Give that value, for this first argument only if the method takes one, and run
`JNI_OnLoad` again with `reset_emulator`:

```
set_java_answer { signature: "com/example/AppConfig->getChannel()Ljava/lang/String;", value: "stable" }
  Answer set: com/example/AppConfig->getChannel()Ljava/lang/String; -> stable

reset_emulator {}
  loaded [...]/libfoo.so at 0x12000000 (size 0x30000)
```

The warning is gone for that call. If the missing call happened during a normal
call instead of `JNI_OnLoad`, call again without resetting. Repeat for the next
method that `list_java_calls` shows, one at a time: each answer may lead the code
somewhere new. Answer only what is asked, with the device's value. A guessed
value changes the result without any sign that it did.

For a library of an app, load it with its APK first (see
[Switch to another library](#switch-to-another-library)). unidbg then answers
the package name, version and signature itself.

## Call a function that has no name

Most functions in a released app are not exported, so only a disassembler such as
IDA or Ghidra will show them. Take the function's offset from there and add the
address of the library:

```
list_modules { filter: "libc.so" }
  libc.so 0x12030000 0xea000
```

For the function at offset `0x651f8`, that gives `0x12030000 + 0x651f8`:

```
call_function { address: "0x120951f8", args: ["s:42"] }
  ret=0x2a (42)
```

On 32-bit ARM, add 1 if the function is Thumb code. Most 32-bit Android code is.

## Read what a function writes to a buffer

Some functions don't return their result. They write it to memory that you
provide. Reserve some, pass its address, and read it afterwards:

```
allocate_memory { size: 32 }
  0x12217000 (32 bytes, malloc)

call_symbol { module_name: "libc.so", symbol_name: "snprintf",
              args: ["0x12217000", "20", "s:%s-%d", "s:id", "2a"] }
  ret=0x5 (5)

read_string { address: "0x12217000" }
  "id-42" (5B)

free_memory { address: "0x12217000" }
```

Numbers in `args` are hex: `"20"` is the buffer size, 32, and `"2a"` is 42. For
data that is not text, use `read_memory`.

## Change a value halfway through

What would the code do with different input at this point? Pause it, change a
register, and let it go on. Here `atoi` receives "42", but we swap the text just
before `strtol` reads it:

```
add_breakpoint_by_offset { module_name: "libc.so", offset: "0x65ccc" }
call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  PAUSED at 0x12095ccc before returning. [...]

allocate_memory { data: "393900" }
  0x121b2000 (3 bytes, mmap) +data

set_register { name: "X0", value: "0x121b2000" }
continue_execution

poll_events
  {"event":"call_completed","result":{"content":[{"type":"text","text":"ret=0x63 (99)\n"}]}}
```

`393900` is the text "99" in hex, with the zero byte that ends a C string.

Remove the breakpoint when you are done, or later calls will stop there too:

```
remove_breakpoint { address: "0x12095ccc" }
```

## Replace a function's behaviour

Sometimes a check gets in the way of the code you care about. You can overwrite
its beginning so that it returns at once. This makes `atoi` always return 7:

```
read_memory { address: "0x120951f8", size: 8 }
  120951f8: FD 7B BF A9 01 00 80 D2                          .{......

patch { address: "0x120951f8", assembly: "mov w0, #7; ret" }
  Patched 8 bytes at 0x120951f8: e0008052c0035fd6

call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  ret=0x7 (7)
```

Reading the old bytes first lets you undo just this patch:

```
write_memory { address: "0x120951f8", hex_bytes: "FD7BBFA9010080D2" }
```

To undo several changes at once, use a
[snapshot](#try-many-inputs-from-the-same-state).

When you write down a result that depended on a patch, say so.

## Watch every call of a function

Who calls this function, with what, and what does it answer? Add a hook, make a call
that uses the function, and read the log. Here we watch `strtol`, which takes a text,
a pointer and a number:

```
add_hook { module_name: "libc.so", symbol_name: "strtol",
           arg_types: ["str", "ptr", "int"], return_type: "int" }
  Hook added at 0x12095ccc (strtol). Read what it logs with read_hook_log.

call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  ret=0x2a (42)
  1 hooked call(s) logged: read_hook_log after=0

read_hook_log
  1 hook(s):
  0x12095ccc strtol(str, ptr, int) -> int  1 call(s)
  1 call(s) logged.
  #1 strtol(0xe4fff6d0 "42", 0x0, 10) from libc.so+0x6520c = 42
```

For a function without a name, give `offset` in place of `symbol_name`. Add 1 to it
for 32-bit Thumb code.

Many functions put their result in a buffer. Use `out:` and a size to see what is in
it when the function returns:

```
add_hook { module_name: "libc.so", symbol_name: "snprintf",
           arg_types: ["out:8", "int64", "str"], return_type: "int" }

allocate_memory { size: 32 }
  0x12217000 (32 bytes, malloc)

call_symbol { module_name: "libc.so", symbol_name: "snprintf",
              args: ["0x12217000", "20", "s:%s-%d", "s:id", "2a"] }
  ret=0x5 (5)
  1 hooked call(s) logged: read_hook_log after=1

read_hook_log { after: 1 }
  [...]
  #2 snprintf(0x12217000, 32, 0xe4fff6d0 "%s-%d") from outside = 5, arg0 -> [69642d3432000000]
```

`69642d3432` is "id-42" in hex. This is a quick way to collect the inputs and outputs
of an encryption or hash function. "outside" means that you made the call yourself.

Remove all hooks with `remove_hook`. The log stays readable.

## Find the code that touches some memory

You see a value in memory and want to know where it came from. Trace writes to
that range, then run the call:

```
allocate_memory { size: 16 }
  0x12218000 (16 bytes, malloc)

trace_write { begin: "0x12218000", end: "0x1221800f" }
call_symbol { module_name: "libc.so", symbol_name: "strcpy", args: ["0x12218000", "s:hi"] }
  ret=0x12218000 "hi"

poll_events
  {"event":"trace_write","pc":"0x1204cb20","address":"0x12218000","size":2,"value":"0x6968"}
  {"event":"trace_write","pc":"0x1204cb2c","address":"0x12218002","size":1,"value":"0x0"}
```

`pc` is the instruction that wrote the value. Pass it to `find_symbol` to see
which function it is in. The value `0x6968` is "hi" backwards, because ARM stores
the lowest byte first.

`trace_read` does the same for reads, for example to find the code that uses a
key. To stop at the moment of access, add `break_on` with the address.

## Record everything a function does

To follow an algorithm step by step, record it to a file:

```
trace_to_file { module_name: "libc.so" }
  Recording 0x12030000 - 0x120f2fff to /tmp/unidbg-trace-[...].txt. [...]

call_symbol { module_name: "libc.so", symbol_name: "atoi", args: ["s:42"] }
  ret=0x2a (42)
  Trace: /tmp/unidbg-trace-[...].txt (133 instructions at 111 addresses, 14385 bytes)
  Most executed:
    libc.so+0x65ccc <strtol>: 16 instruction(s), 1 time(s)
    [...]
```

Name your own library to leave out the system ones. "Most executed" is a good
place to start in an unknown library: code that runs many times is often the loop
at the heart of an encryption or hash function.

Each line of the file shows the offset, the instruction, the values it read, and
after `=>` the values it changed:

```
[libc.so 0x65200] [42018052] 0x12095200: "mov w2, #0xa" w2=0x1210b270 => w2=0xa
```

Real lines start with the time. You rarely have to read them yourself, because three
tools do it, given the `file_name`:

- `summarize_trace` lists the loops, calls and lookup tables, the dispatcher of an
  interpreter, and constants of algorithms such as SHA-256.
- `compare_traces` takes the traces of two calls with different input and names the
  instructions where the difference comes in.
- `find_value_origin` starts from a result, such as `register: "x0"`, and goes back
  to the input it was made from.

If code outside of the traced range changed a value, `find_value_origin` says so.
Record a larger range then. The ideas for these three come from
[AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub) (MIT).

These files grow fast, so search them with `grep`
and delete them when you are done.

## Copy memory to and from files

Some libraries keep their code or data encrypted in the file and decrypt it while they
load. Once a library is loaded, save it as it is in memory and open that file in your
disassembler:

```
save_memory { module_name: "libc.so", file_name: "libc-memory.bin" }
  Saved 958464 bytes from 0x12030000 to /tmp/libc-memory.bin
  65536 of them are not mapped and were saved as zeros.
```

The file starts at the library's base, so a position in it is the same as the offset in
memory. It is a plain copy of memory: load it into your disassembler as a raw binary, not
as an ELF file.

The other way round, `load_memory` brings in data that is too large to pass as hex, such
as an encrypted file that a function should decrypt. Copy the file into the same
directory, reserve memory, and load it:

```
allocate_memory { size: 4096 }
  0x12209000 (4096 bytes, malloc)

load_memory { file_name: "libc-memory.bin", address: "0x12209000", size: 4096 }
  Loaded 4096 bytes from /tmp/libc-memory.bin to 0x12209000
```

Then pass `0x12209000` to the function. Without `size`, the whole file is loaded, so
reserve at least as much memory as the file is long.

The directory is the temporary one unless you set
[`UNIDBG_TRACE_DIR`](configuration.md#settings). Files outside it are refused.

## Try many inputs from the same state

A call can change things that affect the next one. To compare inputs fairly, start
each call from the same point. Set everything up, save once, and restore after each
call:

```
allocate_memory { data: "61626300" }
  0x12217000 (4 bytes, malloc) +data

save_snapshot
  Saved 7104 KiB in 24 mappings. restore_snapshot goes back to this point.

call_symbol { module_name: "libc.so", symbol_name: "strcpy", args: ["0x12217000", "s:xyz"] }
  ret=0x12217000 "xyz"

restore_snapshot
  Restored: 8 KiB of changed memory undone. Breakpoints were kept.

read_string { address: "0x12217000" }
  "abc" (3B)
```

The buffer holds "abc" again, ready for the next input. Read your results before you
restore, because they are undone too.

Java objects and open files are not part of a snapshot. If the function keeps state
there, use `reset_emulator` between inputs. It is slower, and you have to set up your
breakpoints and buffers again.

## Switch to another library

You don't have to restart the server to work on a different file. Give its full path
on the computer where the server runs:

```
load_library { path: "/home/you/app/lib/arm64-v8a/libbar.so" }
  loaded /home/you/app/lib/arm64-v8a/libbar.so at 0x12000000 (size 0x30000)
  This is a new emulator: breakpoints, patches, allocations and Java objects are gone, and addresses may differ.
  A restart of the server loads the library it was started with again.
```

Look up addresses again with `list_modules` before you use them. If the reply
contains a `WARNING`, part of the library's own setup did not run.

If the library belongs to an app, give its APK as well. `path` can then be just
the library's name:

```
load_library { apk: "/home/you/app.apk", path: "libbar.so" }
  loaded libbar.so from APK /home/you/app.apk (package com.example.app, version 2.1) at 0x12000000 (size 0x30000)
```

`reset_emulator` keeps the APK; `load_library` without `apk` drops it.
[Loading from an APK](tools.md#loading-from-an-apk) has the details.

Everyone connected to this server is switched too. To keep both libraries open, run
two servers on different ports.

## Compare with a real device

Emulation shows what the code does in unidbg's version of Android. To be sure it
does the same on a phone, compare the two:

1. On the device, record the arguments and result of one call, for example with
   Frida.
2. Make the same call here with the same arguments.
3. If the results match, try a second input to rule out luck.
4. If they differ, pause both at the same offset and compare registers and memory.
   Move the breakpoint until you find the first difference.

Common reasons for a difference are the time, random numbers, a value that Java
code set earlier, a failed `JNI_OnLoad`, or code that detects the emulator. Check
`list_java_calls` too: each answer you set should be the device's value, and one
that is never used is not needed.

Compare offsets, never full addresses, and make sure both sides use exactly the
same file. `sha256sum libfoo.so` tells you.
