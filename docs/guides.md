# Guides

Each guide solves one common problem. The examples use `libjnidispatch.so` and
`libc.so` from [Getting started](getting-started.md), so you can try them as they
are. Your addresses may differ from the ones shown.

You can ask your agent for any of these in your own words. The tool calls show
what should happen.

- [Call a native Java method](#call-a-native-java-method)
- [Call a function that has no name](#call-a-function-that-has-no-name)
- [Read what a function writes to a buffer](#read-what-a-function-writes-to-a-buffer)
- [Change a value halfway through](#change-a-value-halfway-through)
- [Replace a function's behaviour](#replace-a-functions-behaviour)
- [Find the code that touches some memory](#find-the-code-that-touches-some-memory)
- [Record everything a function does](#record-everything-a-function-does)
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
  ret=0x268f106e jobject class java/lang/String: 4.0.1
```

Add the method's own arguments after those two. For example, a method that takes
a `String` and a `byte[]` would get
`["env", "jclass:com/example/Foo", "js:hello", "jb:48656c6c6f"]`.

The method may call back into Java. unidbg provides many common Java methods, but
not those of the app itself. If one is missing, the call returns `Call FAILED`, and
the server log names the method.

## Call a function that has no name

Most functions in a released app are not exported, so only a disassembler such as
IDA or Ghidra will show them. Take the function's offset from there and add the
address of the library:

```
list_modules { filter: "libc.so" }
  libc.so 0x12030000 0xf0000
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

Reading the old bytes first lets you undo the patch without a restart:

```
write_memory { address: "0x120951f8", hex_bytes: "FD7BBFA9010080D2" }
```

When you write down a result that depended on a patch, say so.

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

Tracing needs the Unicorn2 backend.

## Record everything a function does

To follow an algorithm step by step, record it to a file:

```
trace_to_file { module_name: "libc.so" }
  Recording 0x12030000 - 0x120fffff to /tmp/unidbg-trace-[...].txt. [...]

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

Real lines start with the time. These files grow fast, so search them with `grep`
and delete them when you are done.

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
code set earlier, a failed `JNI_OnLoad`, or code that detects the emulator.

Compare offsets, never full addresses, and make sure both sides use exactly the
same file. `sha256sum libfoo.so` tells you.
