#!/usr/bin/env python3
"""Behavioural probe for the unidbg MCP runner. Boots private JVMs; never touches a slot.

usage: mcp_probe.py JAR TARGET_SO [--backend unicorn2|dynarmic] [--java PATH] [--jna DIR] [--skip-pipe]
                    [--only CASE,CASE] [--jobs N]
Each case prints OK, DEFECT or SKIP. Exit status is the number of DEFECT/ERROR cases.
Expects unidbg's bundled SDK 23 arm64 libc.so. Takes one to two minutes. Timeouts on a busy machine are not defects:
check the load, then rerun those cases with --only and fewer --jobs.
"""
import argparse, hashlib, math, json, os, re, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request, zipfile
from concurrent.futures import ThreadPoolExecutor


class Server:
    def __init__(self, a, retries=3):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.lib, self.jna = os.path.abspath(a.lib), os.path.abspath(os.path.expanduser(a.jna))
        self.dynarmic = a.backend == "dynarmic"
        self.jstack = os.path.join(os.path.dirname(a.java), "jstack")
        self.cwd = tempfile.TemporaryDirectory()  # JVM crash logs land here
        self.log = open(os.path.join(self.cwd.name, "log"), "wb")
        self.p = subprocess.Popen([a.java, *getattr(a, "opts", []), "-Djava.io.tmpdir=" + self.cwd.name, "-jar", a.jar, a.lib, str(self.port)], cwd=self.cwd.name,
                                  stdin=subprocess.DEVNULL, env={**os.environ, "UNIDBG_BACKEND": a.backend, **getattr(a, "env", {})}, stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(300):
            if self.p.poll() is not None:
                self.__exit__()
                if self.p.returncode == 1 and retries:  # most likely the port was taken meanwhile
                    return self.__init__(a, retries - 1)
                raise RuntimeError(f"runner exited {self.p.returncode}")
            # Not a test connection: a server of another probe may have taken the port meanwhile.
            with open(self.log.name, "rb") as log:
                if b"listening on" in log.read():
                    return
            time.sleep(0.2)
        self.__exit__()
        raise RuntimeError("runner never listened")

    def __enter__(self): return self

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()
        self.log.close()
        self.cwd.cleanup()

    def rpc(self, method, params=None, timeout=8):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/sse", body, {"Content-Type": "application/json"})
        return json.load(urllib.request.urlopen(req, timeout=timeout))

    def tool(self, tool, timeout=8, /, **args):
        """Result text, or None when the server hung or died."""
        try:
            return self.rpc("tools/call", {"name": tool, "arguments": args}, timeout)["result"]["content"][0]["text"]
        except OSError:
            return None

    def drain(self):
        """All events up to call_completed; one poll may return only the first few."""
        seen = ""
        for _ in range(20):
            seen += self.tool("poll_events", timeout_ms=1000) or ""
            if "call_completed" in seen:
                break
        return seen

    def atol(self, timeout=8):
        return self.tool("call_symbol", timeout, module_name="libc.so", symbol_name="atol", args=["s:42"])

    def libc(self):
        """Its address range, which depends on the target library."""
        base, size = re.search(r"libc\.so 0x(\w+) 0x(\w+)", self.tool("list_modules")).groups()
        return dict(begin="0x" + base, end=hex(int(base, 16) + int(size, 16)))

    def sym(self, name):
        return int(re.search(r"@ 0x(\w+)", self.tool("find_symbol", module_name="libc.so", symbol_name=name))[1], 16)


def catalog(s):
    n = len(s.rpc("tools/list")["result"]["tools"])
    return n == 59, f"{n} tools (README says 59)"


def call(s):
    r = s.atol()
    return bool(r) and "0x2a" in r, f"atol('42') -> {r!r}"


def loopback_only(s):
    out = subprocess.run(["ss", "-ltnH", f"sport = :{s.port}"], capture_output=True, text=True).stdout.split()
    return out[3].startswith(("127.", "[::1]", "[::ffff:127.")), f"listening on {out[3]}"


def assemble_address(s):
    a = s.tool("assemble", assembly="b #0x1000", address="0x0")
    b = s.tool("assemble", assembly="b #0x1000", address="0x500")
    return a != b, "PC-relative encoding " + ("uses" if a != b else "ignores") + " the address argument"


def patch_after_run(s):
    s.atol()
    at = s.sym("atol")
    for off, ins in ((0, "mov x0, #7"), (4, "ret")):
        s.tool("patch", address=hex(at + off), assembly=ins)
    r = s.atol()
    return bool(r) and "0x7" in r, f"patched atol to return 7 after it had run -> {r!r}"


def breakpoint_twice(s):
    """A breakpoint added twice, also while paused at it, is still one breakpoint."""
    at = hex(s.sym("atol"))
    code = s.tool("read_memory", address=at, size=4)
    seen = []
    for temporary in (True, False):
        s.tool("add_breakpoint", address=at)
        s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol", temporary=temporary)
        seen.append("PAUSED" in (s.atol() or ""))
        s.tool("poll_events", timeout_ms=1000)
        s.tool("add_breakpoint", address=at)
        s.tool("continue_execution")
        seen.append("0x2a" in s.drain())
        s.tool("remove_breakpoint", address=at)
        seen.append("0x2a" in (s.atol() or "") and s.tool("read_memory", address=at, size=4) == code)
    return all(seen), f"stops/continues/gone after one removal, temporary and not: {seen}"


def busy_pauses(s):
    """Other clients read registers and resume all the time: every call still gives its own result, and no request is lost."""
    s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol")
    end, wrong, calls = time.time() + 5, [], 0

    def repeat(*tool, **args):
        n = 0
        while time.time() < end:
            if s.tool(*tool, 20, **args) is None:
                wrong.append(tool)
            n += 1
        return n

    with ThreadPoolExecutor(4) as pool:
        others = [pool.submit(repeat, "get_register", name="x0") for _ in range(2)] + [pool.submit(repeat, "continue_execution") for _ in range(2)]
        while time.time() < end - 1:
            calls += 1
            r = s.tool("call_symbol", 20, module_name="libc.so", symbol_name="atol", args=[f"s:{calls}"]) or ""
            if "PAUSED" in r:
                r = s.drain()
            if f"({calls})" not in r:
                wrong.append((calls, r[-200:]))
        others = [f.result() for f in others]
    return calls > 5 and not wrong, f"{calls} calls, others made {sum(others)} requests, wrong: {wrong[:3]}"


def patch_breakpoint(s):
    """A patch at a breakpoint must keep both, also after the breakpoint is removed, and while paused there."""
    at = s.sym("atol")
    s.tool("add_breakpoint", address=hex(at))
    s.tool("patch", address=hex(at), assembly="mov x0, #7")
    s.tool("patch", address=hex(at + 4), assembly="ret")
    seen = ["PAUSED" in (s.atol() or "")]
    s.tool("poll_events", timeout_ms=1000)
    s.tool("patch", address=hex(at), assembly="mov x0, #8")
    s.tool("continue_execution")
    seen.append("ret=0x8" in s.drain())
    seen.append("PAUSED" in (s.atol() or ""))
    s.tool("remove_breakpoint", address=hex(at))
    s.tool("add_breakpoint", address=hex(at))  # at the instruction we are paused at
    s.tool("poll_events", timeout_ms=1000)
    s.tool("continue_execution")
    seen.append("ret=0x8" in s.drain())
    s.tool("remove_breakpoint", address=hex(at))
    seen.append("ret=0x8" in (s.atol() or ""))
    return all(seen), f"stops/patched while paused/stops again/bp re-added in place/removed: {seen}"


def breakpoint_cycle(s):
    s.atol()  # translate it first
    s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol")
    seen = []
    for _ in range(2):  # twice: a breakpoint must survive being hit
        seen.append("PAUSED" in (s.atol() or ""))
        seen.append("breakpoint_hit" in (s.tool("poll_events", timeout_ms=2000) or ""))
        seen.append("PC = 0x" in (s.tool("get_register", name="PC") or ""))
        s.tool("continue_execution")
        seen.append("0x2a" in (s.tool("poll_events", timeout_ms=3000) or ""))
    return all(seen), f"paused/event/inspect/result, twice: {seen}"


def stepping(s):
    wait = lambda: s.tool("poll_events", timeout_ms=3000) or ""

    def run(stop_at, *steps):
        """Call atoi, stop at a symbol, run steps. Returns stop offsets from atoi, then whether it finished."""
        s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name=stop_at, temporary=True)
        s.tool("call_symbol", module_name="libc.so", symbol_name="atoi", args=["s:42"])
        wait()
        got = []
        for tool, args in steps:
            s.tool(tool, **args)
            hit = re.search(r'breakpoint_hit","pc":"0x(\w+)', wait())
            got.append(int(hit[1], 16) - atoi if hit else None)
        s.tool("continue_execution")
        return got, "0x2a" in s.drain()

    # atoi: +0 stp, +4 mov, +8 mov, +12 mov, +16 bl strtol, +20 ldp, +24 ret
    atoi = s.sym("atoi")
    lines = run("atoi", ("step_into", {}), ("step_into", {"count": 2}), ("step_until_mnemonic", {"mnemonic": "bl"}), ("step_over", {}))
    out = run("strtol", ("step_out", {}))
    if s.dynarmic:
        s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atoi", temporary=True)
        s.tool("call_symbol", module_name="libc.so", symbol_name="atoi", args=["s:42"])
        block, finished = ["not supported" in s.tool("next_block")], "Resumed" in s.tool("continue_execution") and "0x2a" in s.drain()
    else:
        block, finished = run("atoi", ("next_block", {}))
    ok = lines == ([4, 12, 16, 20], True) and out == ([20], True) and block[0] not in (None, 0, False) and finished
    return ok, f"into/into2/mnemonic/over {lines} step_out {out} next_block {block, finished}"


def step_out_late(s):
    """step_out after the function has made calls of its own (LR is stale), and in a recursive function."""
    c = dict(module_name="libc.so")
    pc = lambda: int((re.search(r'breakpoint_hit","pc":"0x(\w+)', s.tool("poll_events", timeout_ms=3000) or "") or [0, "0"])[1], 16)
    sp = lambda: re.search(r"SP=0x(\w+)", s.tool("get_registers"))[1]
    atoi, strtol = s.sym("atoi"), s.sym("strtol")
    s.tool("add_breakpoint", address=hex(strtol + 0x58), temporary=True)  # behind its first inner call
    s.tool("call_symbol", symbol_name="atoi", args=["s:42"], **c)
    seen = [pc() == strtol + 0x58]
    s.tool("step_out")
    seen.append(pc() == atoi + 20)
    s.tool("continue_execution")
    seen.append("0x2a" in s.drain())
    f = strtol  # overwritten with a recursive function
    for i, x in enumerate(("stp x29, x30, [sp, #-16]!", "mov x29, sp", f"cbz x0, #{hex(f + 24)}", "sub x0, x0, #1",
                           f"bl #{hex(f)}", "nop", "ldp x29, x30, [sp], #16", "ret")):
        s.tool("patch", address=hex(f + 4 * i), assembly=x)
    s.tool("add_breakpoint", address=hex(f + 16))
    s.tool("call_function", address=hex(f), args=["0x3"])
    seen.append(pc() == f + 16)
    outer = sp()
    s.tool("remove_breakpoint", address=hex(f + 16))
    s.tool("add_breakpoint", address=hex(f), temporary=True)
    s.tool("continue_execution")
    seen.append(pc() == f)
    s.tool("step_out")  # deeper calls return to the same address first
    seen.append(pc() == f + 20 and sp() == outer)
    s.tool("continue_execution")
    s.drain()
    s.tool("add_breakpoint", address=hex(f + 16), temporary=True)
    s.tool("call_function", address=hex(f), args=["0x3"])
    pc()
    s.tool("step_over")
    seen.append(pc() == f + 20 and sp() == outer)
    s.tool("continue_execution")
    s.drain()
    seen.append("No breakpoints" in s.tool("list_breakpoints"))
    return all(seen), f"late step_out, then recursion: {seen}"


def slow_tool(s):
    """A tool that outlives the 30 s limit while a call is paused must not leave the server refusing everything."""
    s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol", temporary=True)
    s.atol()
    s.tool("poll_events", timeout_ms=1000)
    size = 0x100000
    a = int(re.search(r"0x(\w+)", s.tool("allocate_memory", size=size))[1], 16)
    s.tool("write_memory", address=hex(a), hex_bytes="00" * size)
    # Zeros that never quite match cost size * pattern length: measure, then ask for about 38 s.
    find = lambda n: s.tool("search_memory", 170, pattern="00" * n + "01", start=hex(a), end=hex(a + size)) or ""
    find(2000)
    start = time.time()
    find(2000)
    n, slow, done = int(2000 * 38 / (time.time() - start)), "", ""
    while "STILL RUNNING" not in slow and n < size // 4:  # the estimate can be too low
        slow = find(n)
        n = n * 3 // 2
    for _ in range(20):
        done = s.tool("poll_events", 15, timeout_ms=8000) or ""
        if "call_completed" in done:
            break
    after = s.tool("list_modules") or ""
    s.tool("continue_execution")
    ok = "STILL RUNNING" in slow and "call_completed" in done and "libc.so" in after and "0x2a" in s.drain()
    return ok, f"slow tool -> {slow[:13]!r}, afterwards -> {after[:40]!r}"


def memory_edges(s):
    """Searches and strings next to unmapped memory."""
    found = []
    cxx = re.search(r"libc\+\+\.so\D+0x(\w+)", s.tool("list_modules"))  # starts with a gap; not every target needs it
    if cxx:
        a = int(cxx[1], 16) + 0x9100
        s.tool("write_memory", address=hex(a), hex_bytes="c0dec0de99887766")
        found += [hex(a) in s.tool("search_memory", pattern="c0dec0de99887766", **where)
                  for where in (dict(module_name="libc++.so"), dict(start=hex(a - 0x8100), end=hex(a + 0x100)))]
    m = int(re.search(r"0x(\w+)", s.tool("allocate_memory", size=0x3000, runtime=True))[1], 16)
    end = m
    while "Failed" not in (s.tool("read_memory", address=hex(end), size=1) or "Failed"):
        end += 0x1000
    s.tool("write_memory", address=hex(end - 16), hex_bytes="68656c6c6f" + "00" * 11)
    found.append('"hello" (5B)' in s.tool("read_string", address=hex(end - 16)))
    s.tool("write_memory", address=hex(end - 3), hex_bytes="616263")
    found.append('"abc" (3B) [readable' in s.tool("read_string", address=hex(end - 3)))
    found.append("Failed" in s.tool("read_string", address=hex(end)))
    return all(found), f"{'module/range/' if cxx else '(no libc++.so to search) '}string/unterminated string/unmapped: {found}"


def zero_length_syscalls(s):
    """mprotect and munmap take no page for a length of 0, as on Linux."""
    c = dict(module_name="libc.so")
    call = lambda name, *args: s.tool("call_symbol", symbol_name=name, args=list(args), **c) or ""
    addr = re.search(r"0x\w+", s.tool("allocate_memory", size=0x1000, runtime=True))[0]
    page = lambda: next((l for l in (s.tool("list_memory_map") or "").splitlines() if l.startswith(addr + "-")), "")
    seen = []
    seen.append("ret=0x0" in call("mprotect", addr, "0", "0") and "rw-" in page())
    seen.append("ret=0xffffffff" in call("mprotect", hex(int(addr, 16) + 1), "0", "0") and "rw-" in page())
    seen.append("ret=0xffffffff" in call("munmap", addr, "0"))
    seen.append("Failed" not in (s.tool("read_memory", address=addr, size=4) or "Failed") and "rw-" in page())
    return all(seen), f"aligned/unaligned mprotect len 0, munmap len 0, page kept: {seen}"


def odd_values(s):
    """Values that used to be taken for something else without a word."""
    c = dict(module_name="libc.so")
    r = [s.tool("call_symbol", symbol_name="abs", args=[16], **c), s.tool("read_memory", address=305419896, size=4),
         s.tool("search_memory", pattern="00", start="0x12000000"), s.tool("search_memory", pattern="00", type="text"),
         s.tool("search_memory", pattern="")]
    want = ["not JSON numbers", "not JSON numbers", "given together", "type must be", "empty"]
    r += [s.tool(t, begin="0x20", end="0x10") for t in ("trace_code", "trace_read", "trace_write")]
    want += ["above end"] * 3
    ok = [w in (x or "") for w, x in zip(want, r)]
    return all(ok) and "0x2a" in (s.atol() or ""), f"refused: {ok}"


def unknown_params(s):
    """A misspelt parameter must be refused, and the documented aliases must still work."""
    c = dict(module_name="libc.so")
    r = [s.tool("call_symbol", symbol_name="abs", arguments=["0x5"], **c),
         s.tool("add_breakpoint_by_symbol", symbol_name="atoi", temp=True, **c),
         s.tool("read_memory", address=hex(s.sym("atoi")), length=4), s.tool("list_modules", bogus="1")]
    refused = ["Unknown parameter" in (x or "") for x in r]
    m = re.search(r"0x\w+", s.tool("allocate_memory", size=16))[0]
    alias = []
    for i, name in enumerate(("hex_bytes", "data", "hex_data", "bytes")):
        s.tool("write_memory", address=m, **{name: f"a{i}b{i}c{i}d{i}"})
        alias.append(f"a{i}b{i}c{i}d{i}" in (s.tool("read_memory", address=m, size=4) or "").replace(" ", "").lower())
    return all(refused + alias) and "0x2a" in (s.atol() or ""), f"refused: {refused}, aliases: {alias}"


def call_data(s):
    """Calling memory that is not code must not end the server; calling code must still work."""
    heap = re.search(r"0x\w+", s.tool("allocate_memory", size=16))[0]
    data = s.tool("call_function", address=heap) or "no reply"
    alive = "0x2a" in (s.atol() or "")
    f = hex(s.sym("abs"))
    code = s.tool("call_function", address=f, args=["0x7"]) or "no reply"
    return "Not executable" in data and alive and "0x7" in code, f"{data[:40]!r}, usable={alive}, code runs={'0x7' in code}"


def tracing(s):
    r = s.tool("trace_code", **s.libc()) or ""
    s.atol()
    first = "trace_code" in (s.tool("poll_events", timeout_ms=2000, max_events=10000) or "")
    s.atol()
    second = "trace_code" in (s.tool("poll_events", timeout_ms=500) or "")
    return first and not second, f"events delivered={first}, still active on the next call={second}"


def memory_trace(s):
    """trace_read and trace_write report the accesses in the range, and break_on pauses at one."""
    c = dict(module_name="libc.so")
    buf = re.search(r"0x\w+", s.tool("allocate_memory", size=64, data="61626300" + "00" * 60))[0]
    seen = []
    for tool, symbol, args in (("trace_read", "strlen", [buf]), ("trace_write", "memset", [buf, "0x41", "0x8"])):
        area = dict(begin=buf, end=hex(int(buf, 16) + 63))
        s.tool(tool, **area)
        s.tool("call_symbol", symbol_name=symbol, args=args, **c)
        events = [json.loads(x) for x in s.drain().splitlines() if f'"{tool}"' in x]
        first = events[0] if events else {}
        seen.append(first.get("address") == buf and ("636261" if tool == "trace_read" else "0x4141") in first.get("hex", first.get("value", "")))
        s.tool(tool, break_on=buf, **area)
        seen.append("PAUSED" in s.tool("call_symbol", symbol_name=symbol, args=args, **c))
        s.tool("continue_execution")
        seen.append("ret=" in s.drain() and "0x2a" in s.atol())
    return all(seen), f"event, break_on, result for read and write: {seen}"


def edit_while_paused(s):
    s.atol()  # translate it first
    s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol", temporary=True)
    s.atol()
    s.tool("poll_events", timeout_ms=2000)
    s.tool("trace_code", **s.libc())
    at = s.sym("atol")
    s.tool("patch", address=hex(at + 4), assembly="mov x0, #7")
    s.tool("patch", address=hex(at + 8), assembly="ret")
    s.tool("continue_execution")
    r = s.drain()
    return "ret=0x7" in r and "trace_code" in r, f"patch applied={'ret=0x7' in r} trace delivered={'trace_code' in r}"


def idle_resume(s):
    r = [s.tool(t) or "" for t in ("continue_execution", "step_into", "step_out")]
    refusals = ("Nothing is paused",)
    return all(any(m in x for m in refusals) for x in r) and "0x2a" in (s.atol() or ""), "resume tools refused while idle"


def long_call(s):
    at = s.sym("getpid")
    s.tool("patch", address=hex(at), assembly="b #" + hex(at))
    r = s.tool("call_function", 40, address=hex(at)) or ""
    again = s.tool("list_modules") or ""
    return "STILL RUNNING" in r and "not in debug idle" in again, f"endless call -> {r[:30]!r}, next tool -> {again[:40]!r}"


def web_origin(s):
    codes = []
    for h in ({"Origin": "http://evil.example"}, {"Host": "evil.example"}, {"Origin": "http://localhost:1"}):
        req = urllib.request.Request(f"http://127.0.0.1:{s.port}/sse", b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                                     {"Content-Type": "application/json", **h})
        try:
            codes.append(urllib.request.urlopen(req, timeout=5).status)
        except urllib.error.HTTPError as e:
            codes.append(e.code)
    return codes == [403, 403, 200], f"foreign Origin, foreign Host, local Origin -> {codes}"


def bad_input(s):
    big = 2147483647
    text = re.search(r"0x\w+", s.tool("allocate_memory", size=16, data="616200"))[0]
    r = [s.tool("read_memory", address=text, size=big), s.tool("read_string", address=text, max_length=big),
         s.tool("read_typed", address=text, type="int8", count=big), s.tool("disassemble", address=text, count=big),
         s.tool("call_symbol", module_name="libc.so", symbol_name="strchr", args=[text, "0x61"], preview_size=big)]
    ok = all("must be" in (x or "") for x in r)
    return ok and "0x2a" in (s.atol() or ""), f"oversized reads refused={ok}, exit code {s.p.poll()}"


def failed_malloc(s):
    # Since unidbg 4e319516 libc malloc allocates 2 GiB, but Memory.mmap(int, int) still overflows beyond 2 GiB.
    r = s.tool("allocate_memory", size=2147483647, runtime=True) or ""
    listed = s.tool("list_allocations") or ""
    return "Failed" in r and "No active" in listed and "0x2a" in (s.atol() or ""), f"{r!r}, then {listed[:40]!r}"


def large_malloc(s):
    """Libc malloc can allocate 2 GiB and free it, without leaving an allocation behind."""
    r = s.tool("allocate_memory", size=2147483647) or ""
    m = re.search(r"0x\w+", r)
    listed = s.tool("list_allocations") or ""
    freed = s.tool("free_memory", address=m[0]) if m else ""
    after = s.tool("list_allocations") or ""
    return (m is not None and "2147483647 bytes, malloc" in r and "1 active" in listed and
            "Freed" in freed and "No active" in after and "0x2a" in (s.atol() or "")), f"{r!r}, {listed[:60]!r}, {freed!r}, {after[:40]!r}"


def wide_search(s):
    wide = s.tool("search_memory", pattern="7f454c46", start="0x12000000", end="0x7fffffff0000") or ""
    r = s.tool("search_memory", 25, pattern="7f454c46", start="0x0", end="0x100000000") or ""
    sp = int(re.search(r"SP=0x(\w+)", s.tool("get_registers"))[1], 16)
    s.tool("write_memory", address=hex(sp - 64), hex_bytes="c0dec0de11223344")
    stack = s.tool("search_memory", pattern="c0dec0de11223344", start=hex(sp - 4096), end=hex(sp)) or ""
    scope = s.tool("search_memory", pattern="00", scope="stak") or ""
    return "scope must" in scope and "at most" in wide and "Found" in r and "Found" in stack, f"huge range -> {wide[:20]!r}, 4 GiB -> {r[:20]!r}, stack range -> {stack[:20]!r}"


def leftover_stop(s):
    """A stop condition the call never reaches must not stop the next call."""
    got = []
    # atoi's last block (+20 ldp, +24 ret) has neither an "ands" nor a next block; strlen has both
    for tool, args in (("step_until_mnemonic", {"mnemonic": "ands"}), *([] if s.dynarmic else [("next_block", {})]), ("step_into", {"count": 12})):
        s.tool("add_breakpoint", address=hex(s.sym("atoi") + 20), temporary=True)
        s.tool("call_symbol", module_name="libc.so", symbol_name="atoi", args=["s:42"])
        s.tool("poll_events", timeout_ms=2000)
        s.tool(tool, **args)
        done = "0x2a" in s.drain()
        got.append((done, s.tool("call_symbol", 5, module_name="libc.so", symbol_name="strlen", args=["s:hello"])))
    return all(d and "ret=0x5" in (r or "") for d, r in got), f"finished, next call: {got}"


def late_resume(s):
    """A resume sent by another client while a call is running must not block the server afterwards."""
    at = s.sym("getpid")
    for off, ins in ((0, "subs x0, x0, #1"), (4, f"b.ne #{hex(at)}"), (8, "ret")):
        s.tool("patch", address=hex(at + off), assembly=ins)
    with ThreadPoolExecutor(1) as pool:
        start = time.time()
        slow = pool.submit(s.tool, "call_function", 40, address=hex(at), args=["0x20000000" if s.dynarmic else "0x4000000"])
        time.sleep(0.3)
        running = not slow.done()
        r = s.tool("continue_execution", 40) or ""
        slow.result()
        took = time.time() - start
    time.sleep(0.5)
    after = s.atol() or ""
    return running and "Nothing is paused" in r and "0x2a" in after, f"call took {took:.1f}s, resume -> {r[:20]!r}, then {after!r}"


def stop_call(s):
    """stop_execution must end a running, waiting or paused call, and leave the next call intact."""
    c = dict(module_name="libc.so")
    buf = re.search(r"0x\w+", s.tool("allocate_memory", size=64, data="00" * 64))[0]
    seen = []

    def stop_during(tool, **args):
        with ThreadPoolExecutor(1) as pool:
            call = pool.submit(s.tool, tool, 40, **args)
            time.sleep(0.3)
            stopped = "Stopped" in (s.tool("stop_execution", 15) or "")
            return stopped and "STOPPED" in (call.result() or "") and "0x2a" in (s.atol() or "")

    s.tool("write_memory", address=buf, hex_bytes="ffffff7f" + "00" * 12)  # a time limit in 2038
    seen.append(stop_during("call_symbol", symbol_name="sem_timedwait", args=[hex(int(buf, 16) + 32), buf], **c))
    at = s.sym("getpid")
    s.tool("patch", address=hex(at), assembly="b #" + hex(at))
    seen += [stop_during("call_function", address=hex(at)) for _ in range(5)]
    s.tool("add_breakpoint_by_symbol", symbol_name="atoi", temporary=True, **c)
    s.tool("call_symbol", symbol_name="atoi", args=["s:1"], **c)
    seen.append("Stopped" in (s.tool("stop_execution", 15) or "") and "STOPPED" in s.drain() and "0x2a" in (s.atol() or ""))
    return all(seen), f"waiting, running x5, paused: {seen}"


def event_limit(s):
    buf = re.search(r"0x\w+", s.tool("allocate_memory", size=0x40000))[0]
    s.tool("trace_code", **s.libc())
    s.tool("call_symbol", 60, module_name="libc.so", symbol_name="memset", args=[buf, "0", "0x40000"])
    first = s.tool("poll_events", 30, timeout_ms=100) or ""
    rest = s.tool("poll_events", 30, timeout_ms=100, max_events=20000) or ""
    a, b = first.count('"event"'), rest.count('"event"')
    ok = a == 200 and a + b == 10000 and "were dropped" in first and "9800 more" in first and "more event" not in rest
    return ok and "0x2a" in (s.atol() or ""), f"{a} + {b} events, drop reported={'were dropped' in first}"


def failed_call(s):
    r = s.tool("call_symbol", module_name="libc.so", symbol_name="atoi", args=["0x10"]) or ""
    return "Call FAILED" in r and "0x2a" in (s.atol() or ""), f"crash inside native code -> {r[:40]!r}"


def schemas(s):
    t = {x["name"]: x["inputSchema"].get("required", []) for x in s.rpc("tools/list")["result"]["tools"]}
    want = {"call_function": ["address"], "read_memory": ["address"], "patch": ["address", "assembly"], "allocate_memory": [],
            "find_symbol": [], "call_symbol": ["module_name", "symbol_name"], "poll_events": []}
    return all(t[k] == v for k, v in want.items()), f"required parameters: { {k: t[k] for k in want} }"


def arm32(s):
    """Thumb code: numeric arguments, disassembly, patching and stepping."""
    c = dict(module_name="libc.so")
    call = lambda f, *a: s.tool("call_symbol", symbol_name=f, args=list(a), **c) or ""
    seen = ["ARM32" in s.tool("check_connection"), "ret=0x2a" in call("strtol", "s:2a", "null", "10")]
    at = s.sym("atoi")
    seen.append(bool(at & 1) and "movs r1, #0" in s.tool("disassemble", address=hex(at), count=1))
    s.tool("add_breakpoint", address=hex(at))
    seen.append("movs r1, #0" in s.tool("list_breakpoints"))
    s.tool("remove_breakpoint", address=hex(at))
    seen.append("does not fit" in s.tool("set_register", name="R9", value="0x123456789"))
    s.tool("add_breakpoint_by_symbol", symbol_name="atoi", temporary=True, **c)
    seen.append("PAUSED" in call("atoi", "s:42"))
    s.tool("poll_events", timeout_ms=2000)
    s.tool("step_into")
    seen.append(hex((at & ~1) + 2) in s.tool("poll_events", timeout_ms=2000))
    s.tool("continue_execution")
    seen.append("ret=0x2a" in s.drain())
    s.tool("patch", address=hex(at), assembly="movs r0, #7")
    s.tool("patch", address=hex(at + 2), assembly="bx lr")
    seen.append("ret=0x7 " in call("atoi", "s:42"))
    for i, x in enumerate(("movs r0, #1", "cmp r0, #5", f"blo #{hex((at & ~1) + 12)}", "nop", "nop", "bx lr", "nop", "bx lr")):
        s.tool("patch", address=hex(at + 2 * i), assembly=x)
    s.tool("add_breakpoint", address=hex(at + 4), temporary=True)
    call("atoi", "s:1")
    s.tool("poll_events", timeout_ms=2000)
    s.tool("step_over")  # a taken branch, not a call
    seen.append(hex((at & ~1) + 12) in s.tool("poll_events", timeout_ms=2000))
    return all(seen), f"arch/args/disassemble/listed as Thumb/wide value refused/break/step/resume/patch/step_over blo: {seen}"


def assemble_thumb(s):
    """Keystone gives no bytes and no error for Thumb code at a sign-extended address and for a branch out of range."""
    sp = int(re.search(r"0x(\w+)", s.tool("get_register", name="SP"))[1], 16) - 0x100 & ~3
    seen = [sp >= 0x80000000]
    seen.append("02e0 (2 bytes)" in s.tool("assemble", assembly=f"b #{hex(sp + 8)}", address=hex(sp + 1)))
    seen.append("Patched 2 bytes" in s.tool("patch", assembly=f"b #{hex(sp + 8)}", address=hex(sp + 1)))
    seen.append(": 02 E0" in s.tool("read_memory", address=hex(sp), size=4))
    seen += ["no bytes" in s.tool(t, assembly="b #0x121e5200", address=hex(sp + 1)) for t in ("assemble", "patch")]
    seen.append(": 02 E0" in s.tool("read_memory", address=hex(sp), size=4))
    seen += ["failed" in s.tool("assemble", assembly=x) for x in ("", "bogus r0")]
    return all(seen), f"high address: assembled/patched/written; out of range refused/unchanged; bad text refused: {seen}"


def jni(s):
    r = s.tool("call_symbol", module_name="libjnidispatch.so", symbol_name="Java_com_sun_jna_Native_getNativeVersion",
               args=["env", "jclass:com/sun/jna/Native"]) or ""
    return "java/lang/String: 4.0.1" in r, f"JNA getNativeVersion -> {r.strip()!r}"


def bad_config(a):
    """Configuration errors exit with 2, which the systemd unit does not retry."""
    def code(lib, port, backend, **extra):
        env = {k: v for k, v in os.environ.items() if k not in ("UNIDBG_SDK", "UNIDBG_TIME_SLICE_MS")}
        env.update({"UNIDBG_BACKEND": backend}, **extra)
        return subprocess.run([a.java, "-jar", a.jar, lib, port], env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60).returncode
    got = [code("/nonexistent.so", "1", a.backend), code(a.jar, "1", a.backend), code(a.lib, "x", a.backend),
           code(a.lib, "99999", a.backend), code(a.lib, "1", "x"),
           code(a.lib, "1", a.backend, UNIDBG_SDK="x"), code(a.lib, "1", a.backend, UNIDBG_TIME_SLICE_MS="-1"),
           code(a.lib, "1", a.backend, UNIDBG_TIME_SLICE_MS="abc")]
    lib32 = os.path.join(os.path.abspath(os.path.expanduser(a.jna)), "armeabi-v7a", "libjnidispatch.so")
    if os.path.exists(lib32):
        got.append(code(lib32, "1", a.backend, UNIDBG_SDK="36"))
    return got == [2] * len(got), f"missing library, not ELF, bad port, port out of range, bad backend, bad sdk/slice, 32-bit sdk36 -> {got}"


def null_call(s):
    s.tool("call_function")
    time.sleep(1)
    rc = s.p.poll()
    return rc is None, "call_function without address: " + ("server survived" if rc is None else f"JVM died ({rc})")


def missing_args(s):
    """Every tool must refuse a call without its required arguments; assemble and patch used to abort the JVM."""
    bad = []
    for t in s.rpc("tools/list")["result"]["tools"]:
        if t["inputSchema"].get("required") and "Missing" not in (s.tool(t["name"]) or ""):
            bad.append(t["name"])
    alias = s.tool("write_memory", address=re.search(r"0x\w+", s.tool("allocate_memory", size=16))[0], data="00") or ""
    return not bad and "Written" in alias and "0x2a" in (s.atol() or ""), f"not refused: {bad}, alias -> {alias[:9]!r}, exit code {s.p.poll()}"


def stop_then_use(s):
    """The first tool call after stop_execution must work, and a mnemonic stop in the next call must be reported."""
    c = dict(module_name="libc.so")
    refused = unreported = 0
    start = time.time()
    for _ in range(40):
        if "added" not in (s.tool("add_breakpoint_by_symbol", symbol_name="atoi", temporary=True, **c) or ""):
            refused += 1
            continue
        s.tool("call_symbol", symbol_name="atoi", args=["s:42"], **c)
        s.tool("poll_events", timeout_ms=0)
        s.tool("step_until_mnemonic", mnemonic="bl")
        unreported += "breakpoint_hit" not in (s.tool("poll_events", timeout_ms=2000) or "")
        s.tool("stop_execution")
    return not refused and not unreported and "0x2a" in (s.atol() or ""), \
        f"40 rounds in {time.time() - start:.1f}s: next call refused {refused}, stop not reported {unreported}"


def double_resume(s):
    """Two clients resume the same stop: only one may succeed, or the next breakpoint is skipped."""
    both = skipped = early = 0
    at = s.sym("getpid")
    # The loop between the two breakpoints runs longer than the two requests are apart.
    for off, ins in ((0, "nop"), (4, "subs x0, x0, #1"), (8, f"b.ne #{hex(at + 4)}"), (12, "nop"), (16, "ret")):
        s.tool("patch", address=hex(at + off), assembly=ins)
    for off in (0, 12):
        s.tool("add_breakpoint", address=hex(at + off))
    with ThreadPoolExecutor(2) as pool:
        for _ in range(30):
            s.tool("call_function", address=hex(at), args=["0x4000000" if s.dynarmic else "0x400000"])
            early += "breakpoint_hit" not in (s.tool("poll_events", timeout_ms=0) or "")  # queued before the PAUSED reply
            r = list(pool.map(lambda _: s.tool("continue_execution") or "", range(2)))
            both += all("Resumed" in x for x in r)
            skipped += hex(at + 12) not in (s.tool("poll_events", timeout_ms=5000) or "")
            s.tool("stop_execution")
            s.drain()
    return not (both or skipped or early), f"30 rounds: both accepted {both}, stop skipped {skipped}, PAUSED before its event {early}"


def step_leftover(s):
    """A step_over or step_out that is stopped half-way must not pause the next call, nor replace a breakpoint."""
    c = dict(module_name="libc.so")
    atoi, strtol = s.sym("atoi"), hex(s.sym("strtol"))
    seen = []
    for own in (False, True):
        s.tool("add_breakpoint", address=hex(atoi + 16), temporary=True)  # bl strtol
        s.tool("add_breakpoint_by_symbol", symbol_name="strtol", temporary=True, **c)
        if own:
            s.tool("add_breakpoint", address=hex(atoi + 20))
        s.tool("call_symbol", symbol_name="atoi", args=["s:42"], **c)
        s.tool("poll_events", timeout_ms=1000)
        s.tool("step_over")
        seen.append(strtol in (s.tool("poll_events", timeout_ms=2000) or ""))
        s.tool("stop_execution")
        s.drain()
        listed = s.tool("list_breakpoints") or ""
        seen.append((hex(atoi + 20) in listed) == own and "temporary" not in listed)
    return all(seen), f"paused inside, clean list; same with an own breakpoint there: {seen}"


def step_interrupted(s):
    """A step that another breakpoint interrupts is over: after continue, only breakpoints that were set may stop."""
    c = dict(module_name="libc.so")
    strtol, atoi = s.sym("strtol"), s.sym("atoi")
    seen = []
    for step, first in [("step_out", strtol), ("step_over", atoi + 16)]:  # bl strtol
        s.tool("add_breakpoint", address=hex(first), temporary=True)
        s.tool("add_breakpoint", address=hex(strtol + 4), temporary=True)
        s.tool("call_symbol", symbol_name="atoi", args=["s:42"], **c)
        s.tool("poll_events", timeout_ms=1000)
        s.tool(step)
        seen.append(hex(strtol + 4) in (s.tool("poll_events", timeout_ms=2000) or ""))
        s.tool("continue_execution")
        end = s.tool("poll_events", timeout_ms=3000) or ""
        seen.append("0x2a" in end and "breakpoint_hit" not in end)
        s.tool("stop_execution")
    return all(seen), f"interrupted/runs to the end, per step tool: {seen}"


def version(s):
    v = s.rpc("initialize")["result"]["serverInfo"]["version"]
    return bool(re.match(r"\d+\.\d+\.\d+", v)) and v != "1.0.0" and f"unidbg-mcp {v}" in s.tool("check_connection"), f"serverInfo says {v}"


def sdk36(a):
    """UNIDBG_SDK=36 selects the 64-bit Android 16 system libraries."""
    with Server(argparse.Namespace(**{**vars(a), "env": {"UNIDBG_SDK": "36"}})) as s:
        line = (s.tool("check_connection") or "").splitlines()
        r = s.atol() or ""
        return bool(line) and "ARM64" in line[0] and "0x2a" in r, f"{line[0] if line else None!r}, atol -> {r!r}"


def system_libraries(a):
    """libc.so comes from the chosen SDK, not from beside the library: another Android's malloc waits forever. libcrypto.so beside libssl.so is used."""
    seen = {}
    with tempfile.TemporaryDirectory() as d:
        with zipfile.ZipFile(a.jar) as jar:
            for sdk in ("23", "36"):
                os.mkdir(os.path.join(d, sdk))
                for name in ("libc", "libm", "libdl", "libcrypto", "libssl"):
                    with open(os.path.join(d, sdk, name + ".so"), "wb") as f:
                        f.write(jar.read(f"android/sdk{sdk}/lib64/{name}.so"))
        for files, sdk in (("36", "23"), ("23", "36"), ("36", "36")):
            with Server(argparse.Namespace(**{**vars(a), "lib": os.path.join(d, files, "libcrypto.so"), "env": {"UNIDBG_SDK": sdk}})) as s:
                out = (re.search(r"0x\w+", s.tool("allocate_memory", size=32) or "") or ["0x0"])[0]
                s.tool("call_symbol", 20, module_name="libcrypto.so", symbol_name="SHA256", args=["s:abc", "0x3", out])
                memory = re.sub(r"\s", "", s.tool("read_memory", address=out, size=32) or "").lower()
                seen[f"{files} on {sdk}"] = hashlib.sha256(b"abc").hexdigest()[:32] in memory
                if files != sdk:
                    seen[f"{files} on {sdk}, libc"] = "runs in place of" in (s.tool("load_library", 30, path=os.path.join(d, files, "libc.so")) or "")
                    text = s.tool("load_library", 30, path=os.path.join(d, files, "libssl.so")) or ""
                    crypto = re.search(r"libcrypto\.so 0x\w+ (0x\w+)", s.tool("list_modules") or "")
                    seen[f"{files} on {sdk}, libssl"] = "libc.so" in text and f"now SDK {sdk}" in text and crypto is not None and crypto[1] == {"36": "0x185000", "23": "0x126000"}[files]
    return all(seen.values()), f"{seen}"


def stop_alloc(s):
    """allocate_memory and free_memory call malloc and free, so they can pause and must be stoppable. Traces survive them."""
    c = dict(module_name="libc.so")
    block = re.search(r"0x\w+", s.tool("allocate_memory", size=16))[0]
    seen = []
    for tool, symbol, args in (("allocate_memory", "malloc", dict(size=16)), ("free_memory", "free", dict(address=block))):
        for command in ("stop_execution", "continue_execution"):
            s.tool("add_breakpoint_by_symbol", symbol_name=symbol, temporary=True, **c)
            seen.append("PAUSED" in (s.tool(tool, **args) or ""))
            s.tool("poll_events", timeout_ms=1000)
            r = s.tool(command, 15) or ""
            end = s.drain()
            seen.append("Stopped" in r and "STOPPED" in end if command == "stop_execution" else "0x" in end and "STOPPED" not in end)
            seen.append("0x2a" in (s.atol() or ""))
    seen.append("1 active" in (s.tool("list_allocations") or ""))  # the block of the continued malloc
    s.tool("trace_code", **s.libc())
    s.tool("allocate_memory", size=16)
    s.tool("poll_events", timeout_ms=1000, max_events=10000)
    s.atol()
    seen.append("trace_code" in (s.tool("poll_events", timeout_ms=1000) or ""))
    return all(seen), f"{seen}"


def unmapped_breakpoint(s):
    r = [s.tool("add_breakpoint", address="0xdead0000") or "",
         s.tool("add_breakpoint_by_offset", module_name="libc.so", offset="0x70000000") or ""]
    return all("Unmapped" in x for x in r) and "No breakpoints" in s.tool("list_breakpoints"), f"{r}"


def protocol(s):
    def code(method, params):
        body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{s.port}/sse", body, {"Content-Type": "application/json"})
        try:
            r = json.load(urllib.request.urlopen(req, timeout=5))
            return r["error"]["code"] if "error" in r else "ok"
        except OSError as e:
            return type(e).__name__
    got = [code("nope", {}), code("tools/call", [1]), code("tools/call", "x"), code("tools/call", {}),
           code("tools/call", {"name": "list_modules", "arguments": [1]}),
           code("logging/setLevel", {"level": "loud"}), code("logging/setLevel", {"level": "error"}), code("ping", None)]
    notified = []
    for level in ("info", "error"):  # over an SSE session, which is where notifications go
        with socket.create_connection(("127.0.0.1", s.port), 5) as c:
            c.sendall(b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n")
            c.settimeout(1.5)
            data = b""

            def read():
                nonlocal data
                try:
                    while chunk := c.recv(65536):
                        data += chunk
                except OSError:
                    pass
            read()
            session = re.search(rb"sessionId=([\w-]+)", data)[1].decode()
            body = json.dumps({"jsonrpc": "2.0", "id": 8, "method": "logging/setLevel", "params": {"level": level}}).encode()
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{s.port}/message?sessionId={session}", body), timeout=5)
            s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol", temporary=True)
            s.atol()
            s.tool("continue_execution")
            s.drain()
            read()
            notified.append(b"notifications/message" in data)
    want = [-32601, -32602, -32602, -32602, -32602, -32602, "ok", "ok"]
    return got == want and notified == [True, False], f"{got}, notified at info/error: {notified}"


def preemption(s):
    """A spinning call gives another thread a turn, also when called by a debugger tool."""
    c = dict(module_name="libc.so")
    call = lambda f, timeout, *a: s.tool("call_symbol", timeout, symbol_name=f, args=list(a), **c)
    buf = int(re.search(r"0x\w+", s.tool("allocate_memory", size=64, data="00" * 64))[0], 16)
    flag = hex(buf + 32)
    spinner, setter = s.sym("abs"), s.sym("labs")
    for i, x in enumerate(("mov w1, #1", "str w1, [x0]", "mov x0, #0", "ret")):
        s.tool("patch", address=hex(setter + 4 * i), assembly=x)
    for i, x in enumerate(("ldrb w1, [x0]", f"cbz w1, #{hex(spinner)}", "mov x0, #42", "ret")):
        s.tool("patch", address=hex(spinner + 4 * i), assembly=x)
    created = call("pthread_create", 20, hex(buf), "null", hex(setter), flag) or ""
    if not created.startswith("ret=0x0"):
        return False, f"pthread_create: {created!r}"
    start = time.time()
    spin = call("abs", 6, flag)
    took = time.time() - start
    if spin is None:
        return False, f"spinning call did not return within 6s"
    handle = re.findall(r"0x\w+", s.tool("read_typed", address=hex(buf), type="pointer") or "")
    joined = call("pthread_join", 8, handle[1], "null") if len(handle) > 1 else ""
    return ("ret=0x2a" in spin and "ret=0x0" in (joined or "") and "0x2a" in (s.atol() or "")), \
        f"spin={spin.strip()!r} in {took:.2f}s, join={joined!r}"


def threads(s):
    """Threads created by native code run while a call waits, and can be debugged and stopped."""
    c = dict(module_name="libc.so")
    call = lambda f, *a: s.tool("call_symbol", 20, symbol_name=f, args=list(a), **c) or ""
    buf = int(re.search(r"0x\w+", s.tool("allocate_memory", size=64, data="00" * 64))[0], 16)
    body, out = s.sym("labs"), hex(buf + 32)
    value = lambda: s.tool("read_typed", address=out, type="int64").split(": ")[1].strip()
    handle = lambda: re.findall(r"0x\w+", s.tool("read_typed", address=hex(buf), type="pointer"))[1]

    def start(*code):
        for i, x in enumerate(code):
            s.tool("patch", address=hex(body + 4 * i), assembly=x)
        s.tool("write_memory", address=out, hex_bytes="00" * 16)
        return "ret=0x0" in call("pthread_create", hex(buf), "null", hex(body), out)

    # The thread may get its first turn at any time, so it waits for a flag before it does anything.
    go = lambda: s.tool("write_memory", address=hex(buf + 40), hex_bytes="01")
    at = body + 8
    work = ("ldr x1, [x0, #8]", f"cbz x1, #{hex(body)}", "mov x1, #7", "str x1, [x0]", "mov x0, #0", "ret")
    seen = [start(*work), "No threads" not in s.tool("get_threads") and value() == "0" and bool(go()), "ret=0x0" in call("pthread_join", handle(), "null"), value() == "7"]
    # breakpoint inside the thread, then finish normally; then the same but stop there
    for tool in ("continue_execution", "stop_execution"):
        start(*work)
        s.tool("poll_events", timeout_ms=0)
        s.tool("add_breakpoint", address=hex(at), temporary=True)
        go()
        seen.append("PAUSED" in call("pthread_join", handle(), "null") and "tid=" in s.tool("get_threads"))
        s.tool(tool, 15)
        done = s.drain()
        seen.append("ret=0x0" in done and value() == "7" if tool[0] == "c" else "STOPPED" in done)
        seen.append("0x2a" in (s.atol() or ""))
    # a thread that never ends
    start(f"b #{hex(body)}")
    with ThreadPoolExecutor(1) as pool:
        join = pool.submit(call, "pthread_join", handle(), "null")
        time.sleep(0.5)
        seen.append("Stopped" in (s.tool("stop_execution", 15) or "") and "STOPPED" in join.result())
    seen.append("0x2a" in (s.atol() or ""))
    return all(seen), f"created/listed/joined/ran, break+continue, break+stop, endless+stop: {seen}"


def jni_refs(s):
    """Objects passed to a call are freed by the next call, unless it uses them."""
    call = lambda *a: s.tool("call_symbol", module_name="libc.so", symbol_name="abs", args=list(a)) or ""
    handles = [re.search(r"ret=0x(\w+)", call("js:hello" + str(i)))[1] for i in range(300)]
    kept = "hello299" in call("0x" + handles[-1]) and "hello299" in call("0x" + handles[-1])
    gone = "hello" not in call("0x" + handles[0])
    histo = subprocess.run([s.jstack.replace("jstack", "jmap"), "-histo:live", str(s.p.pid)], capture_output=True, text=True, check=True).stdout
    n = next((int(l.split()[1]) for l in histo.splitlines() if "dvm.StringObject" in l), 0)
    return kept and gone and n < 10, f"used handle kept={kept}, old handle freed={gone}, {n} strings alive after 300 calls"


def mcp_endpoint(s):
    """/mcp: Streamable HTTP in every protocol version that starts with initialize."""
    def send(message, method=None, **headers):
        data = None if message is None else json.dumps(message).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{s.port}/mcp", data, {"Content-Type": "application/json", **headers}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                text = r.read()
                return r.status, json.loads(text) if text else None
        except urllib.error.HTTPError as e:
            return e.code, None
    rpc = lambda method, id=1, **params: {"jsonrpc": "2.0", "method": method, "params": params, **({"id": id} if id else {})}
    versions = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]
    seen = {"versions": [send(rpc("initialize", protocolVersion=v))[1]["result"]["protocolVersion"] for v in versions + ["2099-01-01"]] == versions + versions[-1:],
            "header": [send(rpc("ping"), **{"MCP-Protocol-Version": v})[0] for v in versions + ["2099-01-01"]] == [200] * 4 + [400],
            "tool": "libc.so" in str(send(rpc("tools/call", name="list_modules", arguments={}))),
            "no reply": [send(m) for m in (rpc("notifications/initialized", None), {"jsonrpc": "2.0", "id": 5, "result": {}}, [rpc("notifications/initialized", None)])] == [(202, None)] * 3,
            "refused": [send(m, method, **h)[0] for m, method, h in (([], None, {}), ([1], None, {}), ("x", None, {}), (None, "DELETE", {}), (rpc("ping"), None, {"Origin": "http://evil.example"}))]
                       == [400, 400, 400, 405, 403]}
    batch = send([rpc("ping", 1), rpc("notifications/initialized", None), rpc("nope", 2)])[1]
    seen["batch"] = [(r["id"], "result" in r) for r in batch] == [(1, True), (2, False)]
    start = time.time()
    with urllib.request.urlopen(f"http://127.0.0.1:{s.port}/mcp", timeout=8) as stream:  # returns once the headers are there
        seen["stream at once"] = time.time() - start < 2 and stream.headers["Content-Type"].startswith("text/event-stream")
        s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol", temporary=True)
        s.atol()
        lines = []
        while not any("breakpoint_hit" in line for line in lines) and len(lines) < 50:
            lines.append(stream.readline().decode())
        seen["notified"] = any("notifications/message" in line and "breakpoint_hit" in line for line in lines) and not any("endpoint" in line for line in lines)
    s.tool("continue_execution")
    return all(seen.values()) and "0x2a" in s.drain(), str(seen)


def sse_leak(s):
    for n in range(20):
        with socket.create_connection(("127.0.0.1", s.port)) as c:
            c.sendall(b"GET /%s HTTP/1.1\r\nHost: localhost\r\n\r\n" % (b"sse", b"mcp")[n % 2])
            c.recv(400)
    time.sleep(10)
    dump = subprocess.run([s.jstack, str(s.p.pid)], capture_output=True, text=True, check=True).stdout
    n = dump.count("McpServer.streamSession")
    return n == 0, f"{n} handler threads left 10s after 20 clients disconnected"


def pipe_fill(s):
    for i in range(1, 901):
        if s.tool("list_allocations", 6) is None:
            return False, f"server hung at queued call {i}"
    return True, "900 queued calls"


def ret(reply):
    m = re.search(r"ret=(\S+)", reply or "")
    return m and m[1]


def floats(s):
    """Floating-point arguments and results, checked against values computed here."""
    m = lambda f, *a, **k: s.tool("call_symbol", module_name="libm.so", symbol_name=f, args=list(a), **k)
    c = lambda f, *a, **k: s.tool("call_symbol", module_name="libc.so", symbol_name=f, args=list(a), **k)
    bad = []
    for want, reply in ((math.sqrt(2), m("sqrt", "d:2", return_type="double")), (2 ** 0.5, m("pow", "d:2", "d:0.5", return_type="double")),
                        (0.23208767214421472, m("jn", "2", "d:1.5", return_type="double")), (10, m("fma", "d:2", "d:3", "d:4", return_type="double")),
                        (1.4142135, m("sqrtf", "f:2", return_type="float")), (-0.1, c("strtof", "s:-0.1", "null", return_type="float"))):
        if ret(reply) != repr(float(want)):
            bad.append((want, reply))
    if ret(m("sqrt", "d:-1", return_type="double")) != "NaN":
        bad.append("NaN")
    buf = re.search(r"0x\w+", s.tool("allocate_memory", size=64))[0]
    c("snprintf", buf, "40", "s:%d %.3f %s %g", "7", "d:3.14159", "s:hi", "d:1e100") # integers and doubles mixed
    text = s.tool("read_string", address=buf)
    if "7 3.142 hi 1e+100" not in (text or ""):
        bad.append(text)
    refused = [m("sqrt", "d:abc"), m("sqrtf", "f:1e60"), m("sqrt", "d:2", return_type="int")]
    if not all(x and "ret=" not in x for x in refused) or "0x2a" not in s.atol():
        bad.append(refused)
    return not bad, f"wrong: {bad}" if bad else "arguments and results right"


def float_registers(s):
    get = lambda n: s.tool("get_register", name=n)
    put = lambda n, v: s.tool("set_register", name=n, value=v)
    arm32 = "r1=" in s.atol()
    put("Q1", "0x3ff80000000000004004000000000000")
    seen = [get("Q1"), get("D2" if arm32 else "D1"), put("S3", "f:1.5"), get("S3"), put("D5", "d:-2.5"), get("d5")]
    want = ["3ff80000000000004004000000000000", "(2.5)", "0x3fc00000", "(1.5)", "0xc004000000000000", "(-2.5)"]
    refused = [put("S1", "0x100000000"), put("D3", "f:1"), get("D32"), get("Q32")]
    ok = all(w in (x or "") for w, x in zip(want, seen)) and all("Failed" in (x or "") for x in refused)
    return ok, f"{seen}, refused {refused}"


def jni_natives(s):
    """Register a method the way a library does, then find it in the list."""
    empty = s.tool("list_jni_natives", filter="com.example.Probe")
    size = 4 if "r1=" in s.atol() else 8
    word = lambda v: int(v, 16).to_bytes(size, "little").hex() if isinstance(v, str) else v.to_bytes(size, "little").hex()
    alloc = lambda text: re.search(r"0x\w+", s.tool("allocate_memory", size=64, data=text.encode().hex() + "00"))[0]
    env = ret(s.tool("call_symbol", module_name="libc.so", symbol_name="memcpy", args=["env", "null", "0"]))
    pointer = lambda at: hex(int.from_bytes(bytes.fromhex("".join(s.tool("read_memory", address=at, size=size).split(": ")[1].split()[:size])), "little"))
    register = pointer(hex(int(pointer(env), 16) + 215 * size))
    target = s.sym("atol")
    methods = alloc("")
    s.tool("write_memory", address=methods, hex_bytes=word(alloc("probe")) + word(alloc("(IJ)V")) + word(target))
    done = s.tool("call_function", address=register, args=["env", "jclass:com/example/Probe", methods, "1"])
    r = s.tool("list_jni_natives", filter="COM.example.probe.")
    ok = "ret=0x0" in done and hex(target) in r and "libc.so+0x" in r and "com/example/Probe.probe(IJ)V" in r and "ret=" not in empty and "Probe" not in empty
    none = s.tool("list_jni_natives", filter="nothing like this")
    return ok and "None of" in none, f"{r!r}, before: {empty!r}"


def trace_file(s):
    c = dict(module_name="libc.so")
    start = lambda **k: s.tool("trace_to_file", **{**c, **k})
    path = lambda text: re.search(r"Trace: ([^ ]+)", text)[1]
    def code(text): # addresses in the file
        with open(path(text)) as f:
            return re.findall(r"\] (0x\w+): \"", f.read())
    start()
    first = s.atol()
    whole = code(first)
    seen = {"counted": f"({len(whole)} instructions" in first and len(whole) > 50, "ends": "Trace:" not in s.atol(),
            "private": os.stat(path(first)).st_mode & 0o77 == 0}
    # A pause, a write and a new breakpoint make unidbg visit an instruction twice; the file must not show it.
    start()
    at = whole[7]
    odd = hex(int(at, 16) | 1) if "r1=" in first else at
    s.tool("add_breakpoint", address=odd, temporary=True)
    s.atol()
    s.tool("add_breakpoint", address=hex(s.sym("getpid"))) # never reached
    s.tool("step_into", count=2)
    s.tool("poll_events", timeout_ms=1500)
    s.tool("continue_execution")
    events = s.drain()
    seen["pauses"] = code(events) == whole
    start(max_instructions=20)
    r = s.atol()
    seen["limit"] = code(r) == whole[:20] and "INCOMPLETE" in r and "ret=0x2a" in r
    start()
    r = s.tool("call_symbol", symbol_name="strlen", args=["0"], **c)
    seen["crash"] = "FAILED" in r and len(code(r)) > 0
    start(begin="0x1000", end="0x2000", module_name=None)
    seen["nothing"] = "nothing in the range" in s.atol()
    if "r1=" in first:
        seen["ktr refused"] = "64-bit" in start(format="ktr")
    else:
        start(format="ktr")
        with open(path(s.atol()), "rb") as f:
            seen["ktr"] = f.read(4) == b"KTRF"
    seen["refused"] = all("Recording" not in r for r in (start(begin="1"), start(format="x"), start(max_instructions=0), start(module_name="nope")))
    loop = s.sym("getpid")
    s.tool("remove_breakpoint", address=hex(loop))
    s.tool("patch", address=hex(loop), assembly="b #" + hex(loop & ~1))
    start(max_instructions=1000)
    with ThreadPoolExecutor(1) as pool:
        f = pool.submit(s.tool, "call_function", 40, address=hex(loop))
        time.sleep(3)
        s.tool("stop_execution", 15)
        r = f.result() or ""
    seen["stop"] = "STOPPED" in r and "INCOMPLETE" in r and "0x2a" in s.atol()
    return all(seen.values()), f"{len(whole)} instructions, wrong: {[k for k, v in seen.items() if not v]}"


def temporary_over_permanent(s):
    """The permanent breakpoint must survive, whichever tool adds the temporary one."""
    c = dict(module_name="libc.so")
    at, base = s.sym("atol"), int(s.libc()["begin"], 16)
    arm32 = "r1=" in s.atol()
    code = at & ~1 if arm32 else at
    s.tool("add_breakpoint", address=hex(at))
    said = [s.tool("add_breakpoint", address=hex(at), temporary=True), s.tool("add_breakpoint_by_symbol", symbol_name="atol", temporary=True, **c),
            s.tool("add_breakpoint_by_offset", offset=hex(at - base), temporary=True, **c)]
    hits = 0
    for _ in range(3):
        hits += "PAUSED" in s.atol()
        s.tool("continue_execution")
        s.drain()
    s.tool("remove_breakpoint", address=hex(code))
    s.tool("add_breakpoint", address=hex(at), temporary=True)
    s.tool("add_breakpoint", address=hex(at))  # the other way round: now permanent
    upgraded = "[temporary]" not in s.tool("list_breakpoints")
    s.tool("remove_breakpoint", address=hex(code))
    s.tool("add_breakpoint", address=hex(at), temporary=True)
    once = "PAUSED" in s.atol()
    s.tool("continue_execution")
    s.drain()
    once = once and "0x2a" in s.atol()
    return hits == 3 and upgraded and once and all("permanent" in x for x in said), f"{hits} of 3 hits, upgraded={upgraded}, temporary alone hits once={once}"


def pointer_depth(s):
    """A pointer to itself is an endless chain."""
    at = re.search(r"0x\w+", s.tool("allocate_memory", size=16))[0]
    width = 4 if "r1=" in s.atol() else 8
    s.tool("write_memory", address=at, hex_bytes=int(at, 16).to_bytes(width, "little").hex())
    refused = [s.tool("read_pointer", 4, address=at, depth=d) for d in (257, 2000000, -1, 1 << 32)]
    r = s.tool("read_pointer", address=at, depth=256) or ""
    ok = all(x and "must be" in x and "between" in x for x in refused) and "[256]" in r and "[1]" in s.tool("read_pointer", address=at)
    return ok, f"{refused[1]!r}, 256 levels={'[256]' in r}"


def args_as_text(s):
    f = lambda a: s.tool("call_symbol", module_name="libc.so", symbol_name="atol", args=a)
    good = f('["s:42"]')  # the list as JSON text, as some clients send it
    bad = [f("s:42"), f("[16]"), f([None]), f([["s:42"]]), f({"a": "s:42"}), f(True), f("[")]
    ok = "0x2a" in good and all(x and "ret=" not in x and "strings" in x for x in bad)
    return ok, f"text list {good!r}, others {bad[0]!r}, {bad[1]!r}"


def abandoned_poll(s):
    """A client that gives up on poll_events must not cost the next one its event."""
    poll = {"name": "poll_events", "arguments": {"timeout_ms": 20000}}
    post = lambda method, params, id=None: json.dumps({"jsonrpc": "2.0", "method": method, "params": params, **({"id": id} if id else {})}).encode()
    http = lambda data, path="/sse": urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{s.port}{path}", data, {"Content-Type": "application/json"}), timeout=25)
    s.tool("add_breakpoint", address=hex(s.sym("atol")))

    def event_after(give_up):
        s.atol()
        s.tool("poll_events", timeout_ms=300)  # the breakpoint
        give_up()
        s.tool("continue_execution")
        time.sleep(0.3)
        return "call_completed" in (s.tool("poll_events", timeout_ms=1000) or "")

    def close():
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", s.port)) as c:
                data = post("tools/call", poll, 7)
                c.sendall(b"POST /sse HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(data) + data)
                time.sleep(0.2)

    def cancel():
        waiting.append(pool.submit(lambda: json.load(http(post("tools/call", poll, 8)))))
        time.sleep(0.3)
        http(post("notifications/cancelled", {"requestId": 99}))  # not ours
        time.sleep(0.2)
        early.append(waiting[0].done())
        http(post("notifications/cancelled", {"requestId": 8}))
        waiting[0].result(3)

    def leave_sse():
        stream = http(None)
        path = next(l for l in stream if l.startswith(b"data:"))[5:].strip().decode()
        http(post("tools/call", poll, 9), path)
        time.sleep(0.3)
        stream.fp.raw._sock.close() if hasattr(stream.fp, "raw") else None
        stream.close()
        time.sleep(0.2)

    waiting, early = [], []
    with ThreadPoolExecutor(2) as pool:
        got = {f.__name__: event_after(f) for f in (close, cancel, leave_sse)}
        # A client that stays gets its event at once, also after several checks of the connection.
        s.tool("remove_breakpoint", address=hex(s.sym("atol") & ~1))
        s.tool("add_breakpoint", address=hex(s.sym("atol")))
        stays = pool.submit(lambda: json.load(http(post("tools/call", poll, 10))))
        time.sleep(2.5)
        start = time.time()
        s.atol()
        got["stays"] = "breakpoint_hit" in str(stays.result(5)) and time.time() - start < 2
    return all(got.values()) and early == [False], f"event kept: {got}"


def lock_left(s):
    """A call stopped inside malloc leaves a lock behind. A later call that needs it must end with the reason, not hang."""
    c = dict(module_name="libc.so")
    dup = lambda: s.tool("call_symbol", 6, symbol_name="strdup", args=["s:" + "x" * 3000], **c) or "hangs"
    buf = re.search(r"0x\w+", s.tool("allocate_memory", size=64, data="00" * 64, runtime=True))[0]
    unlock = s.sym("pthread_mutex_unlock")
    s.tool("add_breakpoint", address=hex(unlock))
    seen = ["PAUSED" in dup()]
    seen.append("Stopped" in s.tool("stop_execution") and "stays locked" in s.drain())
    s.tool("remove_breakpoint", address=hex(unlock & ~1))
    seen += ["nothing can release" in dup() for _ in range(2)]
    seen.append("0x2a" in (s.atol() or "") and "mmap" in (s.tool("allocate_memory", size=3000, runtime=True) or ""))
    lock = lambda: s.tool("call_symbol", 6, symbol_name="pthread_mutex_lock", args=[buf], **c) or "hangs"
    seen.append("ret=0x0" in lock() and "nothing can release" in lock())
    # Waits with a time limit are no deadlock.
    s.tool("write_memory", address=buf, hex_bytes=int(time.time() + 2).to_bytes(8, "little").hex() + "00" * 8 if s.sym("atol") % 2 == 0 else
           int(time.time() + 2).to_bytes(4, "little").hex() + "00" * 4)
    r = s.tool("call_symbol", symbol_name="sem_timedwait", args=[hex(int(buf, 16) + 32), buf], **c) or ""
    seen.append("ret=0xffffffff" in r)
    return all(seen), f"paused/stopped/reported twice/rest works/own deadlock/timed wait ends: {seen}"


def abandoned_call(s):
    """The result of a call whose client left must become an event, and one whose client stayed must not."""
    c = dict(module_name="libc.so")
    post = lambda method, params, id=None: json.dumps({"jsonrpc": "2.0", "method": method, "params": params, **({"id": id} if id else {})}).encode()
    http = lambda data: urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{s.port}/sse", data, {"Content-Type": "application/json"}), timeout=25)
    buf = re.search(r"0x\w+", s.tool("allocate_memory", size=64, data="00" * 64))[0]
    call = {"name": "call_symbol", "arguments": dict(symbol_name="sem_timedwait", args=[hex(int(buf, 16) + 32), buf], **c)}

    def limit():
        s.tool("write_memory", address=buf, hex_bytes=int(time.time() + 2).to_bytes(8 if s.sym("atol") % 2 == 0 else 4, "little").hex() + "00" * 8)

    limit()
    data = post("tools/call", call, 7)
    with socket.create_connection(("127.0.0.1", s.port)) as conn:
        conn.sendall(b"POST /sse HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(data) + data)
        time.sleep(0.2)
    got = {"closed": s.drain().count("call_completed") == 1}
    limit()
    with ThreadPoolExecutor(1) as pool:
        f = pool.submit(lambda: http(post("tools/call", call, 8)).read())
        time.sleep(0.3)
        http(post("notifications/cancelled", {"requestId": 8}))
        f.result()
    got["cancelled"] = s.drain().count("call_completed") == 1
    limit()
    reply = json.load(http(post("tools/call", call, 9)))["result"]["content"][0]["text"]
    got["stayed"] = "ret=0xffffffff" in reply and "call_completed" not in (s.tool("poll_events", timeout_ms=500) or "")
    return all(got.values()), f"{got}"


def undefined_instruction(s):
    """The call ends with an error or can be stopped, and the server goes on. Dynarmic used to abort the process."""
    at = s.sym("getpid")
    s.tool("patch", address=hex(at), assembly="udf #0" if s.sym("atol") % 2 else "hlt #0")
    seen = []
    for tool in ("continue_execution", "stop_execution"):
        r = s.tool("call_function", address=hex(at)) or ""
        if "PAUSED" in r:
            if tool == "continue_execution" and not s.dynarmic:
                tool = "stop_execution"  # Unicorn would run on into whatever follows
            s.tool(tool, 15)
            r = s.drain()
        seen.append(("FAILED" in r or "STOPPED" in r) and "0x2a" in (s.atol() or ""))
    null = s.tool("call_symbol", module_name="libc.so", symbol_name="strlen", args=["0x0"]) or ""
    seen.append("FAILED" in null and "0x2a" in (s.atol() or "") and s.p.poll() is None)
    return all(seen), f"ended twice, null read: {seen}"


def trace_analysis(s):
    """What the three tools say about real traces of libc."""
    def record(text):
        s.tool("trace_to_file", module_name="libc.so")
        r = s.tool("call_symbol", module_name="libc.so", symbol_name="atol", args=["s:" + text])
        return os.path.basename(re.search(r"Trace: ([^ ]+)", r)[1])
    is32 = "r1=" in s.atol()
    a, b, c = record("4217"), record("4237"), record("42")
    summary = s.tool("summarize_trace", file_name=a) or ""
    seen = {"summary": f"{32 if is32 else 64}-bit, from libc.so+0x" in summary and ("<atoi>" if is32 else "<atol>") in summary and "Loops, by" in summary,
            "same": "Both take the same path.\nAll values are the same." in (s.tool("compare_traces", file_a=a, file_b=a) or "")}
    digits = s.tool("compare_traces", file_a=a, file_b=b) or ""
    seen["values"] = "Both take the same path." in digits and "=0x31 " in digits and "=0x33 " in digits and "comes in at" in digits
    seen["paths"] = "Different paths:" in (s.tool("compare_traces", file_a=a, file_b=c) or "")
    origin = s.tool("find_value_origin", file_name=a, **({"register": "x0"} if not is32 else {"register": "r0"})) or ""
    seen["origin"] = "64-bit" in origin if is32 else '4 byte(s) = 34323137 "4217": not written in the trace' in origin and "outside" not in origin
    # Refused: other files, wrong arguments, a trace that is still being recorded
    refused = [s.tool("summarize_trace", file_name="/etc/passwd"), s.tool("summarize_trace", file_name="nope.txt"), s.tool("find_value_origin", file_name=a),
               s.tool("find_value_origin", file_name=a, register="x0", address="0x10"), s.tool("find_value_origin", file_name=a, register="x0", line=0),
               s.tool("find_value_origin", file_name=a, address="0x10", size=0), s.tool("find_value_origin", file_name=a, register="x0", max_steps=100000)]
    seen["refused"] = all(r and "instructions at" not in r and "comes from" not in r for r in refused)
    s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="strtol", temporary=True)
    path = os.path.basename(re.search(r" to ([^ ]+\.txt)", s.tool("trace_to_file", module_name="libc.so"))[1])
    s.atol()
    seen["recording"] = "still being recorded" in (s.tool("summarize_trace", file_name=path) or "")
    seen["paused"] = s.tool("summarize_trace", file_name=a) == summary  # another trace can be read meanwhile
    s.tool("continue_execution")
    seen["result"] = "0x2a" in s.drain() and "instructions at" in (s.tool("summarize_trace", file_name=path) or "")
    s.tool("trace_to_file", module_name="libc.so", format="ktr")
    r = s.atol()
    seen["ktr"] = is32 or "ktr file" in (s.tool("summarize_trace", file_name=os.path.basename(re.search(r"Trace: ([^ ]+)", r)[1])) or "")
    return all(seen.values()), f"wrong: {[k for k, v in seen.items() if not v]}"


def trace_resume(s):
    """Changes while paused make unidbg visit an instruction twice. trace_code must record it once and break_on stop there once."""
    f, arm = s.sym("getpid"), s.sym("atol") % 2
    start = f & ~1
    width = 2 if arm else 4
    loop = hex(start + width)
    code = ("movs r0, #3", "subs r0, #1", f"bne #{loop}", "bx lr") if arm else ("mov x0, #3", "subs x0, x0, #1", f"b.ne #{loop}", "ret")
    for i, x in enumerate(code):
        s.tool("patch", address=hex(f + i * width), assembly=x)
    whole = dict(begin=hex(start), end=hex(start + 4 * width - 1))
    change = lambda: s.tool("add_breakpoint", address=hex(s.sym("atol")))

    def run(changes, *before_resume):
        """Resume until the call ends. Returns the number of stops and the traced offsets."""
        text = s.tool("call_function", address=hex(f)) or ""
        for step in before_resume:
            step()
        events = ""
        for _ in range(12):
            while "No events" not in (r := s.tool("poll_events", timeout_ms=400) or "No events"):
                events += r
            if "PAUSED" not in text or "call_completed" in events:
                break
            if changes:
                change()
            s.tool("continue_execution")
        return events.count('"breakpoint_hit"'), [(int(x, 16) - start) // width for x in re.findall(r'"trace_code","address":"(\w+)"', events)]

    want = [0, 1, 2, 1, 2, 1, 2, 3]
    got = {}
    for changes in (False, True):
        s.tool("trace_code", break_on=loop, **whole)
        got["break_on", changes] = run(changes) == (3, want)
        s.tool("trace_code", begin=loop, end=loop, break_on=loop)
        got["one instruction", changes] = run(changes) == (3, [1] * 3)
        s.tool("trace_code", **whole)
        s.tool("add_breakpoint", address=hex(f + width))
        got["breakpoint", changes] = run(changes) == (3, want)
        s.tool("trace_code", begin=loop, end=loop)  # now the breakpoint is the older one
        got["older breakpoint", changes] = run(changes) == (3, [1] * 3)
        s.tool("remove_breakpoint", address=loop)
        s.tool("add_breakpoint", address=hex(f + width), temporary=True)
        got["started there", changes] = run(changes, lambda: s.tool("trace_code", begin=loop, end=loop, break_on=loop)) == (3, [1] * 3)
    return all(got.values()), f"wrong: {[k for k, v in got.items() if not v]}"


def value_types(s):
    """Integers and booleans that do not fit must be refused, not changed."""
    c = dict(module_name="libc.so")
    at = hex(s.sym("atol"))
    bad = [("read_memory", dict(address=at, size=v)) for v in (4294967300, 1.9, "abc", "0x10", True, [1], "", 1e300)]
    bad += [("add_breakpoint", dict(address=at, temporary=v)) for v in ("yes", 1, [], "")]
    bad += [("search_memory", dict(pattern="00", max_results=0)), ("poll_events", dict(timeout_ms="abc")), ("read_memory", dict(address="xyz"))]
    bad += [("step_into", dict(count=0))]
    wrong = [f"{t}{a}" for t, a in bad if not re.search("must be|not a hex number", s.tool(t, **a) or "no reply")]
    good = [s.tool("read_memory", address=at, size=v) for v in (4, "4", 4.0, " 4 ")]
    ok = len(set(good)) == 1 and "must" not in good[0] and s.tool("read_memory", address=at, size=None) == s.tool("read_memory", address=at)
    s.tool("add_breakpoint", address=at, temporary="True")
    ok = ok and "[temporary]" in s.tool("list_breakpoints") and "0x2a" in (s.tool("call_symbol", symbol_name="atoi", args=["s:42"], return_type=None, **c) or "")
    return ok and not wrong, f"accepted: {wrong}, valid forms work: {ok}"


def odd_addresses(s):
    """Addresses that were cut to 32 bits, or where no instruction can start."""
    at, arm = s.sym("atol"), s.sym("atol") % 2
    seen = ["must be a multiple of 4" in (s.tool("call_function", address=hex((at & ~3) + 2)) or "")]
    if arm:
        high = hex(at + (1 << 32))
        r = [s.tool("add_breakpoint", address=high), s.tool("add_breakpoint_by_offset", module_name="libc.so", offset="ffffffffffff"),
             s.tool("disassemble", address=high), s.tool("patch", address=high, assembly="nop"), s.tool("call_function", address=high)]
        seen += [bool(re.search("[Uu]nmapped|not a 32-bit", x or "")) and "added" not in x and "Patched" not in x for x in r]
        seen.append("No breakpoints" in s.tool("list_breakpoints"))
    return all(seen) and "0x2a" in s.atol(), f"refused: {seen}"


def trace_shutdown(s, kind="text"):
    """A server that is stopped during a traced call must leave everything recorded so far, in a complete file."""
    start = lambda: re.search(r" to ([^ ]+\.(txt|ktr))", s.tool("trace_to_file", module_name="libc.so", format=kind))[1]
    lines = lambda path: re.findall(rb"\] (0x\w+): \"", open(path, "rb").read())
    whole = start()
    s.atol()
    if kind == "text":
        whole = lines(whole)
    path = start()
    strtol = s.sym("strtol")
    s.tool("add_breakpoint", address=hex(strtol), temporary=True)
    paused = "PAUSED" in s.atol()
    s.p.terminate()
    s.p.wait(10)
    if kind == "ktr":  # the version number is raised once the trailer is written
        ok = open(path, "rb").read(8) == b"KTRF\2\0\0\0"
    else:
        got = lines(path)
        ok = len(got) > 5 and got == whole[:len(got)] and whole.index(hex(strtol & ~1).encode()) in (len(got), len(got) - 1)
    return paused and ok, f"{kind}: {os.path.getsize(path)} bytes, complete={ok}"


def trace_shutdown_ktr(s):
    return trace_shutdown(s, "ktr")


def reset(s):
    """reset_emulator gives a clean emulator, also after a lock was left behind, any number of times. Not while a call is paused."""
    c = dict(module_name="libc.so")
    dup = lambda: s.tool("call_symbol", 6, symbol_name="strdup", args=["s:" + "x" * 3000], **c) or "hangs"
    arm = s.sym("atol") % 2
    new = lambda: "new emulator" in (s.tool("reset_emulator", 30) or "")
    seen = {}
    s.tool("allocate_memory", size=16)
    s.tool("patch", address=hex(s.sym("atoi")), assembly="movs r0, #7" if arm else "mov x0, #7")
    s.tool("trace_to_file", **c)
    unlock = s.sym("pthread_mutex_unlock")
    s.tool("add_breakpoint", address=hex(unlock))
    dup()
    seen["refused while paused"] = "paused" in (s.tool("reset_emulator", 30) or "") and "PC = " in s.tool("get_register", name="PC")
    s.tool("stop_execution")
    s.drain()
    s.tool("remove_breakpoint", address=hex(unlock & ~1))
    seen["lock"] = "nothing can release" in dup() and new() and "ret=0x" in dup()
    seen["clean"] = ("No breakpoints" in s.tool("list_breakpoints") and "No active" in s.tool("list_allocations") and
                     "0x2a" in s.tool("call_symbol", symbol_name="atoi", args=["s:42"], **c) and "Trace:" not in s.atol())
    cycle = []
    for _ in range(8):
        s.tool("add_breakpoint_by_symbol", symbol_name="atol", temporary=True, **c)
        cycle.append(new() and "PAUSED" not in s.atol())
        s.tool("add_breakpoint_by_symbol", symbol_name="atol", temporary=True, **c)
        cycle.append("PAUSED" in s.atol())
        s.tool("continue_execution")
        cycle.append("0x2a" in s.drain())
    seen["8 times"] = all(cycle)
    s.atol()
    new()
    seen["old events gone"] = "No events" in s.tool("poll_events", timeout_ms=0)
    return all(seen.values()), f"{seen}"


def load_other(s):
    """load_library switches between 64 and 32-bit. A library that cannot be loaded changes nothing."""
    c = dict(module_name="libc.so")
    libs = [os.path.join(s.jna, abi, "libjnidispatch.so") for abi in ("armeabi-v7a", "arm64-v8a")]
    if not all(map(os.path.exists, libs)):
        return True, "test libraries missing"
    load = lambda path: s.tool("load_library", 30, path=path) or "no reply"
    at = s.sym("atoi")
    for i, x in enumerate(("mov x0, #7", "ret")):
        s.tool("patch", address=hex(at + 4 * i), assembly=x)
    same = lambda: "ret=0x7 " in s.tool("call_symbol", symbol_name="atoi", args=["s:42"], **c)
    broken = os.path.join(s.cwd.name, "broken.so")
    with open(libs[1], "rb") as f, open(broken, "wb") as out:
        out.write(f.read()[:3000])
    x86 = os.path.join(s.cwd.name, "x86.so")
    with open(libs[1], "rb") as f, open(x86, "wb") as out:
        data = f.read()
        out.write(data[:18] + b"\x3e\0" + data[20:])
    bad = [load(x) for x in ("/nonexistent.so", "relative.so", "/", s.log.name, broken, x86)]
    seen = {"refused": all("still there" in x for x in bad) and same()}
    for _ in range(2):
        for path, arch in zip(libs, ("ARM32", "ARM64")):
            ok = f"loaded {path}" in load(path) and arch in s.tool("check_connection") and "0x2a" in s.atol()
            ok = ok and "4.0.1" in s.tool("call_symbol", module_name="libjnidispatch.so", symbol_name="Java_com_sun_jna_Native_getNativeVersion", args=["env", "jclass:com/sun/jna/Native"])
            s.tool("add_breakpoint_by_symbol", symbol_name="atol", temporary=True, **c)
            ok = ok and "PAUSED" in s.atol()
            s.tool("continue_execution")
            seen[arch] = seen.get(arch, True) and ok and "0x2a" in s.drain()
    seen["reset keeps it"] = f"loaded {libs[1]}" in s.tool("reset_emulator", 30)
    return all(seen.values()), f"{seen}"


def load_hangs(s):
    """A library whose JNI_OnLoad never returns can be stopped, and the emulator from before is still there."""
    at, base = (int(x, 16) for x in (re.search(r"@ 0x(\w+)", s.tool("find_symbol", module_name="libjnidispatch.so", symbol_name="JNI_OnLoad"))[1],
                                    re.search(r"libjnidispatch\.so 0x(\w+)", s.tool("list_modules"))[1]))
    seen = []
    for code, name in ((b"\0\0\0\x14", "loops"), (b"\0\0\x40\xd4", "traps"), (b"\0\0\x80\xd2\1\0\x40\xf9", "reads null")):  # b ., hlt #0, and a load from 0
        with open(s.lib, "rb") as f:
            data = bytearray(f.read())
        data[at - base:at - base + len(code)] = code
        path = os.path.join(s.cwd.name, name + ".so")
        with open(path, "wb") as f:
            f.write(data)
        s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="getpid")
        with ThreadPoolExecutor(1) as pool:
            f = pool.submit(s.tool, "load_library", 40, path=path)
            time.sleep(4)
            if name == "loops":
                seen.append(not f.done() and "Stopped" in (s.tool("stop_execution", 15) or "") and "STOPPED" in f.result() and
                            "Total: 1" in s.tool("list_breakpoints") and "0x2a" in s.atol())
            else:
                seen.append(f.done() and "WARNING: " in f.result() and "0x2a" in s.atol())
    seen.append("loaded" in s.tool("load_library", 30, path=s.lib) and "0x2a" in s.atol())
    return all(seen), f"loop stopped/trap does not block/loads afterwards: {seen}"


def reset_busy(s):
    """Requests of other clients that arrive during a reset must be answered."""
    calls, wrong = [], []

    def client(_):
        while not done:
            r = s.tool("call_symbol", 20, module_name="libc.so", symbol_name="atol", args=["s:42"])
            calls.append(r)
            if r is None or "0x2a" not in r and "not in debug idle" not in r:
                wrong.append(r)
    done = []
    with ThreadPoolExecutor(4) as pool:
        jobs = [pool.submit(client, i) for i in range(4)]
        ok = ["new emulator" in (s.tool("reset_emulator", 30) or "") for _ in range(10)]
        done.append(1)
        [j.result() for j in jobs]
    refused = sum("not in debug idle" in (r or "") for r in calls)
    return all(ok) and not wrong and "0x2a" in s.atol(), f"{sum(ok)} resets, {len(calls)} calls meanwhile, {refused} refused as busy, wrong: {wrong[:2]}"


def reserved_snapshot(s):
    """PROT_NONE anonymous mappings are reservations without backend memory, and snapshots restore them."""
    c = dict(module_name="libc.so")
    call = lambda f, *a: s.tool("call_symbol", 20, symbol_name=f, args=list(a), **c) or ""
    m = re.search(r"ret=0x([0-9a-f]+)", call("mmap", "0", "0x3000", "0", "0x22", "0", "0"))
    if not m:
        return False, "mmap PROT_NONE failed"
    r = int(m[1], 16)
    def region():
        for line in (s.tool("list_memory_map") or "").splitlines():
            row = re.match(r"0x([0-9a-f]+)-0x([0-9a-f]+)", line)
            if row and int(row[1], 16) <= r < int(row[2], 16):
                return line
        return None
    maps = lambda: [line for line in (s.tool("list_memory_map") or "").splitlines() if line.startswith("0x")]
    before = maps()
    line = region()
    ok = line is not None and line.endswith("---")
    saved = s.tool("save_snapshot", 20) or ""
    ok = ok and saved.startswith("Saved")
    prot = call("mprotect", hex(r), "0x1000", "3")
    write = s.tool("write_memory", address=hex(r), hex_bytes="deadbeef") or ""
    read = s.tool("read_memory", address=hex(r), size=4) or ""
    ok = ok and "ret=0x0" in prot and "Written" in write and "deadbeef" in read.replace(" ", "").lower()
    restored = s.tool("restore_snapshot", 20) or ""
    same_maps = maps() == before
    ok = ok and restored.startswith("Restored") and same_maps
    ok = ok and "ret=0x0" in call("mprotect", hex(r), "0x1000", "3")
    read = s.tool("read_memory", address=hex(r), size=4) or ""
    ok = ok and "00000000" in read.replace(" ", "").lower()
    failed = s.tool("read_memory", address=hex(r + 0x1000), size=4) or ""
    ok = ok and "Failed" in failed
    return ok, f"reservation {line!r}, saved={saved[:40]!r}, restored={restored[:40]!r}, maps equal={same_maps}"


def snapshot(s):
    """restore_snapshot undoes everything native: memory, code, heap, mappings, protections, threads, locks. Any number of times."""
    c = dict(module_name="libc.so")
    call = lambda f, *a: s.tool("call_symbol", 10, symbol_name=f, args=list(a), **c) or "no reply"
    ret = lambda text: int(re.search(r"ret=0x(\w+)", text)[1], 16)
    first = lambda text: re.search(r"0x\w+", text)[0]
    arm = s.sym("atol") % 2
    back = lambda: s.tool("restore_snapshot", 20) or ""
    seen = {"none yet": "no snapshot" in back()}
    big = 1 << 20
    # both kinds of block from before must survive, also being freed
    heap, mapped = first(s.tool("allocate_memory", data="11" * 32)), first(s.tool("allocate_memory", data="22" * 32, runtime=True))
    s.tool("add_breakpoint_by_symbol", symbol_name="strtol", **c)
    maps, regs = s.tool("list_memory_map"), s.tool("get_registers")
    saved = s.tool("save_snapshot", 20) or ""
    seen["saved"] = saved.startswith("Saved")
    code = s.tool("read_memory", address=hex(s.sym("atoi") & ~1), size=32)
    rounds = []
    same = set()
    for i in range(6):
        ok = []
        # the heap hands out the same blocks again: its state is really back
        same.add((ret(call("malloc", "64")), ret(call("malloc", hex(big))), ret(call("malloc", hex(big * 4)))))
        s.tool("write_memory", address=heap, hex_bytes="ff" * 32)
        s.tool("free_memory", address=mapped)
        s.tool("free_memory", address=heap)
        new = first(s.tool("allocate_memory", size=big, runtime=True))
        call("mprotect", hex(s.sym("atoi") & ~0xfff), "1000", "0" if i % 2 else "7")  # splits the mapping of the code
        s.tool("patch", address=hex(s.sym("atoi")), assembly="movs r0, #7" if arm else "mov x0, #7")
        s.tool("patch", address=hex(s.sym("atoi") + (2 if arm else 4)), assembly="bx lr" if arm else "ret")
        ok.append(i % 2 == 1 or "ret=0x7" in call("atoi", "s:42"))
        ok.append(s.tool("list_memory_map") != maps)
        r = back()
        ok.append(r.startswith("Restored"))
        ok.append(s.tool("list_memory_map") == maps and s.tool("get_registers") == regs)
        ok.append("11 11 11" in s.tool("read_memory", address=heap, size=16) and "22 22 22" in s.tool("read_memory", address=mapped, size=16))
        ok.append("2 active" in s.tool("list_allocations") and "11 11" not in (s.tool("read_memory", address=new, size=16) or ""))
        ok.append(s.tool("read_memory", address=hex(s.sym("atoi") & ~1), size=32) == code)
        ok.append("PAUSED" in s.atol() and "PAUSED" not in (s.tool("save_snapshot") or "") and "paused" in back())  # the breakpoint is kept
        s.tool("continue_execution")
        ok.append("0x2a" in s.drain())
        rounds.append(ok)
    seen["6 rounds"] = all(all(x) for x in rounds)
    seen["same heap"] = len(same) == 1
    # a lock left behind, and a thread that was never joined
    s.tool("remove_breakpoint", address=hex(s.sym("strtol") & ~1))
    unlock = s.sym("pthread_mutex_unlock")
    s.tool("add_breakpoint", address=hex(unlock))
    call("strdup", "s:" + "x" * 3000)
    s.tool("stop_execution")
    s.drain()
    s.tool("remove_breakpoint", address=hex(unlock & ~1))
    locked = "nothing can release" in call("strdup", "s:" + "x" * 3000)
    back()
    seen["lock"] = locked and "ret=0x" in call("strdup", "s:" + "x" * 3000)
    call("pthread_create", mapped, "null", hex(s.sym("pause")), "0x5")  # never ends, so it is there whether or not it ran already
    waiting = "No threads" not in s.tool("get_threads") and "threads of its own" in (s.tool("save_snapshot") or "")
    back()
    seen["thread"] = waiting and "No threads" in s.tool("get_threads") and "0x2a" in s.atol()
    for _ in range(3):  # and new threads still work
        call("pthread_create", mapped, "null", hex(s.sym("labs")), "0x5")
        h = re.findall(r"0x\w+", s.tool("read_typed", address=mapped, type="pointer"))[1]
        seen["thread"] = seen["thread"] and "ret=0x0" in call("pthread_join", h, "null")
        back()
    s.tool("reset_emulator", 30)
    seen["gone after reset"] = "no snapshot" in back() and "0x2a" in s.atol()
    wrong = [[k for k, v in enumerate(x) if not v] for x in rounds]
    return all(seen.values()), f"{ {k: v for k, v in seen.items() if not v} } rounds: {wrong}, {saved!r}"


def snapshot_maps(s):
    """A restore keeps /proc/self/maps names and undoes stack protection changes (new MemoryMap/stackMaps fields)."""
    c = dict(module_name="libc.so")
    def call(f, *a):
        return s.tool("call_symbol", 20, symbol_name=f, args=list(a), **c) or ""
    buf = re.search(r"0x\w+", s.tool("allocate_memory", size=0x10000, runtime=True) or "")
    if not buf:
        return False, "no buffer"
    buf = buf[0]
    def maps():
        fd = re.search(r"ret=0x(\w+)", call("open", "s:/proc/self/maps", "0"))
        if not fd:
            return None
        r = call("read", hex(int(fd[1], 16)), buf, "0x10000")
        n = re.search(r"ret=0x(\w+)", r)
        call("close", hex(int(fd[1], 16)))
        if not n:
            return None
        out = s.tool("read_memory", address=buf, size=int(n[1], 16)) or ""
        data = bytearray()
        for line in out.splitlines():
            m = re.match(r"[0-9a-f]+: ", line)
            if m:
                try:
                    data += bytes(int(x, 16) for x in line[m.end():m.end() + 47].split())
                except ValueError:
                    pass
        return data.decode("utf-8", "replace")
    before = maps() or ""
    saved = s.tool("save_snapshot", 20) or ""
    res = call("mprotect", "0xe4b00000", "0x1000", "0")
    during = maps() or ""
    back = s.tool("restore_snapshot", 20) or ""
    after = maps() or ""
    seen = {
        "names": "/libjnidispatch.so" in before and "[stack]" in before,
        "saved": saved.startswith("Saved"),
        "split": "ret=0x0" in res and "e4b00000-e4b01000 ---p" in during,
        "restored": back.startswith("Restored") and after == before,
    }
    return all(seen.values()), f"{ {k: v for k, v in seen.items() if not v} } ({len(before)} bytes)"


def snapshot_speed(s):
    """It is meant for many inputs in a row."""
    s.tool("save_snapshot", 20)
    start = time.time()
    good = 0
    for i in range(100):
        r = s.tool("call_symbol", module_name="libc.so", symbol_name="strdup", args=[f"s:{i:05}"]) or ""
        good += f"{i:05}" in r and "Restored" in (s.tool("restore_snapshot", 20) or "")
    took = (time.time() - start) * 10
    return good == 100 and took < 150, f"{good} of 100 rounds, {took:.0f} ms each"


def snapshot_memory(a):
    """A snapshot that does not fit in Java's memory must be refused. On Dynarmic it ended the server."""
    with Server(argparse.Namespace(**{**vars(a), "opts": ["-Xmx160m"]})) as s:
        big = lambda: s.tool("call_symbol", 20, module_name="libc.so", symbol_name="malloc", args=["0x6000000"]) or ""
        got = ["ret=0x" in big(), "Saved" in (s.tool("save_snapshot", 30) or ""), "ret=0x" in big()]
        got.append("not enough Java memory" in (s.tool("save_snapshot", 30) or ""))
        got.append("Restored" in (s.tool("restore_snapshot", 30) or "") and "0x2a" in (s.atol() or ""))
        return all(got), f"96 MiB/saved/96 more/refused/older one restored: {got}"


def hook_calls(s, after=0):
    """{number: rest of the line} of the logged calls."""
    return {int(n): t for n, t in re.findall(r"^#(\d+) (.*)$", s.tool("read_hook_log", after=after, limit=10000) or "", re.M)}


def hooks(s):
    """Arguments, callers and return values of all types, without a pause, next to breakpoints and steps."""
    c = dict(module_name="libc.so")
    call = lambda f, *a, **k: s.tool("call_symbol", symbol_name=f, args=list(a), **{**c, **k}) or "no reply"
    hook = lambda f, types, ret="ptr", m="libc.so": s.tool("add_hook", module_name=m, symbol_name=f, arg_types=types, return_type=ret)
    arm = s.sym("atol") % 2
    last = lambda: (list(hook_calls(s).values()) or [""])[-1]
    seen = {}
    plain = s.tool("read_memory", address=hex(s.sym("atoi") & ~1), size=32)
    # nested: atoi calls strtol
    hook("atoi", ["str"], "int")
    hook("strtol", ["str", "ptr", "int"], "int")
    r = call("atoi", "s:42")
    log = hook_calls(s)
    seen["nested"] = "ret=0x2a" in r and "2 hooked call(s) logged: read_hook_log after=0" in r and list(log) == [1, 2] and \
        re.fullmatch(r'atoi\(0x\w+ "42"\) from outside = 42', log[1]) and re.fullmatch(r'strtol\(0x\w+ "42", 0x0, 10\) from ' + ("outside" if arm else r"libc\.so\+0x\w+") + " = 42", log[2])  # 32-bit: a tail call
    seen["not a breakpoint"] = "No breakpoints" in s.tool("list_breakpoints") and "bp=0" in s.tool("check_connection") and \
        "only a hook" in s.tool("remove_breakpoint", address=hex(s.sym("atoi")))
    # breakpoints at the hook: permanent, temporary, removed again
    before = len(log)
    s.tool("add_breakpoint_by_symbol", symbol_name="strtol", **c)
    paused = "PAUSED" in call("atoi", "s:43")
    running = "(not returned yet)" in last() and "Total: 1 " in s.tool("list_breakpoints")
    s.tool("continue_execution")
    s.drain()
    s.tool("remove_breakpoint", address=hex(s.sym("strtol")))
    free = "ret=0x2c" in call("atoi", "s:44")
    s.tool("add_breakpoint_by_symbol", symbol_name="strtol", temporary=True, **c)
    paused = paused and "PAUSED" in call("atoi", "s:45")
    s.tool("step_out")  # stops where the hook sees the return
    stepped = "breakpoint_hit" in s.tool("poll_events", timeout_ms=3000)
    s.tool("continue_execution")
    s.drain()
    call("atoi", "s:46")
    got = [t.split(" = ")[-1] for t in list(hook_calls(s).values())[before:]]
    seen["with breakpoints"] = paused and running and free and stepped and got == [x for n in (43, 44, 45, 46) for x in (str(n), str(n))]
    # a stopped call has no return value
    s.tool("add_breakpoint_by_symbol", symbol_name="strtol", temporary=True, **c)
    call("atoi", "s:47")
    s.tool("stop_execution")
    s.drain()
    seen["stopped"] = [t.split(" from ")[1].endswith("(did not return)") for t in list(hook_calls(s).values())[-2:]] == [True, True]
    n = len(hook_calls(s))
    # a step that ends on a hook stops there, and calls are logged once whatever is stepped
    s.tool("add_breakpoint_by_symbol", symbol_name="atoi", temporary=True, **c)
    call("atoi", "s:48")
    s.tool("poll_events", timeout_ms=1000)
    where = []
    for tool, args in (("step_until_mnemonic", dict(mnemonic="b.w" if arm else "bl")), ("step_into", {}), ("step_into", {}), ("step_into", {}) if s.dynarmic else ("next_block", {})):
        s.tool(tool, **args)
        hit = re.search(r'breakpoint_hit","pc":"0x(\w+)', s.tool("poll_events", timeout_ms=3000) or "")
        where.append(int(hit[1], 16) if hit else None)
    s.tool("continue_execution")
    s.drain()
    s.tool("add_breakpoint_by_symbol", symbol_name="atoi", temporary=True, **c)
    call("atoi", "s:49")
    s.tool("poll_events", timeout_ms=1000)
    for _ in range(2):  # one of these blocks begins at the hook
        s.tool("step_into" if s.dynarmic else "next_block")
        s.tool("poll_events", timeout_ms=3000)
    s.tool("continue_execution")
    s.drain()
    names = [t.split("(")[0] + t.split(" = ")[-1] for t in list(hook_calls(s).values())[n:]]
    seen["steps"] = None not in where and len(set(where)) == 4 and names == ["atoi48", "strtol48", "atoi49", "strtol49"]
    # types: 64-bit, floating point, on the stack, output buffers
    hook("strtoll", ["str", "ptr", "int"], "int64")
    call("strtoll", "s:-5000000000", "null", "a")
    seen["int64"] = last().endswith("= -5000000000")
    hook("strtod", ["str", "ptr"], "double")
    call("strtod", "s:2.5", "null", return_type="double")
    seen["double"] = last().endswith("= 2.5")
    hook("ldexp", ["double", "int"], "double", "libm.so" if "@" in (s.tool("find_symbol", module_name="libm.so", symbol_name="ldexp") or "") else "libc.so")
    for m in ("libm.so", "libc.so"):
        r = call("ldexp", "d:1.5", "3", module_name=m, return_type="double")
        if "ret=" in r:
            break
    seen["double argument"] = "ldexp(1.5, 3) from outside = 12.0" in last()
    buf = re.search(r"0x\w+", s.tool("allocate_memory", data="00" * 64, runtime=True))[0]
    hook("snprintf", ["out:8", "ptr", "str"] + ["int"] * 8 + ["int64", "int"], "int")
    call("snprintf", buf, "40", "s:%d%d%d%d%d%d%d%d", *"12345678", "l:123456789ab", "9")
    seen["stack and output"] = re.fullmatch(r'snprintf\(0x\w+, 0x40, 0x\w+ "[%d]+", 1, 2, 3, 4, 5, 6, 7, 8, 1250999896491, 9\) from outside = 8, arg0 -> \[3132333435363738\]', last())
    hook("strnlen", ["bytes:4", "ptr"], "none")
    call("strnlen", "b:0102ff0405", "8")
    seen["bytes, none"] = re.fullmatch(r"strnlen\(0x\w+ \[0102ff04\], 0x8\) from outside ?", last())
    hook("strnlen", ["str", "ptr"])
    call("strnlen", "7", "0")
    seen["bad pointer"] = "strnlen(0x7 (unreadable), 0x0)" in last()
    # threads
    hook("labs", ["int"], "int")
    call("pthread_create", buf, "null", hex(s.sym("labs")), "0x5")
    h = re.findall(r"0x\w+", s.tool("read_typed", address=buf, type="pointer"))[1]
    call("pthread_join", h, "null")
    seen["thread"] = "labs(5)" in last() and "[thread " in last()
    # survives a snapshot; removed without a trace
    s.tool("save_snapshot", 20)
    call("atoi", "s:50")
    s.tool("restore_snapshot", 20)
    call("atoi", "s:51")
    seen["snapshot"] = [t.split(" = ")[-1] for t in list(hook_calls(s).values())[-4:]] == ["50", "50", "51", "51"]
    n = len(hook_calls(s))
    s.tool("remove_hook", address=hex(s.sym("strtol")))
    call("atoi", "s:52")
    seen["one removed"] = [t.split("(")[0] for t in list(hook_calls(s, n).values())] == ["atoi"]
    s.tool("remove_hook")
    call("atoi", "s:53")
    seen["all removed"] = len(hook_calls(s)) == n + 1 and "No hooks" in s.tool("read_hook_log") and \
        s.tool("read_memory", address=hex(s.sym("atoi") & ~1), size=32) == plain
    bad = [s.tool("add_hook", **a) or "" for a in (dict(address=hex(s.sym("atoi")), arg_types=["char"]), dict(address=hex(s.sym("atoi")), return_type="out:4"), {}, dict(module_name="libc.so"),
           dict(address="0x10"), dict(address=hex(s.sym("atoi")), arg_types=["bytes:999"]), dict(address=hex(s.sym("atoi")), arg_types=["out:4"], return_type="none"))]
    seen["bad input"] = "No hooks" in s.tool("read_hook_log") and not any("Hook added" in b or "Exception" in b for b in bad)
    return all(seen.values()), f"wrong: {[k for k, v in seen.items() if not v]}, of {len(seen)}"


def qsort(s, n, seed=1):
    """Arguments for qsort of n strings with strcmp, which wants the string itself: elements of 8 bytes."""
    import random
    r = random.Random(seed)
    data = "".join(("%07d" % r.randrange(10 ** 7)).encode().hex() + "00" for _ in range(n))
    at = re.search(r"0x\w+", s.tool("allocate_memory", 20, data=data, runtime=True))[0]
    return at, [at, hex(n), "8", hex(s.sym("strcmp"))]


def hooks_busy(s):
    """Thousands of calls from one place: all logged and returned, result unchanged, readable meanwhile, oldest dropped."""
    s.tool("add_hook", module_name="libc.so", symbol_name="strcmp", arg_types=["str", "str"], return_type="int")
    at, args = qsort(s, 1500)
    seen = []
    with ThreadPoolExecutor(1) as pool:
        job = pool.submit(s.tool, "call_symbol", 60, module_name="libc.so", symbol_name="qsort", args=args)
        while not job.done():
            seen.append(s.tool("read_hook_log", limit=1) or "HANG")
            time.sleep(0.05)
        r = job.result() or "HANG"
    if "STILL" in r:
        r = s.drain()
    data = bytes.fromhex("".join(re.findall(r"[0-9a-f]{2}(?= )", "\n".join(l.split(": ", 1)[1][:49] for l in s.tool("read_memory", address=at, size=12000).splitlines() if ": " in l))))
    words = [data[i:i + 7] for i in range(0, len(data), 8)]
    total = int(re.search(r"(\d+) call\(s\) logged", s.tool("read_hook_log", limit=1))[1])
    log = hook_calls(s)
    right = 0
    for t in log.values():
        m = re.fullmatch(r'strcmp\(0x\w+ "(\d+)", 0x\w+ "(\d+)"\) from libc\.so\+0x\w+ = (-?\d+)', t)
        right += bool(m) and (int(m[3]) > 0) - (int(m[3]) < 0) == (m[1] > m[2]) - (m[1] < m[2])
    ok = len(words) == 1500 and words == sorted(words) and total > 10000 and len(log) == right == 10000 and "HANG" not in seen and \
        "no longer kept" in s.tool("read_hook_log", limit=1)
    return ok, f"{total} calls, {len(log)} kept, {right} right, {len(words)} sorted={words == sorted(words)}, read {len(seen)} times meanwhile, {r[-90:]!r}"


def hook_speed(s):
    """It is meant for functions that are called often. A breakpoint takes some 10 ms per hit."""
    _, args = qsort(s, 1000)
    s.tool("add_hook", module_name="libc.so", symbol_name="strcmp", arg_types=["str", "str"], return_type="int")
    start = time.time()
    s.tool("call_symbol", 60, module_name="libc.so", symbol_name="qsort", args=args)
    took = time.time() - start
    total = int(re.search(r"(\d+) call\(s\) logged", s.tool("read_hook_log", limit=1))[1])
    return total > 5000 and took / total < 0.002, f"{total} calls in {took:.2f} s, {took / total * 1e6:.0f} us each"


def memory_file(s):
    """save_memory and load_memory: exact copies, code that takes effect, and nothing written when refused."""
    seen, d = {}, s.cwd.name
    save, load = (lambda **k: s.tool("save_memory", 20, **k) or "no reply"), (lambda **k: s.tool("load_memory", 20, **k) or "no reply")
    data = lambda name: open(os.path.join(d, name), "rb").read()
    alloc = lambda n: re.search(r"0x\w+", s.tool("allocate_memory", size=n, runtime=True))[0]
    read = lambda at, n: bytes.fromhex("".join(l.split(": ", 1)[1][:48] for l in s.tool("read_memory", address=at, size=n).splitlines()))
    odd = s.sym("atoi")
    atoi, base = odd & ~1, int(s.libc()["begin"], 16)
    s.atol()
    code = read(hex(atoi), 32)
    s.tool("add_breakpoint", address=hex(odd))  # an instruction of its own on Dynarmic, which must not end up in the file
    r = save(module_name="libc.so")
    path = re.search(r" to (/\S+)", r)[1]
    whole = data(path)
    size = int(re.search(r"libc\.so 0x\w+ 0x(\w+)", s.tool("list_modules"))[1], 16)
    seen["module"] = whole[:4] == b"\x7fELF" and len(whole) == size and whole[atoi - base:][:32] == code and read(hex(base + 0x3000), 4096) == whole[0x3000:0x4000]
    seen["private"] = os.stat(path).st_mode & 0o77 == 0 and os.path.dirname(path) == d
    call = lambda: s.tool("call_symbol", module_name="libc.so", symbol_name="atoi", args=["s:42"]) or ""
    seen["breakpoint kept"] = "PAUSED" in call()
    seen["paused"] = "Saved 64" in save(address=hex(atoi), size=64, file_name="paused.bin") and data("paused.bin")[:32] == code
    s.tool("continue_execution")
    s.drain()
    # a new body for a function that already ran, under a breakpoint
    body = bytes.fromhex("07207047" if odd & 1 else "0700a0e31eff2fe1" if "ARM32" in s.tool("check_connection") else "e0008052c0035fd6")  # return 7
    open(os.path.join(d, "body.bin"), "wb").write(b"\0" * 5 + body + b"rest")
    r = load(file_name="body.bin", address=hex(atoi), offset="0x5", size=len(body))
    paused = call()
    s.tool("continue_execution")
    seen["code"] = "Loaded" in r and "PAUSED" in paused and "ret=0x7" in s.drain()
    s.tool("remove_breakpoint", address=hex(atoi))
    seen["code stays"] = "ret=0x7" in call() and read(hex(atoi), 32) == body + code[len(body):]
    seen["whole path"] = "Loaded" in load(file_name=path, address=hex(atoi), offset=hex(atoi - base), size=32) and "0x2a" in call()
    big = os.urandom(5 << 20) + b"the end"  # several pieces
    open(os.path.join(d, "big.bin"), "wb").write(big)
    at = alloc(len(big))
    seen["big"] = f"Loaded {len(big)} " in load(file_name="big.bin", address=at) and "Saved" in save(address=at, size=len(big), file_name="big2.bin") and data("big2.bin") == big
    seen["no overwriting"] = "exists already" in save(address=at, size=4, file_name="big2.bin") and data("big2.bin") == big
    # beyond the end of a mapping
    page = int(alloc(0x1000), 16)
    top = page + 0x1000
    while "Failed" not in (s.tool("read_memory", address=hex(top), size=1) or "Failed"):
        top += 0x1000
    before = read(hex(top - 64), 64)
    r = load(file_name="big.bin", address=hex(top - 64), size=128)
    seen["does not fit"] = hex(top) + " is not mapped" in r and read(hex(top - 64), 64) == before
    r = save(address=hex(top - 64), size=128, file_name="edge.bin")
    seen["unmapped is zero"] = "64 of them are not mapped" in r and data("edge.bin") == before + b"\0" * 64
    seen["nothing mapped"] = "nothing is mapped" in save(address="0x100000", size=5 << 20, file_name="none.bin") and not os.path.exists(os.path.join(d, "none.bin"))
    # out of the directory
    with tempfile.TemporaryDirectory() as other:
        secret = os.path.join(other, "secret")
        open(secret, "w").write("secret" * 10)
        os.symlink(secret, os.path.join(d, "link"))
        os.symlink(other, os.path.join(d, "dirlink"))
        os.mkfifo(os.path.join(d, "fifo"))
        names = [secret, os.path.relpath(secret, d), "link", "dirlink/secret", "fifo", ".", "", "missing", secret + "2", "a\0b"]
        r = [load(file_name=n, address=at) for n in names]
        seen["outside"] = all("there is no file" in x for x in r)
        r = [save(address=at, size=8, file_name=n) for n in (os.path.join(other, "x"), "../x", "a/b", "", " ", ".", "..", "a\0b", "/")]
        seen["bad names"] = all("plain file name" in x for x in r) and os.listdir(other) == ["secret"]
    open(os.path.join(d, "empty"), "w").close()
    r = [load(file_name="empty", address=at), load(file_name="big.bin", address=at, offset=hex(len(big))), load(file_name="big.bin", address=at, size=len(big) + 1),
         load(file_name="big.bin", address=at, offset="ffffffffffffffff"), load(file_name="big.bin", address=at, size=0), load(file_name="big.bin", address="ffffffffffffff00"),
         save(address=at), save(size=4), save(), save(module_name="libc.so", address=at, size=4), save(module_name="nope"), save(address=at, size=0),
         save(address=at, size=(256 << 20) + 1), save(address="ffffffffffffff00", size=512), save(address="0x7fffffffffffff00", size=512)]
    seen["refused"] = not [x for x in r if "Loaded" in x or "Saved" in x or x == "no reply"] and read(at, 16) == big[:16]
    seen["no leftovers"] = [f for f in os.listdir(d) if f.startswith("unidbg-memory")] == [os.path.basename(path)]
    seen["alive"] = "0x2a" in s.atol()
    return all(seen.values()), f"{len(seen)} checks, wrong: {[k for k, v in seen.items() if not v]}"


def memory_file_dir(a):
    """UNIDBG_TRACE_DIR is created, may be a link, and is then the only directory. A large file must fit the time and the memory."""
    seen = {}
    with tempfile.TemporaryDirectory() as t:
        real, link = os.path.join(t, "real"), os.path.join(t, "link")
        os.mkdir(real)
        os.symlink(real, link)
        size = 200 << 20
        with open(os.path.join(real, "large"), "wb") as f:
            f.write(os.urandom(1 << 20) * 200)
        for name, d in (("created", os.path.join(t, "a", "b")), ("link", link)):
            with Server(argparse.Namespace(**{**vars(a), "env": {"UNIDBG_TRACE_DIR": d}, "opts": ["-Xmx300m"]})) as s:
                r = s.tool("save_memory", 20, module_name="libc.so", file_name="libc") or ""
                seen[name] = f"{d}/libc" in r and os.path.exists(os.path.join(d, "libc"))
                base = s.libc()["begin"]
                seen[name + " load"] = "Loaded" in (s.tool("load_memory", 20, file_name="libc", address=base, size=4096) or "")
                open(os.path.join(s.cwd.name, "tmp"), "w").write("x")
                seen[name + " only"] = "there is no file" in (s.tool("load_memory", file_name=os.path.join(s.cwd.name, "tmp"), address=base) or "")
                if name == "link":
                    at = re.search(r"0x\w+", s.tool("allocate_memory", 30, size=size, runtime=True))[0]
                    start = time.time()
                    ok = "Loaded" in (s.tool("load_memory", 40, file_name="large", address=at) or "") and "Saved" in (s.tool("save_memory", 40, address=at, size=size, file_name="copy") or "")
                    took = time.time() - start
                    seen["large"] = ok and took < 20 and open(os.path.join(real, "large"), "rb").read() == open(os.path.join(real, "copy"), "rb").read()
    return all(seen.values()), f"200 MiB there and back in {took:.1f} s, wrong: {[k for k, v in seen.items() if not v]}"


GET_PROPERTY = "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;"


def java_answers(s):
    """unidbg answers JNA's System.getProperty("file.encoding") itself now; an answer overrides it and is listed with its usage."""
    seen = {}
    calls = s.tool("list_java_calls")
    seen["clean start"] = "No Java call went unanswered" in calls and "No answers set" in calls
    seen["warned"] = "set_java_answer gives the device's value" in s.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "probe", "version": "1"}})["result"]["instructions"]
    refused = [s.tool("set_java_answer", signature=sig, value=v) for sig, v in [
        ("bad", "x"), ("java.lang.System->getProperty(Ljava/lang/String;)Ljava/lang/String;", "x"), ("a/B->c()I", "abc"), ("a/B->c()I", "0x100000000"),
        ("a/B->c()Z", "1"), ("a/B->c()V", "x"), ("a/B-><init>()V", "x"), ("a/B->c()[B", "jb:zz"), ("a/B->c()Lx/Y;", "text"), ("a/B->f:V", "void"), ("a/B->c()Q", "1")]]
    seen["refused"] = all(r and "Answer set" not in r for r in refused)
    seen["first_arg needs arguments"] = "first_arg" in (s.tool("set_java_answer", signature="a/B->c()I", value="1", first_arg="x") or "")
    # An answer for another key does not apply
    s.tool("set_java_answer", signature=GET_PROPERTY, value="UTF-8", first_arg="other.key")
    s.tool("reset_emulator", 30)
    seen["other key not used"] = GET_PROPERTY in s.tool("list_java_calls")
    r = s.tool("set_java_answer", signature=GET_PROPERTY, value="UTF-8", first_arg="file.encoding")
    seen["set"] = r is not None and "Answer set" in r
    seen["replaced"] = "replaced" in (s.tool("set_java_answer", signature=GET_PROPERTY, value="UTF-8", first_arg="file.encoding") or "")
    reset = s.tool("reset_emulator", 30) or ""
    calls = s.tool("list_java_calls")
    seen["answered"] = "JNI_OnLoad failed" not in reset and "No Java call went unanswered" in calls and "file.encoding -> UTF-8  used 1 time" in calls
    seen["kept by load_library"] = "file.encoding -> UTF-8" in ((s.tool("load_library", 30, path=s.lib) or "") and s.tool("list_java_calls"))
    seen["removed"] = "Removed" in (s.tool("remove_java_answer", signature=GET_PROPERTY, first_arg="file.encoding") or "") and \
        "No such answer" in (s.tool("remove_java_answer", signature=GET_PROPERTY, first_arg="file.encoding") or "")
    # Without first_arg the answer is for every call
    s.tool("set_java_answer", signature=GET_PROPERTY, value="UTF-8")
    seen["any argument"] = "JNI_OnLoad failed" not in (s.tool("reset_emulator", 30) or "")
    seen["all removed"] = "Removed all 2" in (s.tool("remove_java_answer", signature="all") or "") and "No answers set" in s.tool("list_java_calls")
    s.tool("reset_emulator", 30)
    return all(seen.values()), f"wrong: {[k for k, v in seen.items() if not v]}"


def java_misses(s):
    """A load that is stopped keeps the emulator, and so its list of Java calls without an answer."""
    sig = "probe/Missing->get()I"
    def number(text):
        return re.search(r"0x[0-9a-fA-F]+", text).group(0)
    def call(address, *args):
        return s.tool("call_function", address=address, args=list(args))
    def deref(address):
        return re.search(r"\[1\] (0x[0-9a-fA-F]+)", s.tool("read_pointer", address=address)).group(1)
    buf = number(s.tool("allocate_memory", size=8))
    s.tool("call_symbol", module_name="libc.so", symbol_name="memcpy", args=[buf, "env", "8"])
    table = int(deref(buf), 16)  # JNIEnv is a pointer to the table of JNI functions
    function = lambda index: deref(hex(table + index * 8))
    method = number(call(function(113), "env", "jclass:probe/Missing", "s:get", "s:()I"))  # GetStaticMethodID
    call(function(129), "env", "jclass:probe/Missing", method)  # CallStaticIntMethod
    seen = {"listed": sig in s.tool("list_java_calls")}
    # A load that is stopped in JNI_OnLoad, so past the point where the new emulator has its JNI
    at, base = (int(x, 16) for x in (re.search(r"@ 0x(\w+)", s.tool("find_symbol", module_name="libjnidispatch.so", symbol_name="JNI_OnLoad"))[1],
                                    re.search(r"libjnidispatch\.so 0x(\w+)", s.tool("list_modules"))[1]))
    with open(s.lib, "rb") as f:
        data = bytearray(f.read())
    data[at - base:at - base + 4] = b"\0\0\0\x14"  # b .
    loops = os.path.join(s.cwd.name, "loops.so")
    with open(loops, "wb") as f:
        f.write(data)
    with ThreadPoolExecutor(1) as pool:
        load = pool.submit(s.tool, "load_library", 40, path=loops)
        time.sleep(4)
        s.tool("stop_execution", 15)
        seen["load stopped"] = "STOPPED" in (load.result() or "")
    seen["kept"] = sig in s.tool("list_java_calls")
    s.tool("reset_emulator", 30)
    seen["new emulator starts empty"] = sig not in s.tool("list_java_calls")
    return all(seen.values()), f"wrong: {[k for k, v in seen.items() if not v]}"


def make_apk(path, sample, libs):
    """An APK with the manifest of unidbg's sample and the given libraries: {"arm64-v8a": file, ...}."""
    with zipfile.ZipFile(sample) as src, zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            dst.writestr(item, src.read(item))
        for abi, lib in libs.items():
            dst.write(lib, f"lib/{abi}/libjnidispatch.so")


def apk(a):
    """load_library and UNIDBG_APK with an APK: package and version from it, the library found in it, 32 or 64-bit by the ABI it is in."""
    if not os.path.exists(a.apk_sample):
        return True, f"SKIP: no {a.apk_sample}"
    jna = lambda abi: os.path.join(os.path.abspath(os.path.expanduser(a.jna)), abi, "libjnidispatch.so")
    seen = {}
    with tempfile.TemporaryDirectory() as d:
        # unidbg takes any APK in the same directory with the same package and version for a split of it
        for sub in ("a", "b", "c"):
            os.mkdir(os.path.join(d, sub))
        both, only32, none = (os.path.join(d, sub, n) for sub, n in (("a", "both.apk"), ("b", "only32.apk"), ("c", "none.apk")))
        make_apk(both, a.apk_sample, {"arm64-v8a": jna("arm64-v8a"), "armeabi-v7a": jna("armeabi-v7a")})
        make_apk(only32, a.apk_sample, {"armeabi-v7a": jna("armeabi-v7a")})
        make_apk(none, a.apk_sample, {})
        with Server(argparse.Namespace(**{**vars(a), "lib": jna("arm64-v8a")})) as s:
            r = s.tool("load_library", 30, apk=both, path="libjnidispatch.so") or ""
            seen["64-bit from APK"] = "from APK" in r and "package com.github.unidbg.resources, version 9.8" in r and "ARM64" in s.tool("check_connection")
            seen["process name"] = "com.github.unidbg.resources |" in s.tool("check_connection")
            seen["call"] = "0x2a" in (s.atol() or "")
            seen["reset keeps APK"] = "from APK" in (s.tool("reset_emulator", 30) or "")
            seen["name forms"] = all("from APK" in (s.tool("load_library", 30, apk=both, path=p) or "") for p in ("jnidispatch", "lib/arm64-v8a/libjnidispatch.so"))
            r = s.tool("load_library", 30, apk=only32, path="libjnidispatch.so") or ""
            seen["32-bit from APK"] = "from APK" in r and "ARM32" in s.tool("check_connection") and "0x2a" in (s.atol() or "")
            seen["file with APK"] = "from APK" in (s.tool("load_library", 30, apk=both, path=jna("arm64-v8a")) or "")
            refused = [s.tool("load_library", 30, **args) or "" for args in (
                dict(apk=none, path="libjnidispatch.so"), dict(path="libjnidispatch.so"), dict(apk="relative.apk", path="libjnidispatch.so"),
                dict(apk=os.path.join(d, "missing.apk"), path="libjnidispatch.so"), dict(apk=a.jar, path="libjnidispatch.so"), dict(apk=a.lib, path="libjnidispatch.so"), dict(apk=both, path="libnone.so"),
                dict(apk=both, path="libjnidispatch"), dict(apk=both, path=""))]
            seen["refused"] = all("Loading failed" in r and "unchanged" in r for r in refused)
            seen["still works"] = "from APK" in s.tool("check_connection") or "0x2a" in (s.atol() or "")
            seen["without APK again"] = "from APK" not in (s.tool("load_library", 30, path=jna("arm64-v8a")) or "x from APK") and \
                "from APK" not in (s.tool("reset_emulator", 30) or "x from APK")
        with Server(argparse.Namespace(**{**vars(a), "lib": "libjnidispatch.so", "env": {"UNIDBG_APK": only32}})) as s:
            seen["UNIDBG_APK"] = "ARM32" in s.tool("check_connection") and "0x2a" in (s.atol() or "")
    return all(seen.values()), f"wrong: {[k for k, v in seen.items() if not v]}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("jar"); ap.add_argument("lib")
    ap.add_argument("--backend", choices=["unicorn2", "dynarmic"], default="unicorn2")
    ap.add_argument("--java", default="/usr/lib/jvm/java-21-openjdk-amd64/bin/java")
    ap.add_argument("--skip-pipe", action="store_true", help="skip the slowest case")
    ap.add_argument("--jna", default="~/github/unidbg/unidbg-android/src/test/resources/example_binaries",
                    help="upstream example_binaries directory with {arm64-v8a,armeabi-v7a}/libjnidispatch.so")
    ap.add_argument("--apk-sample", help="unidbg's apk/with_resources.apk; default: beside the --jna directory")
    ap.add_argument("--only", help="comma-separated case names")
    ap.add_argument("--jobs", type=int, default=8)
    a = ap.parse_args()
    a.jar, a.lib = os.path.abspath(a.jar), os.path.abspath(a.lib)
    a.apk_sample = os.path.abspath(os.path.expanduser(a.apk_sample or os.path.join(a.jna, "..", "apk", "with_resources.apk")))
    cases = [catalog, call, loopback_only, web_origin, assemble_address, step_out_late, slow_tool, memory_edges, zero_length_syscalls, odd_values, unknown_params, call_data, patch_after_run, breakpoint_twice, patch_breakpoint, busy_pauses,
             breakpoint_cycle, stepping, tracing, edit_while_paused, idle_resume, long_call, null_call, bad_input, failed_malloc, large_malloc,
             wide_search, leftover_stop, late_resume, stop_call, memory_trace, event_limit, failed_call, schemas, missing_args, stop_then_use,
             double_resume, step_leftover, step_interrupted, version, stop_alloc, unmapped_breakpoint,
             protocol, mcp_endpoint, threads, preemption, jni_refs, sse_leak, floats, float_registers, jni_natives, trace_file, trace_analysis, temporary_over_permanent, pointer_depth, args_as_text, abandoned_poll,
             lock_left, abandoned_call, undefined_instruction, trace_resume, value_types, odd_addresses, trace_shutdown, trace_shutdown_ktr,
             reset, load_other, reset_busy, snapshot, snapshot_maps, reserved_snapshot, snapshot_speed, hooks, hooks_busy, hook_speed, memory_file, java_answers, java_misses]
    if not a.skip_pipe:
        cases.insert(0, pipe_fill)

    jna = lambda abi: os.path.join(os.path.abspath(os.path.expanduser(a.jna)), abi, "libjnidispatch.so")
    jobs = [(c.__name__, c, a.lib) for c in cases]
    jobs += [("bad_config", bad_config, None), ("sdk36", sdk36, None), ("system_libraries", system_libraries, None), ("snapshot_memory", snapshot_memory, None), ("memory_file_dir", memory_file_dir, None), ("apk", apk, None), ("arm32", arm32, jna("armeabi-v7a")),
             ("assemble_thumb", assemble_thumb, jna("armeabi-v7a"))]
    jobs += [(c.__name__ + "_32", c, jna("armeabi-v7a")) for c in (floats, float_registers, memory_trace, jni_natives, trace_file, trace_analysis, temporary_over_permanent, pointer_depth,
                                                                           lock_left, undefined_instruction, trace_resume, odd_addresses, trace_shutdown, reset, snapshot, snapshot_maps, hooks, hooks_busy, memory_file, java_answers, zero_length_syscalls)]
    jobs.append(("load_hangs", load_hangs, jna("arm64-v8a")))
    jobs += [("jni_" + abi, jni, jna(abi)) for abi in ("arm64-v8a", "armeabi-v7a")]

    if a.only:
        jobs = [j for j in jobs if j[0] in a.only.split(",")]

    def run(job):
        name, case, lib = job
        try:
            if lib is None:
                ok, detail = case(a)
            elif not os.path.exists(lib):
                return "SKIP", name, f"no {lib}"
            else:
                with Server(argparse.Namespace(**{**vars(a), "lib": lib})) as s:
                    ok, detail = case(s)
            return ("OK" if ok else "DEFECT"), name, detail
        except Exception as e:
            return "ERROR", name, repr(e)

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = list(pool.map(run, jobs))
    for r in rows:
        print("%-7s %-18s %s" % r)
    sys.exit(sum(r[0] not in ("OK", "SKIP") for r in rows))


if __name__ == "__main__":
    main()
