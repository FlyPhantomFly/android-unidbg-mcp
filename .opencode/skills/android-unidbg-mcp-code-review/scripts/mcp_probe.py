#!/usr/bin/env python3
"""Behavioural probe for the unidbg MCP runner. Boots private JVMs; never touches a slot.

usage: mcp_probe.py JAR TARGET_SO [--backend unicorn2|dynarmic] [--java PATH] [--skip-pipe]
Each case prints OK or DEFECT. Exit status is the number of DEFECT/ERROR cases.
Expects unidbg's bundled SDK 23 arm64 libc.so. Takes about a minute (the pipe case dominates).
"""
import argparse, json, os, re, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor


class Server:
    def __init__(self, a):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.dynarmic = a.backend == "dynarmic"
        self.jstack = os.path.join(os.path.dirname(a.java), "jstack")
        self.cwd = tempfile.TemporaryDirectory()  # JVM crash logs land here
        self.p = subprocess.Popen([a.java, "-jar", a.jar, a.lib, str(self.port)], cwd=self.cwd.name,
                                  stdin=subprocess.DEVNULL, env={**os.environ, "UNIDBG_BACKEND": a.backend}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(150):
            if self.p.poll() is not None:
                raise RuntimeError(f"runner exited {self.p.returncode}")
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("runner never listened")

    def __enter__(self): return self

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()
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

    def sym(self, name):
        return int(re.search(r"@ 0x(\w+)", self.tool("find_symbol", module_name="libc.so", symbol_name=name))[1], 16)


def catalog(s):
    n = len(s.rpc("tools/list")["result"]["tools"])
    return n == 41, f"{n} tools (README says 41)"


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
        note = s.tool("patch", address=hex(at + off), assembly=ins)
        warned = "WARNING" in (note or "")
    r = s.atol()
    return bool(r) and "0x7" in r or warned, f"patched atol to return 7 after it had run -> {r!r} warned={warned}"


def breakpoint_cycle(s):
    r = s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol") or ""
    if s.dynarmic:
        return "do not work" in r, f"refused on Dynarmic: {r!r}"
    seen = []
    for _ in range(2):  # twice: a breakpoint must survive being hit
        seen.append("PAUSED" in (s.atol() or ""))
        seen.append("breakpoint_hit" in (s.tool("poll_events", timeout_ms=2000) or ""))
        seen.append("PC = 0x" in (s.tool("get_register", name="PC") or ""))
        s.tool("continue_execution")
        seen.append("0x2a" in (s.tool("poll_events", timeout_ms=3000) or ""))
    return all(seen), f"paused/event/inspect/result, twice: {seen}"


def stepping(s):
    if s.dynarmic:
        return True, "not applicable on Dynarmic"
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
    block, finished = run("atoi", ("next_block", {}))
    ok = lines == ([4, 12, 16, 20], True) and out == ([20], True) and block[0] not in (None, 0) and finished
    return ok, f"into/into2/mnemonic/over {lines} step_out {out} next_block {block, finished}"


def tracing(s):
    r = s.tool("trace_code", begin="0x12180000", end="0x12270000") or ""
    if s.dynarmic:
        return "Failed" in r, "refused on Dynarmic"
    s.atol()
    first = "trace_code" in (s.tool("poll_events", timeout_ms=2000) or "")
    s.atol()
    second = "trace_code" in (s.tool("poll_events", timeout_ms=500) or "")
    return first and not second, f"events delivered={first}, still active on the next call={second}"


def edit_while_paused(s):
    if s.dynarmic:
        return True, "not applicable on Dynarmic"
    s.atol()  # translate it first
    s.tool("add_breakpoint_by_symbol", module_name="libc.so", symbol_name="atol", temporary=True)
    s.atol()
    s.tool("poll_events", timeout_ms=2000)
    s.tool("trace_code", begin="0x12180000", end="0x12270000")
    at = s.sym("atol")
    s.tool("patch", address=hex(at + 4), assembly="mov x0, #7")
    s.tool("patch", address=hex(at + 8), assembly="ret")
    s.tool("continue_execution")
    r = s.drain()
    return "ret=0x7" in r and "trace_code" in r, f"patch applied={'ret=0x7' in r} trace delivered={'trace_code' in r}"


def idle_resume(s):
    r = [s.tool(t) or "" for t in ("continue_execution", "step_into", "step_out")]
    return all("Nothing is paused" in x for x in r) and "0x2a" in (s.atol() or ""), "resume tools refused while idle"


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
    s.tool("read_memory", address="0x12000000", size=2147483647)
    return "0x2a" in (s.atol() or ""), "survives an oversized read_memory"


def null_call(s):
    s.tool("call_function")
    time.sleep(1)
    rc = s.p.poll()
    return rc is None, "call_function without address: " + ("server survived" if rc is None else f"JVM died ({rc})")


def sse_leak(s):
    for _ in range(20):
        with socket.create_connection(("127.0.0.1", s.port)) as c:
            c.sendall(b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n")
            c.recv(400)
    time.sleep(10)
    dump = subprocess.run([s.jstack, str(s.p.pid)], capture_output=True, text=True, check=True).stdout
    n = dump.count("McpServer.handleSse")
    return n == 0, f"{n} handler threads left 10s after 20 clients disconnected"


def pipe_fill(s):
    for i in range(1, 901):
        if s.tool("list_allocations", 6) is None:
            return False, f"server hung at queued call {i}"
    return True, "900 queued calls"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("jar"); ap.add_argument("lib")
    ap.add_argument("--backend", choices=["unicorn2", "dynarmic"], default="unicorn2")
    ap.add_argument("--java", default="/usr/lib/jvm/java-21-openjdk-amd64/bin/java")
    ap.add_argument("--skip-pipe", action="store_true", help="skip the slowest case")
    a = ap.parse_args()
    a.jar, a.lib = os.path.abspath(a.jar), os.path.abspath(a.lib)
    cases = [catalog, call, loopback_only, web_origin, assemble_address, patch_after_run,
             breakpoint_cycle, stepping, tracing, edit_while_paused, idle_resume, long_call, null_call, bad_input, sse_leak]
    if not a.skip_pipe:
        cases.insert(0, pipe_fill)

    def run(case):
        try:
            with Server(a) as s:
                ok, detail = case(s)
                return ("OK" if ok else "DEFECT"), case.__name__, detail
        except Exception as e:
            return "ERROR", case.__name__, repr(e)

    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(run, cases))
    for r in rows:
        print("%-7s %-18s %s" % r)
    sys.exit(sum(r[0] != "OK" for r in rows))


if __name__ == "__main__":
    main()
