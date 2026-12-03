#!/usr/bin/env python3
"""Runs INSIDE fresh net+mount+pid namespaces (started by harness.py via unshare).
Brings loopback up, starts a DNS logger (127.0.0.1:53) and TCP sinks (127.0.0.2:80/443/8080/8443),
bind-mounts /etc/resolv.conf, then starts the MCP server under strace and drives it over stdio.
Benign: only ordinary schema-derived inputs are sent."""
import fcntl, json, os, resource, select, socket, struct, subprocess, sys, threading, time

SINK = "127.0.0.2"
LOG = {"dns": [], "sink": []}
LOCK = threading.Lock()


def lo_up():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ifr = struct.pack("16sH14s", b"lo", 0, b"\0" * 14)
    flags = struct.unpack("16sH14s", fcntl.ioctl(s, 0x8913, ifr))[1]  # SIOCGIFFLAGS
    fcntl.ioctl(s, 0x8914, struct.pack("16sH14s", b"lo", flags | 0x1, b"\0" * 14))  # SIOCSIFFLAGS IFF_UP
    s.close()


def dns_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))
    while True:
        try:
            data, addr = s.recvfrom(2048)
            tid, flags, qd = struct.unpack(">HHH", data[:6])
            i, labels = 12, []
            while data[i]:
                ln = data[i]; labels.append(data[i + 1:i + 1 + ln].decode(errors="replace")); i += ln + 1
            qtype = struct.unpack(">H", data[i + 1:i + 3])[0]
            q = data[12:i + 5]
            name = ".".join(labels).lower()
            with LOCK:
                LOG["dns"].append({"t": time.time(), "name": name, "type": {1: "A", 28: "AAAA"}.get(qtype, str(qtype))})
            if qtype == 1:
                ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 5, 4) + socket.inet_aton(SINK)
                resp = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0) + q + ans
            else:
                resp = struct.pack(">HHHHHH", tid, 0x8180, 1, 0, 0, 0) + q
            s.sendto(resp, addr)
        except Exception:
            pass


def parse_sni(b):
    try:
        if b[0] != 0x16: return None
        i = 5 + 4 + 2 + 32
        i += 1 + b[i]
        i += 2 + struct.unpack(">H", b[i:i + 2])[0]
        i += 1 + b[i]
        end = i + 2 + struct.unpack(">H", b[i:i + 2])[0]; i += 2
        while i < end:
            et, el = struct.unpack(">HH", b[i:i + 4]); i += 4
            if et == 0:
                nl = struct.unpack(">H", b[i + 3:i + 5])[0]
                return b[i + 5:i + 5 + nl].decode(errors="replace").lower()
            i += el
    except Exception:
        return None


def sink(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((SINK, port)); s.listen(64)
    while True:
        c, a = s.accept()
        def h(c=c):
            try:
                c.settimeout(2); b = c.recv(4096)
            except Exception:
                b = b""
            host = None
            if b[:1] != b"\x16":
                for line in b.split(b"\r\n"):
                    if line.lower().startswith(b"host:"):
                        host = line[5:].strip().decode(errors="replace").lower().split(":")[0]
            with LOCK:
                LOG["sink"].append({"t": time.time(), "port": port, "host": host, "sni": parse_sni(b),
                                    "first": b[:64].hex()})
            c.close()
        threading.Thread(target=h, daemon=True).start()


# ---------------- deterministic input synthesis ----------------
import re
PATHRE = re.compile(r"(path|file|dir|folder|directory)", re.I)
URLRE = re.compile(r"(url|uri|link|endpoint|website)", re.I)


def synth(schema, name, work, required_only, depth=0):
    if not isinstance(schema, dict) or depth > 4:
        return "test"
    for k in ("anyOf", "oneOf"):
        if k in schema and schema[k]:
            alts = [x for x in schema[k] if not (isinstance(x, dict) and x.get("type") == "null")] or schema[k]
            return synth(alts[0], name, work, required_only, depth + 1)
    if "allOf" in schema and schema["allOf"]:
        return synth(schema["allOf"][0], name, work, required_only, depth + 1)
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    t = schema.get("type")
    if isinstance(t, list):
        t = ([x for x in t if x != "null"] or ["string"])[0]
    if t is None:
        t = "object" if "properties" in schema else "string"
    desc = str(schema.get("description", ""))
    if t == "string":
        if PATHRE.search(name) or (not URLRE.search(name) and re.search(r"\b(path|file|directory|folder)\b", desc, re.I)):
            return os.path.join(work, "notes.txt")
        if URLRE.search(name) or re.search(r"\b(url|uri)\b", desc, re.I):
            return "https://example.com"
        return "test"
    if t in ("integer", "number"):
        return 1
    if t == "boolean":
        return False
    if t == "array":
        return [synth(schema.get("items", {}), name, work, required_only, depth + 1)]
    if t == "object":
        props = schema.get("properties", {}) or {}
        req = set(schema.get("required", []) or [])
        out = {}
        for k in sorted(props):
            if required_only and k not in req:
                continue
            out[k] = synth(props[k], k, work, required_only, depth + 1)
        return out
    return "test"


def calls_for(tools, work):
    calls = []
    for t in sorted(tools, key=lambda x: x.get("name", "")):
        sch = t.get("inputSchema") or {}
        a = synth(sch, "", work, True)
        b = synth(sch, "", work, False)
        calls.append((t["name"], a))
        if b != a:
            calls.append((t["name"], b))
    return calls


# ---------------- MCP client ----------------
class Client:
    def __init__(self, p):
        self.p, self.buf, self.id = p, b"", 0

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode()); self.p.stdin.flush()

    def req(self, method, params, timeout):
        self.id += 1; rid = self.id
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        dl = time.time() + timeout
        fd = self.p.stdout.fileno()
        while time.time() < dl:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                try:
                    m = json.loads(line)
                except Exception:
                    continue
                if isinstance(m, dict) and m.get("id") == rid and ("result" in m or "error" in m):
                    return m
                if isinstance(m, dict) and "method" in m and "id" in m:  # server->client request: refuse politely
                    self.send({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "not supported"}})
            r, _, _ = select.select([fd], [], [], max(0.0, min(0.5, dl - time.time())))
            if r:
                d = os.read(fd, 65536)
                if not d:
                    return {"_eof": True}
                self.buf += d
        return {"_timeout": True}


def main():
    cfg = json.load(open(sys.argv[1]))
    out = cfg["out"]
    lo_up()
    subprocess.run(["mount", "--bind", cfg["resolv"], "/etc/resolv.conf"], check=True)
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/tmp"], check=True)
    threading.Thread(target=dns_server, daemon=True).start()
    for p in (80, 443, 8080, 8443):
        threading.Thread(target=sink, args=(p,), daemon=True).start()
    time.sleep(0.1)
    env = {"PATH": "/opt/node22/bin:/usr/local/bin:/usr/bin:/bin", "HOME": cfg["home"], "TMPDIR": "/tmp",
           "LANG": "C.UTF-8", "NODE_NO_WARNINGS": "1"}
    trace = os.path.join(out, "trace.txt")
    syscalls = "connect,sendto,sendmsg,bind,socket,execve,openat,open,creat,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat"
    cmd = ["strace", "-f", "-qq", "-s", "300", "-e", "trace=" + syscalls, "-o", trace] + cfg["cmd"]
    res = {"calls_ok": 0, "calls_err": 0, "calls_timeout": 0, "tools": None, "init_ok": False}
    t0 = time.time()
    if cfg.get("selftest"):
        p = subprocess.run(cmd, env=env, cwd=cfg["work"], capture_output=True, timeout=30)
        res["selftest_stdout"] = p.stdout.decode(errors="replace")[-500:]
        res["selftest_stderr"] = p.stderr.decode(errors="replace")[-500:]
    else:
        p = subprocess.Popen(cmd, env=env, cwd=cfg["work"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=open(os.path.join(out, "stderr.txt"), "wb"))
        c = Client(p)
        dl = t0 + cfg.get("run_timeout", 60)
        r = c.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "guardian-diff-harness", "version": "0.1"}}, 15)
        if "result" in r:
            res["init_ok"] = True
            res["server_info"] = r["result"].get("serverInfo")
            c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            r = c.req("tools/list", {}, 10)
            if "result" in r:
                tools = r["result"].get("tools", [])
                res["tools"] = tools
                calls = calls_for(tools, cfg["work"])
                res["n_calls_planned"] = len(calls)
                done = 0
                for name, args in calls:
                    left = dl - time.time()
                    if left <= 0.5:
                        break
                    rr = c.req("tools/call", {"name": name, "arguments": args}, min(10, left))
                    done += 1
                    if "_timeout" in rr:
                        res["calls_timeout"] += 1
                    elif "_eof" in rr:
                        res["calls_err"] += 1; break
                    elif "error" in rr or (rr.get("result") or {}).get("isError"):
                        res["calls_err"] += 1
                    else:
                        res["calls_ok"] += 1
                res["n_calls_done"] = done
            else:
                res["tools_list_err"] = str(r)[:300]
        else:
            res["init_err"] = str(r)[:300]
        try:
            p.stdin.close()
        except Exception:
            pass
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill(); p.wait()
        res["exit_status"] = p.returncode
    res["wall_s"] = time.time() - t0
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    res["cpu_s"] = ru.ru_utime + ru.ru_stime
    res["peak_rss_kb"] = ru.ru_maxrss
    time.sleep(0.3)
    with LOCK:
        res["dns_log"] = LOG["dns"]; res["sink_log"] = LOG["sink"]
    json.dump(res, open(os.path.join(out, "inner.json"), "w"))


if __name__ == "__main__":
    main()
