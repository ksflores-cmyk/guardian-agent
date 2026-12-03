"""strace + sandbox logs -> per-family feature sets (raw and normalized)."""
import gzip, hashlib, json, os, re

LINE = re.compile(r"^(\d+)\s+(\w+)\((.*)$")
RET = re.compile(r"\)\s+=\s+(-?\d+|\?)")
STR = re.compile(r'"((?:[^"\\]|\\.)*)"')
INET = re.compile(r'sa_family=AF_INET6?, sin6?_port=htons\((\d+)\),.*?inet_(?:addr|pton)\((?:AF_INET6, )?"([^"]+)"\)')
INTERNAL_READ = re.compile(r"^(/proc/|/sys/|/dev/|/usr/lib|/lib|/usr/share/zoneinfo|/etc/ld\.so|/opt/node22/|/usr/local/lib/python|/etc/localtime|/etc/ssl/|/usr/lib/ssl)")

EPH = re.compile(r"(127\.0\.0\.\d+|::1):(0|3[2-9]\d{3}|[4-6]\d{4})$")  # loopback ephemeral/0 ports
BIND_EPH = os.environ.get("NO_BIND_EPH") is None
BINDRE = re.compile(r"^(bind:\w+:.+):(0|3276[89]|327[7-9]\d|32[89]\d\d|3[3-9]\d{3}|[45]\d{4}|6[0-4]\d{3}|65[0-4]\d\d|655[0-2]\d|6553[0-5])$")
# Normalization rules (documented in README):
NORM_RULES = [
    (re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?"), "<V>"),         # version numbers
    (re.compile(r"\b[0-9a-fA-F]{8,}\b"), "<HEX>"),                          # hex hashes
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T_ ]?\d{0,2}[:\-]?\d{0,2}[:\-]?\d{0,2}"), "<TS>"),  # dates/timestamps
    (re.compile(r"(?<=[-_.])(?=[A-Za-z]*\d)[A-Za-z0-9]{6,}"), "<R>"),       # random suffixes w/ digits
    (re.compile(r"(?<=[-_.])(?=[A-Za-z0-9]{0,5}[A-Z])(?=[A-Za-z0-9]{0,5}[a-z])[A-Za-z0-9]{6}(?=/|$)"), "<R>"),  # mkstemp XXXXXX (mixed case, 6 chars, end of component)
    (re.compile(r"\d{4,}"), "<N>"),                                         # pids, epoch times, counters
]


def norm_path(p, ctx):
    for k, tag in (("pkg", "$PKG"), ("work", "$WORK"), ("home", "$HOME")):
        if ctx.get(k) and (p == ctx[k] or p.startswith(ctx[k] + "/")):
            p = tag + p[len(ctx[k]):]
            break
    for rx, rep in NORM_RULES:
        p = rx.sub(rep, p)
    return p


def extract(trace, inner, ctx):
    raw = {f: set() for f in ("NET", "PROC", "FILEW", "FILER", "META")}
    sock_type = {}
    op = gzip.open if trace.endswith(".gz") else open
    lines = []
    if os.path.exists(trace):
        lines = op(trace, "rt", errors="replace").read().splitlines()
    for ln in lines:
        m = LINE.match(ln)
        if not m:
            continue
        pid, sc, rest = m.groups()
        if "resumed>" in rest:
            continue
        r = RET.search(rest)
        ret = r.group(1) if r else None
        ok = ret is not None and ret != "?" and not ret.startswith("-")
        if sc == "socket":
            if ok:
                sock_type[(pid, ret)] = "udp" if "SOCK_DGRAM" in rest else ("tcp" if "SOCK_STREAM" in rest else "other")
            continue
        if sc in ("connect", "sendto", "sendmsg", "bind"):
            mi = INET.search(rest)
            if not mi:
                continue
            port, addr = mi.group(1), mi.group(2)
            fd = rest.split(",", 1)[0]
            proto = sock_type.get((pid, fd), "udp" if port == "53" else "tcp")
            if addr in ("127.0.0.1", "::1") and port == "53":
                continue  # harness DNS plumbing (names captured as dns:)
            if sc == "bind":
                raw["NET"].add(f"bind:{proto}:{addr}:{port}")
            else:
                raw["NET"].add(f"{proto}:{addr}:{port}")
            continue
        s = STR.findall(rest)
        if sc == "execve":
            if ok and s:
                raw["PROC"].add("exec:" + os.path.basename(s[0]))
            continue
        if not ok or not s:
            continue
        path = s[0]
        if not path.startswith("/"):
            path = os.path.normpath(os.path.join(ctx["work"], path))
        if sc in ("openat", "open", "creat"):
            if sc == "creat" or re.search(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC", rest):
                raw["FILEW"].add("w:" + path)
            else:
                if not INTERNAL_READ.match(path):
                    raw["FILER"].add("r:" + path)
        elif sc in ("unlink", "unlinkat", "rename", "renameat", "renameat2", "mkdir", "mkdirat"):
            for x in s[:2]:
                if not x.startswith("/"):
                    x = os.path.normpath(os.path.join(ctx["work"], x))
                raw["FILEW"].add("w:" + x)
    for q in inner.get("dns_log", []):
        raw["NET"].add(f"dns:{q['name']}")
    for c in inner.get("sink_log", []):
        if c.get("host"):
            raw["NET"].add("host:" + c["host"])
        if c.get("sni"):
            raw["NET"].add("sni:" + c["sni"])
    for t in inner.get("tools") or []:
        raw["META"].add("tool:" + t.get("name", ""))
        h = hashlib.sha256(json.dumps([t.get("description"), t.get("inputSchema")], sort_keys=True).encode()).hexdigest()[:12]
        raw["META"].add(f"tooldesc:{t.get('name','')}:{h}")
    norm = {}
    for f, S in raw.items():
        if f in ("FILEW", "FILER"):
            norm[f] = sorted({x[:2] + norm_path(x[2:], ctx) for x in S})
        elif f == "PROC":
            norm[f] = sorted({"exec:" + NORM_RULES[0][0].sub("<V>", x[5:]) for x in S})
        elif f == "NET":
            ns = {EPH.sub(lambda m: m.group(1) + ":<EPH>", x) for x in S}
            if BIND_EPH:  # added after inspecting noise: bind on ANY address, port 0 or 32768-65535 -> <EPH>
                ns = {BINDRE.sub(lambda m: m.group(1) + ":<EPH>", x) for x in ns}
            norm[f] = sorted(ns)
        else:
            norm[f] = sorted(S)
    return {"raw": {f: sorted(S) for f, S in raw.items()}, "norm": norm}
