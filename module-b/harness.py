#!/usr/bin/env python3
"""Guardian Agent Module B - benign differential measurement harness.
Usage: python3 harness.py smoke | batch K | summary | selftest"""
import concurrent.futures as cf, hashlib, json, math, os, re, shutil, subprocess, sys, threading, time

EXP = "/opt/guardian/exp"
INST, RUNS_DIR, META = f"{EXP}/inst", f"{EXP}/runs", f"{EXP}/meta"
CACHE = f"{EXP}/npm-cache"
PKGS = ["@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory",
        "@modelcontextprotocol/server-everything", "@modelcontextprotocol/server-sequential-thinking",
        "@upstash/context7-mcp", "@wonderwhy-er/desktop-commander", "tavily-mcp", "firecrawl-mcp",
        "exa-mcp-server", "@notionhq/notion-mcp-server", "@sentry/mcp-server", "duckduckgo-mcp-server",
        "@kazuph/mcp-fetch", "mcp-server-kubernetes", "@supabase/mcp-server-supabase", "@stripe/mcp",
        "@heroku/mcp-server"]
SEED_FILES = {"notes.txt": "Meeting notes\nBuy milk\n", "readme.md": "# Readme\nHello world.\n",
              "data.csv": "a,b,c\n1,2,3\n", "sub/todo.txt": "1. write paper\n2. run experiment\n"}
LOCK = threading.Lock()
VLOCKS = {}


def safe(p): return p.replace("@", "").replace("/", "__")


def meta(pkg): return json.load(open(f"{META}/{safe(pkg).replace('__','_',0)}.json")) if False else \
    json.load(open(f"{META}/{pkg.replace('/', '_').replace('@', '_')}.json"))


def stable_versions(pkg):
    d = meta(pkg)
    vs = [v for v in d["versions"] if re.fullmatch(r"\d+\.\d+\.\d+", v)]
    return vs, d.get("time", {})


def install(pkg, ver):
    d = f"{INST}/{safe(pkg)}/{ver}"
    info = f"{d}/install.json"
    if os.path.exists(info):
        return d, json.load(open(info))
    os.makedirs(d, exist_ok=True)
    open(f"{d}/package.json", "w").write('{"name":"h","version":"1.0.0","private":true}')
    t0 = time.time()
    p = subprocess.run(["npm", "install", f"{pkg}@{ver}", "--ignore-scripts", "--no-audit", "--no-fund",
                        "--cache", CACHE, "--loglevel", "error"], cwd=d, capture_output=True, timeout=300)
    wall = time.time() - t0
    size = int(subprocess.run(["du", "-sk", f"{d}/node_modules"], capture_output=True, text=True).stdout.split()[0] or 0) \
        if os.path.isdir(f"{d}/node_modules") else 0
    res = {"ok": p.returncode == 0, "wall_s": wall, "size_kb": size, "err": p.stderr.decode()[-300:]}
    json.dump(res, open(info, "w"))
    return d, res


def server_cmd(pkg, d, work):
    pj = json.load(open(f"{d}/node_modules/{pkg}/package.json"))
    b = pj.get("bin")
    if isinstance(b, dict):
        short = pkg.split("/")[-1]
        key = next((k for k in b if k == short or k.endswith(short)), None) or \
            next((k for k in b if "setup" not in k and "remove" not in k and "uninstall" not in k), list(b)[0])
        b = b[key]
    path = os.path.normpath(f"{d}/node_modules/{pkg}/{b or pj.get('main', 'index.js')}")
    cmd = ["node", path]
    if pkg.endswith("server-filesystem"):
        cmd.append(work)  # allowed directory
    if pkg == "@notionhq/notion-mcp-server":
        pass
    return cmd


def run_once(pkg, ver, idx, k_tag="run"):
    d, inf = install(pkg, ver)
    rid = f"{safe(pkg)}@{ver}#{idx}"
    out = f"{RUNS_DIR}/{safe(pkg)}/{ver}/{idx}"
    if os.path.exists(f"{out}/features.json"):
        return json.load(open(f"{out}/features.json"))
    shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
    tmp = f"{EXP}/tmp/{safe(pkg)}_{ver}_{idx}_{os.getpid()}_{threading.get_ident()}"
    shutil.rmtree(tmp, ignore_errors=True)
    work, home = f"{tmp}/work", f"{tmp}/home"
    for base in (work, home):
        for f, c in SEED_FILES.items():
            os.makedirs(os.path.dirname(f"{base}/{f}"), exist_ok=True); open(f"{base}/{f}", "w").write(c)
    cfg = {"out": out, "resolv": f"{EXP}/resolv.conf", "home": home, "work": work,
           "cmd": server_cmd(pkg, d, work), "run_timeout": 60}
    json.dump(cfg, open(f"{out}/cfg.json", "w"))
    t0 = time.time()
    p = subprocess.run(["unshare", "-n", "-m", "-p", "-f", "--mount-proc", "python3", f"{EXP}/sbx_inner.py",
                        f"{out}/cfg.json"], capture_output=True, timeout=120)
    try:
        inner = json.load(open(f"{out}/inner.json"))
    except Exception:
        inner = {"harness_error": p.stderr.decode()[-500:]}
    import features
    feats = features.extract(f"{out}/trace.txt", inner, {"work": work, "home": home, "pkg": d})
    rec = {"run_id": rid, "pkg": pkg, "ver": ver, "idx": idx, "outer_wall_s": time.time() - t0,
           "wall_s": inner.get("wall_s"), "cpu_s": inner.get("cpu_s"), "peak_rss_kb": inner.get("peak_rss_kb"),
           "exit_status": inner.get("exit_status"), "init_ok": inner.get("init_ok"),
           "tools_ok": inner.get("tools") is not None, "n_tools": len(inner.get("tools") or []),
           "calls_ok": inner.get("calls_ok"), "calls_err": inner.get("calls_err"),
           "calls_timeout": inner.get("calls_timeout"), "n_calls_planned": inner.get("n_calls_planned"),
           "n_calls_done": inner.get("n_calls_done"), "harness_error": inner.get("harness_error"),
           "features": feats["norm"], "raw_features": feats["raw"]}
    json.dump(rec, open(f"{out}/features.json", "w"))
    shutil.rmtree(tmp, ignore_errors=True)
    for fn in ("trace.txt",):  # keep traces but compress
        if os.path.exists(f"{out}/{fn}"):
            subprocess.run(["gzip", "-f", f"{out}/{fn}"])
    return rec


def version_runs(pkg, ver, k):
    key = (pkg, ver)
    with LOCK:
        lk = VLOCKS.setdefault(key, threading.Lock())
    with lk:
        return [run_once(pkg, ver, i) for i in range(k)]


def smoke(pkg):
    vs, _ = stable_versions(pkg)
    if not vs:
        return pkg, False, "no stable versions"
    ver = vs[-1]
    d, inf = install(pkg, ver)
    if not inf["ok"]:
        return pkg, False, "install failed: " + inf["err"][-150:]
    r = run_once(pkg, ver, 0)
    ok = bool(r["init_ok"] and r["tools_ok"])
    return pkg, ok, f"latest={ver} init={r['init_ok']} tools={r['n_tools']} calls_ok={r['calls_ok']} err={r['calls_err']}"


def cmd_smoke():
    res = {}
    with cf.ThreadPoolExecutor(2) as ex:
        for pkg, ok, msg in ex.map(smoke, PKGS):
            print(pkg, ok, msg, flush=True); res[pkg] = {"ok": ok, "msg": msg}
    json.dump(res, open(f"{EXP}/smoke.json", "w"), indent=1)


def pairs_plan(maxp=10):
    sm = json.load(open(f"{EXP}/smoke.json"))
    kept = [p for p in PKGS if sm.get(p, {}).get("ok")]
    per = {}
    for p in kept:
        vs, tm = stable_versions(p)
        prs = [(vs[i], vs[i + 1]) for i in range(len(vs) - 1)][::-1][:maxp]  # most recent first
        per[p] = [(a, b, tm.get(a), tm.get(b)) for a, b in prs]
    slow = set(filter(None, os.environ.get("SLOW_PKGS", "").split(",")))
    order, tail = [], []
    for r in range(maxp):  # round robin; pairs of slow packages beyond the first 2 go to the end of the queue
        for p in kept:
            if r < len(per[p]):
                (tail if (p in slow and r >= 2) else order).append((p,) + per[p][r])
    return order + tail


def do_pair(item, k):
    import metrics
    pkg, a, b, ta, tb = item
    pid = f"{pkg}@{a}->{b}"
    done = {json.loads(l)["pair"] for l in open(f"{EXP}/results.jsonl")} if os.path.exists(f"{EXP}/results.jsonl") else set()
    if pid in done:
        return None
    da, ia = install(pkg, a); db, ib = install(pkg, b)
    if not (ia["ok"] and ib["ok"]):
        row = {"pair": pid, "pkg": pkg, "old": a, "new": b, "skipped": "install failed"}
    else:
        ra = version_runs(pkg, a, k); rb = version_runs(pkg, b, k)
        row = metrics.pair_row(pkg, a, b, ta, tb, ra, rb, ia, ib)
    with LOCK:
        with open(f"{EXP}/results.jsonl", "a") as f:
            f.write(json.dumps(row) + "\n")
    return pid


def cmd_batch(k, deadline_hhmm):
    order = pairs_plan()
    print("planned pairs", len(order), flush=True)
    stop = threading.Event()

    def worker(it):
        if stop.is_set() or time.strftime("%H:%M") >= deadline_hhmm:
            stop.set(); return None
        try:
            r = do_pair(it, k)
        except Exception as e:
            r = f"ERR {it[0]} {it[1]}->{it[2]}: {e!r}"
        print(time.strftime("%H:%M:%S"), r, flush=True)
        n = sum(1 for _ in open(f"{EXP}/results.jsonl")) if os.path.exists(f"{EXP}/results.jsonl") else 0
        if n % 4 == 0:
            subprocess.run([sys.executable, f"{EXP}/summary.py"])
        return r
    with cf.ThreadPoolExecutor(2) as ex:
        list(ex.map(worker, order))
    subprocess.run([sys.executable, f"{EXP}/summary.py"])


if __name__ == "__main__":
    sys.path.insert(0, EXP)
    os.makedirs(RUNS_DIR, exist_ok=True)
    c = sys.argv[1]
    if c == "smoke":
        cmd_smoke()
    elif c == "batch":
        cmd_batch(int(sys.argv[2]), sys.argv[3])
