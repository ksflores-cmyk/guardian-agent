#!/usr/bin/env python3
"""Corpus extension and same-day re-run of Module B (1 Dec 2026). Benign side only: official npm versions, unmodified.
harness.py is used unchanged for install, sandbox run and pair rows (k, timeouts, normalizer, metrics identical).
Differences from `harness.py batch`:
 1. pairs of the 13 packages measured on 30 Nov are pinned to that day's list (resultados-compactos.json);
 2. new candidates come from candidates.json (written rule: select_candidates.py);
 3. versions of new packages: stable versions published before CUTOFF; smoke on the latest of those, kept if it
    answers initialize and tools/list with at least one tool and has at least one pair;
 4. packages are processed one after another (two in parallel) instead of round-robin, and the installs of a
    package are deleted once its pairs are done (disk). results.jsonl / runs/ have the same format as before.
Usage: python3 extend.py meta | smoke | batch [K]   (touch STOP to stop taking new pairs)"""
import concurrent.futures as cf, json, os, re, shutil, subprocess, sys, time
sys.path.insert(0, '/opt/guardian/exp')
import harness as H
EXP = H.EXP
CUTOFF = '2026-12-01T00:00:00.000Z'
OLD = json.load(open('/opt/guardian/module-b/resultados-compactos-2026-11-30.json'))
CAND = [c['name'] for c in json.load(open(f'{EXP}/candidates.json'))['candidates']]
MAXP = 10


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def meta_path(pkg):
    return f"{H.META}/{pkg.replace('/', '_').replace('@', '_')}.json"


def cmd_meta():
    os.makedirs(H.META, exist_ok=True)
    def one(pkg):
        if os.path.exists(meta_path(pkg)):
            return pkg, 'cached'
        p = subprocess.run(['npm', 'view', pkg, 'versions', 'time', 'bin', '--json'], capture_output=True, text=True, timeout=120)
        if p.returncode != 0:
            return pkg, 'ERR ' + p.stderr[-120:]
        open(meta_path(pkg), 'w').write(p.stdout)
        return pkg, 'ok'
    with cf.ThreadPoolExecutor(4) as ex:
        for pkg, r in ex.map(one, CAND):
            log('meta', pkg, r)


def stable_before(pkg):
    d = json.load(open(meta_path(pkg)))
    vs = d['versions'] if isinstance(d['versions'], list) else [d['versions']]
    tm = d.get('time', {})
    vs = [v for v in vs if re.fullmatch(r'\d+\.\d+\.\d+', v) and tm.get(v, '9') < CUTOFF]
    return vs, tm


def smoke(pkg):
    if not os.path.exists(meta_path(pkg)):
        return pkg, False, 'no metadata', None
    vs, _ = stable_before(pkg)
    if not vs:
        return pkg, False, 'no stable versions before cutoff', None
    ver = vs[-1]
    try:
        d, inf = H.install(pkg, ver)
    except Exception as e:
        return pkg, False, f'install error: {e!r}'[:200], ver
    if not inf['ok']:
        return pkg, False, 'install failed: ' + inf['err'][-150:], ver
    try:
        r = H.run_once(pkg, ver, 0)
    except Exception as e:
        return pkg, False, f'run error: {e!r}'[:200], ver
    ok = bool(r['init_ok'] and r['tools_ok'] and (r['n_tools'] or 0) > 0)
    msg = f"latest={ver} init={r['init_ok']} tools={r['n_tools']} calls_ok={r['calls_ok']} err={r['calls_err']} to={r['calls_timeout']} wall={r['outer_wall_s']:.0f}s nver={len(vs)}"
    if ok and len(vs) < 2:
        return pkg, False, 'single stable version; ' + msg, ver
    return pkg, ok, msg, ver


def cmd_smoke():
    res = json.load(open(f'{EXP}/smoke_ext.json')) if os.path.exists(f'{EXP}/smoke_ext.json') else {}
    todo = [p for p in CAND if p not in res]
    with cf.ThreadPoolExecutor(2) as ex:
        for pkg, ok, msg, ver in ex.map(smoke, todo):
            log('smoke', pkg, ok, msg)
            res[pkg] = {'ok': ok, 'msg': msg, 'ver': ver}
            json.dump(res, open(f'{EXP}/smoke_ext.json', 'w'), indent=1)
            if not ok:  # free disk: failed candidates are not used again
                shutil.rmtree(f"{H.INST}/{H.safe(pkg)}", ignore_errors=True)


def plan():
    per = {}
    for r in OLD:  # pinned, same order as on 30 Nov (most recent first per package)
        per.setdefault(r['pkg'], []).append((r['pkg'], r['old'], r['new'], r['old_time'], r['new_time']))
    sm = json.load(open(f'{EXP}/smoke_ext.json')) if os.path.exists(f'{EXP}/smoke_ext.json') else {}
    for p in CAND:
        if not sm.get(p, {}).get('ok'):
            continue
        vs, tm = stable_before(p)
        prs = [(vs[i], vs[i + 1]) for i in range(len(vs) - 1)][::-1][:MAXP]
        per[p] = [(p, a, b, tm.get(a), tm.get(b)) for a, b in prs]
    return per


def do_pkg(pkg, items, k):
    n = 0
    for it in items:
        if os.path.exists(f'{EXP}/STOP'):
            log('STOP file: not taking', it[0], it[1], '->', it[2]); return pkg, n, False
        t0 = time.time()
        try:
            r = H.do_pair(it, k)
        except Exception as e:
            r = f'ERR {it[0]} {it[1]}->{it[2]}: {e!r}'
        log(r if r else f'(done before) {it[0]}@{it[1]}->{it[2]}', f'{time.time() - t0:.0f}s')
        n += 1
    shutil.rmtree(f"{H.INST}/{H.safe(pkg)}", ignore_errors=True)  # installs no longer needed; runs/ keeps traces and features
    return pkg, n, True


def cmd_batch(k):
    per = plan()
    log('packages', len(per), 'pairs', sum(len(v) for v in per.values()))
    with cf.ThreadPoolExecutor(2) as ex:
        futs = [ex.submit(do_pkg, p, items, k) for p, items in per.items()]
        for f in cf.as_completed(futs):
            log('PKG DONE', *f.result())
    subprocess.run([sys.executable, f'{EXP}/summary.py'])
    log('BATCH END')


if __name__ == '__main__':
    os.makedirs(H.RUNS_DIR, exist_ok=True)
    c = sys.argv[1]
    if c == 'meta': cmd_meta()
    elif c == 'smoke': cmd_smoke()
    elif c == 'plan':
        per = plan(); print(json.dumps({p: len(v) for p, v in per.items()}, indent=1)); print(sum(len(v) for v in per.values()))
    elif c == 'batch': cmd_batch(int(sys.argv[2]) if len(sys.argv) > 2 else 5)
