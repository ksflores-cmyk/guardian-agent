#!/usr/bin/env python3
"""results.jsonl + runs.jsonl -> summary.md and figdata/*.dat"""
import json, os, statistics, time, collections
import sys
sys.path.insert(0, "/opt/guardian/exp")
from metrics import wilson, FAMS

EXP = "/opt/guardian/exp"
FAM2 = FAMS + ["COMB"]


def q(xs, p):
    if not xs: return float("nan")
    xs = sorted(xs); i = (len(xs) - 1) * p; lo = int(i); hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def main():
    rows = [json.loads(l) for l in open(f"{EXP}/results.jsonl")] if os.path.exists(f"{EXP}/results.jsonl") else []
    seen, R = set(), []
    for r in rows:
        if r["pair"] not in seen and "skipped" not in r:
            seen.add(r["pair"]); R.append(r)
    skipped = [r for r in rows if "skipped" in r]
    import glob
    runs = []
    for fj in sorted(glob.glob(f"{EXP}/runs/*/*/*/features.json")):
        try:
            x = json.load(open(fj)); x.pop("raw_features", None); runs.append(x)
        except Exception:
            pass
    with open(f"{EXP}/runs.jsonl", "w") as fh:  # rebuilt from per-run files (authoritative)
        for x in runs: fh.write(json.dumps(x) + "\n")
    L = [f"# Summary (generated {time.strftime('%Y-%m-%d %H:%M:%S')})", "",
         f"Pairs finished: {len(R)} over {len({r['pkg'] for r in R})} packages; k = {sorted({r['k'] for r in R})} runs per version; skipped pairs: {len(skipped)}", ""]
    # corpus
    L += ["## Corpus", "", "| package | pairs | versions (old->new, publish dates) |", "|---|---|---|"]
    bypkg = collections.defaultdict(list)
    for r in R: bypkg[r["pkg"]].append(r)
    for p, rs in bypkg.items():
        vs = "; ".join(f"{r['old']} ({(r['old_time'] or '')[:10]}) -> {r['new']} ({(r['new_time'] or '')[:10]})" for r in rs)
        L.append(f"| {p} | {len(rs)} | {vs} |")
    # noise
    L += ["", "## Run-to-run noise (intra-version Jaccard distance, all pairwise among k runs; each version counted once)", "",
          "| family | n distances | median | p90 | max | share of versions with any noise |", "|---|---|---|---|---|---|"]
    intra_by_ver = {}
    for r in R:
        for fam in FAM2:
            intra_by_ver[(r["pkg"], r["old"], fam)] = r["families"][fam]["intra_old"]
            intra_by_ver[(r["pkg"], r["new"], fam)] = r["families"][fam]["intra_new"]
    for fam in FAM2:
        vals = [d for (p, v, f), ds in intra_by_ver.items() if f == fam for d in ds]
        vers = [ds for (p, v, f), ds in intra_by_ver.items() if f == fam]
        noisy = sum(1 for ds in vers if ds and max(ds) > 0)
        L.append(f"| {fam} | {len(vals)} | {q(vals,.5):.3f} | {q(vals,.9):.3f} | {max(vals) if vals else float('nan'):.3f} | {noisy}/{len(vers)} |")
    L += ["", "Inter-version distance (mean per pair):", "", "| family | median | p90 | max |", "|---|---|---|---|"]
    for fam in FAM2:
        vals = [r["families"][fam]["mean_inter"] for r in R]
        L.append(f"| {fam} | {q(vals,.5):.3f} | {q(vals,.9):.3f} | {max(vals) if vals else float('nan'):.3f} |")
    # holds
    N = len(R)
    L += ["", "## Legitimate updates held for review", "",
          "R1 = mean inter-version distance > tau (tau = max intra-version distance of the pair's two versions + 0.05). "
          "R2 = >=1 feature present in all new-version runs and in no old-version run. COMB = NET u PROC u FILEW.", "",
          "| family | R1 holds/N | R1 Wilson 95% | R2 holds/N | R2 Wilson 95% | R1 or R2 |", "|---|---|---|---|---|---|"]
    for fam in FAM2:
        h1 = sum(r["families"][fam]["R1_hold"] for r in R); h2 = sum(r["families"][fam]["R2_hold"] for r in R)
        hb = sum(r["families"][fam]["R1_hold"] or r["families"][fam]["R2_hold"] for r in R)
        w1, w2 = wilson(h1, N), wilson(h2, N)
        L.append(f"| {fam} | {h1}/{N} | [{w1[0]:.3f}, {w1[1]:.3f}] | {h2}/{N} | [{w2[0]:.3f}, {w2[1]:.3f}] | {hb}/{N} |")
    md = [r for r in R if r["meta_diff"]["tools_added"] or r["meta_diff"]["tools_removed"] or r["meta_diff"]["tools_desc_or_schema_changed"]]
    L += ["", f"Pairs with a tool metadata diff (tools added/removed or description/schema hash changed): {len(md)}/{N}", ""]
    # NET held list
    L += ["## Pairs held on NET (R1 or R2)", ""]
    anyheld = False
    for r in R:
        f = r["families"]["NET"]
        if f["R1_hold"] or f["R2_hold"]:
            anyheld = True
            newep = sorted(set(f["new_union"]) - set(f["old_union"]))
            L.append(f"- {r['pair']}: R1={f['R1_hold']} (mean_inter={f['mean_inter']:.3f}, tau={f['tau']:.3f}), R2={f['R2_hold']}; "
                     f"novel-in-all-new-runs: {f['novel_features'] or '-'}; endpoints only seen in new: {newep or '-'}; "
                     f"removed: {f['removed_features'] or '-'}. Explanation: not assessed (no changelog read).")
    if not anyheld:
        L.append("- none")
    # cost
    def stat(key, sub=None):
        xs = [r["cost"][key] for r in R]
        return f"{q(xs,.5):.2f} | {q(xs,.9):.2f}"
    rss = [r["cost"]["peak_rss_kb"] / 1024 for r in R]
    inst = [r["install"][s]["wall_s"] for r in R for s in ("old", "new")]
    size = [r["install"][s]["size_kb"] / 1024 for r in R for s in ("old", "new")]
    L += ["", "## Cost of one verification (2 versions x k runs, sequential sum; strace overhead included)", "",
          "| metric | median | p90 |", "|---|---|---|",
          f"| wall time inside sandbox, s | {stat('wall_s')} |",
          f"| wall time incl. namespace setup + feature extraction, s | {stat('outer_wall_s')} |",
          f"| CPU user+sys, s | {stat('cpu_s')} |",
          f"| peak RSS of any child (node or strace), MiB | {q(rss,.5):.1f} | {q(rss,.9):.1f} |",
          f"| install wall time per version, s (separate; shared npm cache, warm for repeated deps) | {q(inst,.5):.2f} | {q(inst,.9):.2f} |",
          f"| installed size per version, MiB | {q(size,.5):.1f} | {q(size,.9):.1f} |"]
    rs = [x for x in runs]
    if rs:
        L += ["", f"Per-run: {len(rs)} runs recorded; init_ok {sum(1 for x in rs if x.get('init_ok'))}; tools/list ok {sum(1 for x in rs if x.get('tools_ok'))}; "
              f"tool calls ok/err/timeout = {sum(x.get('calls_ok') or 0 for x in rs)}/{sum(x.get('calls_err') or 0 for x in rs)}/{sum(x.get('calls_timeout') or 0 for x in rs)}; "
              f"median run wall {q([x['wall_s'] for x in rs if x.get('wall_s')],.5):.2f} s"]
    if skipped:
        L += ["", "Skipped pairs: " + "; ".join(f"{r['pair']} ({r['skipped']})" for r in skipped)]
    open(f"{EXP}/summary.md", "w").write("\n".join(L) + "\n")
    # figdata
    os.makedirs(f"{EXP}/figdata", exist_ok=True)
    for fam in FAM2:
        intra = sorted(d for (p, v, f), ds in intra_by_ver.items() if f == fam for d in ds)
        inter = sorted(d for r in R for d in r["families"][fam]["inter"])
        for name, xs in (("intra", intra), ("inter", inter)):
            with open(f"{EXP}/figdata/ecdf_{fam}_{name}.dat", "w") as fh:
                fh.write("d F\n")
                for i, x in enumerate(xs):
                    fh.write(f"{x:.4f} {(i+1)/len(xs):.4f}\n")
    with open(f"{EXP}/figdata/holds_per_package.dat", "w") as fh:
        cols = [f"{fam}_{rule}" for fam in FAM2 for rule in ("R1", "R2")]
        fh.write("package N " + " ".join(cols) + "\n")
        for p, rs_ in bypkg.items():
            vals = [str(sum(r["families"][fam][rule + "_hold"] for r in rs_)) for fam in FAM2 for rule in ("R1", "R2")]
            fh.write(f"{p.replace('@','').replace('/','_')} {len(rs_)} " + " ".join(vals) + "\n")


if __name__ == "__main__":
    main()


# ---------------- extended report (coordinator request) ----------------
def extended():
    import glob, itertools, re as _re
    sys.path.insert(0, EXP)
    import metrics, harness
    rows = [json.loads(l) for l in open(f"{EXP}/results.jsonl")] if os.path.exists(f"{EXP}/results.jsonl") else []
    seen, R = set(), []
    for r in rows:
        if r["pair"] not in seen and "skipped" not in r:
            seen.add(r["pair"]); R.append(r)
    skipped = [r for r in rows if "skipped" in r]
    N = len(R)
    cache = {}
    def runs_of(pkg, ver, k):
        key = (pkg, ver)
        if key not in cache:
            s = harness.safe(pkg); xs = []
            for i in range(10):
                f = f"{EXP}/runs/{s}/{ver}/{i}/features.json"
                if not os.path.exists(f): break
                xs.append(json.load(open(f)))
            cache[key] = xs
        return cache[key][:k]
    L = ["", "## Extended report", ""]
    # 7. batch duration
    try:
        t0 = os.stat(f"{EXP}/batch.log").st_birthtime if hasattr(os.stat(f"{EXP}/batch.log"), "st_birthtime") else None
    except Exception:
        t0 = None
    if t0 is None:
        out = subprocess.run(["stat", "-c", "%W", f"{EXP}/batch.log"], capture_output=True, text=True).stdout.strip()
        t0 = float(out) if out and out != "0" else None
    last = [l for l in open(f"{EXP}/batch.log") if _re.match(r"\d\d:\d\d:\d\d ", l)] if os.path.exists(f"{EXP}/batch.log") else []
    errs = [l.strip() for l in last if " ERR " in l or l.split(" ", 1)[1].startswith("ERR")]
    if t0 and last:
        hh, mm, ss = map(int, last[-1][:8].split(":"))
        lt = time.localtime(t0)
        dur = (hh * 3600 + mm * 60 + ss) - (lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec + (t0 % 1))
        L.append(f"Batch wall-clock: started {time.strftime('%H:%M:%S', lt)} (batch.log creation time), last pair finished "
                 f"{last[-1][:8]}: {dur:.0f} s ({dur/60:.1f} min) for {N} pairs (smoke test and dry run not included).")
    L.append(f"Pairs skipped: {len(skipped)}" + ("; " + "; ".join(f"{r['pair']} ({r['skipped']})" for r in skipped) if skipped else "") +
             f". Pairs failed with a harness exception: {len(errs)}" + ("; " + "; ".join(errs) if errs else "") + ".")
    try:
        planned = harness.pairs_plan()
        done_ids = {r["pair"] for r in rows}
        notrun = [p for p in planned if f"{p[0]}@{p[1]}->{p[2]}" not in done_ids]
        bypk = collections.Counter(p[0] for p in notrun)
        L.append(f"Planned pairs: {len(planned)}; finished: {N}; not run: {len(notrun)} "
                 f"(reason: batch cut-off at 15:43 VM clock; pairs of slow packages @heroku/mcp-server and "
                 f"@modelcontextprotocol/server-everything beyond their first 2 were moved to the end of the queue at 15:09). "
                 "Not run per package: " + ", ".join(f"{k} {v}" for k, v in sorted(bypk.items())))
    except Exception as e:
        L.append(f"Planned/not-run count unavailable: {e!r}")
    # 1. profile sizes (per version, run 0..k-1 union? use per-run sizes, median over versions of mean size)
    vers = {}
    for r in R:
        vers[(r["pkg"], r["old"])] = r["k"]; vers[(r["pkg"], r["new"])] = r["k"]
    L += ["", "### Profile sizes (features per run, pooled over all runs of all versions in finished pairs)", "",
          "| family | median | max |", "|---|---|---|"]
    for fam in FAMS:
        xs = [len(x["features"][fam]) for (p, v), k in vers.items() for x in runs_of(p, v, k)]
        L.append(f"| {fam} | {q(xs,.5):.0f} | {max(xs) if xs else 'n/a'} |")
    netv = {(p, v) for (p, v), k in vers.items() if any(x["features"]["NET"] for x in runs_of(p, v, k))}
    L += ["", f"Non-empty NET profile (in at least one run): {len({p for p, v in netv})}/{len({p for p, v in vers})} packages, "
          f"{len(netv)}/{len(vers)} versions.", "", "Distinct dns: names per package (all runs of finished pairs):", ""]
    for p in sorted({p for p, v in vers}):
        names = sorted({f for (pp, v), k in vers.items() if pp == p for x in runs_of(pp, v, k) for f in x["features"]["NET"] if f.startswith("dns:")})
        L.append(f"- {p}: {', '.join(n[4:] for n in names) if names else '(none)'}")
    # 2. workload coverage
    L += ["", "### Workload coverage (tool calls, summed over all runs of versions in finished pairs; each run counted once)", "",
          "| package | runs | calls ok | error | timeout | init ok | tools/list ok |", "|---|---|---|---|---|---|---|"]
    tot = [0, 0, 0, 0, 0, 0]
    for p in sorted({p for p, v in vers}):
        rs = [x for (pp, v), k in vers.items() if pp == p for x in runs_of(pp, v, k)]
        a = [len(rs), sum(x.get("calls_ok") or 0 for x in rs), sum(x.get("calls_err") or 0 for x in rs),
             sum(x.get("calls_timeout") or 0 for x in rs), sum(1 for x in rs if x.get("init_ok")), sum(1 for x in rs if x.get("tools_ok"))]
        tot = [t + b for t, b in zip(tot, a)]
        L.append(f"| {p} | " + " | ".join(map(str, a)) + " |")
    L.append("| **all** | " + " | ".join(map(str, tot)) + " |")
    # 3. sensitivity to k
    ks = sorted({2, 3} | {r["k"] for r in R})
    sub = {}
    for kk in ks:
        sub[kk] = [metrics.pair_row(r["pkg"], r["old"], r["new"], r["old_time"], r["new_time"],
                                    runs_of(r["pkg"], r["old"], kk), runs_of(r["pkg"], r["new"], kk),
                                    r["install"]["old"], r["install"]["new"]) for r in R if r["k"] >= kk]
    L += ["", "### Holds vs k (first k runs of each version)", "",
          "| family | " + " | ".join(f"R1 k={kk} | R2 k={kk}" for kk in ks) + " |", "|---|" + "---|---|" * len(ks)]
    hk = []
    for fam in FAM2:
        cells = []
        for kk in ks:
            rr = sub[kk]; n = len(rr)
            h1 = sum(x["families"][fam]["R1_hold"] for x in rr); h2 = sum(x["families"][fam]["R2_hold"] for x in rr)
            cells += [f"{h1}/{n}", f"{h2}/{n}"]; hk.append((fam, kk, n, h1, h2))
        L.append(f"| {fam} | " + " | ".join(cells) + " |")
    L += ["", "### Intra-version noise vs k (median / p90 / max of pairwise distances; each version once)", "",
          "| family | " + " | ".join(f"k={kk}" for kk in ks) + " |", "|---|" + "---|" * len(ks)]
    for fam in FAM2:
        cells = []
        for kk in ks:
            iv = {}
            for x in sub[kk]:
                iv[(x["pkg"], x["old"])] = x["families"][fam]["intra_old"]; iv[(x["pkg"], x["new"])] = x["families"][fam]["intra_new"]
            vals = [d for ds in iv.values() for d in ds]
            cells.append(f"{q(vals,.5):.3f} / {q(vals,.9):.3f} / {max(vals) if vals else float('nan'):.3f}")
        L.append(f"| {fam} | " + " | ".join(cells) + " |")
    # 4. held pairs list
    L += ["", "### Pairs held on NET, FILEW, PROC or META (full k)", ""]
    nh = 0
    for r in R:
        for fam in ("NET", "FILEW", "PROC", "META"):
            f = r["families"][fam]
            rules = [x for x in ("R1", "R2") if f[x + "_hold"]]
            if rules:
                nh += 1
                nov = f["novel_features"]
                L.append(f"- {r['pair']} [{(r['old_time'] or '')[:10]} -> {(r['new_time'] or '')[:10]}] {fam} {'+'.join(rules)} "
                         f"(mean_inter={f['mean_inter']:.3f}, tau={f['tau']:.3f}); novel ({len(nov)}): {nov[:6]}")
    if not nh:
        L.append("- none")
    # 6. cost per run and k=3
    allruns = [x for (p, v), k in vers.items() for x in runs_of(p, v, k)]
    rw = [x["wall_s"] for x in allruns if x.get("wall_s") is not None]
    rc = [x["cpu_s"] for x in allruns if x.get("cpu_s") is not None]
    ro = [x["outer_wall_s"] for x in allruns if x.get("outer_wall_s") is not None]
    rm = [x["peak_rss_kb"] / 1024 for x in allruns if x.get("peak_rss_kb")]
    L += ["", "### Cost per single sandbox run", "", "| metric | median | p90 |", "|---|---|---|",
          f"| wall in sandbox, s | {q(rw,.5):.2f} | {q(rw,.9):.2f} |", f"| wall incl. setup+extraction, s | {q(ro,.5):.2f} | {q(ro,.9):.2f} |",
          f"| CPU user+sys, s | {q(rc,.5):.2f} | {q(rc,.9):.2f} |", f"| peak RSS, MiB | {q(rm,.5):.1f} | {q(rm,.9):.1f} |"]
    for kk in sorted(set([3]) & set(ks)):
        c = [x["cost"] for x in sub[kk]]
        f_ = lambda key: f"{q([y[key] for y in c],.5):.2f} | {q([y[key] for y in c],.9):.2f}"
        L += ["", f"### Cost of one verification restricted to k={kk} (2 x {kk} runs)", "", "| metric | median | p90 |", "|---|---|---|",
              f"| wall in sandbox, s | {f_('wall_s')} |", f"| wall incl. setup+extraction, s | {f_('outer_wall_s')} |",
              f"| CPU user+sys, s | {f_('cpu_s')} |", f"| peak RSS, MiB | {q([y['peak_rss_kb']/1024 for y in c],.5):.1f} | {q([y['peak_rss_kb']/1024 for y in c],.9):.1f} |"]
    open(f"{EXP}/summary.md", "a").write("\n".join(L) + "\n")
    # 5. figdata
    fd = f"{EXP}/figdata"
    with open(f"{fd}/holds.dat", "w") as fh:
        fh.write("family n r1_holds r2_holds either_holds r2_wlo r2_whi either_wlo either_whi\n")
        for fam in FAM2:
            h1 = sum(r["families"][fam]["R1_hold"] for r in R); h2 = sum(r["families"][fam]["R2_hold"] for r in R)
            he = sum(r["families"][fam]["R1_hold"] or r["families"][fam]["R2_hold"] for r in R)
            w2, we = wilson(h2, N), wilson(he, N)
            fh.write(f"{fam} {N} {h1} {h2} {he} {w2[0]:.4f} {w2[1]:.4f} {we[0]:.4f} {we[1]:.4f}\n")
    for fam in FAM2:
        intra = {}
        for r in R:
            intra[(r["pkg"], r["old"])] = r["families"][fam]["intra_old"]; intra[(r["pkg"], r["new"])] = r["families"][fam]["intra_new"]
        a = sorted(d for ds in intra.values() for d in ds); b = sorted(d for r in R for d in r["families"][fam]["inter"])
        xs = sorted(set([0.0, 1.0] + a + b))
        if len(xs) > 40:
            xs = sorted(set([xs[round(i * (len(xs) - 1) / 39)] for i in range(40)]))
        ecdf = lambda arr, x: (sum(1 for v in arr if v <= x + 1e-12) / len(arr)) if arr else float("nan")
        with open(f"{fd}/ecdf_{fam}.dat", "w") as fh:
            fh.write("x intra inter\n")
            for x in xs:
                fh.write(f"{x:.4f} {ecdf(a,x):.4f} {ecdf(b,x):.4f}\n")
    with open(f"{fd}/cost.dat", "w") as fh:
        fh.write("pair k wall_s outer_wall_s cpu_s peak_rss_mib\n")
        for r in R:
            fh.write(f"{r['pair'].replace(' ','')} {r['k']} {r['cost']['wall_s']:.3f} {r['cost']['outer_wall_s']:.3f} {r['cost']['cpu_s']:.3f} {r['cost']['peak_rss_kb']/1024:.1f}\n")
    with open(f"{fd}/holds_vs_k.dat", "w") as fh:
        fh.write("family k n r1_holds r2_holds\n")
        for row in hk:
            fh.write(" ".join(map(str, row)) + "\n")


if __name__ == "__main__":
    import subprocess
    extended()
