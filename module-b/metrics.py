"""Jaccard distances, decision rules R1/R2, Wilson CI."""
import itertools, math, statistics

FAMS = ["NET", "PROC", "FILEW", "FILER", "META"]


def jaccard(a, b):
    a, b = set(a), set(b)
    u = a | b
    return 0.0 if not u else 1.0 - len(a & b) / len(u)


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def fam_set(run, fam):
    if fam == "COMB":
        return set(run["features"]["NET"]) | set(run["features"]["PROC"]) | set(run["features"]["FILEW"])
    return set(run["features"][fam])


def pair_row(pkg, a, b, ta, tb, ra, rb, ia, ib):
    row = {"pair": f"{pkg}@{a}->{b}", "pkg": pkg, "old": a, "new": b, "old_time": ta, "new_time": tb, "k": len(ra),
           "install": {"old": ia, "new": ib}, "families": {}}
    for fam in FAMS + ["COMB"]:
        A = [fam_set(r, fam) for r in ra]; B = [fam_set(r, fam) for r in rb]
        intra_a = [jaccard(x, y) for x, y in itertools.combinations(A, 2)]
        intra_b = [jaccard(x, y) for x, y in itertools.combinations(B, 2)]
        inter = [jaccard(x, y) for x in A for y in B]
        tau = max(intra_a + intra_b + [0.0]) + 0.05
        mean_inter = statistics.mean(inter)
        in_all_new = set.intersection(*B) if B else set()
        in_any_old = set.union(*A) if A else set()
        novel = sorted(in_all_new - in_any_old)
        gone = sorted(set.intersection(*A) - set.union(*B)) if A and B else []
        row["families"][fam] = {"intra_old": intra_a, "intra_new": intra_b, "inter": inter, "tau": tau,
                                "mean_inter": mean_inter, "R1_hold": mean_inter > tau, "R2_hold": bool(novel),
                                "novel_features": novel, "removed_features": gone,
                                "old_union": sorted(in_any_old), "new_union": sorted(set.union(*B) if B else set())}
    # metadata diff
    ta_ = {x.split(":", 1)[1] for x in fam_set(ra[0], "META") if x.startswith("tool:")}
    tb_ = {x.split(":", 1)[1] for x in fam_set(rb[0], "META") if x.startswith("tool:")}
    da = {x for x in fam_set(ra[0], "META") if x.startswith("tooldesc:")}
    db = {x for x in fam_set(rb[0], "META") if x.startswith("tooldesc:")}
    changed = sorted({x.split(":")[1] for x in db - da} & ta_ & tb_)
    row["meta_diff"] = {"tools_added": sorted(tb_ - ta_), "tools_removed": sorted(ta_ - tb_),
                        "tools_desc_or_schema_changed": changed}
    cost = lambda rs, key: sum((r.get(key) or 0) for r in rs)
    row["cost"] = {"wall_s": cost(ra, "wall_s") + cost(rb, "wall_s"),
                   "outer_wall_s": cost(ra, "outer_wall_s") + cost(rb, "outer_wall_s"),
                   "cpu_s": cost(ra, "cpu_s") + cost(rb, "cpu_s"),
                   "peak_rss_kb": max((r.get("peak_rss_kb") or 0) for r in ra + rb)}
    row["runs_status"] = [{k: r.get(k) for k in ("run_id", "init_ok", "tools_ok", "n_tools", "calls_ok", "calls_err",
                                                 "calls_timeout", "exit_status")} for r in ra + rb]
    return row


if __name__ == "__main__":  # unit tests
    assert jaccard([], []) == 0.0
    assert jaccard(["a"], ["a"]) == 0.0
    assert jaccard(["a"], ["b"]) == 1.0
    assert abs(jaccard(["a", "b"], ["b", "c"]) - (1 - 1 / 3)) < 1e-12
    assert jaccard(["a"], []) == 1.0
    lo, hi = wilson(0, 10); assert lo == 0.0 and 0.27 < hi < 0.28
    lo, hi = wilson(5, 10); assert 0.23 < lo < 0.24 and 0.76 < hi < 0.77
    print("metrics tests OK")
