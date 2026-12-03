#!/usr/bin/env python3
"""compact.py - publishable copy of results.jsonl: one row per update pair, without the per-run traces.
Usage: python3 compact.py results.jsonl resultados-compactos.json
Fields per family: threshold, mean distance between versions, largest distance between runs of each version, the two
decisions (R1 distance, R2 novelty) and the sizes of the profiles. NET and PROC also list the novel and removed features."""
import json, sys

src, dst = sys.argv[1], sys.argv[2]
rows = {}
for line in open(src):
    if line.strip():
        r = json.loads(line)
        rows[r['pair']] = r          # a pair measured twice keeps its last row
out = []
for r in rows.values():
    fam = {}
    for F, f in r['families'].items():
        c = dict(tau=f['tau'], mean_inter=round(f['mean_inter'], 4),
                 max_intra_old=round(max(f['intra_old'], default=0.0), 4), max_intra_new=round(max(f['intra_new'], default=0.0), 4),
                 R1_hold=f['R1_hold'], R2_hold=f['R2_hold'], n_old=len(f['old_union']), n_new=len(f['new_union']),
                 n_novel=len(f['novel_features']), n_removed=len(f['removed_features']))
        if F in ('NET', 'PROC'):
            c['novel'] = f['novel_features']; c['removed'] = f['removed_features']
        fam[F] = c
    rs = r['runs_status']
    started = all(x.get('init_ok') and x.get('tools_ok') and (x.get('n_tools') or 0) > 0 for x in rs)
    cost = {k: (round(v, 1) if isinstance(v, float) else v) for k, v in r['cost'].items()}
    out.append(dict(pair=r['pair'], pkg=r['pkg'], old=r['old'], new=r['new'], old_time=r['old_time'], new_time=r['new_time'], k=r['k'],
                    families=fam, meta_diff=r['meta_diff'], cost=cost, started_all_runs=bool(started),
                    calls=[sum(x.get(k) or 0 for x in rs) for k in ('calls_ok', 'calls_err', 'calls_timeout')]))
json.dump(out, open(dst, 'w'))
print(len(out), 'pairs ->', dst)
