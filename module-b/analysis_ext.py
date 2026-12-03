#!/usr/bin/env python3
"""Quick look at the extension batch: progress, replication of the 30 Nov rows, and subset rates (first 13 packages
vs packages added by rule). Reads results.jsonl (today) and resultados-compactos.json (30 Nov)."""
import json, collections, sys
sys.path.insert(0, '/opt/guardian/exp')
import metrics
OLD = {r['pair']: r for r in json.load(open('/opt/guardian/module-b/resultados-compactos-2026-11-30.json'))}
rows = collections.OrderedDict()
for l in open('/opt/guardian/exp/results.jsonl'):
    if l.strip():
        r = json.loads(l); rows[r['pair']] = r
rows = list(rows.values())
FAMS = ['NET', 'PROC', 'FILEW', 'FILER', 'META']
def started(r):
    return all(x.get('init_ok') and x.get('tools_ok') and (x.get('n_tools') or 0) > 0 for x in r['runs_status'])
def hold(r, F, rule=None):
    f = r['families'][F]
    return f['R2_hold'] if rule == 'R2' else (f['R1_hold'] if rule == 'R1' else (f['R1_hold'] or f['R2_hold']))
oldpk = {r['pkg'] for r in OLD.values()}
print('pairs run', len(rows), 'packages', len({r['pkg'] for r in rows}), 'skipped', sum(1 for r in rows if r.get('skipped')))
rows = [r for r in rows if not r.get('skipped')]
# replication
both = [r for r in rows if r['pair'] in OLD]
agree = collections.Counter(); diffs = []
for r in both:
    o = OLD[r['pair']]
    for F in FAMS:
        for rule in ('R1_hold', 'R2_hold'):
            same = bool(r['families'][F][rule]) == bool(o['families'][F][rule])
            agree[(F, rule, same)] += 1
            if not same: diffs.append((r['pair'], F, rule, o['families'][F][rule], r['families'][F][rule]))
    s_old = o.get('started_all_runs'); s_new = started(r)
    if s_old != s_new: diffs.append((r['pair'], 'STARTED', '', s_old, s_new))
print('replication: pairs in both', len(both))
for F in FAMS:
    print(' ', F, 'R1 same', agree[(F, 'R1_hold', True)], 'diff', agree[(F, 'R1_hold', False)], '| R2 same', agree[(F, 'R2_hold', True)], 'diff', agree[(F, 'R2_hold', False)])
for d in diffs[:40]: print('   DIFF', d)
# subsets
def summ(name, rs):
    ex_s = [r for r in rs if not started(r)]
    ex_t = [r for r in rs if started(r) and r['new_time'] <= r['old_time']]
    an = [r for r in rs if started(r) and r['new_time'] > r['old_time']]
    n = len(an)
    if not n: print(name, 'no analysed pairs'); return
    def rt(k): lo, hi = metrics.wilson(k, n); return f"{k}/{n} = {100*k/n:.1f}% [{100*lo:.1f}-{100*hi:.1f}]"
    print(f"{name}: run {len(rs)}, excl start {len(ex_s)}, excl order {len(ex_t)}, analysed {n}, packages {len({r['pkg'] for r in an})}")
    print('   NET R2', rt(sum(hold(r, 'NET', 'R2') for r in an)), '| NET R1orR2', rt(sum(hold(r, 'NET') for r in an)))
    for F in ('PROC', 'FILEW', 'FILER', 'META'):
        print('  ', F, 'R1orR2', rt(sum(hold(r, F) for r in an)))
    print('   META diff', rt(sum(1 for r in an if any(r['meta_diff'].values()))), '| any family', rt(sum(1 for r in an if any(hold(r, F) for F in FAMS))))
    import statistics as st
    w = sorted(r['cost']['outer_wall_s'] for r in an)
    print('   cost wall median', round(st.median(w), 1), 'p90', round(w[int(0.9*(len(w)-1))], 1), 'max', round(w[-1], 1))
    for r in an:
        if hold(r, 'NET', 'R2'): print('     NET R2:', r['pair'], r['families']['NET']['novel_features'][:6])
    for r in an:
        if hold(r, 'NET', 'R1') and not hold(r, 'NET', 'R2'): print('     NET R1 only:', r['pair'], 'removed', r['families']['NET']['removed_features'][:4])
    if ex_s: print('   excluded (start):', collections.Counter(r['pkg'] for r in ex_s).most_common())
summ('ALL', rows); summ('FIRST 13 (30 Nov list)', [r for r in rows if r['pkg'] in oldpk]); summ('ADDED BY RULE', [r for r in rows if r['pkg'] not in oldpk])
