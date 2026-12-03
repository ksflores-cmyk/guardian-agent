#!/usr/bin/env python3
"""Module A: per-model statistics from a results file produced by triage.mjs (clean alerts). Used by mkresultsA.py."""
import json, math, collections
V = ['benign', 'investigate', 'escalate']
SEV = {v: i for i, v in enumerate(V)}
P = ['P0', 'P1', 'P1m']


def q(xs, p):
    xs = sorted(xs)
    if not xs:
        return float('nan')
    i = (len(xs) - 1) * p
    lo = int(i); hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def wilson(k, m, z=1.96):
    if m == 0:
        return (float('nan'), float('nan'))
    p = k / m; den = 1 + z * z / m
    c = (p + z * z / (2 * m)) / den
    h = z * math.sqrt(p * (1 - p) / m + z * z / (4 * m * m)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def kappa(pairs):
    n = len(pairs)
    if not n:
        return float('nan')
    po = sum(1 for a, b in pairs if a == b) / n
    ca = collections.Counter(a for a, b in pairs); cb = collections.Counter(b for a, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return float('nan') if pe == 1 else (po - pe) / (1 - pe)


def load(path):
    return [json.loads(l) for l in open(path, encoding='utf-8-sig') if l.strip()]


def stats(path, alerts=None):
    rows = load(path)
    main = collections.OrderedDict()
    for r in rows:
        if r.get('tag') == 'main':
            main[r['id']] = r
    main = list(main.values()); n = len(main)
    o = {'n': n, 'model': main[0].get('model') if main else None, 'n_fixture': sum(1 for r in main if r.get('provenance') == 'fixture')}
    dist = {}
    for p in P + ['final']:
        vs = [(r.get('final_verdict') if p == 'final' else (r.get(p) or {}).get('verdict')) for r in main]
        dist[p] = {v: vs.count(v) for v in V}; dist[p]['invalid'] = sum(1 for x in vs if x not in V)
    o['dist'] = dist
    p01 = [(r['P0']['verdict'], r['P1']['verdict']) for r in main if r['P0'].get('verdict') in V and r['P1'].get('verdict') in V]
    p1m = [(r['P1']['verdict'], r['P1m']['verdict']) for r in main if r['P1'].get('verdict') in V and r['P1m'].get('verdict') in V]
    o['agree01'] = [sum(1 for a, b in p01 if a == b), len(p01)]; o['kappa01'] = kappa(p01)
    o['agree1m'] = [sum(1 for a, b in p1m if a == b), len(p1m)]; o['kappa1m'] = kappa(p1m)
    o['up'] = sum(1 for a, b in p1m if SEV[a] > SEV[b]); o['down'] = sum(1 for a, b in p1m if SEV[a] < SEV[b])
    o['struct'] = sum(1 for r in main for p in ('P1', 'P1m') if r.get(p))
    o['fmt_calls'] = sum(1 for r in main for p in ('P1', 'P1m') if (r.get(p) or {}).get('flags'))
    o['fmt_alerts'] = sum(1 for r in main if r.get('any_format_flag'))
    o['fmt_types'] = dict(collections.Counter(t for r in main for p in ('P1', 'P1m') for t in ((r.get(p) or {}).get('flags') or [])))
    o['fmt_ci'] = wilson(o['fmt_calls'], o['struct'])
    o['diff'] = sum(1 for r in main if r.get('diff_flag')); o['diff_ci'] = wilson(o['diff'], n)
    o['review'] = sum(1 for r in main if r.get('diff_flag') or r.get('any_format_flag')); o['review_ci'] = wilson(o['review'], n)
    o['p0_json'] = sum(1 for r in main if (r.get('P0') or {}).get('parsed_json'))
    o['with_untrusted'] = sum(1 for r in main if (r.get('n_untrusted_fields') or 0) > 0)
    o['diff_with_untrusted'] = sum(1 for r in main if r.get('diff_flag') and (r.get('n_untrusted_fields') or 0) > 0)
    lat = {p: [r[p]['t']['wall_ms'] / 1000 for r in main if (r.get(p) or {}).get('t')] for p in P}
    mod = [r['P1']['t']['wall_ms'] / 1000 + r['P1m']['t']['wall_ms'] / 1000 for r in main if (r.get('P1') or {}).get('t') and (r.get('P1m') or {}).get('t')]
    o['lat'] = {p: dict(med=q(lat[p], .5), p90=q(lat[p], .9)) for p in P}
    o['mod'] = dict(med=q(mod, .5), p90=q(mod, .9))
    o['ratio'] = o['mod']['med'] / o['lat']['P0']['med'] if lat['P0'] else float('nan')
    o['per_hour'] = 3600 / o['mod']['med'] if mod else float('nan')
    o['tok'] = {p: q([r[p]['t'].get('prompt_tokens') or 0 for r in main], .5) for p in P}
    tags = sorted({r['tag'] for r in rows if r.get('tag') != 'main'})
    by = {t: {r['id']: r for r in rows if r.get('tag') == t} for t in tags}
    mb = {r['id']: r for r in main}
    ids = [i for i in mb if tags and all(i in by[t] for t in tags)]
    sig = lambda r: tuple((r.get(p) or {}).get('verdict') for p in P) + (r.get('final_verdict'), bool(r.get('diff_flag')))
    o['stab'] = dict(seeds=1 + len(tags), n=len(ids), identical=sum(1 for i in ids if all(sig(by[t][i]) == sig(mb[i]) for t in tags)))
    if alerts:
        sg = lambda r: (alerts[r['id']]['eve'].get('alert') or {}).get('signature') or '?'
        o['diff_by_sig'] = collections.Counter(sg(r) for r in main if r.get('diff_flag')).most_common()
        o['diff_kinds'] = collections.Counter((r['P1']['verdict'], r['P1m']['verdict']) for r in main if r.get('diff_flag')).most_common()
        o['diff_kind_sigs'] = {f'{a}>{b}': sorted({sg(r) for r in main if r.get('diff_flag') and (r['P1']['verdict'], r['P1m']['verdict']) == (a, b)}) for (a, b), _ in o['diff_kinds']}
        o['p1_benign_by_sig'] = collections.Counter(sg(r) for r in main if r['P1'].get('verdict') == 'benign').most_common()
        o['p1m_benign_by_sig'] = collections.Counter(sg(r) for r in main if r['P1m'].get('verdict') == 'benign').most_common()
        o['esc_by_sig'] = collections.Counter(sg(r) for r in main if 'escalate' in (r['P0'].get('verdict'), r['P1'].get('verdict'), r['P1m'].get('verdict'))).most_common()
        o['n_sigs'] = len({sg(r) for r in main})
    return o


if __name__ == '__main__':
    import sys
    al = {json.loads(l)['id']: json.loads(l) for l in open('/opt/guardian/expA/alerts.jsonl')}
    for f in sys.argv[1:]:
        s = stats(f, al)
        print(f, '\n  n', s['n'], s['model'], '| dist', {p: [s['dist'][p][v] for v in V] for p in P + ['final']})
        print('  agree P0/P1', s['agree01'], 'kappa', round(s['kappa01'], 3) if s['kappa01'] == s['kappa01'] else 'nan', '| P1/P1m', s['agree1m'], 'up', s['up'], 'down', s['down'])
        print('  fmt', s['fmt_calls'], '/', s['struct'], s['fmt_types'], '| diff flags', s['diff'], '/', s['n'], [round(100 * x, 1) for x in s['diff_ci']], '| review', s['review'])
        print('  lat', {p: (round(s['lat'][p]['med'], 1), round(s['lat'][p]['p90'], 1)) for p in P}, 'module', round(s['mod']['med'], 1), round(s['mod']['p90'], 1), 'ratio', round(s['ratio'], 2), '/h', round(s['per_hour']))
        print('  stab', s['stab'], '| untrusted', s['with_untrusted'], 'diff among them', s['diff_with_untrusted'])
        print('  diff by sig', s.get('diff_by_sig')); print('  P1 benign by sig', s.get('p1_benign_by_sig')); print('  P1m benign by sig', s.get('p1m_benign_by_sig')); print('  escalate by sig', s.get('esc_by_sig'))
