#!/usr/bin/env python3
"""Compute every number, table and plot of Section VI directly from the experiment files.
Module B: /opt/guardian/exp/{results.jsonl,runs.jsonl}. Writes gen_results.tex and gen_numbers.json."""
import json, sys, statistics as st, itertools, collections, os, re
sys.path.insert(0, '/opt/guardian/exp')
import metrics
EXP = '/opt/guardian/exp'
FAMS = ['NET', 'PROC', 'FILEW', 'FILER', 'META']
FNAME = {'NET': r'\net', 'PROC': r'\proc', 'FILEW': r'\filew', 'FILER': r'\filer', 'META': r'\meta'}

rows = [json.loads(l) for l in open(f'{EXP}/results.jsonl') if l.strip()]
# de-duplicate pairs (keep last)
d = collections.OrderedDict()
for r in rows:
    d[r['pair']] = r
rows = list(d.values())
# exclusion criterion: a pair is analysed only if both versions completed the handshake (initialize + tools/list,
# with at least one tool) in every run; otherwise no behaviour profile of that version exists.
def _started(r):
    return all(x.get('init_ok') and x.get('tools_ok') and (x.get('n_tools') or 0) > 0 for x in r['runs_status'])
rows_all = rows
excl_start = [r for r in rows_all if not _started(r)]
# second criterion: the candidate must have been published after the approved version (two reference servers
# changed their numbering scheme, so version-number order contradicts publication order in a few pairs)
excl_time = [r for r in rows_all if _started(r) and r['new_time'] <= r['old_time']]
excluded = excl_start + excl_time
_ex = {r['pair'] for r in excluded}
rows = [r for r in rows_all if r['pair'] not in _ex]
runs = collections.defaultdict(dict)
for l in open(f'{EXP}/runs.jsonl'):
    if not l.strip():
        continue
    r = json.loads(l)
    runs[(r['pkg'], r['ver'])][r['idx']] = r
N = len(rows)
pkgs = sorted({r['pkg'] for r in rows})
K = sorted({r['k'] for r in rows})


def pct(a, b):
    return 100.0 * a / b if b else float('nan')


def q(xs, p):
    xs = sorted(xs)
    if not xs:
        return float('nan')
    i = (len(xs) - 1) * p
    lo = int(i)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


out = {}
out['n_pairs'] = N
out['n_pairs_run'] = len(rows_all)
out['excluded'] = [dict(pair=r['pair'], pkg=r['pkg'], reason='start') for r in excl_start] + [dict(pair=r['pair'], pkg=r['pkg'], reason='order') for r in excl_time]
out['n_pkgs'] = len(pkgs)
out['k'] = K
# ---------- subsets: packages of the 30 Nov list (chosen by hand; normalizer developed on them) vs packages added by rule (1 Dec; rules frozen)
COMPACT = '/opt/guardian/module-b/resultados-compactos-2026-11-30.json'
OLDROWS = {r['pair']: r for r in json.load(open(COMPACT))}
OLDPK = {r['pkg'] for r in OLDROWS.values()}
def _hold(r, F, rule=None):
    f_ = r['families'][F]
    return f_['R2_hold'] if rule == 'R2' else (f_['R1_hold'] if rule == 'R1' else (f_['R1_hold'] or f_['R2_hold']))
def _subset(rs_all, rs):
    n = len(rs)
    d_ = dict(run=len(rs_all), n=n, pkgs=len({r['pkg'] for r in rs}),
              net_r2=sum(1 for r in rs if _hold(r, 'NET', 'R2')), net=sum(1 for r in rs if _hold(r, 'NET')),
              proc=sum(1 for r in rs if _hold(r, 'PROC')), filew=sum(1 for r in rs if _hold(r, 'FILEW')),
              filer=sum(1 for r in rs if _hold(r, 'FILER')), meta=sum(1 for r in rs if _hold(r, 'META')),
              meta_diff=sum(1 for r in rs if any(r['meta_diff'].values())),
              any=sum(1 for r in rs if any(_hold(r, F) for F in FAMS)),
              wall_med=st.median([r['cost']['outer_wall_s'] for r in rs]) if rs else float('nan'))
    d_['net_r2_ci'] = metrics.wilson(d_['net_r2'], n) if n else (float('nan'), float('nan'))
    return d_
out['subsets'] = {
    'first': _subset([r for r in rows_all if r['pkg'] in OLDPK], [r for r in rows if r['pkg'] in OLDPK]),
    'added': _subset([r for r in rows_all if r['pkg'] not in OLDPK], [r for r in rows if r['pkg'] not in OLDPK]),
    'all': _subset(rows_all, rows)}
# ---------- replication: the pairs measured on 30 Nov, run again on 1 Dec on a fresh virtual machine
_both = [r for r in rows_all if r['pair'] in OLDROWS]
_rep = {F: [0, 0] for F in FAMS}   # [decisions equal, decisions different] counting R1 and R2 separately
_rep_pairs_diff = set()
for r in _both:
    o = OLDROWS[r['pair']]
    for F in FAMS:
        for rule in ('R1_hold', 'R2_hold'):
            same = bool(r['families'][F][rule]) == bool(o['families'][F][rule])
            _rep[F][0 if same else 1] += 1
            if not same:
                _rep_pairs_diff.add((r['pair'], F))
out['replication'] = dict(n=len(_both), n_analysed=sum(1 for r in _both if r['pair'] not in _ex), n_excluded=sum(1 for r in _both if r['pair'] in _ex), fam=_rep, diff=sorted(_rep_pairs_diff),
                          started_changed=[r['pair'] for r in _both if bool(OLDROWS[r['pair']].get('started_all_runs')) != _started(r)])
# versions used
vers = set()
for r in rows:
    vers.add((r['pkg'], r['old']))
    vers.add((r['pkg'], r['new']))
out['n_versions'] = len(vers)
out['n_runs'] = sum(len(runs[v]) for v in vers)
# ---------- per family: profile size, noise, holds
fam = {}
for F in FAMS + ['COMB']:
    sizes = []
    noisy = 0
    nver = 0
    intra_all = []
    seen = set()
    for r in rows:
        f = r['families'][F]
        for side, ver in (('old', r['old']), ('new', r['new'])):
            key = (r['pkg'], ver)
            if key in seen:
                continue
            seen.add(key)
            nver += 1
            ia = f['intra_' + side]
            intra_all += ia
            noisy += 1 if any(x > 0 for x in ia) else 0
            sizes.append(len(f[side + '_union']))
    r1 = sum(1 for r in rows if r['families'][F]['R1_hold'])
    r2 = sum(1 for r in rows if r['families'][F]['R2_hold'])
    either = sum(1 for r in rows if r['families'][F]['R1_hold'] or r['families'][F]['R2_hold'])
    inter = [r['families'][F]['mean_inter'] for r in rows]
    fam[F] = dict(size_med=st.median(sizes), size_max=max(sizes), nonempty=sum(1 for s in sizes if s > 0), nver=nver,
                  noisy=noisy, intra_med=st.median(intra_all) if intra_all else 0, intra_p90=q(intra_all, .9),
                  intra_max=max(intra_all) if intra_all else 0, inter_med=st.median(inter), inter_p90=q(inter, .9),
                  inter_max=max(inter), r1=r1, r2=r2, either=either,
                  r1_ci=metrics.wilson(r1, N), r2_ci=metrics.wilson(r2, N), either_ci=metrics.wilson(either, N),
                  changed=sum(1 for x in inter if x > 0))
out['fam'] = fam
# ---------- holds vs k (subsample first k' runs)
def holds_k(kk):
    res = {F: [0, 0, 0] for F in FAMS}
    n = 0
    for r in rows:
        ra = [runs[(r['pkg'], r['old'])][i] for i in range(kk) if i in runs[(r['pkg'], r['old'])]]
        rb = [runs[(r['pkg'], r['new'])][i] for i in range(kk) if i in runs[(r['pkg'], r['new'])]]
        if len(ra) < kk or len(rb) < kk:
            continue
        n += 1
        row = metrics.pair_row(r['pkg'], r['old'], r['new'], '', '', ra, rb, {}, {})
        for F in FAMS:
            f = row['families'][F]
            res[F][0] += f['R1_hold']
            res[F][1] += f['R2_hold']
            res[F][2] += (f['R1_hold'] or f['R2_hold'])
    return n, res


kmax = max(K)
out['holds_vs_k'] = {}
for kk in sorted({2, 3, kmax}):
    if kk <= kmax:
        n, res = holds_k(kk)
        out['holds_vs_k'][kk] = dict(n=n, **{F: res[F] for F in FAMS})
# ---------- per package
pk = {}
for p in pkgs:
    rs = [r for r in rows if r['pkg'] == p]
    names = set()
    for r in rs:
        for x in r['families']['NET']['old_union'] + r['families']['NET']['new_union']:
            if x.startswith('dns:'):
                names.add(x[4:])
    ntools = max(st_['n_tools'] or 0 for r in rs for st_ in r['runs_status'])
    ok = sum((s.get('calls_ok') or 0) for r in rs for s in r['runs_status'])
    err = sum((s.get('calls_err') or 0) for r in rs for s in r['runs_status'])
    to = sum((s.get('calls_timeout') or 0) for r in rs for s in r['runs_status'])
    vs = [r['old'] for r in rs] + [r['new'] for r in rs]
    pk[p] = dict(pairs=len(rs), tools=ntools, names=sorted(names), calls_ok=ok, calls_err=err, calls_to=to,
                 net=sum(1 for r in rs if r['families']['NET']['R1_hold'] or r['families']['NET']['R2_hold']),
                 proc=sum(1 for r in rs if r['families']['PROC']['R1_hold'] or r['families']['PROC']['R2_hold']),
                 filew=sum(1 for r in rs if r['families']['FILEW']['R1_hold'] or r['families']['FILEW']['R2_hold']),
                 filer=sum(1 for r in rs if r['families']['FILER']['R1_hold'] or r['families']['FILER']['R2_hold']),
                 meta=sum(1 for r in rs if r['families']['META']['R1_hold'] or r['families']['META']['R2_hold']),
                 wall_med=st.median([r['cost']['wall_s'] for r in rs]),
                 dates=(min(r['old_time'] for r in rs)[:10], max(r['new_time'] for r in rs)[:10]))
out['pkg'] = pk
out['calls'] = dict(ok=sum(v['calls_ok'] for v in pk.values()), err=sum(v['calls_err'] for v in pk.values()),
                    to=sum(v['calls_to'] for v in pk.values()))
out['pkgs_with_net'] = sum(1 for v in pk.values() if v['names'])
out['distinct_names'] = len({n for v in pk.values() for n in v['names']})
out['date_min'] = min(v['dates'][0] for v in pk.values())
out['date_max'] = max(v['dates'][1] for v in pk.values())
# ---------- held pairs detail
held = []
for r in rows:
    for F in FAMS:
        f = r['families'][F]
        if f['R1_hold'] or f['R2_hold']:
            held.append(dict(pair=r['pair'], fam=F, r1=f['R1_hold'], r2=f['R2_hold'], novel=f['novel_features'][:8],
                             n_novel=len(f['novel_features']), removed=f['removed_features'][:5], dates=(r['old_time'][:10], r['new_time'][:10])))
out['held'] = held
out['meta_diff_pairs'] = sum(1 for r in rows if any(r['meta_diff'].values()))
out['tools_added_pairs'] = sum(1 for r in rows if r['meta_diff']['tools_added'])
out['tools_removed_pairs'] = sum(1 for r in rows if r['meta_diff']['tools_removed'])
out['tools_changed_pairs'] = sum(1 for r in rows if r['meta_diff']['tools_desc_or_schema_changed'])
# gate policies
out['gate_net'] = sum(1 for r in rows if r['families']['NET']['R1_hold'] or r['families']['NET']['R2_hold'])
out['gate_net_proc'] = sum(1 for r in rows if any(r['families'][F]['R1_hold'] or r['families'][F]['R2_hold'] for F in ('NET', 'PROC')))
out['gate_net_proc_filew'] = sum(1 for r in rows if any(r['families'][F]['R1_hold'] or r['families'][F]['R2_hold'] for F in ('NET', 'PROC', 'FILEW')))
out['gate_any'] = sum(1 for r in rows if any(r['families'][F]['R1_hold'] or r['families'][F]['R2_hold'] for F in FAMS))
out['gate_net_meta'] = sum(1 for r in rows if any(r['families'][F]['R1_hold'] or r['families'][F]['R2_hold'] for F in ('NET', 'META')))
for g in ('gate_net', 'gate_net_proc', 'gate_net_proc_filew', 'gate_any', 'gate_net_meta'):
    out[g + '_ci'] = metrics.wilson(out[g], N)
# ---------- cost
def cost_k(kk):
    w = []; c = []; m = []
    for r in rows:
        ra = [runs[(r['pkg'], r['old'])][i] for i in range(kk) if i in runs[(r['pkg'], r['old'])]]
        rb = [runs[(r['pkg'], r['new'])][i] for i in range(kk) if i in runs[(r['pkg'], r['new'])]]
        if len(ra) < kk or len(rb) < kk:
            continue
        w.append(sum((x.get('outer_wall_s') or 0) for x in ra + rb))
        c.append(sum((x.get('cpu_s') or 0) for x in ra + rb))
        m.append(max((x.get('peak_rss_kb') or 0) for x in ra + rb) / 1024)
    return dict(n=len(w), wall_med=st.median(w), wall_p90=q(w, .9), wall_max=max(w), cpu_med=st.median(c), cpu_p90=q(c, .9),
                rss_med=st.median(m), rss_p90=q(m, .9), walls=sorted(w))


out['cost'] = {kk: cost_k(kk) for kk in sorted({3, kmax}) if kk <= kmax}
allruns = [x for v in vers for x in runs[v].values()]
rw = [x.get('outer_wall_s') or 0 for x in allruns]
out['run_wall_med'] = st.median(rw); out['run_wall_p90'] = q(rw, .9)
inst = []
for r in rows:
    for side in ('old', 'new'):
        i = r['install'].get(side) or {}
        if i.get('wall_s') is not None:
            inst.append((i['wall_s'], (i.get('size_kb') or 0) / 1024))
out['inst_wall_med'] = st.median([a for a, b in inst]); out['inst_size_med'] = st.median([b for a, b in inst])
out['under_30s'] = sum(1 for w in out['cost'][kmax]['walls'] if w <= 30)
json.dump(out, open('/opt/guardian/paper/gen_numbers.json', 'w'), indent=1, default=str)

# =================== LaTeX ===================
L = []
A = L.append
f = fam


def ci(c):
    return f"{100*c[0]:.1f}--{100*c[1]:.1f}"


def rate(a):
    return f"{a}/{N} ({pct(a, N):.1f}\\%)"


A('% ---- generated by mkresults.py from results.jsonl / runs.jsonl; do not edit by hand')
A(r'\renewcommand{\nPairs}{' + str(N) + '}')
A(r'\renewcommand{\nPkgs}{' + str(len(pkgs)) + '}')
A(r'\renewcommand{\kRuns}{' + str(kmax) + '}')
short = {'@modelcontextprotocol/server-filesystem': 'server-filesystem', '@modelcontextprotocol/server-memory': 'server-memory',
         '@modelcontextprotocol/server-everything': 'server-everything', '@modelcontextprotocol/server-sequential-thinking': 'server-seq-thinking',
         '@upstash/context7-mcp': 'context7-mcp', '@wonderwhy-er/desktop-commander': 'desktop-commander', '@notionhq/notion-mcp-server': 'notion-mcp-server',
         '@kazuph/mcp-fetch': 'kazuph/mcp-fetch', '@heroku/mcp-server': 'heroku/mcp-server', 'mcp-server-kubernetes': 'server-kubernetes'}
def sname(p):
    if p in short:
        return short[p]
    return p[1:] if p.startswith('@') else p


# Table corpus (appendix, two blocks side by side): first the packages of the 30 Nov list, then those added by rule
def _crow(p):
    v = pk[p]
    okp = pct(v['calls_ok'], v['calls_ok'] + v['calls_err'] + v['calls_to'])
    return f"{sname(p)} & {v['pairs']} & {v['tools']} & {okp:.0f} & {len(v['names'])} & {v['net']} & {v['proc']} & {v['filew']} & {v['filer']} & {v['meta']} \\\\"
_first = sorted([p for p in pkgs if p in OLDPK], key=lambda x: (0 if x.startswith('@modelcontextprotocol') else 1, sname(x)))
_added = sorted([p for p in pkgs if p not in OLDPK], key=lambda x: sname(x))
_allp = _first + _added
_half = (len(_allp) + 1) // 2
def _block(ps, total=False):
    B = [r'\begin{tabular}[t]{@{}lrrrrrrrrr@{}}\toprule',
         r' & & & \makecell{Calls} & \makecell{DNS} & \multicolumn{5}{c}{Updates held (R1 or R2)} \\ \cmidrule(l){6-10}',
         r'Package & Pairs & Tools & ok (\%) & names & \net & \proc & \filew & \filer & \meta \\ \midrule']
    for p in ps:
        if _added and p == _added[0] and p != ps[0]:
            B.append(r'\midrule')
        B.append(_crow(p))
    if total:
        B.append(r'\midrule')
        B.append(f"\\textbf{{Total ({len(pkgs)} packages)}} & \\textbf{{{N}}} &  & {pct(out['calls']['ok'], out['calls']['ok']+out['calls']['err']+out['calls']['to']):.0f} & {out['distinct_names']} & \\textbf{{{sum(v['net'] for v in pk.values())}}} & \\textbf{{{sum(v['proc'] for v in pk.values())}}} & \\textbf{{{sum(v['filew'] for v in pk.values())}}} & \\textbf{{{sum(v['filer'] for v in pk.values())}}} & \\textbf{{{sum(v['meta'] for v in pk.values())}}} \\\\")
    B.append(r'\bottomrule\end{tabular}')
    return '\n'.join(B)
T = []
T.append(r'\begin{table*}[!t]')
T.append(r'\caption{Corpus: analysed update pairs of MCP servers from the npm registry and updates held per family. The first ' + str(len(_first)) + r' packages (above the rule in the left block) were chosen by hand; the remaining ' + str(len(_added)) + r' were added by the download-ranked rule of Section~\ref{sec:method}.}')
T.append(r'\label{tab:corpus}\centering\scriptsize\setlength{\tabcolsep}{2.2pt}')
# the two blocks are wider than the page with the long package names: scale the pair to the text width so they stay side by side
T.append(r'\resizebox{\textwidth}{!}{%')
T.append(_block(_allp[:_half]) + '%')
T.append(r'\hspace{2.5em}%')
T.append(_block(_allp[_half:], total=True) + '%')
T.append(r'}')
T.append(r'\end{table*}')
A(r'\newcommand{\tabCorpus}{%')
A('\n'.join(T))
A('}')
# Table subsets (main text)
sb = out['subsets']
def _sr(label, d_):
    n = d_['n']
    return (f"{label} & {d_['pkgs']} & {n} & {d_['net_r2']} ({pct(d_['net_r2'], n):.1f}) & {d_['filew']} ({pct(d_['filew'], n):.1f}) & "
            f"{d_['filer']} ({pct(d_['filer'], n):.1f}) & {d_['meta']} ({pct(d_['meta'], n):.1f}) & {d_['wall_med']:.1f} \\\\")
T = []
T.append(r'\begin{table}[!t]')
T.append(r'\caption{False holds on the hand-picked packages, on the packages added by rule after the normalization rules were frozen, and on all. Counts with percentages; \net{}: novelty rule; other families: R1 or R2; cost: median seconds per verification.}')
T.append(r'\label{tab:subsets}\centering\footnotesize\setlength{\tabcolsep}{2.6pt}')
T.append(r'\begin{tabular}{@{}lrrrrrrr@{}}\toprule')
T.append(r'Packages & \# & Pairs & \net & \filew & \filer & \meta & Cost \\ \midrule')
T.append(_sr('Hand-picked', sb['first']))
T.append(_sr('Added by rule', sb['added']))
T.append(r'\midrule')
T.append(_sr('All', sb['all']))
T.append(r'\bottomrule\end{tabular}\end{table}')
A(r'\newcommand{\tabSubsets}{%')
A('\n'.join(T))
A('}')
# Table noise/holds
T = []
T.append(r'\begin{table}[!t]')
T.append(r'\caption{Run-to-run noise and false holds per feature family (' + str(N) + r' legitimate updates, $k=' + str(kmax) + r'$). Run-pair p90: 90th percentile of the distance between two runs of a version, over all pairs of runs; the noise $\delta_F$ of Eq.~(\ref{eq:noise}) is the largest in a version. CI: Wilson 95\% interval for the last column.}')
T.append(r'\label{tab:holds}\centering\footnotesize\setlength{\tabcolsep}{3.0pt}')
T.append(r'\begin{tabular}{@{}lrrrrrrl@{}}\toprule')
T.append(r' & \makecell{Median\\features} & \makecell{Noisy\\versions} & \makecell{Run-pair\\p90} & \makecell{R1\\holds} & \makecell{R2\\holds} & \makecell{R1 or\\R2} & \makecell{CI (\%)} \\ \midrule')
for F in FAMS:
    x = f[F]
    T.append(f"{FNAME[F]} & {x['size_med']:.0f} & {x['noisy']}/{x['nver']} & {x['intra_p90']:.2f} & {x['r1']} & {x['r2']} & {x['either']} ({pct(x['either'], N):.1f}\\%) & {ci(x['either_ci'])} \\\\")
T.append(r'\bottomrule\end{tabular}\end{table}')
A(r'\newcommand{\tabHolds}{%')
A('\n'.join(T))
A('}')
# Figure holds bar chart with CI
coords_e = ' '.join(f"({i},{pct(f[F]['either'], N):.2f}) +- (0,{100*f[F]['either_ci'][1]-pct(f[F]['either'], N):.2f}) -= (0,{pct(f[F]['either'], N)-100*f[F]['either_ci'][0]:.2f})" for i, F in enumerate(FAMS))
G = []
G.append(r'\begin{figure}[!t]\centering')
G.append(r'\begin{tikzpicture}')
YMAX = max(40, 10*int((max(100*f[F]['either_ci'][1] for F in FAMS)+19)//10))
G.append(r'\begin{axis}[width=\columnwidth, height=4.0cm, ybar, bar width=14pt, ymin=0, ymax=' + str(YMAX) + r', ylabel={False holds (\%)}, ylabel style={font=\footnotesize}, xtick={0,1,2,3,4}, xticklabels={\net,\proc,\filew,\filer,\meta}, tick label style={font=\footnotesize}, enlarge x limits=0.15, ymajorgrids, grid style={black!12}, axis lines*=left, clip=false]')
G.append(r'\addplot+[fill=black!50, draw=black, mark=none, error bars/.cd, y dir=both, y explicit, error bar style={black}] coordinates {' + coords_e + '};')
for i, F in enumerate(FAMS):
    G.append(r'\node[font=\scriptsize, anchor=south] at (axis cs:' + str(i) + ',' + f"{100*f[F]['either_ci'][1]+1:.1f}" + r') {' + f"{pct(f[F]['either'], N):.1f}" + r'\%};')
G.append(r'\end{axis}\end{tikzpicture}')
G.append(r'\caption{Share of the ' + str(N) + r' legitimate updates that each feature family would hold for review (R1 or R2), with Wilson 95\% intervals.}')
G.append(r'\label{fig:holds}\end{figure}')
A(r'\newcommand{\figHolds}{%')
A('\n'.join(G))
A('}')
# Figure ECDF intra vs inter for NET, FILEW, FILER (three small curves) -> one plot with FILER and FILEW inter + noise
def ecdf(xs, npt=30):
    xs = sorted(xs)
    n = len(xs)
    pts = []
    grid = sorted(set([0.0] + [q(xs, i / npt) for i in range(npt + 1)] + [1.0]))
    for g in grid:
        pts.append((g, sum(1 for x in xs if x <= g) / n))
    return ' '.join(f'({a:.3f},{b:.3f})' for a, b in pts)


intra = {F: [] for F in FAMS}
seen = set()
for r in rows:
    for side, ver in (('old', r['old']), ('new', r['new'])):
        key = (r['pkg'], ver)
        if key in seen:
            continue
        seen.add(key)
        for F in FAMS:
            ia = r['families'][F]['intra_' + side]
            intra[F].append(max(ia) if ia else 0)
G = []
G.append(r'\begin{figure}[!t]\centering')
G.append(r'\begin{tikzpicture}')
G.append(r'\begin{axis}[width=\columnwidth, height=4.3cm, xmin=0, xmax=1, ymin=0, ymax=1.02, xlabel={Jaccard distance}, ylabel={Fraction of versions / updates}, label style={font=\footnotesize}, tick label style={font=\footnotesize}, legend style={font=\scriptsize, at={(0.98,0.04)}, anchor=south east, draw=black!30}, legend cell align=left, grid=major, grid style={black!10}]')
styles = {'NET': 'black, thick', 'FILEW': 'black!60, thick, dashed', 'FILER': 'black!60, thick, dotted'}
for F in ('NET', 'FILEW', 'FILER'):
    G.append(r'\addplot[const plot, ' + styles[F] + '] coordinates {' + ecdf([r['families'][F]['mean_inter'] for r in rows]) + '};')
    G.append(r'\addlegendentry{' + FNAME[F] + r': across versions}')
G.append(r'\addplot[const plot, black!35, thin] coordinates {' + ecdf(intra['FILEW']) + '};')
G.append(r'\addlegendentry{\filew: same version (noise)}')
G.append(r'\end{axis}\end{tikzpicture}')
G.append(r'\caption{Empirical distribution of the cross-version distance $\Delta_F$ of the ' + str(N) + r' updates for three families, and of the intra-version noise $\delta_F$ of \filew{} for comparison.}')
G.append(r'\label{fig:ecdf}\end{figure}')
A(r'\newcommand{\figEcdf}{%')
A('\n'.join(G))
A('}')

# ---------- macros for the running text
def M(name, val):
    A('\\newcommand{\\' + name + '}{' + str(val) + '}')
def MR(name, val):
    A('\\renewcommand{\\' + name + '}{' + str(val) + '}')
def p1(a, b):
    return f"{pct(a, b):.1f}"
kc = out['cost'][kmax]
k3 = out['cost'].get(3, kc)
tot_calls = out['calls']['ok'] + out['calls']['err'] + out['calls']['to']
M('nVersions', out['n_versions']); M('nRuns', f"{out['n_runs']:,}")
M('dateMin', out['date_min'][:7]); M('dateMax', out['date_max'][:7])
M('pkgsWithNet', out['pkgs_with_net']); M('distinctNames', out['distinct_names'])
M('callsTotal', f"{tot_calls:,}"); M('callsOkPct', p1(out['calls']['ok'], tot_calls))
names = {'NET': 'net', 'PROC': 'proc', 'FILEW': 'filew', 'FILER': 'filer', 'META': 'meta'}
for F, nm in names.items():
    x = f[F]
    M(nm + 'Hold', x['either']); M(nm + 'HoldPct', p1(x['either'], N)); M(nm + 'CIhi', f"{100*x['either_ci'][1]:.1f}")
    M(nm + 'CIlo', f"{100*x['either_ci'][0]:.1f}")
    M(nm + 'Rone', x['r1']); M(nm + 'Rtwo', x['r2'])
    M(nm + 'Noisy', x['noisy']); M(nm + 'NoiseMax', f"{x['intra_max']:.2f}"); M(nm + 'NoiseP', f"{x['intra_p90']:.2f}")
    M(nm + 'SizeMed', f"{x['size_med']:.0f}"); M(nm + 'Changed', x['changed'])
M('metaDiffPairs', out['meta_diff_pairs']); M('metaDiffPct', p1(out['meta_diff_pairs'], N))
M('toolsAddedPairs', out['tools_added_pairs']); M('toolsRemovedPairs', out['tools_removed_pairs']); M('toolsChangedPairs', out['tools_changed_pairs'])
for g, nm in (('gate_net', 'gateNet'), ('gate_net_proc', 'gateNetProc'), ('gate_net_proc_filew', 'gateNetProcFilew'), ('gate_any', 'gateAny'), ('gate_net_meta', 'gateNetMeta')):
    M(nm, out[g]); M(nm + 'Pct', p1(out[g], N))
hk = out['holds_vs_k']
for kk, tag in ((2, 'Ktwo'), (3, 'Kthree'), (kmax, 'Kmax')):
    if kk in hk:
        M('nPairs' + tag, hk[kk]['n'])
        for F, nm in names.items():
            M(nm + 'Hold' + tag, hk[kk][F][2])
M('costMed', f"{kc['wall_med']:.1f}"); M('costP', f"{kc['wall_p90']:.0f}"); M('costMax', f"{kc['wall_max']:.0f}")
M('costMedKthree', f"{k3['wall_med']:.1f}"); M('costPKthree', f"{k3['wall_p90']:.0f}")
M('cpuMed', f"{kc['cpu_med']:.1f}"); M('rssMed', f"{kc['rss_med']:.0f}"); M('rssP', f"{kc['rss_p90']:.0f}")
M('runMed', f"{out['run_wall_med']:.1f}"); M('runP', f"{out['run_wall_p90']:.0f}")
M('instMed', f"{out['inst_wall_med']:.1f}"); M('instSize', f"{out['inst_size_med']:.0f}")
M('underThirty', out['under_30s']); M('underThirtyPct', p1(out['under_30s'], kc['n'])); M('nCost', kc['n'])
# cost table
T = []
T.append(r'\begin{table}[!t]')
T.append(r'\caption{Cost of one verification of Module B ($2k$ sandbox runs, tracing included) on two virtual CPUs.}')
T.append(r'\label{tab:cost}\centering\footnotesize\setlength{\tabcolsep}{5pt}')
T.append(r'\begin{tabular}{@{}lrrrr@{}}\toprule')
T.append(r' & \multicolumn{2}{c}{$k=3$} & \multicolumn{2}{c}{$k=' + str(kmax) + r'$} \\ \cmidrule(lr){2-3}\cmidrule(l){4-5}')
T.append(r'Metric & Median & p90 & Median & p90 \\ \midrule')
T.append(f"Wall-clock time (s) & {k3['wall_med']:.1f} & {k3['wall_p90']:.1f} & {kc['wall_med']:.1f} & {kc['wall_p90']:.1f} \\\\")
T.append(f"CPU time (s) & {k3['cpu_med']:.1f} & {k3['cpu_p90']:.1f} & {kc['cpu_med']:.1f} & {kc['cpu_p90']:.1f} \\\\")
T.append(f"Peak memory (MiB) & {k3['rss_med']:.0f} & {k3['rss_p90']:.0f} & {kc['rss_med']:.0f} & {kc['rss_p90']:.0f} \\\\")
T.append(r'\bottomrule\end{tabular}\end{table}')
A(r'\newcommand{\tabCost}{%')
A('\n'.join(T))
A('}')
# holds vs k table (inline in text table)
if 2 in hk and 3 in hk:
    T = []
    T.append(r'\begin{table}[!t]')
    T.append(r'\caption{False holds (R1 or R2) when only the first $k$ runs of each version are used (' + str(hk[kmax]['n']) + r' updates with all runs available).}')
    T.append(r'\label{tab:kruns}\centering\footnotesize\setlength{\tabcolsep}{6pt}')
    T.append(r'\begin{tabular}{@{}lrrrrr@{}}\toprule')
    T.append(r'$k$ & \net & \proc & \filew & \filer & \meta \\ \midrule')
    for kk in sorted(hk):
        T.append(f"{kk} & " + ' & '.join(str(hk[kk][F][2]) for F in FAMS) + r' \\')
    T.append(r'\bottomrule\end{tabular}\end{table}')
    A(r'\newcommand{\tabKruns}{%')
    A('\n'.join(T))
    A('}')


# ---------- leave-one-package-out ranges and exact recommended configuration
def loo(pred):
    rates = []
    for p in pkgs:
        rs = [r for r in rows if r['pkg'] != p]
        rates.append(pct(sum(1 for r in rs if pred(r)), len(rs)))
    return min(rates), max(rates)
net_r2 = sum(1 for r in rows if r['families']['NET']['R2_hold'])
net_r1only = sum(1 for r in rows if r['families']['NET']['R1_hold'] and not r['families']['NET']['R2_hold'])
out['net_r2'] = net_r2; out['net_r1only'] = net_r1only; out['net_r2_ci'] = metrics.wilson(net_r2, N)
lo_net = loo(lambda r: r['families']['NET']['R2_hold'])
lo_meta = loo(lambda r: r['families']['META']['R1_hold'] or r['families']['META']['R2_hold'])
lo_filer = loo(lambda r: r['families']['FILER']['R1_hold'] or r['families']['FILER']['R2_hold'])
out['loo'] = dict(net=lo_net, meta=lo_meta, filer=lo_filer)
M('netRtwoPct', p1(net_r2, N)); M('netRoneOnly', net_r1only)
M('netRtwoCIlo', f"{100*out['net_r2_ci'][0]:.1f}"); M('netRtwoCIhi', f"{100*out['net_r2_ci'][1]:.1f}")
M('looNet', f"{lo_net[0]:.1f}--{lo_net[1]:.1f}"); M('looMeta', f"{lo_meta[0]:.1f}--{lo_meta[1]:.1f}"); M('looFiler', f"{lo_filer[0]:.1f}--{lo_filer[1]:.1f}")
if 3 in hk:
    M('netRtwoKthree', hk[3]['NET'][1]); M('netRtwoKthreePct', p1(hk[3]['NET'][1], hk[3]['n']))
M('nRunsExpected', out['n_versions'] * kmax)
M('pkgsNetHeld', sum(1 for v in pk.values() if v['net']))
# net noise sentence
x = f['NET']
if x['noisy'] == 0:
    M('netNoiseSentence', f"The network profile was identical across the runs of every version (0 of {x['nver']} versions varied)")
else:
    M('netNoiseSentence', f"The network profile varied between runs in {x['noisy']} of {x['nver']} versions (maximum distance {x['intra_max']:.2f})")
_fwmax = f['FILEW']['intra_max']
M('noisePninetyMax', f"{max(fam[F_]['intra_p90'] for F_ in ('NET', 'PROC', 'FILEW', 'FILER', 'META')):.2f}")
M('filewNoiseGloss', ', that is, runs of the same version that share almost no written path' if _fwmax >= 0.9 else (', that is, two runs of the same version can differ in more than half of the paths they write' if _fwmax >= 0.5 else ''))
M('netNoiseWord', 'free of' if x['noisy'] == 0 else 'nearly free of'); M('netNoisyVers', x['noisy']); M('netVers', x['nver'])
M('netNoiseAbstract', 'did not vary between runs in any version' if x['noisy'] == 0 else f"varied between runs in {x['noisy']} of {x['nver']} versions")
# k sentence
if 2 in hk and 3 in hk:
    a2, a3, a5 = hk[2], hk[3], hk[kmax]
    def tri(F):
        return f"{a2[F][2]}, {a3[F][2]} and {a5[F][2]}"
    # the table shows R1 or R2; the discussion relies on the novelty rule alone at k = 3, so the text gives that count as well
    _r2k = {hk[kk_]['NET'][1] for kk_ in (2, 3, kmax)}
    _r2txt = (f", {a3['NET'][1]} of them from the novelty rule at every $k$" if len(_r2k) == 1 else
              f"; the novelty rule alone holds {a2['NET'][1]}, {a3['NET'][1]} and {a5['NET'][1]}")
    M('kSentenceGen', f"With $k=2$, $3$ and ${kmax}$ runs the holds are {tri('FILEW')} for \\filew, {tri('FILER')} for \\filer, {tri('PROC')} for \\proc{{}} and {tri('NET')} for \\net" + _r2txt)


# ---------- network narrative (data-driven): which updates were held and why
def tt(x):
    x = x.replace('\\', '').replace('_', r'\_').replace('<', r'$\langle$').replace('>', r'$\rangle$').replace('#', r'\#').replace('%', r'\%').replace('&', r'\&')
    return r'\texttt{' + x + '}'


def hostnames(feats, kinds=('dns', 'sni', 'http')):
    return sorted({x.split(':', 1)[1] for x in feats if x.split(':', 1)[0] in kinds})


def enum(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else ', '.join(xs[:-1]) + ' and ' + xs[-1]


def pname(p):
    return tt(sname(p))


def vendor_like(pkg, host):
    toks = [t for t in re.split(r'[^a-z0-9]+', pkg.lower()) if len(t) >= 4 and t not in ('server', 'modelcontextprotocol')]
    return any(t in host.lower() for t in toks)


net_r2 = [r for r in rows if r['families']['NET']['R2_hold']]
net_r1only = [r for r in rows if r['families']['NET']['R1_hold'] and not r['families']['NET']['R2_hold']]
out['net_r2_pairs'] = [dict(pair=r['pair'], novel=r['families']['NET']['novel_features'], old_union=r['families']['NET']['old_union']) for r in net_r2]
out['net_r1only_pairs'] = [dict(pair=r['pair'], removed=r['families']['NET']['removed_features'], new_union=r['families']['NET']['new_union']) for r in net_r1only]


def later_ok(r):
    return sum(1 for x in rows if x['pkg'] == r['pkg'] and x['old_time'] >= r['new_time'] and not x['families']['NET']['R2_hold'])


def describe_r2(r):
    f = r['families']['NET']
    hn = hostnames(f['novel_features'])
    rest = [x for x in f['novel_features'] if x.split(':', 1)[0] not in ('dns', 'sni', 'http', 'tcp')]
    what = []
    if hn:
        what.append('contacted ' + enum(tt(h) for h in hn))
    if rest:
        what.append('showed ' + enum(tt(x) for x in rest))
    return ' and '.join(what) if what else 'showed ' + enum(tt(x) for x in f['novel_features'][:3])


def iface(r):
    """What happened to the declared interface in this update (from the metadata diff)."""
    md = r['meta_diff']; k = r['k']
    nt = r['runs_status'][k]['n_tools']
    if not any(md.values()):
        return f"its {nt} tool definitions are identical in both versions, so a comparison of descriptions would have seen no change"
    bits = []
    if md['tools_added']:
        bits.append(f"added {len(md['tools_added'])} tool{'s' if len(md['tools_added']) != 1 else ''}")
    if md['tools_removed']:
        bits.append(f"removed {len(md['tools_removed'])}")
    if md['tools_desc_or_schema_changed']:
        bits.append(f"edited {len(md['tools_desc_or_schema_changed'])}")
    return "the release also " + enum(bits) + ", so the versions did not receive the same calls"


def iface_short(r):
    md = r['meta_diff']; k = r['k']
    if not any(md.values()):
        return f"its {r['runs_status'][k]['n_tools']} tool definitions are identical in both versions"
    bits = []
    if md['tools_added']:
        bits.append(f"added {len(md['tools_added'])} tool{'s' if len(md['tools_added']) != 1 else ''}")
    if md['tools_removed']:
        bits.append(f"removed {len(md['tools_removed'])}")
    if md['tools_desc_or_schema_changed']:
        bits.append(f"edited {len(md['tools_desc_or_schema_changed'])}")
    return "the release also " + enum(bits)


def before_net(r):
    f = r['families']['NET']
    if not f['old_union']:
        return 'the approved version attempted no connection'
    hs = hostnames(f['old_union'])
    return ('the approved version contacted only ' + enum(tt(h) for h in hs)) if hs else 'the approved version showed none of these features'


if len(net_r2) == 1:
    r = net_r2[0]
    lat = later_ok(r)
    after = (f" Once a reviewer approves it, the name belongs to the baseline; the {lat} later update{'s' if lat != 1 else ''} of that package in the corpus passed the network gate." if lat else '')
    anec = (f"The update held by the novelty rule is {pname(r['pkg'])} {r['old']}$\\to${r['new']}: {before_net(r)}, and every run of the candidate {describe_r2(r)}; {iface(r)}. "
            f"The reviewer of this hold would read one line.{after}")
elif len(net_r2) == 0:
    anec = "No update introduced a stable network feature."
else:
    sents = []
    for r in net_r2:
        sents.append(f"in {pname(r['pkg'])} {r['old']}$\\to${r['new']} {before_net(r)} and every run of the candidate {describe_r2(r)} ({iface_short(r)})")
    anec = "Both are easy to read: " if len(net_r2) == 2 else "They are easy to read: "
    anec += '; '.join(sents) + ". The reviewer would read one line that names the destination, and approving it adds the name to the baseline."
M('netAnecdoteGen', anec)


def describe_r1only(r):
    f = r['families']['NET']
    gone_dns = hostnames(f['removed_features'], ('dns',))
    gone_conn = hostnames(f['removed_features'], ('sni', 'http'))
    still = set(hostnames(f['new_union'], ('dns',)))
    lead = f"in {pname(r['pkg'])} {r['old']}$\\to${r['new']} the candidate "
    if gone_dns:
        return lead + 'no longer contacted ' + enum(tt(h) for h in gone_dns)
    if gone_conn and set(gone_conn) <= still:
        wl = ' (the address supplied by our workload)' if gone_conn == ['example.com'] else ''
        return lead + 'still resolved ' + enum(tt(h) for h in gone_conn) + wl + ' but no longer opened a connection to it'
    binds = [x for x in f['removed_features'] if x.startswith('bind:')]
    if binds and len(binds) == len(f['removed_features']):
        if all(':0.0.0.0:' in x for x in binds):
            return lead + 'no longer opened a listening socket on every interface (' + enum(tt(x) for x in binds[:2]) + ')'
        return lead + 'no longer opened the listening socket ' + enum(tt(x) for x in binds[:2])
    if f['removed_features']:
        return lead + 'no longer showed ' + enum(tt(x) for x in f['removed_features'][:3])
    return lead + 'differed from the approved version only in features that are not stable across runs'


def r1only_kind(r):
    f = r['families']['NET']
    gone_dns = hostnames(f['removed_features'], ('dns',))
    gone_conn = hostnames(f['removed_features'], ('sni', 'http'))
    still = set(hostnames(f['new_union'], ('dns',)))
    binds = [x for x in f['removed_features'] if x.startswith('bind:')]
    if gone_dns:
        return ('host', gone_dns)
    if gone_conn and set(gone_conn) <= still:
        return ('conn', gone_conn)
    if binds and len(binds) == len(f['removed_features']):
        return ('bind', binds)
    return ('other', f['removed_features'][:3])


if net_r1only:
    kinds = collections.defaultdict(list)
    for r in net_r1only:
        k_, v_ = r1only_kind(r); kinds[k_].append((r, v_))
    words = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine']
    w = lambda n_: words[n_] if n_ < len(words) else str(n_)
    bits = []
    if kinds['host']:
        hs = sorted({h for _, v_ in kinds['host'] for h in v_})
        bits.append(f"{w(len(kinds['host']))} candidate{'s' if len(kinds['host']) != 1 else ''} stopped contacting a host of the approved version ({enum(tt(h) for h in hs)})")
    if kinds['conn']:
        wl = all(v_ == ['example.com'] for _, v_ in kinds['conn'])
        bits.append(f"{w(len(kinds['conn']))} stopped connecting to " + ('the address supplied by our workload' if wl else enum(tt(h) for _, v_ in kinds['conn'] for h in v_)))
    if kinds['bind']:
        bits.append(f"{w(len(kinds['bind']))} stopped opening a listening socket")
    if kinds['other']:
        bits.append(f"{w(len(kinds['other']))} differed only in features that are not stable across runs")
    allgone = not kinds['other']
    s1 = f"The distance rule (R1) held {fam['NET']['r1']} updates, {len(net_r1only)} of them without any new feature: " + enum(bits) + '.'
    if allgone:
        s1 += " A removal adds no exposure, which is a reason to gate on novelty and to keep the distance as evidence."
    out['net_r1only_kinds'] = {k_: [x[0]['pair'] for x in v_] for k_, v_ in kinds.items()}
else:
    s1 = f"The distance rule (R1) held {fam['NET']['r1']} updates, all of which the novelty rule held as well."
M('netRoneGen', s1)

# ---------- effect of the listening-port normalization (only if the first-pass results were kept)
v1p = f'{EXP}/results_v1.jsonl'
if os.path.exists(v1p):
    d1 = collections.OrderedDict()
    for l in open(v1p):
        if l.strip():
            r = json.loads(l); d1[r['pair']] = r
    rows1 = [d1[r['pair']] for r in rows if r['pair'] in d1]

    def netstat(rs):
        seen, noisy, npk = set(), 0, set()
        for r in rs:
            f = r['families']['NET']
            for side, ver in (('old', r['old']), ('new', r['new'])):
                key = (r['pkg'], ver)
                if key in seen:
                    continue
                seen.add(key)
                if any(x > 0 for x in f['intra_' + side]):
                    noisy += 1; npk.add(r['pkg'])
        return dict(noisy=noisy, nver=len(seen), noisy_pkgs=sorted(npk), r1=sum(1 for r in rs if r['families']['NET']['R1_hold']),
                    r2=sum(1 for r in rs if r['families']['NET']['R2_hold']),
                    r2pairs=sorted(r['pair'] for r in rs if r['families']['NET']['R2_hold']))
    a, b = netstat(rows1), netstat([r for r in rows if r['pair'] in d1])
    out['net_norm'] = dict(v1=a, final=b, n=len(rows1))
    if a != b:
        same_r2 = a['r2pairs'] == b['r2pairs']
        note = (f"This follows a correction that changes a number, so we report it: the first normalization rules did not mask the random port of a listening socket bound to every interface, "
                f"and with them the network profile varied in {a['noisy']} of {a['nver']} versions, {('all of ' + pname(a['noisy_pkgs'][0])) if len(a['noisy_pkgs']) == 1 else ('of ' + str(len(a['noisy_pkgs'])) + ' packages')}. "
                f"The rule was extended to listening sockets on port 0 or on ports from 32768 upwards and the stored traces were processed again, without new executions. "
                + (f"The novelty rule holds the same {a['r2']} updates under both rule sets" if same_r2 else
                   f"With the first rules the novelty rule held {a['r2']} updates and with the final ones {b['r2']}")
                + ('.' if a['r1'] == b['r1'] else f"; the distance rule holds {b['r1']} instead of {a['r1']}, because the noise of that package no longer raises its threshold."))
        M('netNoiseNoteGen', note)
    else:
        M('netNoiseNoteGen', '')
else:
    M('netNoiseNoteGen', '')


# ---------- exclusion sentence
def _cnt(rs):
    ep = collections.Counter(r['pkg'] for r in rs)
    return enum(f'{v} of {pname(p)}' for p, v in ep.items())


def _num(k):
    w = ['Zero', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten']
    return w[k] if k < len(w) else str(k)


def _cnt_cap(rs, cap=2):
    ep = collections.Counter(r['pkg'] for r in rs).most_common()
    items = [f'{v} of {pname(p)}' for p, v in ep[:cap]]
    if len(ep) > cap:
        rest = sum(v for _, v in ep[cap:])
        items.append(f'{rest} of {len(ep) - cap} other packages')
    return enum(items)


if excluded:
    parts = [f"We ran {len(rows_all)} pairs and analysed {N}."]
    if excl_start:
        k_ = len(excl_start)
        parts.append(f"{_num(k_)} pair{'s' if k_ != 1 else ''} ({_cnt_cap(excl_start)}) {'were' if k_ != 1 else 'was'} excluded because one of the two versions did not complete the handshake in every run "
                     f"(typically an older version that demands a key, an argument or a missing dependency at start-up), so no profile of it exists.")
    if excl_time:
        k_ = len(excl_time)
        parts.append(f"{_num(k_)} more ({_cnt_cap(excl_time)}) {'were' if k_ != 1 else 'was'} excluded because their version-number order contradicts their publication dates.")
    zero_ = sorted({r['pkg'] for r in rows_all} - set(pkgs))
    out['pkgs_without_pairs'] = zero_
    if zero_:
        parts.append(f"No pair of {enum(pname(p_) for p_ in zero_)} remained, which leaves {len(pkgs)} packages.")
    M('exclSentence', ' '.join(parts))
else:
    M('exclSentence', f"All {N} pairs that we ran were analysed.")
M('nPairsRun', len(rows_all)); M('nExcluded', len(excluded))

# ---------- corpus selection counts (30 Nov: 17 hand-picked candidates; 1 Dec: candidates.json / smoke_ext.json)
SM = json.load(open(f'{EXP}/smoke_ext.json')) if os.path.exists(f'{EXP}/smoke_ext.json') else {}
out['selection'] = dict(cand_first=17, kept_first=len(OLDPK), cand_added=len(SM), kept_added=sum(1 for v in SM.values() if v['ok']),
                        added_no_handshake=sum(1 for v in SM.values() if not v['ok'] and not v['msg'].startswith('single')),
                        added_single=sum(1 for v in SM.values() if v['msg'].startswith('single')),
                        analysed_pkgs_first=out['subsets']['first']['pkgs'], analysed_pkgs_added=out['subsets']['added']['pkgs'])
M('nCandFirst', 17); M('nCandAdded', len(SM)); M('nKeptFirst', len(OLDPK)); M('nKeptAdded', out['selection']['kept_added'])
sb = out['subsets']
M('nPkgsFirst', sb['first']['pkgs']); M('nPkgsAdded', sb['added']['pkgs']); M('nPairsFirst', sb['first']['n']); M('nPairsAdded', sb['added']['n'])
M('nPairsFirstRun', sb['first']['run']); M('nPairsAddedRun', sb['added']['run'])
for key, tag in (('first', 'First'), ('added', 'Added')):
    d_ = sb[key]; n_ = d_['n'] or 1
    M('netRtwo' + tag, d_['net_r2']); M('netRtwo' + tag + 'Pct', p1(d_['net_r2'], n_))
    M('meta' + tag + 'Pct', p1(d_['meta'], n_)); M('filer' + tag + 'Pct', p1(d_['filer'], n_)); M('filew' + tag + 'Pct', p1(d_['filew'], n_))
    M('cost' + tag + 'Med', f"{d_['wall_med']:.1f}")
rp = out['replication']
ndec = sum(a_ + b_ for a_, b_ in rp['fam'].values()); ndiff = sum(b_ for a_, b_ in rp['fam'].values())
M('repPairs', rp['n']); M('repDecisions', f"{ndec:,}"); M('repDiff', ndiff)
M('repNetDiff', rp['fam']['NET'][1]); M('repMetaDiff', rp['fam']['META'][1])
_p2pkg = {r['pair']: r['pkg'] for r in rows_all}
_dp = collections.Counter(_p2pkg[pair] for pair, F in rp['diff'])
out['replication']['diff_pkgs'] = dict(_dp)
M('replicationSetup', f"The {rp['n']} pairs of the hand-picked packages were first measured on 30~November 2026 and measured again on 1~December, on a fresh virtual machine and together with the added packages; "
  f"all figures below come from the second session, and Section~\\ref{{sec:results}} reports how far the two sessions agree.")
# ---------- held-out packages and replication: sentences
def _noisy_versions(rs, F):
    seen, noisy = set(), 0
    for r in rs:
        f_ = r['families'][F]
        for side, ver in (('old', r['old']), ('new', r['new'])):
            key = (r['pkg'], ver)
            if key in seen:
                continue
            seen.add(key)
            noisy += 1 if any(x > 0 for x in f_['intra_' + side]) else 0
    return noisy, len(seen)
_ad = [r for r in rows if r['pkg'] not in OLDPK]; _fi = [r for r in rows if r['pkg'] in OLDPK]
out['subsets']['added']['net_noisy'] = _noisy_versions(_ad, 'NET'); out['subsets']['first']['net_noisy'] = _noisy_versions(_fi, 'NET')
out['subsets']['added']['filew_noisy'] = _noisy_versions(_ad, 'FILEW'); out['subsets']['first']['filew_noisy'] = _noisy_versions(_fi, 'FILEW')
def _noisy_pkgs(rs, F):
    return sorted({r['pkg'] for r in rs for side in ('old', 'new') if any(x > 0 for x in r['families'][F]['intra_' + side])})
if _ad:
    a_, f1_ = sb['added'], sb['first']
    nn, nv = out['subsets']['added']['net_noisy']; n0, v0 = out['subsets']['first']['net_noisy']
    npk = _noisy_pkgs(_ad, 'NET'); out['subsets']['added']['net_noisy_pkgs'] = npk
    # causes read in the stored profiles on 1 Dec 2026; the text is emitted only while the data still match it
    KNOWN = {'nx-mcp': 'analytics', '@google-cloud/observability-mcp': 'metadata', '@google-cloud/storage-mcp': 'metadata'}
    if nn == 0:
        cause = ''
    elif set(npk) <= set(KNOWN):
        nmeta = sum(1 for p_ in npk if KNOWN[p_] == 'metadata'); nana = sum(1 for p_ in npk if KNOWN[p_] == 'analytics')
        cs = []
        if nana:
            cs.append('one server opens a connection to an analytics host that completes only in some runs')
        if nmeta:
            cs.append(('two servers of one vendor probe' if nmeta == 2 else 'one server probes') + ' the cloud instance-metadata address, which our extractor records in two forms')
        cause = ': ' + ' and '.join(cs)
    else:
        cause = '\\pendiente{cause of network noise in ' + ', '.join(npk) + '}'
    first_s = (f"The network profile was identical across the runs of every version of the hand-picked packages (0 of {v0})" if n0 == 0 else
               f"The network profile varied between runs in {n0} of the {v0} versions of the hand-picked packages")
    add_s = (f" and of the added ones (0 of {nv})" if nn == 0 and n0 == 0 else (f"; in the added ones it did not vary (0 of {nv})" if nn == 0 else
             f". With the rules frozen it varied in {nn} of the {nv} versions of the added packages, all in {len(npk)} package{'s' if len(npk) != 1 else ''}{cause}"))
    _ord = lambda d_: sorted(('meta', 'filer', 'filew', 'net', 'proc'), key=lambda k_: -d_[k_] / (d_['n'] or 1))
    _same_order = _ord(a_) == _ord(f1_); out['subsets']['same_order'] = _same_order; out['subsets']['order'] = [_ord(f1_), _ord(a_)]
    L[:] = [x for x in L if not x.startswith('\\newcommand{\\netNoiseSentence}')]
    M('netNoiseSentence', first_s + add_s)
    MR('subsetSentence', f"On the {a_['n']} updates of the {a_['pkgs']} added packages the network novelty rule held {a_['net_r2']} "
      f"({p1(a_['net_r2'], a_['n'])}\\%; Wilson interval {100*a_['net_r2_ci'][0]:.1f}--{100*a_['net_r2_ci'][1]:.1f}\\%), against {f1_['net_r2']} of {f1_['n']} "
      f"({p1(f1_['net_r2'], f1_['n'])}\\%) on the hand-picked ones" + ('; the run-to-run noise found there did not produce a hold, because the rule requires a feature in every run' if nn and a_['net_r2'] == 0 else '')
      + ('. The ordering of the families is the same in both groups.' if _same_order else '.'))
if rp['n']:
    # the replication counts every pair run in both sessions, also those that the analysis excludes: say so
    _repwho = f" (the {rp['n_analysed']} analysed and the {rp['n_excluded']} excluded ones)" if rp['n_excluded'] else ''
    fam_d = [F for F in FAMS if rp['fam'][F][1]]
    pk_d = sorted(out['replication']['diff_pkgs'])
    if ndiff == 0:
        MR('replicationResult', f"Measured a second time on a fresh virtual machine one day later, the {rp['n']} pairs of the hand-picked packages{_repwho} reproduced all {ndec:,} hold decisions (two rules, five families).")
    else:
        where = enum(FNAME[F] + '{}' for F in fam_d)
        MR('replicationResult', f"Measured a second time on a fresh virtual machine one day later, the {rp['n']} pairs of the hand-picked packages{_repwho} reproduced {ndec - ndiff:,} of {ndec:,} hold decisions (two rules, five families); "
          f"the {ndiff} that changed are in {where}, in {enum(pname(p_) for p_ in pk_d)}"
          + ('.' if rp['fam']['NET'][1] else ', and none is in the network family.'))
open('/opt/guardian/paper/gen_results.tex', 'w').write('\n'.join(L) + '\n')
json.dump(out, open('/opt/guardian/paper/gen_numbers.json', 'w'), indent=1, default=str)  # final dump (includes the network narrative data)
# ---------- console digest
print('pairs', N, 'pkgs', len(pkgs), 'versions', out['n_versions'], 'runs', out['n_runs'], 'k', K, 'dates', out['date_min'], out['date_max'])
for F in FAMS + ['COMB']:
    x = f[F]
    print(f"{F:6s} size_med {x['size_med']:.0f} nonempty {x['nonempty']}/{x['nver']} noisy {x['noisy']}/{x['nver']} intra p90 {x['intra_p90']:.3f} max {x['intra_max']:.3f} | inter med {x['inter_med']:.3f} p90 {x['inter_p90']:.3f} changed {x['changed']} | R1 {x['r1']} R2 {x['r2']} either {x['either']} CI {ci(x['either_ci'])}")
print('gates: net', out['gate_net'], 'net+meta', out['gate_net_meta'], 'net+proc', out['gate_net_proc'], 'net+proc+filew', out['gate_net_proc_filew'], 'any', out['gate_any'])
print('holds vs k:', {k: {F: v[F] for F in FAMS} | {'n': v['n']} for k, v in out['holds_vs_k'].items()})
print('meta diff pairs', out['meta_diff_pairs'], 'added', out['tools_added_pairs'], 'removed', out['tools_removed_pairs'], 'changed', out['tools_changed_pairs'])
print('calls', out['calls'], 'pkgs with net', out['pkgs_with_net'], 'distinct names', out['distinct_names'])
for kk, c in out['cost'].items():
    print(f"cost k={kk}: n {c['n']} wall med {c['wall_med']:.1f} p90 {c['wall_p90']:.1f} max {c['wall_max']:.1f} cpu med {c['cpu_med']:.1f} rss med {c['rss_med']:.0f} p90 {c['rss_p90']:.0f}")
print('run wall med', round(out['run_wall_med'], 2), 'p90', round(out['run_wall_p90'], 2), 'install med s', round(out['inst_wall_med'], 1), 'size MiB', round(out['inst_size_med'], 1), 'under 30s', out['under_30s'])
for h in held:
    if h['fam'] in ('NET', 'PROC', 'META', 'FILEW'):
        print('HELD', h['fam'], h['pair'], 'R1' if h['r1'] else '', 'R2' if h['r2'] else '', h['n_novel'], h['novel'][:4])
for p, v in pk.items():
    print(f"{p:50s} pairs {v['pairs']:2d} tools {v['tools']:2d} names {v['names']} ok/err/to {v['calls_ok']}/{v['calls_err']}/{v['calls_to']} wall_med {v['wall_med']:.0f}s")
