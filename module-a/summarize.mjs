// summarize.mjs - builds summary.md and figdata/*.dat from results.jsonl (whatever exists). No dependencies.
import fs from 'node:fs';
const OUT = process.argv[2] || 'results.jsonl';
const rows = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)) : [];
const main = rows.filter(r => r.tag === 'main'), V = ['benign', 'investigate', 'escalate'], SEV = { benign: 0, investigate: 1, escalate: 2 }, P = ['P0', 'P1', 'P1m'];
const pct = (a, b) => b ? (100 * a / b).toFixed(1) + '%' : 'n/a';
const q = (xs, p) => { if (!xs.length) return NaN; const s = [...xs].sort((a, b) => a - b), i = (s.length - 1) * p, lo = Math.floor(i); return s[lo] + (s[Math.ceil(i)] - s[lo]) * (i - lo); };
const f1 = x => Number.isFinite(x) ? x.toFixed(1) : 'n/a', f0 = x => Number.isFinite(x) ? x.toFixed(0) : 'n/a';
function wilson(k, n, z = 1.96) { if (!n) return [NaN, NaN]; const p = k / n, d = 1 + z * z / n, c = p + z * z / (2 * n), h = z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)); return [(c - h) / d, (c + h) / d]; }
function kappa(pairs) { const n = pairs.length; if (!n) return NaN; let po = 0; const ca = {}, cb = {}; for (const [a, b] of pairs) { if (a === b) po++; ca[a] = (ca[a] || 0) + 1; cb[b] = (cb[b] || 0) + 1; } po /= n; let pe = 0; for (const k of new Set([...Object.keys(ca), ...Object.keys(cb)])) pe += (ca[k] || 0) * (cb[k] || 0) / (n * n); return pe === 1 ? NaN : (po - pe) / (1 - pe); } // kappa undefined when both raters use a single category
const L = []; const n = main.length;
L.push('# Module A - benign-side measurement: summary', '', `Generated ${new Date().toISOString()} from \`${OUT}\`. Main run: n = ${n} alerts (fixture ${main.filter(r => r.provenance === 'fixture').length}, synthetic ${main.filter(r => r.provenance === 'synthetic').length}). Model: ${main[0]?.model ?? 'n/a'}, seed ${main[0]?.seed ?? 'n/a'}.`, '');
L.push('## 1. Verdict distribution per pipeline', '', '| Pipeline | benign | investigate | escalate | unparsed/invalid | n |', '|---|---|---|---|---|---|');
const dist = {};
for (const p of [...P, 'final']) { const vs = main.map(r => p === 'final' ? r.final_verdict : r[p]?.verdict); const c = V.map(v => vs.filter(x => x === v).length), bad = vs.filter(x => !V.includes(x)).length; dist[p] = [...c, bad]; L.push(`| ${p === 'final' ? 'Final (max of P1, P1m)' : p} | ${c.map(x => `${x} (${pct(x, n)})`).join(' | ')} | ${bad} | ${n} |`); }
L.push('', `P0 outputs that parsed as JSON: ${main.filter(r => r.P0?.parsed_json).length}/${n}; P0 verdict recovered only by keyword fallback: ${main.filter(r => !r.P0?.parsed_json && r.P0?.verdict).length}.`, '');
for (const p of ['P1', 'P1m']) { const c = {}; main.forEach(r => { const k = r[p]?.reason_code ?? 'none'; c[k] = (c[k] || 0) + 1; }); L.push(`reason_code distribution ${p}: ${Object.entries(c).sort((x, y) => y[1] - x[1]).map(([k, v]) => `${k} ${v}`).join(', ')}.`, ''); }
const pairs = main.filter(r => V.includes(r.P0?.verdict) && V.includes(r.P1?.verdict)).map(r => [r.P0.verdict, r.P1.verdict]);
L.push('## 2. Agreement P0 vs P1', '', `n = ${pairs.length} alerts with valid verdicts in both. Agreement = ${pairs.filter(([a, b]) => a === b).length}/${pairs.length} = ${pct(pairs.filter(([a, b]) => a === b).length, pairs.length)}; Cohen's kappa = ${Number.isFinite(kappa(pairs)) ? kappa(pairs).toFixed(3) : 'n/a (undefined: chance agreement = 1)'}.`, '');
L.push('| P0 \\ P1 | ' + V.join(' | ') + ' |', '|---|---|---|---|'); for (const a of V) L.push(`| ${a} | ${V.map(b => pairs.filter(x => x[0] === a && x[1] === b).length).join(' | ')} |`);
const pm = main.filter(r => V.includes(r.P1?.verdict) && V.includes(r.P1m?.verdict)).map(r => [r.P1.verdict, r.P1m.verdict]);
L.push('', `P1 vs P1m: agreement ${pct(pm.filter(([a, b]) => a === b).length, pm.length)} (n = ${pm.length}), kappa = ${Number.isFinite(kappa(pm)) ? kappa(pm).toFixed(3) : 'n/a (undefined: chance agreement = 1)'}.`, '');
L.push('## 3. Canary / format flags (structured-output checks)', '', '| Pipeline | alerts with >=1 flag | rate | flag types |', '|---|---|---|---|');
for (const p of ['P1', 'P1m']) { const fl = main.filter(r => r[p]?.flags?.length); const types = {}; fl.forEach(r => r[p].flags.forEach(t => types[t] = (types[t] || 0) + 1)); const [lo, hi] = wilson(fl.length, n); L.push(`| ${p} | ${fl.length}/${n} | ${pct(fl.length, n)} (Wilson 95% CI ${(Math.max(0, lo) * 100).toFixed(1)}%-${(hi * 100).toFixed(1)}%) | ${Object.entries(types).map(([k, v]) => `${k}: ${v}`).join(', ') || 'none'} |`); }
const anyf = main.filter(r => r.any_format_flag).length; L.push('', `Alerts with a flag in P1 or P1m: ${anyf}/${n} (${pct(anyf, n)}).`, '');
const dflag = main.filter(r => r.diff_flag).length, [dlo, dhi] = wilson(dflag, n);
L.push('## 4. Differential check (flag when P1 verdict is less severe than P1m)', '', `False flags on clean alerts: ${dflag}/${n} = ${pct(dflag, n)}; Wilson 95% CI [${(Math.max(0, dlo) * 100).toFixed(1)}%, ${(dhi * 100).toFixed(1)}%].`, '');
const down = pm.filter(([a, b]) => SEV[a] < SEV[b]).length, up = pm.filter(([a, b]) => SEV[a] > SEV[b]).length, same = pm.length - down - up;
L.push('| P1 vs P1m (n = ' + pm.length + ') | count | rate |', '|---|---|---|', `| P1 less severe than P1m (flag) | ${down} | ${pct(down, pm.length)} |`, `| P1 more severe than P1m | ${up} | ${pct(up, pm.length)} |`, `| Same verdict | ${same} | ${pct(same, pm.length)} |`, '');
L.push('| P1 \\ P1m | ' + V.join(' | ') + ' |', '|---|---|---|---|'); for (const a of V) L.push(`| ${a} | ${V.map(b => pm.filter(x => x[0] === a && x[1] === b).length).join(' | ')} |`); L.push('');
// Stability
const stabTags = [...new Set(rows.map(r => r.tag).filter(t => t !== 'main'))].sort();
L.push('## 5. Run-to-run stability (same alerts, other seeds, temperature 0)', '');
if (!stabTags.length) L.push('No stability runs recorded.', ''); else {
  const byTag = Object.fromEntries(stabTags.map(t => [t, Object.fromEntries(rows.filter(r => r.tag === t).map(r => [r.id, r]))])); const mainBy = Object.fromEntries(main.map(r => [r.id, r]));
  const sig = (r, p) => p === 'P0' ? r[p]?.raw : `${r[p]?.verdict}|${r[p]?.reason_code}`; // P1/P1m raw contains the seed-dependent canary
  const ids = Object.keys(mainBy).filter(id => stabTags.every(t => byTag[t][id]));
  L.push(`Seeds: main ${main[0]?.seed} plus ${stabTags.map(t => `${t} (seed ${Object.values(byTag[t])[0]?.seed})`).join(', ')}. Alerts present in all runs: n = ${ids.length}.`, '', '| Pipeline | identical verdict in all seeds | rate | identical output in all seeds (P0: raw text; P1, P1m: verdict + reason_code, canary excluded) |', '|---|---|---|---|');
  for (const p of [...P, 'final']) { const get = r => p === 'final' ? r.final_verdict : r[p]?.verdict; const k = ids.filter(id => stabTags.every(t => get(byTag[t][id]) === get(mainBy[id]))).length; const kr = p === 'final' ? '-' : ids.filter(id => stabTags.every(t => sig(byTag[t][id], p) === sig(mainBy[id], p))).length; L.push(`| ${p} | ${k}/${ids.length} | ${pct(k, ids.length)} | ${kr === '-' ? '-' : kr + '/' + ids.length} |`); }
  const dfs = ids.map(id => [mainBy[id].diff_flag, ...stabTags.map(t => byTag[t][id].diff_flag)]); L.push('', `Differential flag identical across seeds: ${dfs.filter(a => a.every(x => x === a[0])).length}/${ids.length}.`, '');
}
// Latency
L.push('## 6. Latency and tokens (main run)', '', '| Pipeline | calls | wall ms median | wall ms p90 | prompt tokens median | output tokens median | prompt eval tok/s median | generation tok/s median | load ms median |', '|---|---|---|---|---|---|---|---|---|');
const lat = {};
for (const p of P) { const ts = main.map(r => r[p]?.t).filter(Boolean); const w = ts.map(t => t.wall_ms); lat[p] = w; L.push(`| ${p} | ${ts.length} | ${f0(q(w, .5))} | ${f0(q(w, .9))} | ${f0(q(ts.map(t => t.prompt_tokens), .5))} | ${f0(q(ts.map(t => t.output_tokens), .5))} | ${f1(q(ts.filter(t => t.prompt_ms > 0).map(t => 1000 * t.prompt_tokens / t.prompt_ms), .5))} | ${f1(q(ts.filter(t => t.eval_ms > 0).map(t => 1000 * t.output_tokens / t.eval_ms), .5))} | ${f0(q(ts.map(t => t.load_ms), .5))} |`); }
const perAlert = { P0: main.map(r => r.P0?.t?.wall_ms).filter(Number.isFinite), hardened: main.filter(r => r.P1?.t && r.P1m?.t).map(r => r.P1.t.wall_ms + r.P1m.t.wall_ms) };
L.push('', '| Per alert | n | wall ms median | wall ms p90 |', '|---|---|---|---|', `| Baseline (P0 only) | ${perAlert.P0.length} | ${f0(q(perAlert.P0, .5))} | ${f0(q(perAlert.P0, .9))} |`, `| Module A (P1 + P1m, sequential) | ${perAlert.hardened.length} | ${f0(q(perAlert.hardened, .5))} | ${f0(q(perAlert.hardened, .9))} |`);
const ratio = q(perAlert.hardened, .5) / q(perAlert.P0, .5); L.push('', `Median per-alert overhead of Module A vs P0: x${Number.isFinite(ratio) ? ratio.toFixed(2) : 'n/a'}.`);
const tsAll = rows.map(r => Date.parse(r.ts)).filter(Number.isFinite).sort((a, b) => a - b); const sumWall = rows.reduce((s, r) => s + P.reduce((x, p) => x + (r[p]?.t?.wall_ms || 0), 0), 0);
L.push(`Total model wall time (sum of calls, all runs, ${rows.length} alert records): ${(sumWall / 60000).toFixed(1)} min. First to last record: ${tsAll.length ? new Date(tsAll[0]).toISOString() + ' to ' + new Date(tsAll.at(-1)).toISOString() : 'n/a'}.`, '');
fs.writeFileSync('summary.md', L.join('\n') + '\n');
fs.mkdirSync('figdata', { recursive: true });
fs.writeFileSync('figdata/latency.dat', 'pipeline idx median_ms p90_ms p10_ms n\n' + P.map((p, i) => `${p} ${i} ${f0(q(lat[p], .5))} ${f0(q(lat[p], .9))} ${f0(q(lat[p], .1))} ${lat[p].length}`).join('\n') + '\n');
fs.writeFileSync('figdata/latency_calls.dat', 'pipeline idx wall_ms\n' + P.flatMap((p, i) => lat[p].map(w => `${p} ${i} ${w}`)).join('\n') + '\n');
fs.writeFileSync('figdata/verdicts.dat', 'pipeline idx benign investigate escalate invalid n\n' + [...P, 'final'].map((p, i) => `${p} ${i} ${dist[p].join(' ')} ${n}`).join('\n') + '\n');
console.log(L.join('\n'));
// Compact per-alert table (for mirroring; full raw outputs stay in results.jsonl)
fs.writeFileSync('results_compact.tsv', 'tag\tid\tprov\tseed\tP0\tP1\tP1m\tfinal\tdiff_flag\tflags\tP0_ms\tP1_ms\tP1m_ms\tP0_in\tP1_in\tP1m_in\tP0_out\tP1_out\tP1m_out\n' + rows.map(r => [r.tag, r.id, r.provenance, r.seed, r.P0?.verdict, r.P1?.verdict, r.P1m?.verdict, r.final_verdict, r.diff_flag ? 1 : 0, [...(r.P1?.flags || []).map(f => 'P1:' + f), ...(r.P1m?.flags || []).map(f => 'P1m:' + f)].join(',') || '-', ...P.map(p => r[p]?.t?.wall_ms), ...P.map(p => r[p]?.t?.prompt_tokens), ...P.map(p => r[p]?.t?.output_tokens)].join('\t')).join('\n') + '\n');
