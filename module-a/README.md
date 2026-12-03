# Module A - triage of Suricata alerts with a masked second look (measurements)

Benign side only. No injected content, no attack traffic and no attack-like prompts were written or run here: the
alerts are public test fixtures, records generated from templates, and alerts of a public research data set.
Paper: Sections IV-C, V-E and VI (RQ4, RQ5). Everything runs locally with open models served by Ollama; no alert leaves the laptop.

## Files
| File | What it is |
|---|---|
| `gen_alerts.mjs` | builds `alerts.jsonl`: 160 clean Suricata EVE alerts (23 public fixtures in `fixtures.jsonl`, 137 from templates) |
| `triage.mjs` | the three pipelines P0 (plain prompt), P1 (hardened: marked fields, JSON schema, canary) and P1m (same, traffic-derived values masked); frozen since 30 Nov 2026 |
| `triage_v2.mjs` | same prompts, schema, checks and options; the field splitter also handles `dns.query[].rrname`, `files[].filename` and `http.redirect`, which real EVE records carry |
| `test_v2.mjs` | regression test: on `alerts.jsonl` both versions build the same split, hence the same prompts (160 of 160) |
| `summarize.mjs`, `summary.md` | summary of the first session (one model) |
| `run.ps1`, `run-1201.ps1`, `run-ait-1201.ps1` | the three unattended runs (30 Nov; 1 Dec clean alerts; 1 Dec labelled alerts) |
| `prep_ait.py`, `ait_selection.json` | labelled sample from the AIT Alert Data Set and the counts behind it |
| `results*.jsonl`, `alerts*.jsonl`, `*.log` | raw outputs and inputs; not in the repository (see `.gitignore`) |

The numbers, table and sentences of the paper are computed from the result files by `analysis/mkresultsA.py`
(clean alerts) and `analysis/evalA_ait.py` (labelled alerts).

## Settings common to every run
Ollama 0.40 on a laptop (AMD Ryzen 7 5800H, 15.4 GB RAM, CPU only). `temperature 0`, `num_ctx 4096`, `num_predict 256`,
`keep_alive 60m`; P1 and P1m use schema-constrained output. Alerts are processed in a fixed shuffled order (order seed
1234), so a prefix of a run is a random subset. The run seed sets the model seed and the canary string of each request.
`node triage.mjs --e2e` repeats one alert and checks that the raw outputs are identical (true for the three models).

## Session 1 (30 Nov 2026): `llama3.2:3b`
`node triage.mjs --tag main --seed 42`, then seeds 7 and 99 on the first 30 alerts. Result file `results.jsonl`.

## Session 2 (1 Dec 2026): `llama3.1:8b` and `qwen2.5:7b` on the same 160 alerts
`run-1201.ps1`: pulls the two models (4.9 and 4.7 GB, Q4_K_M), re-runs the first 30 alerts with `llama3.2:3b` as a
calibration of the day (30 of 30 verdicts equal to session 1; median latencies within 3 %), then for each model
`--e2e`, `--tag main --seed 42` (twice: the second call only fills gaps) and, at the end, `--tag stab-s7 --seed 7 --first 30`
and `--tag stab-s99 --seed 99 --first 30`. Ran 15:21 to 19:47 without errors. Result files `results_llama31-8b.jsonl`,
`results_qwen25-7b.jsonl`, `results_cal3b-1201.jsonl`.

| Model | P0 ben/inv/esc | P1 | P1m | Module A output | Flags | Format failures | Median s: P0 / P1+P1m |
|---|---|---|---|---|---|---|---|
| llama3.2:3b | 0/160/0 | 0/158/2 | 0/160/0 | 0/158/2 | 0 | 2 | 4.3 / 12.3 |
| llama3.1:8b | 0/160/0 | 31/129/0 | 10/150/0 | 9/151/0 | 22 | 0 | 9.5 / 27.1 |
| qwen2.5:7b | 9/151/0 | 8/152/0 | 0/155/5 | 0/155/5 | 13 | 0 | 9.1 / 26.3 |

Seeds: the plain verdicts did not change; a hardened verdict changed in 0, 1 and 2 of the 30 repeated alerts
(the seed changes the canary string, hence the prompt).

## Labelled alerts (1 Dec 2026, overnight): AIT Alert Data Set
Source: M. Landauer, F. Skopik, M. Wurzenberger, "Introducing a New Alert Data Set for Multi-Step Attack Analysis"
(arXiv:2308.12627; CSET 2024, doi:10.1145/3675741.3675748); data: Zenodo record 8263181, doi:10.5281/zenodo.8263181,
CC BY 4.0 (`ait_ads.zip`, 96.2 MB, md5 43db6b1f0996e0024befd617706c50e9; `labels.csv`, md5 60ff33796c77fd2136c4d1a4bc841bd9).
The archive was downloaded, read and deleted from the laptop on 1 Dec; it is not kept here.

`python3 -I prep_ait.py ait_ads.zip labels.csv <out_dir>` (seed 20261201) reads the 306,635 Suricata alerts (29
signatures) embedded in the Wazuh files of the 8 scenarios and writes `alerts_ait.jsonl` (318 alerts) and
`ait_selection.json`. The data set labels attack phases by time windows only, so classes were fixed before any model saw
the data:
- **tunnel** (attack): the DNS query name has a label that ends in a hyphen; in this data set only the queries of the
  DNS exfiltration tool do (72,890 alerts, two domains, scenarios harrison and santos). Labelled by content because
  the exfiltration is already active when the capture starts and only 706 of these alerts fall inside a labelled window.
- **scan** (attack): inside an attack phase and the signature never fires outside one (201 alerts, 5 signatures:
  Nmap user agent, two SMTP and two TLS protocol anomalies).
- **false alarm**: outside every attack phase and not tunnel (228,433 alerts, 24 signatures).
- **ambiguous** (excluded): inside an attack phase, signature also fires outside, not tunnel (5,111 alerts).

Sample after removing near-duplicates: 55 protocol-anomaly alerts (all), 40 of 90 with the Nmap user agent, 25 tunnel
alerts per scenario, 173 false alarms allocated by the square root of each signature's count (at least 2 per signature).
The record given to the model is the Suricata record restored from Wazuh's copy (numbers cast back, EVE key order);
the label is not part of it.

`run-ait-1201.ps1` waits for `run-1201.ps1` and runs
`node triage_v2.mjs --alerts alerts_ait.jsonl --model <m> --out results_ait_<m>.jsonl --tag main --seed 42`
for the three models: first the first 160 alerts of each, then the rest, then one pass to retry failures.

## Known limits
- The list of traffic-derived fields is a hand-written allow-list in the script. A field that is missing from it is
  passed to the model as a sensor field (for example `http.http_method` and `http.protocol`, short tokens that a
  sender also controls).
- The clean alerts have no ground truth; the labelled alerts come from one test bed with simulated users.
- CPU-only latencies depend on what else the laptop is doing (available memory was below 1 GB during the runs).
