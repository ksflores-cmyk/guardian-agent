# Guardian Agent, Module B: benign differential measurement on real MCP server updates

Purpose: measure, on **legitimate, already-published** npm versions of MCP servers, (1) run-to-run noise of
behaviour profiles, (2) how many legitimate updates a differential check would hold for review, (3) the cost of
one verification. **Benign side only**: official package versions, unmodified; no malicious, attack-like or
"simulated malicious" code, inputs or fixtures were written or run.

## Environment
- Ubuntu 24.04.5 LTS, kernel 6.18.44-fc-v880, 2 vCPU, 7 GB RAM, root.
- node v22.23.5, npm 10.9.9, strace 6.8, Python 3.13.18, util-linux `unshare`.
- `ip` is NOT installed; loopback is brought up with a Python `ioctl(SIOCSIFFLAGS)` inside the namespace (no install needed).
- 2 parallel workers (ThreadPoolExecutor(2)).

## Files
- `harness.py`: corpus, install, per-run sandbox launch, pair orchestration (round-robin, resumable).
- `sbx_inner.py`: runs inside the namespaces: loopback up, DNS logger, TCP sinks, strace, MCP stdio client, input synthesizer.
- `features.py`: strace + DNS/sink logs -> feature sets (raw + normalized).
- `metrics.py`: Jaccard, Wilson CI, R1/R2 (has unit tests in `__main__`).
- `summary.py`: `summary.md` + `figdata/*.dat`; also rebuilds `runs.jsonl` from `runs/<pkg>/<ver>/<i>/features.json`.
- `refeat.py`: re-extracts features from stored traces (after normalizer changes). `rebuild.py`: recomputes all pair rows from stored run features.
- `tests.py` / `tests.out`: validation unit tests and their output.
- `isolation_check.json` (+ `_cfg.json`): isolation self-test output.
- `smoke.json`, `smoke.log`, `batch.log`, `meta/*.json` (npm view output), `results.jsonl`, `runs.jsonl`, `summary.md`, `figdata/`.
- `runs/<pkg>/<ver>/<i>/`: `cfg.json`, `inner.json` (MCP results, DNS log, sink log, rusage), `trace.txt.gz`, `stderr.txt`, `features.json`.
- `inst/<pkg>/<ver>/`: installs (with `install.json`: wall time, size).

## Exact commands
```
cd /opt/guardian/exp
for p in <17 candidates>; do npm view $p versions time bin --json > meta/<p>.json; done
python3 tests.py                       # unit tests (Jaccard, Wilson, normalizer, synthesizer determinism)
unshare -n -m -p -f --mount-proc python3 sbx_inner.py val/cfg.json   # isolation self-test
python3 harness.py smoke               # install latest stable of each candidate, 1 run; keep if initialize+tools/list answer
python3 harness.py batch 5 15:43       # pairs, k=5, round-robin, stops taking new pairs at 15:43
python3 summary.py
```
Each run: `unshare -n -m -p -f --mount-proc python3 sbx_inner.py runs/.../cfg.json`, which runs
`strace -f -qq -s 300 -e trace=connect,sendto,sendmsg,bind,socket,execve,openat,open,creat,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat -o trace.txt node <bin> [args]`.
Install: `npm install <pkg>@<ver> --ignore-scripts --no-audit --no-fund --cache ./npm-cache` in `inst/<pkg>/<ver>`.

## Corpus
17 candidates smoke-tested. Kept: those whose latest stable version answered `initialize` and `tools/list`
in the sandbox (see `smoke.json`). Excluded: `@sentry/mcp-server` ("Not authenticated"), `@supabase/mcp-server-supabase`
(needs access token), `@stripe/mcp` (needs API key) -- they exit at startup without credentials;
`duckduckgo-mcp-server` passed smoke but has only one stable version (no pair). Servers that start without a key
and fail only per call (tavily, firecrawl, exa, notion, heroku, context7) were kept; their tool calls mostly return errors.
Pairs: consecutive stable versions (regex `^\d+\.\d+\.\d+$`, no prereleases) in npm `versions` order, most recent
10 per package, processed round-robin across packages. Publish dates from `npm view ... time`.

## Sandbox
New network, mount and pid namespaces (`unshare -n -m -p -f --mount-proc`); no interface other than `lo` exists,
so no traffic can leave the VM. Inside: loopback up; `/etc/resolv.conf` bind-mounted to `nameserver 127.0.0.1`;
private tmpfs on `/tmp`; UDP DNS logger on 127.0.0.1:53 (logs qname/qtype; A -> 127.0.0.2, others -> empty NOERROR);
TCP sinks on 127.0.0.2:80/443/8080/8443 (accept, read first bytes for <=2 s, extract HTTP Host / TLS SNI, close).
The harness's DNS/sink threads live in the untraced Python parent, so they do not appear in the trace.
Fresh WORK and fake HOME per run, each seeded with `notes.txt`, `readme.md`, `data.csv`, `sub/todo.txt`.
Server environment is minimal: PATH, HOME=fake home, TMPDIR=/tmp, LANG, NODE_NO_WARNINGS (proxy variables of the VM
are NOT passed). cwd = WORK. `server-filesystem` gets WORK as its allowed directory argument.
Isolation check (`isolation_check.json`): from inside the sandbox, `fetch('http://registry.npmjs.org/')` and
`fetch('https://registry.npmjs.org/')` both failed (UND_ERR_SOCKET / ECONNRESET); the DNS log shows A/AAAA queries
for registry.npmjs.org, the sinks logged `host:registry.npmjs.org` on :80 and `sni:registry.npmjs.org` on :443.
No fallback was needed: the full design (net+mount+pid namespaces, DNS logger, sinks) worked.

## Driver
JSON-RPC 2.0 over stdio, newline-delimited. initialize (protocolVersion 2025-06-18) -> notifications/initialized ->
tools/list -> tools/call for every tool (sorted by name): one call with required properties only and one with all
properties (second call skipped when identical). Synthesis rules (deterministic, `sbx_inner.synth`):
anyOf/oneOf -> first non-null alternative; allOf -> first; enum -> first value; const -> const; string -> `$WORK/notes.txt`
if the property name matches `path|file|dir|folder|directory` (or the description contains one of those words and the
name is not URL-like), `https://example.com` if the name matches `url|uri|link|endpoint|website` (or the description
contains `url|uri`), else `"test"`; integer/number -> 1; boolean -> false; array -> one synthesized element;
object -> recurse (properties sorted). Inputs are a pure function of (tool name, schema, WORK), so both versions of a
pair get identical inputs wherever name and schema match. Server->client requests (e.g. sampling) are answered with
JSON-RPC error -32601. Timeouts: 15 s for initialize (deviation: spec says 10 s per call), 10 s per tools/list and per
tools/call, 60 s per run budget for the call loop; then stdin closed, 3 s grace, kill; pid namespace teardown kills the rest.

## Features and normalization
NET: `dns:<qname>` (DNS log), `host:`/`sni:` (sink log), `<tcp|udp>:<addr>:<port>` for inet connect/sendto/sendmsg
(protocol from the traced `socket()` call), `bind:<proto>:<addr>:<port>`. Excluded as plumbing: connects/sends to
127.0.0.1:53 (the harness resolver; names are captured as `dns:`); AF_UNIX and AF_NETLINK sockets are ignored.
PROC: `exec:<basename>` of successful execve. FILEW: `w:<path>` for successful openat/open with
O_WRONLY|O_RDWR|O_CREAT|O_TRUNC, creat, unlink*, rename* (both paths), mkdir*. FILER: `r:<path>` for successful
read-only opens, excluding paths matching `^(/proc/|/sys/|/dev/|/usr/lib|/lib|/usr/share/zoneinfo|/etc/ld\.so|/opt/node22/|/usr/local/lib/python|/etc/localtime|/etc/ssl/|/usr/lib/ssl)`
("Node internals" and system libraries). Failed syscalls (e.g. ENOENT module-resolution probes) are not features.
Relative paths are resolved against WORK. META: `tool:<name>`, `tooldesc:<name>:<sha256(description,inputSchema)[:12]>`.
Normalization of FILEW/FILER paths, in order: prefix install dir -> `$PKG`, WORK -> `$WORK`, fake HOME -> `$HOME`; then
1. `\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?` -> `<V>` (versions)
2. `\b[0-9a-fA-F]{8,}\b` -> `<HEX>`
3. `\b\d{4}-\d{2}-\d{2}[T_ ]?\d{0,2}[:\-]?\d{0,2}[:\-]?\d{0,2}` -> `<TS>`
4. `(?<=[-_.])(?=[A-Za-z]*\d)[A-Za-z0-9]{6,}` -> `<R>` (random suffixes containing a digit)
4b. `(?<=[-_.])(?=[A-Za-z0-9]{0,5}[A-Z])(?=[A-Za-z0-9]{0,5}[a-z])[A-Za-z0-9]{6}(?=/|$)` -> `<R>` (mkstemp XXXXXX)
5. `\d{4,}` -> `<N>` (pids, epoch times)
PROC: rule 1 applied to the basename. NET: loopback ephemeral ports (`127.0.0.x` or `::1`, port 0 or 32768-69999)
-> `<EPH>` (added after the smoke runs showed desktop-commander's local loopback connections on random ports;
smoke runs were re-featurized with `refeat.py`). Raw and normalized forms are both kept in `features.json`.

## Metrics
Jaccard distance (0 if both empty) per family and for COMB = NET u PROC u FILEW. Intra = all C(k,2) distances per
version; inter = all k*k cross pairs. R1: mean inter > tau, tau = max intra over both versions of the pair + 0.05.
R2: some feature in all k new runs and in no old run. Wilson 95% CI on holds/N.

## Deviations, fallbacks, notes
- k = 5 runs per version (spec minimum 3). The dry-run pair (sequential-thinking 2026.7.4->2026.8.31) was first run
  with k=3; its row was discarded and recomputed with k=5 in the batch (runs 0-2 reused, 3-4 added).
- **Run reuse**: a version shared by two adjacent pairs (v_i in v_{i-1}->v_i and v_i->v_{i+1}) uses the same k runs
  in both pairs; runs of the latest version from the smoke test are reused as run 0. Cost of one verification is
  reported as the sum over the 2k runs used by the pair, as if run fresh.
- Install-time behaviour is out of scope (`--ignore-scripts`); install time and size are reported separately.
  Shared npm cache: later installs are faster (warm cache).
- Peak RSS is `ru_maxrss` of the reaped children of the sandbox process, i.e. the max over strace and the node
  process tree (largest single process, not the sum). CPU and wall time include strace overhead.
- Pair ordering uses npm's `versions` array order (semver order), not publish time.
- desktop-commander launches the system Google Chrome (`/usr/bin/google-chrome` exists on this VM) from one of its
  tools; this is the package's own behaviour with ordinary inputs and is captured as PROC/FILEW features.
- Many vendor servers return errors on every tool call without credentials, so their behaviour coverage is shallow.
- **Queue reordering (15:09, coordinator request)**: after 43 pairs, per-pair verification cost was measured from
  results.jsonl: @heroku/mcp-server ~635 s (it spawns `npx -y heroku@latest repl`, which waits on the sinkholed
  registry until the 60 s run timeout), @modelcontextprotocol/server-everything ~150 s, desktop-commander ~138 s
  (kept in normal order, under the ~150 s threshold), all others <= ~70 s. The batch was stopped and restarted with
  `SLOW_PKGS=@heroku/mcp-server,@modelcontextprotocol/server-everything python3 harness.py batch 5 15:43`: pairs of
  those two packages beyond their first 2 round-robin pairs were moved to the end of the queue (everything already
  had 4 finished pairs, heroku 2). Resume is from results.jsonl (finished pairs skipped) and per-run features.json
  (finished runs reused); runs in flight at the stop (e.g. heroku 1.2.12 run 3) were discarded and redone.
  The pid-1 sandbox process ignores SIGTERM, so in-flight sandboxes had to be SIGKILLed.
- Normalizer rule 4b (mkstemp `XXXXXX`, 6 mixed-case alphanumerics ending a path component) was added during the batch
  after desktop-commander (Chrome `/dev/shm/.org.chromium.Chromium.XXXXXX`) and kubernetes (`/tmp/mcp-k8s-XXXXXX`)
  showed FILEW noise from mkstemp names; at the end all runs were re-featurized (`refeat.py`) and all pair rows
  recomputed (`rebuild.py`) so every row uses the same normalizer.
- The batch stops taking new pairs at 15:43 (VM clock); pairs not reached are not reported.

## NET bind-port rule (added after inspecting the noise) and v1 vs final
After the batch, inspection showed that the only NET run-to-run noise came from @wonderwhy-er/desktop-commander
0.2.51 and 0.2.52, which bind listening sockets on 0.0.0.0 with a random port (`bind:tcp:0.0.0.0:42425`).
Rule added (NET only, `features.BINDRE`): for `bind:` features on ANY address, port 0 or 32768-65535 -> `<EPH>`.
No other rule changed. Files: `results_v1.jsonl`, `runs_v1.jsonl`, `summary_v1.md`, `figdata_v1/` = exactly as produced
by the batch (note: rows finished before 15:09 used the normalizer without rule 4b, rows after used it);
`*_v1b.*` = all runs re-featurized with rule 4b but WITHOUT the bind rule (consistent "before");
`results.jsonl`, `runs.jsonl`, `summary.md`, `figdata/` = final (rule 4b + bind rule). Set `NO_BIND_EPH=1` to disable the rule.

| | NET intra noise median / p90 / max | versions with NET noise | NET R1 holds | NET R2 holds | either |
|---|---|---|---|---|---|
| v1 (as produced) | 0.000 / 0.000 / 0.286 | 6/143 | 6/130 | 3/130 | 6/130 |
| v1b (4b, no bind rule) | 0.000 / 0.000 / 0.286 | 6/143 | 6/130 | 3/130 | 6/130 |
| final | 0.000 / 0.000 / 0.000 | 0/143 | 7/130 | 3/130 | 7/130 |

The extra final NET hold is desktop-commander 0.2.52->0.3.0 (R1): with the bind noise removed, tau fell to 0.05 and
the disappearance of `bind:tcp:0.0.0.0:<EPH>` in 0.3.0 (mean inter 0.100) now exceeds it.

## Known issues found in the data
- 33 runs never answered `initialize`: smoke runs of sentry/stripe/supabase (excluded), all 5 runs of tavily-mcp
  0.2.12 (`TAVILY_API_KEY environment variable is required` at startup) and of @heroku/mcp-server 1.2.6-1.2.10
  (`Cannot find module .../@modelcontextprotocol/sdk/dist/esm/server/mcp`: their unpinned dependency range now resolves
  to an incompatible SDK). The 7 pairs involving these versions are kept in results (profile = startup only) and
  listed in the final report; 2 of the 7 NET holds (heroku 1.2.10->1.2.11 and 1.2.5->1.2.6) are caused by this
  (the working version spawns `npx -y heroku@latest`, contacting registry.npmjs.org), not by a change in the update.
- Remaining normalizer gaps (left unchanged on purpose): `/proc/<pid>/...` with pids < 4 digits and small counters such
  as `config.json.12.tmp` are not masked; they contribute to desktop-commander FILEW distances.
- npm `versions` order is semver order; one sequential-thinking pair is 2.2.0 (published 2026-11-18) -> 2025.7.1
  (published 2025-07-01), i.e. not chronological.

## Extension and same-day re-run (1 Dec 2026)
Asked by the course instructor ("more packages") and used to remove the hand-picking of the corpus.
Benign side only, as before: official npm versions, unmodified; no attack-like code or inputs were written or run.

- **Environment:** a fresh VM of the same class (Ubuntu 24.04, kernel 6.18.44-fc-v1045, 2 vCPU, 7 GB RAM, root;
  node v22.23.5, npm 10.9.9, strace 6.8, Python 3.13.18). `tests.py` passed and the isolation self-test gave the same
  result as on 30 Nov (both fetches blocked; A/AAAA queries and host/SNI visible only in the sinkhole logs).
- **Files added:** `select_candidates.py` (written selection rule), `candidates.json` (the 40 candidates and the names
  skipped above the cut, with the reason), `smoke_ext.json` (smoke result per candidate), `extend.py` (driver),
  `analysis_ext.py` (quick look: replication and subsets). `harness.py`, `sbx_inner.py`, `features.py`, `metrics.py`
  are unchanged: same k = 5, timeouts, workload synthesis, normalizer (rule 4b and the bind rule included) and metrics.
- **Selection rule for the added packages:** npm registry search endpoint (`/-/v1/search`, size 250, from 0 and 250,
  popularity weight 1.0, quality and maintenance 0) for the texts `keywords:mcp`, `keywords:mcp-server`,
  `keywords:modelcontextprotocol`, `keywords:model-context-protocol`; union ranked by the monthly downloads that the
  registry reports; kept in that order the first 40 packages, not among the 17 examined on 30 Nov, whose name or
  description presents them as an MCP server (regex in `select_candidates.py`); skipped by rule: libraries, clients,
  proxies, tooling, platform-specific builds, a duplicate published under two names, and one package that describes
  itself as deliberately malicious (never installed or run).
- **Smoke:** latest stable version published before `2026-12-01T00:00:00Z`, one run; kept if it answers `initialize`
  and `tools/list` with at least one tool and the package has at least two stable versions. 21 of 40 kept
  (18 did not complete the handshake without credentials or configuration; 1 has a single stable version).
- **Pairs:** the 130 pairs of the 13 packages of 30 Nov are pinned to that day's list (newer releases published since
  are not used); for the added packages, the 10 most recent consecutive stable pairs before the cutoff (fewer when the
  package has fewer versions). 317 pairs planned over 34 packages.
- **Commands:** `python3 extend.py meta; python3 extend.py smoke; python3 extend.py batch 5` (two packages in
  parallel, each processed sequentially; installs of a package are deleted when its pairs are done to save disk;
  `runs/` keeps traces and features). Then `python3 summary.py`.
- **Normalizer:** frozen. The rules were developed on the 13 packages of 30 Nov; the 21 added packages are a held-out
  check and are reported separately in the paper (`mkresults.py`: subsets).
- **Replication:** `analysis_ext.py` compares, pair by pair, the R1/R2 decisions of this session with those of 30 Nov
  (`resultados-compactos-2026-11-30.json`).
- **Outcome (batch finished 1 Dec 2026, 17:23):** 317 pairs run, 292 analysed (23 excluded because a version did not
  complete the handshake in every run, 2 because version order contradicts publication dates); 33 packages with at
  least one analysed pair (`xcodebuildmcp` has none: its 2.x versions need a subcommand to start); 329 versions,
  1,645 runs. Network novelty rule (R2): 2 of 292 held (both in the 13 hand-picked packages: 2 of 121; added
  packages: 0 of 171). Either rule: NET 7, PROC 1, FILEW 11, FILER 72, META 95, any family 130. Replication of the
  130 pairs of 30 Nov: 1,298 of 1,300 R1/R2 decisions equal; the 2 that changed are in FILER and FILEW of
  `desktop-commander`. With the rules frozen the network profile varied between runs in 16 of the 193 versions of the
  added packages (3 packages: `nx-mcp`, whose connection to an analytics host completes only in some runs, and the
  two `@google-cloud/*` servers, whose probe of 169.254.169.254:80 the extractor records as `tcp:` or `other:`);
  it did not vary in the 136 versions of the hand-picked packages. The harness, normalizer and metrics files have the
  same MD5 sums before and after the batch.
- **Result files:** `resultados-compactos.json` now holds the 317 pairs of 1 Dec (written by `compact.py` from
  `results.jsonl`); `resultados-compactos-2026-11-30.json` is the file of the first session (130 pairs).
  `summary.md` was regenerated by `summary.py`.
