#!/usr/bin/env python3
"""Corpus extension, candidate selection (1 Dec 2026). Reproducible rule, no hand-picking of names.
Input: seen.json = union of the npm registry search results (/-/v1/search, size 250, from 0 and 250, popularity
weight 1.0) for the texts keywords:mcp, keywords:mcp-server, keywords:modelcontextprotocol, keywords:model-context-protocol.
Rule: rank by the monthly downloads reported by the registry; keep packages whose name or description presents them
as an MCP server (singular: "MCP server", not "MCP servers"); drop libraries, clients, proxies, tooling, platform-specific binaries, packages already examined on
30 Nov, exact duplicates published under two names, and any package that declares itself malicious. Take the first N."""
import json, re, sys
N = int(sys.argv[1]) if len(sys.argv) > 1 else 40
seen = json.load(open('seen.json'))
ALREADY = {"@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory",
           "@modelcontextprotocol/server-everything", "@modelcontextprotocol/server-sequential-thinking",
           "@upstash/context7-mcp", "@wonderwhy-er/desktop-commander", "tavily-mcp", "firecrawl-mcp", "exa-mcp-server",
           "@notionhq/notion-mcp-server", "@sentry/mcp-server", "duckduckgo-mcp-server", "@kazuph/mcp-fetch",
           "mcp-server-kubernetes", "@supabase/mcp-server-supabase", "@stripe/mcp", "@heroku/mcp-server"}
INC = re.compile(r"mcp[- ]server(?!s)|model context protocol \(mcp\) server(?!s)|model context protocol server(?!s)|server for the model context protocol", re.I)
EXC = re.compile(r"\bsdk\b|framework|\bclient\b|adapter|transport|proxy|gateway|inspector|generat(or|es|e)\b|template|plugin|middleware|instrumentation|scaffold|create and manage|testing|\bevals?\b|polyfill|\bhooks?\b|\bcli\b|library|toolkit|shim|bridge", re.I)
PLAT = re.compile(r"(linux|win32|darwin)-(x64|arm64)|windows", re.I)
MAL = re.compile(r"malicious", re.I)
rows = sorted(((v.get('dl') or 0, n, v) for n, v in seen.items()), reverse=True)
out, dropped, seen_ver = [], [], {}
for dl, n, v in rows:
    t = n + ' ' + (v.get('desc') or '')
    if not INC.search(t):
        continue
    why = None
    if n in ALREADY: why = 'already examined on 30 Nov'
    elif MAL.search(t): why = 'declares itself malicious'
    elif PLAT.search(t): why = 'platform-specific'
    elif EXC.search(t): why = 'library/client/proxy/tooling by description'
    elif (v.get('desc'), v.get('ver')) in seen_ver: why = 'same package as ' + seen_ver[(v.get('desc'), v.get('ver'))]
    if why:
        dropped.append((dl, n, why)); continue
    seen_ver[(v.get('desc'), v.get('ver'))] = n
    out.append((dl, n, v.get('ver'), (v.get('desc') or '')[:70]))
    if len(out) >= N:
        break
json.dump({'N': N, 'candidates': [dict(downloads=a, name=b, latest=c, desc=d) for a, b, c, d in out],
           'dropped_above_cut': [dict(downloads=a, name=b, why=c) for a, b, c in dropped]}, open('candidates.json', 'w'), indent=1)
for a, b, c, d in out: print(f"{a:>9} {b:45s} {c:14s} {d}")
print('--- dropped above the cut:', len(dropped))
for a, b, c in dropped: print(f"{a:>9} {b:45s} {c}")
