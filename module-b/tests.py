"""Validation unit tests: Jaccard/Wilson (metrics.py __main__), normalizer, input-synthesizer determinism."""
import sys; sys.path.insert(0, "/opt/guardian/exp")
import subprocess, features as F, sbx_inner as S
subprocess.run([sys.executable, "/opt/guardian/exp/metrics.py"], check=True)
ctx = {"work": "/x/tmp/a_1.2.3_77/work", "home": "/x/tmp/a_1.2.3_77/home", "pkg": "/x/inst/p/1.2.3"}
T = [("/x/tmp/a_1.2.3_77/work/notes.txt", "$WORK/notes.txt"),
     ("/x/tmp/a_1.2.3_77/home/.cache/foo-a1b2c3d4e5/x.json", "$HOME/.cache/foo-<HEX>/x.json"),
     ("/x/inst/p/1.2.3/node_modules/q/v2.10.1/lib.js", "$PKG/node_modules/q/v<V>/lib.js"),
     ("/tmp/log-12345.txt", "/tmp/log-<N>.txt"), ("/tmp/tmp-abc9xyz/f", "/tmp/tmp-<R>/f"),
     ("/tmp/2026-11-30T14:00:00.log", "/tmp/<TS>.log"),
     ("/tmp/mcp-k8s-DReRCr/patch.json", "/tmp/mcp-k8s-<R>/patch.json"),
     ("/dev/shm/.org.chromium.Chromium.BeGBcf", "/dev/shm/.org.chromium.Chromium.<R>"),
     ("/x/tmp/a_1.2.3_77/work/readme.md", "$WORK/readme.md")]
for i, o in T:
    assert F.norm_path(i, ctx) == o, (i, F.norm_path(i, ctx))
assert F.EPH.sub(lambda m: m.group(1) + ":<EPH>", "tcp:127.0.0.1:37827") == "tcp:127.0.0.1:<EPH>"
assert F.EPH.sub(lambda m: m.group(1) + ":<EPH>", "tcp:127.0.0.2:443") == "tcp:127.0.0.2:443"
sch = {"type": "object", "properties": {"path": {"type": "string"}, "url": {"type": "string"}, "n": {"type": "integer"},
       "f": {"type": "boolean"}, "mode": {"enum": ["x", "y"]}, "tags": {"type": "array", "items": {"type": "string"}},
       "q": {"type": "string"}}, "required": ["path", "q"]}
a = [S.calls_for([{"name": "t", "inputSchema": sch}], "/W") for _ in range(100)]
assert all(x == a[0] for x in a)
assert a[0] == [("t", {"path": "/W/notes.txt", "q": "test"}),
                ("t", {"f": False, "mode": "x", "n": 1, "path": "/W/notes.txt", "q": "test", "tags": ["test"], "url": "https://example.com"})]
for i, o in [("bind:tcp:0.0.0.0:42425", "bind:tcp:0.0.0.0:<EPH>"), ("bind:tcp:0.0.0.0:0", "bind:tcp:0.0.0.0:<EPH>"),
             ("bind:tcp:0.0.0.0:8080", "bind:tcp:0.0.0.0:8080"), ("bind:tcp:0.0.0.0:32767", "bind:tcp:0.0.0.0:32767"),
             ("tcp:1.2.3.4:40000", "tcp:1.2.3.4:40000")]:
    assert F.BINDRE.sub(lambda m: m.group(1) + ":<EPH>", i) == o, i
print("normalizer + synthesizer tests OK")
