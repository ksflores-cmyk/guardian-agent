#!/usr/bin/env python3
"""prep_ait.py - labelled evaluation sample from the AIT Alert Data Set (AIT-ADS, Zenodo record 8263181, CC BY 4.0).

Usage: python3 -I prep_ait.py <ait_ads.zip> <labels.csv> <out_dir>
Needs: Python >= 3.8 and the `unzip` command. Deterministic (seed below). Writes
  <out_dir>/alerts_ait.jsonl    one record per line: {id, provenance, scenario, line, label, phase, eve}
  <out_dir>/ait_selection.json  counts behind every number reported about the sample

Steps
1. Read <scenario>_wazuh.json of the 8 scenarios and keep the Suricata alerts
   (rule.groups contains "suricata" and data.event_type == "alert").
2. Time label: an alert is "in phase" when its @timestamp falls inside one of the attack phases of labels.csv.
3. Classes (fixed before any model saw the data)
   exfil        the DNS query name has a label that ends in "-" (the "-." pattern of the DNSteal tunnel: encoded
                chunks, then the file name, then the tunnel domain). Label by content, not by time: the data-set paper
                states that the exfiltration is already running when the capture starts, and labels.csv marks only a
                short window for it.
   scan         in phase AND its signature never fires outside an attack phase in any scenario
   false_alarm  outside every attack phase and not exfil
   ambiguous    in phase, not exfil, and the signature also fires outside attack phases (excluded)
4. Near-duplicates are removed inside each class (same scenario, signature, endpoints and application fields).
5. Sample (seeded): scan = every distinct alert, except the Nmap user-agent signature, capped at NMAP_CAP;
   exfil = EXFIL_PER_SCENARIO per scenario that has the tunnel; false alarms by signature, allocation proportional
   to the square root of the signature's false-alarm count (at least MIN_PER_SIG, at most what exists).
6. The Suricata record is restored from Wazuh's copy: numbers that Wazuh stores as strings are cast back and the
   keys follow Suricata's EVE order. Nothing else is changed, added or removed. The label is not part of the record
   given to the model (field "eve").
"""
import sys, json, csv, subprocess, collections, datetime, math, random, os

SEED = 20261201
FA_TARGET = 150            # false alarms to draw (before the per-signature minimum)
NMAP_CAP = 40              # cap for the Nmap user-agent signature
NMAP_SIG = 'ET SCAN Possible Nmap User-Agent Observed'
EXFIL_PER_SCENARIO = 25
MIN_PER_SIG = 2
SCENARIOS = ['fox', 'harrison', 'russellmitchell', 'santos', 'shaw', 'wardbeck', 'wheeler', 'wilson']
TOP_ORDER = ['timestamp', 'flow_id', 'in_iface', 'event_type', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'proto', 'tx_id',
             'alert', 'http', 'dns', 'tls', 'smtp', 'files', 'app_proto', 'app_proto_tc', 'flow', 'metadata']
ALERT_ORDER = ['action', 'gid', 'signature_id', 'rev', 'signature', 'category', 'severity', 'metadata']
INT_PATHS = {'src_port', 'dest_port', 'tx_id', 'alert.gid', 'alert.signature_id', 'alert.rev', 'alert.severity',
             'http.status', 'http.length', 'http.http_port', 'flow.pkts_toserver', 'flow.pkts_toclient',
             'flow.bytes_toserver', 'flow.bytes_toclient', 'files.size', 'files.tx_id',
             'metadata.flowints.tls.anomaly.count', 'metadata.flowints.http.anomaly.count', 'metadata.flowints.smtp.anomaly.count'}
BOOL_PATHS = {'files.stored', 'files.gaps', 'tls.session_resumed'}


def epoch(ts):
    return datetime.datetime.strptime(ts[:26].rstrip('Z'), '%Y-%m-%dT%H:%M:%S.%f').replace(tzinfo=datetime.timezone.utc).timestamp()


def cast(o, path=''):
    if isinstance(o, dict):
        return {k: cast(v, f'{path}.{k}' if path else k) for k, v in o.items()}
    if isinstance(o, list):
        return [cast(v, path) for v in o]
    if isinstance(o, str):
        if path in INT_PATHS and o.lstrip('-').isdigit():
            return int(o)
        if path == 'flow_id' and o.replace('.', '', 1).isdigit():
            return int(float(o))
        if path in BOOL_PATHS and o in ('true', 'false'):
            return o == 'true'
    return o


def to_eve(data):
    d = cast(data)
    if isinstance(d.get('alert'), dict):
        a = d['alert']
        d['alert'] = {**{k: a[k] for k in ALERT_ORDER if k in a}, **{k: v for k, v in a.items() if k not in ALERT_ORDER}}
    return {**{k: d[k] for k in TOP_ORDER if k in d}, **{k: v for k, v in d.items() if k not in TOP_ORDER}}


def dedup_key(sc, d):
    h, t = d.get('http') or {}, d.get('tls') or {}
    q = ((d.get('dns') or {}).get('query') or [{}])[0]
    return (sc, d['alert'].get('signature'), d.get('src_ip'), d.get('dest_ip'), d.get('dest_port'),
            h.get('hostname'), h.get('url'), h.get('http_user_agent'), q.get('rrname'), t.get('sni'))


def main(zip_path, labels_path, out_dir):
    windows = collections.defaultdict(list)
    for r in csv.DictReader(open(labels_path)):
        windows[r['scenario']].append((float(r['start']), float(r['end']), r['attack']))
    rows, per_scenario = [], {}
    for sc in SCENARIOS:
        p = subprocess.Popen(['unzip', '-p', zip_path, f'{sc}_wazuh.json'], stdout=subprocess.PIPE, text=True, errors='replace')
        n = kept = 0
        for line in p.stdout:
            n += 1
            if '"suricata"' not in line:
                continue
            d = json.loads(line)
            if 'suricata' not in (d.get('rule') or {}).get('groups', []) or (d.get('data') or {}).get('event_type') != 'alert':
                continue
            t = epoch(d['@timestamp'])
            phase = next((a for s, e, a in windows[sc] if s <= t <= e), None)
            rows.append((sc, n, phase, d['data']))
            kept += 1
        p.wait()
        per_scenario[sc] = {'wazuh_lines': n, 'suricata_alerts': kept}
        print(sc, n, kept, file=sys.stderr, flush=True)

    def rrname(d):
        return ((d.get('dns') or {}).get('query') or [{}])[0].get('rrname') or ''

    def is_tunnel(d):
        return '-.' in rrname(d)

    inside, outside, fa_count = collections.Counter(), collections.Counter(), collections.Counter()
    for sc, n, phase, d in rows:
        sig = d['alert'].get('signature')
        (inside if phase else outside)[sig] += 1
        if not phase and not is_tunnel(d):
            fa_count[sig] += 1
    scan_sigs = sorted(s for s in inside if outside[s] == 0)

    classes = collections.Counter(); distinct = {'scan': {}, 'exfil': {}, 'false_alarm': {}}
    tunnel = {'alerts': 0, 'in_phase': 0, 'by_scenario': collections.Counter(), 'domains': collections.Counter(), 'len': [10**9, 0]}
    plain_len = [10**9, 0]
    for sc, n, phase, d in rows:
        sig = d['alert'].get('signature'); q = rrname(d)
        if is_tunnel(d):
            cls = 'exfil'; tunnel['alerts'] += 1; tunnel['in_phase'] += bool(phase); tunnel['by_scenario'][sc] += 1
            tunnel['domains']['.'.join(q.split('.')[-2:])] += 1
            tunnel['len'] = [min(tunnel['len'][0], len(q)), max(tunnel['len'][1], len(q))]
        else:
            if q:
                plain_len = [min(plain_len[0], len(q)), max(plain_len[1], len(q))]
            cls = 'false_alarm' if not phase else ('scan' if sig in scan_sigs else 'ambiguous')
        classes[cls] += 1
        if cls != 'ambiguous':
            distinct[cls].setdefault(dedup_key(sc, d), (sc, n, phase, d))
    by = {c: collections.defaultdict(list) for c in distinct}      # stratum -> alerts
    for c in distinct:
        for sc, n, phase, d in distinct[c].values():
            by[c][sc if c == 'exfil' else d['alert'].get('signature')].append((sc, n, phase, d))

    rnd = random.Random(SEED); picked = []; alloc = {c: {} for c in distinct}
    order = lambda pool: sorted(pool, key=lambda x: (x[0], x[1]))
    for sig in sorted(by['scan']):
        pool = order(by['scan'][sig]); k = min(len(pool), NMAP_CAP) if sig == NMAP_SIG else len(pool)
        alloc['scan'][sig] = k
        picked += [('scan', x) for x in (pool if k == len(pool) else rnd.sample(pool, k))]
    for sc in sorted(by['exfil']):
        pool = order(by['exfil'][sc]); k = min(len(pool), EXFIL_PER_SCENARIO)
        alloc['exfil'][sc] = k
        picked += [('exfil', x) for x in rnd.sample(pool, k)]
    tot = sum(math.sqrt(fa_count[s]) for s in by['false_alarm'])
    for sig in sorted(by['false_alarm']):
        pool = order(by['false_alarm'][sig])
        k = min(len(pool), max(MIN_PER_SIG, round(FA_TARGET * math.sqrt(fa_count[sig]) / tot)))
        alloc['false_alarm'][sig] = k
        picked += [('false_alarm', x) for x in rnd.sample(pool, k)]

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, 'alerts_ait.jsonl'), 'w') as f:
        for label, (sc, n, phase, d) in picked:
            f.write(json.dumps({'id': f'AIT-{sc}-{n}', 'provenance': 'ait-ads', 'scenario': sc, 'line': n,
                                'label': label, 'phase': phase, 'eve': to_eve(d)}) + '\n')
    tunnel['by_scenario'] = dict(tunnel['by_scenario']); tunnel['domains'] = dict(tunnel['domains'])
    sel = {'seed': SEED, 'source': 'AIT Alert Data Set, Zenodo record 8263181 (CC BY 4.0)', 'per_scenario': per_scenario,
           'suricata_alerts': len(rows), 'signatures_total': len(set(inside) | set(outside)),
           'in_phase': sum(inside.values()), 'outside_phase': sum(outside.values()),
           'classes': dict(classes), 'scan_signatures': scan_sigs, 'tunnel': tunnel, 'plain_dns_name_len': plain_len,
           'signatures': {s: {'in_phase': inside[s], 'outside': outside[s], 'false_alarms': fa_count[s]}
                          for s in sorted(set(inside) | set(outside), key=lambda s: -(inside[s] + outside[s]))},
           'distinct': {c: {s: len(v) for s, v in by[c].items()} for c in by},
           'sample': alloc, 'sample_size': {c: sum(alloc[c].values()) for c in alloc}}
    json.dump(sel, open(os.path.join(out_dir, 'ait_selection.json'), 'w'), indent=1)
    print(json.dumps({k: sel[k] for k in ('suricata_alerts', 'signatures_total', 'classes', 'scan_signatures', 'tunnel', 'plain_dns_name_len', 'sample_size')}, indent=1))
    print(json.dumps(sel['sample'], indent=1))


if __name__ == '__main__':
    main(*sys.argv[1:4])
