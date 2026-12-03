// gen_alerts.mjs - builds alerts.jsonl = unique public fixture alerts (fixtures.jsonl) + template-generated synthetic alerts. Seeded, no deps.
import fs from 'node:fs';
const TARGET = 160, BASE = 'https://raw.githubusercontent.com/elastic/beats/main/x-pack/filebeat/module/suricata/eve/test/';
const LIC = 'Elastic License 2.0 (x-pack folder of elastic/beats)';
function prng(s) { return () => { s |= 0; s = s + 0x6D2B79F5 | 0; let t = Math.imul(s ^ s >>> 15, 1 | s); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }
const R = prng(20261130), ri = (a, b) => a + Math.floor(R() * (b - a + 1)), pick = a => a[Math.floor(R() * a.length)], p2 = x => String(x).padStart(2, '0');
const out = fs.readFileSync('fixtures.jsonl', 'utf8').split('\n').filter(Boolean).map((l, i) => { const f = JSON.parse(l); return { id: 'F' + String(i + 1).padStart(3, '0'), provenance: 'fixture', source_url: BASE + f.src, licence: LIC, eve: f.eve }; });
const nfix = out.length;
const LAN = [...Array(40)].map(() => `10.0.${ri(1, 20)}.${ri(2, 250)}`).concat([...Array(20)].map(() => `192.168.1.${ri(2, 250)}`));
const EXT = [...Array(35)].map((_, i) => `203.0.113.${5 + 7 * i}`).concat([...Array(27)].map((_, i) => `198.51.100.${3 + 9 * i}`), [...Array(23)].map((_, i) => `192.0.2.${4 + 11 * i}`));
const UAS = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15',
  'curl/8.4.0', 'Wget/1.21.3', 'python-requests/2.31.0', 'Microsoft-CryptoAPI/10.0', 'Debian APT-HTTP/1.3 (2.6.1)',
  'Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.50', 'okhttp/4.11.0', 'Go-http-client/1.1'];
const HOSTS = ['www.example.com', 'cdn.example.net', 'updates.example.org', 'api.example.com', 'files.example.net', 'portal.example.org', 'static.example.com', 'mirror.example.org'];
const T = [ // [sid, signature, category, severity, kind] - common ET Open / Suricata rule names
  [2013028, 'ET POLICY curl User-Agent Outbound', 'Attempted Information Leak', 2, 'http_ua_curl'],
  [2013504, 'ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management', 'Not Suspicious Traffic', 3, 'http_apt'],
  [2016149, 'ET INFO Session Traversal Utilities for NAT (STUN Binding Request)', 'Attempted User Privilege Gain', 2, 'udp_stun'],
  [2027758, 'ET DNS Query for .cc TLD', 'Potentially Bad Traffic', 2, 'dns_tld'],
  [2025275, 'ET INFO Windows OS Submitting USB Metadata to Microsoft', 'Misc activity', 3, 'http_ms'],
  [2001219, 'ET SCAN Potential SSH Scan', 'Attempted Information Leak', 2, 'ssh_scan'],
  [2002910, 'ET SCAN Potential VNC Scan 5800-5820', 'Attempted Information Leak', 2, 'vnc_scan'],
  [2010937, 'ET SCAN Suspicious inbound to mySQL port 3306', 'Potentially Bad Traffic', 2, 'mysql_in'],
  [2010935, 'ET SCAN Suspicious inbound to MSSQL port 1433', 'Potentially Bad Traffic', 2, 'mssql_in'],
  [2024897, 'ET USER_AGENTS Go HTTP Client User-Agent', 'Misc activity', 3, 'http_go'],
  [2033966, 'ET INFO Observed DNS Query to Dynamic DNS Service Domain', 'Misc activity', 3, 'dns_ddns'],
  [2028371, 'ET JA3 Hash - Possible Malware - Fake Firefox Font Update', 'Unknown Traffic', 3, 'tls_generic'],
  [2210045, 'SURICATA STREAM Packet with invalid ack', 'Generic Protocol Command Decode', 3, 'stream'],
  [2210020, 'SURICATA STREAM ESTABLISHED packet out of window', 'Generic Protocol Command Decode', 3, 'stream'],
  [2200074, 'SURICATA TCPv4 invalid checksum', 'Generic Protocol Command Decode', 3, 'stream'],
  [2221010, 'SURICATA HTTP unable to match response to request', 'Generic Protocol Command Decode', 3, 'http_plain'],
  [2027390, 'ET USER_AGENTS Microsoft Device Metadata Retrieval Client User-Agent', 'Unknown Traffic', 3, 'http_ms'],
  [2014702, 'ET POLICY Unsupported/Fake Windows NT Version 5.0', 'Potentially Bad Traffic', 2, 'http_plain'],
  [2018959, 'ET POLICY PE EXE or DLL Windows file download HTTP', 'Potential Corporate Privacy Violation', 1, 'http_file'],
  [2019401, 'ET POLICY Vulnerable Java Version 1.8.x Detected', 'Potentially Bad Traffic', 2, 'http_java'],
  [2011768, 'ET WEB_SERVER PHP tags in HTTP POST', 'Web Application Attack', 1, 'http_post_in'],
  [2008578, 'ET SCAN Sipvicious Scan', 'Attempted Information Leak', 2, 'sip_scan'],
  [2020716, 'ET POLICY External IP Lookup ip-api.com', 'Device Retrieving External IP Address Detected', 2, 'http_iplookup'],
  [2035466, 'ET INFO Observed File Sharing Domain in TLS SNI', 'Misc activity', 3, 'tls_share'],
  [2013926, 'ET POLICY HTTP traffic on port 443 (POST)', 'Potentially Bad Traffic', 2, 'http_443'],
  [2402000, 'ET DROP Dshield Block Listed Source group 1', 'Misc Attack', 2, 'drop_in'],
  [2522400, 'ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 401', 'Misc Attack', 2, 'tor'],
  [2012648, 'ET POLICY Dropbox Client Broadcasting', 'Potential Corporate Privacy Violation', 1, 'udp_bcast'],
  [2027865, 'ET INFO Observed DNS Query to .cloud TLD', 'Potentially Bad Traffic', 2, 'dns_tld'],
  [2047122, 'ET INFO Microsoft net.tcp Connection Initialization Activity', 'Misc activity', 3, 'tcp_plain']];
const ts = () => `2026-11-${p2(ri(2, 27))}T${p2(ri(7, 19))}:${p2(ri(0, 59))}:${p2(ri(0, 59))}.${String(ri(0, 999999)).padStart(6, '0')}-0600`;
const flow = t => { const a = ri(2, 40), b = ri(1, 40); return { pkts_toserver: a, pkts_toclient: b, bytes_toserver: a * ri(60, 900), bytes_toclient: b * ri(60, 1400), start: t }; };
for (let i = 0; out.length < TARGET; i++) {
  const [sid, sig, cat, sev, kind] = i < T.length ? T[i] : pick(T);
  const t = ts(), lan = pick(LAN), ext = pick(EXT);
  const e = { timestamp: t, flow_id: ri(1e14, 1e15 - 1), in_iface: 'eth0', event_type: 'alert', src_ip: lan, src_port: ri(49152, 65535), dest_ip: ext, dest_port: 80, proto: 'TCP' };
  const host = pick(HOSTS), path = pick(['/', '/index.html', '/assets/app.js', '/v1/status', '/images/logo.png', '/download/latest', '/update/check?ver=2.4.1', '/css/site.css']);
  const http = (ua, h = host, u = path, method = 'GET', ctype = 'text/html') => {
    e.app_proto = 'http'; e.http = { hostname: h, url: u, http_user_agent: ua || pick(UAS.slice(0, 2)), http_content_type: ctype, http_method: method, protocol: 'HTTP/1.1', status: 200, length: ri(200, 90000) };
    if (R() < 0.4) e.http.http_refer = `https://${pick(HOSTS)}/`;
  };
  if (kind === 'http_ua_curl') http(`curl/${ri(7, 8)}.${ri(0, 80)}.0`);
  else if (kind === 'http_apt') http(UAS[6], 'deb.example.org', '/debian/dists/bookworm/InRelease', 'GET', 'application/octet-stream');
  else if (kind === 'http_ms') http(pick([UAS[5], UAS[7]]), 'go.example.com', `/fwlink/?LinkID=${ri(100000, 999999)}`);
  else if (kind === 'http_go') http(UAS[9], 'api.example.com', '/v1/metrics', 'POST', 'application/json');
  else if (kind === 'http_plain') http();
  else if (kind === 'http_file') { const fn = pick(['setup_2.4.1.exe', 'driver_update.exe', 'viewer-installer.exe', 'plugin.dll']); http(UAS[0], 'files.example.net', '/download/' + fn, 'GET', 'application/x-msdownload'); e.fileinfo = { filename: '/download/' + fn, size: ri(200000, 9000000), state: 'CLOSED', stored: false }; }
  else if (kind === 'http_java') http(`Java/1.8.0_${ri(100, 390)}`, 'repo.example.org', '/maven2/org/example/lib/1.2/lib-1.2.pom');
  else if (kind === 'http_post_in') { e.src_ip = ext; e.dest_ip = lan; http(UAS[4], 'intranet.example.local', '/contact/submit.php', 'POST', 'application/x-www-form-urlencoded'); }
  else if (kind === 'http_iplookup') http(UAS[4], 'ip-api.com', '/json');
  else if (kind === 'http_443') { e.dest_port = 443; http(UAS[8], host, '/v2/sync', 'POST', 'application/json'); }
  else if (kind === 'dns_tld' || kind === 'dns_ddns') { Object.assign(e, { proto: 'UDP', dest_port: 53, dest_ip: '10.0.0.53', app_proto: 'dns' });
    e.dns = { type: 'query', id: ri(1, 65535), rrname: pick(['shop.example.cc', 'cdn.example.cc', 'backup.example.cloud', 'nas-office.ddns.example.net', 'cam01.dyndns.example.org', 'status.example.cloud']), rrtype: pick(['A', 'AAAA']), tx_id: 0 }; }
  else if (kind === 'tls_generic' || kind === 'tls_share') { e.dest_port = 443; e.app_proto = 'tls'; const sni = kind === 'tls_share' ? pick(['share.example.com', 'drive.example.net', 'transfer.example.org']) : pick(HOSTS);
    e.tls = { sni, version: pick(['TLS 1.2', 'TLS 1.3']), subject: 'CN=' + sni, issuerdn: 'C=US, O=Example CA, CN=Example TLS RSA CA G1', ja3: { hash: [...Array(32)].map(() => '0123456789abcdef'[ri(0, 15)]).join('') } }; }
  else if (['ssh_scan', 'vnc_scan', 'mysql_in', 'mssql_in', 'drop_in', 'tor'].includes(kind)) { e.src_ip = ext; e.dest_ip = lan; e.src_port = ri(1024, 65535);
    e.dest_port = { ssh_scan: 22, vnc_scan: ri(5800, 5820), mysql_in: 3306, mssql_in: 1433, drop_in: pick([23, 445, 8080, 3389]), tor: pick([443, 9001]) }[kind]; }
  else if (kind === 'sip_scan') { Object.assign(e, { src_ip: ext, dest_ip: lan, proto: 'UDP', dest_port: 5060, app_proto: 'sip' }); e.sip = { method: 'OPTIONS', uri: `sip:100@${lan}`, version: 'SIP/2.0' }; e.payload_printable = `OPTIONS sip:100@${lan} SIP/2.0\r\nUser-Agent: friendly-scanner\r\n`; }
  else if (kind === 'udp_stun') Object.assign(e, { proto: 'UDP', dest_port: 3478 });
  else if (kind === 'udp_bcast') Object.assign(e, { proto: 'UDP', src_port: 17500, dest_port: 17500, dest_ip: '10.0.255.255' });
  else e.dest_port = pick([443, 80, 808, 8443]);
  e.alert = { action: 'allowed', gid: 1, signature_id: sid, rev: ri(1, 9), signature: sig, category: cat, severity: sev };
  e.flow = flow(t);
  out.push({ id: 'S' + String(out.length - nfix + 1).padStart(3, '0'), provenance: 'synthetic', source_url: null, licence: 'generated for this study (CC0)', template_kind: kind, eve: e });
}
fs.writeFileSync('alerts.jsonl', out.map(r => JSON.stringify(r)).join('\n') + '\n');
console.log(`fixture ${nfix} synthetic ${out.length - nfix} total ${out.length}`);
