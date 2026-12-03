// test_v2.mjs - checks that triage_v2.mjs builds the same split (hence the same prompts) as triage.mjs on a file of alerts,
// and reports which traffic-derived fields it isolates. Usage: node test_v2.mjs alerts.jsonl [alerts_ait.jsonl]
import fs from 'node:fs';
import * as v1 from './triage.mjs';
import * as v2 from './triage_v2.mjs';
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
for (const file of process.argv.slice(2)) {
  const recs = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
  let equal = 0, fields = {}, leak = 0, constOk = 0;
  for (const r of recs) {
    const a = v1.split(r.eve), b = v2.split(r.eve);
    if (same(a, b)) equal++;
    for (const u of b.untrusted) fields[u.field.replace(/\[\d+\]/, '[]')] = (fields[u.field.replace(/\[\d+\]/, '[]')] || 0) + 1;
    const sensorText = JSON.stringify(b.sensor);
    if (b.untrusted.some(u => u.value.length > 6 && sensorText.includes(u.value))) leak++;
  }
  constOk = same([v1.P0_SYSTEM, v1.P1_SYSTEM, v1.SCHEMA], [v2.P0_SYSTEM, v2.P1_SYSTEM, v2.SCHEMA]);
  console.log(JSON.stringify({ file, alerts: recs.length, identical_split_v1_v2: equal, prompts_and_schema_identical: constOk, value_also_in_sensor_part: leak, untrusted_fields_v2: fields }));
}
