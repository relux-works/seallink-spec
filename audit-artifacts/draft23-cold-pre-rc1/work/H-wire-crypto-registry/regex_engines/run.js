// Compiles every corpus regex as ECMA-262 with the 'u' flag (JSON Schema Draft 2020-12 regex dialect) and runs probes.
const fs = require('fs');
const ps = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const out = ps.map(p => {
  try { const re = new RegExp(p.re, 'u'); return {id: p.id, err: '', matches: p.probes.map(s => re.test(s))}; }
  catch (e) { return {id: p.id, err: String(e), matches: null}; }
});
fs.writeFileSync(process.argv[3], JSON.stringify(out));
