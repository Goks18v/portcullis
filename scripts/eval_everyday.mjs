// Measures web/everyday/engine.js, the same file people use, on messages it was not trained on.  node scripts/eval_everyday.mjs [-v]
import fs from 'fs'; import { check, predict } from '../web/everyday/engine.js';
const at = p => new URL('../' + p, import.meta.url), J = p => JSON.parse(fs.readFileSync(at(p))), model = J('web/everyday/model.json'), links = J('web/everyday/links.json'), d = J('data/work/eval.json'), v = process.argv.includes('-v');
const rate = (list, m = model, lm = links) => { const r = list.map(t => check(t, m, lm)), n = l => r.filter(x => x.level === l).length; return { n: list.length, scam: n('scam'), careful: n('careful'), clear: n('clear') }; };
const pick = (s, l) => d.test.filter(r => r[2] === s && r[1] === l).map(r => r[0]), out = { trained: model.trained, links_trained: links.trained, sets: {} };
const sets = { reported: pick('reported texts', 1), personal: pick('personal texts', 0), mail_bad: pick('emails', 1), mail_ok: pick('emails', 0), service: pick('service messages', 0), ja_dev: d.ja_dev, ja_reported: d.ja_test, ja_service: d.ja_ok,
  link_dev_bad: d.url_dev.filter(r => r[1]).map(r => r[0]), link_dev_ok: d.url_dev.filter(r => !r[1]).map(r => r[0]), link_bad: d.url_test.filter(r => r[1]).map(r => r[0]), link_ok: d.url_test.filter(r => !r[1]).map(r => r[0]),
  synthetic_bad: d.synthetic.filter(r => r[1] && r[2] === 'en').map(r => r[0]), synthetic_ok: d.synthetic.filter(r => !r[1] && r[2] === 'en').map(r => r[0]) };
for (const [k, l] of Object.entries(sets)) { const r = out.sets[k] = rate(l), p = x => (x / r.n * 100).toFixed(1).padStart(6) + '%'; console.log(k.padEnd(14), String(r.n).padStart(5), 'scam', p(r.scam), 'careful', p(r.careful), 'clear', p(r.clear)); }
out.rules_only = rate(sets.reported, null, null); console.log('reported, rules only', JSON.stringify(out.rules_only));
out.max_diff = Math.max(...d.test.map(r => Math.abs(predict(model, r[0]).p - r[3]))); console.log('largest difference from scikit-learn', out.max_diff.toFixed(4));
fs.writeFileSync(at('web/everyday/metrics.json'), JSON.stringify(out, null, 1));
if (v) { const show = (k, bad, n) => sets[k].map(t => [t, check(t, model, links)]).filter(([, r]) => bad ? r.level === 'clear' : r.level !== 'clear').slice(0, n).forEach(([t, r]) => console.log(k, r.level, r.risk.toFixed(2), r.signs.map(s => s.id).join(), '|', t.replace(/\s+/g, ' ').slice(0, 150)));
  show('service', 0, 20); show('personal', 0, 15); show('mail_ok', 0, 12); show('ja_service', 0, 9); show('ja_dev', 1, 28); show('reported', 1, 22); show('synthetic_ok', 0, 8); show('link_dev_ok', 0, 25); }
