// Replace private details with labels, and put them back later. Runs on this device only.
const digits = s => s.replace(/\D/g, '');
const luhn = s => { const d = [...digits(s)].map(Number).reverse(); return d.length >= 13 && d.length <= 19 && new Set(d).size > 1 && d.reduce((a, x, i) => a + (i % 2 ? (x * 2 > 9 ? x * 2 - 9 : x * 2) : x), 0) % 10 === 0; };
const myNumber = s => { const d = [...digits(s)].map(Number); if (d.length !== 12 || new Set(d).size === 1) return false; let t = 0; for (let n = 1; n <= 11; n++) t += d[11 - n] * (n <= 6 ? n + 1 : n - 5); const r = t % 11; return d[11] === (r <= 1 ? 0 : 11 - r); };
const iban = s => { const c = s.replace(/\s/g, ''); if (c.length < 15 || c.length > 34) return false; let r = 0; for (const x of [...c.slice(4) + c.slice(0, 4)].map(x => parseInt(x, 36)).join('')) r = (r * 10 + +x) % 97; return r === 1; };
const NOTNAME = /^(?:Team|Sir|Madam|All|Customer|There|Everyone|Colleagues?|User|Friend|Support|Valued|Member|Hiring)\b/;
const PREF = '(?:東京都|北海道|(?:京都|大阪)府|[一-龯]{2,3}県)';
// kind, pattern, check. When a pattern has a group, only the group is hidden.
const FIND = [
  ['KEY', /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]{0,8000}?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|$)|\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{30,}|xox[abprs]-[A-Za-z0-9-]{20,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,})/g],
  ['PASSWORD', /(?:\b(?:password|passwd|pwd|passcode|pin)|パスワード|暗証番号)\s{0,3}(?:=|:|：|is|は)\s{0,3}([^\s。、,]{4,60})/gi],
  ['EMAIL', /[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{2,63}){1,4}/g],
  ['BANK ACCOUNT', /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g, iban],
  ['BANK ACCOUNT', /(?:\b(?:account|acct)\.? ?(?:number|no\.?|#)?|口座番号|普通)\s{0,2}[:：]?\s{0,2}(\d[\d-]{5,16}\d)/gi],
  ['CARD', /\b\d(?:[ -]?\d){12,18}\b/g, luhn], ['MY NUMBER', /\b\d{4}[ -]?\d{4}[ -]?\d{4}\b/g, myNumber], ['SSN', /\b(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g],
  ['PHONE', /(?<![\d-])(?:\+\d{1,3}[ -]?(?:\(0\))?\d{1,4}(?:[ -]?\d{2,4}){2,3}|\(?0\d{1,4}\)?[ -]\d{1,4}[ -]\d{3,4}|0[5789]0\d{8}|\(\d{3}\) ?\d{3}-\d{4}|\d{3}-\d{3}-\d{4})(?![\d-])/g],
  ['ADDRESS', new RegExp(`(?:〒 ?\\d{3}-?\\d{4}\\s*)?${PREF}[^\\s、。,]{2,30}(?:\\d[\\d-]*|[一二三四五六七八九十]+丁目)[^\\s、。,]{0,14}`, 'g')], ['ADDRESS', /〒 ?\d{3}-?\d{4}/g],
  ['ADDRESS', /\b\d{1,5}[A-Z]? (?:[A-Z][\w']+ ){1,4}(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Drive|Dr|Boulevard|Blvd|Way|Court|Ct|Close|Place)\b\.?(?:,? (?:Apt|Flat|Unit|Suite) ?\w+)?/g], ['ADDRESS', /\b[A-Z]{1,2}\d[A-Z\d]? \d[A-Z]{2}\b/g],
  ['BIRTH DATE', /(?:\b(?:born(?: on)?|birth ?date|date of birth|dob)|生年月日)\s{0,2}[:：]?\s{0,2}((?:\d{1,4}[/.\-年]\d{1,2}[/.\-月]\d{1,4}日?)|\d{1,2} [A-Z][a-z]{2,8} \d{4}|[A-Z][a-z]{2,8} \d{1,2},? \d{4})/gi],
  ['IP ADDRESS', /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g],
  ['NAME', /\b(?:Mr|Mrs|Ms|Miss|Dr|Prof|Dear|Hi|Hello|Regards,|[Mm]y name is|I am|I'm)\.?\s+([A-Z][a-z]+(?:[ -][A-Z][a-z]+){0,2})/g, n => !NOTNAME.test(n)],
  ['NAME', /(?<![一-龯])((?!お客|皆|担当|各位|奥|神|王|何)[一-龯]{2,5}|[ァ-ヶー]{2,8})(?=様|さん|さま|殿|氏(?![名]))/g], ['NAME', /(?:氏名|名前は|私は)\s{0,2}[:：]?\s{0,2}([一-龯]{2,4}[ 　]?[一-龯]{1,3})(?=と|です|。|\s|$)/g],
];
const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function hide(text, own = [], off = new Set()) {
  text = text.slice(0, 40000); const spans = [], free = (a, b) => spans.every(s => b <= s[0] || a >= s[1]);
  const put = (a, b, kind) => { if (b > a && free(a, b)) spans.push([a, b, kind]); };
  // Longest first, so "Aiko Tanaka" wins over "Aiko".
  for (const w of [...own].map(w => w.trim()).filter(w => w.length > 1).sort((a, b) => b.length - a.length)) for (const m of text.matchAll(new RegExp(/^\w.*\w$/.test(w) ? `(?<!\\w)${esc(w)}(?!\\w)` : esc(w), 'gi'))) put(m.index, m.index + m[0].length, 'PRIVATE');
  for (const [kind, re, ok] of FIND) for (const m of text.matchAll(re)) { const v = m[1] ?? m[0]; if (ok && !ok(v)) continue; const a = m.index + (m[1] ? m[0].lastIndexOf(m[1]) : 0); put(a, a + v.length, kind); }
  // A name found once is hidden everywhere it appears.
  for (const n of new Set(spans.filter(s => s[2] === 'NAME').map(s => text.slice(s[0], s[1])))) if (n.length > 2 || /[一-龯]{2}/.test(n)) for (const m of text.matchAll(new RegExp(/^\w/.test(n) ? `(?<!\\w)${esc(n)}(?!\\w)` : esc(n), 'g'))) put(m.index, m.index + n.length, 'NAME');
  spans.sort((a, b) => a[0] - b[0]);
  const count = {}, seen = new Map(), items = [], parts = []; let at = 0, out = '';
  for (const [a, b, kind] of spans) { const value = text.slice(a, b), key = kind + ':' + value.toLowerCase(); let label = seen.get(key);
    if (!label) { do label = `[${kind} ${count[kind] = (count[kind] ?? 0) + 1}]`; while (text.includes(label)); seen.set(key, label); items.push({ label, value, kind, key }); }
    const show = off.has(key); parts.push({ t: text.slice(at, a) }, { t: show ? value : label, value, label, key, show }); out += text.slice(at, a) + (show ? value : label); at = b; }
  parts.push({ t: text.slice(at) }); return { text: out + text.slice(at), items, parts };
}
// AI tools change labels a little ("EMAIL 1", "[email 1]", "**[EMAIL 1]**"), so match loosely, but only labels that we made.
export const restore = (text, items) => { let n = 0; const map = new Map(items.map(i => [i.label.slice(1, -1), i.value])); const out = text.replace(/[\[［【(]\s*([A-Z][A-Z ]{1,20}?)[ _]*(\d{1,4})\s*[\]］】)]/gi, (m, k, d) => { const v = map.get(`${k.toUpperCase().replace(/_/g, ' ')} ${d}`); if (v === undefined) return m; n++; return v; }); return { text: out, n }; };
