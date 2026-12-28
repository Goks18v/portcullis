// The everyday checker. Pure functions, no network, no page access, so the tests and the page run the same code.
import { BRANDS, SHORT, FREE, RISKY, domainOf } from './brands.js';

export const LIMIT = 20000, SCAM = .75, CAREFUL = .45;
const NEG = /\b(?:never|not|don'?t|do not|won'?t|no one|nobody)\b[^.!?\n]{0,45}$/i;
const NEGAFTER = /^[^。\n]{0,30}(?:教えないで|伝えないで|入力しないで|ことはありません|お伺いしません|共有しないで)/;

// id, strength, English pattern, Japanese pattern. "theme" rules describe the story; a story plus an unknown link is the classic scam shape.
const RULES = [
  ['code', .7, /\b(?:send|share|tell|give|reply with|forward|text)\b[^.!?\n]{0,35}\b(?:code|otp|passcode|pin|password)\b|\b(?:confirm|enter|provide|verify|update|submit)\b[^.!?\n]{0,30}\b(?:password|pin(?: (?:code|number))?|card (?:number|details)|cvv|bank (?:details|information)|ssn|social security|credentials|seed phrase|recovery phrase|mnemonic)\b/i, /(?:暗証番号|パスワード|認証コード|確認コード|カード番号|口座番号|認証情報|ニーモニック|秘密鍵|リカバリーフレーズ)[^。\n]{0,18}(?:入力|教えて|送って|返信|更新|お知らせください|確認・更新)/],
  ['threat', .4, /\b(?:account|card|access|service|number|sim|mobile|package|payment|profile|wallet|membership|mailbox|subscription|yono|net ?banking|kyc)\b[^.!?\n]{0,50}\b(?:suspend|block|lock|restrict|limit|deactivat|terminat|clos|disabl|on hold|expir|frozen|freez|unusual|unauthori[sz]ed|declin|disconnect)\w*|\b(?:suspend|block|lock|restrict|deactivat|disconnect)(?:ed|ion)?\b[^.!?\n]{0,40}\b(?:account|card|access|service|number|electricity|power)\b|\b(?:legal action|arrest|warrant|prosecut\w+|lawsuit|court (?:case|summons)|final (?:notice|warning|reminder)|debt collect\w+|unpaid (?:toll|tax|fine|bill)|new (?:payee|device)|unusual (?:activity|sign|login))\b/i, /(?:利用|取引|アカウント|口座|カード|出金)[^。\n]{0,22}(?:停止|制限|規制|凍結|ロック|失効|無効|解約)|(?:不正|異常)な?(?:利用|アクセス|ログイン)|完納|(?:支払|払)い?確認が取れて|異常な|未払い?|未納|滞納|法的(?:手続|措置)|差し?押|訴訟|最終(?:通知|通告|警告|確認)|第三者|(?:違反|不審な|異常)[^。\n]{0,12}(?:検出|検知|確認)|悪用|アカウント[^。\n]{0,8}禁止|停止[^。\n]{0,10}(?:されま|予告|解除)|一時停止|料金[^。\n]{0,10}高額/],
  ['urgent', .25, /\b(?:urgent(?:ly)?|immediate(?:ly)?|asap|right away|act now|final (?:notice|warning)|last chance|today only|(?:within|in the next) (?:\d+|a few|one|two) ?(?:hours?|hrs?|minutes?|mins?)|before (?:it'?s too late|midnight)|expires? (?:today|tonight|soon)|as soon as possible|tonight)\b/i, /至急|緊急|直ちに|今すぐ|すぐに|本日中|\d+時間以内|早急|お?急ぎ|本日限り|速やかに|時間内に/],
  ['prize', .55, /\b(?:you(?:'ve| have)? (?:have )?(?:been selected (?:to (?:receive|win|get)|for|as)|won(?!['’\w])|win\b)|winner|prize|jackpot|lottery|congratulations|claim your|free (?:gift|iphone|voucher|money)|cash (?:prize|award)|reward points?|redeem|unclaimed|inheritance|grant of)\b/i, /当選|当たりました|大当たり|賞金|おめでとうございます|無料プレゼント|現金\S{0,6}(?:プレゼント|差し上げ|受け取)|ポイント[^。\n]{0,10}(?:失効|有効期限|交換)|支援金|遺産/],
  ['refund', .4, /\b(?:(?:tax|council|toll) (?:refund|rebate)|(?:entitled|eligible) (?:to|for)[^.!?\n]{0,30}(?:refund|rebate|payment|relief|grant|support)|(?:claim|receive|accept)[^.!?\n]{0,25}(?:refund|rebate|payment|compensation)|refund (?:is )?(?:pending|waiting))\b/i, /(?:還付|返金|給付金|補助金)[^。\n]{0,25}(?:手続|申請|受け?取|確認|お知らせ|対象)|(?:税金|所得税)[^。\n]{0,20}(?:還付|未納|未払|納付)/],
  ['pay', .7, /\b(?:gift ?cards?|(?:apple|itunes|google play|steam|amazon) (?:gift )?cards?\b[^.!?\n]{0,30}\b(?:code|buy|purchase|scratch)|western union|moneygram|(?:pay|send|transfer|deposit)\b[^.!?\n]{0,30}\b(?:bitcoin|btc|crypto|usdt|ethereum|wire))\b/i, /(?:電子マネー|ギフトカード|ギフト券|プリペイドカード|iTunesカード|ビットコイン|暗号資産|仮想通貨)[^。\n]{0,25}(?:購入|番号|送|買|支払)/],
  ['bankchange', .6, /\b(?:(?:bank|account|payment) (?:details|information|account)[^.!?\n]{0,20}(?:changed|updated|new)|new (?:bank )?account (?:details|number)|wire (?:the )?(?:money|funds|payment)|(?:handle|process|make) (?:a|an|this) (?:urgent |quick )?(?:payment|transfer))\b/i, /(?:振込先|口座)[^。\n]{0,12}変更/],
  ['family', .8, /\b(?:(?:hi|hey|hello|dear) (?:mum|mom|dad|mam|mama|papa|grandma|nan)\b[\s\S]{0,140}\b(?:new number|new phone|broke|broken|lost|smashed|dropped|different number|temporary|old number|whatsapp|friend'?s phone))\b|(?:my|this is my) (?:new|temporary) number\b[\s\S]{0,80}\b(?:mum|mom|dad)\b/i, /(?:お母さん|お父さん|母さん|ママ|俺だけど|オレだけど)[\s\S]{0,60}(?:携帯|スマホ|番号)[\s\S]{0,20}(?:変わ|壊れ|なくし|落と|水没)/],
  ['delivery', .4, /\b(?:parcel|package|delivery|shipment|courier|item|order)\b[^.!?\n]{0,70}\b(?:fee|unpaid|customs|held|on hold|failed|unable|could ?n[o']t|missed|reschedul\w+|re-?deliver\w*|incomplete|incorrect|wrong|missing|waiting|pending|suspend\w*|return\w*|confirm|settle)\b|\b(?:unable to|failed to|attempted to|could ?n[o']t|missed|tried to)\b[^.!?\n]{0,30}\b(?:deliver|parcel|package|delivery)\w*/i, /(?:荷物|小包|配達|配送|お届け)[^。\n]{0,40}(?:不在|持ち帰|再配達|住所|不明|保管|できません|関税|失敗|確認して)|不(?:在|存在)[^。\n]{0,14}(?:物|持ち帰)|宛先不明|商品[^。\n]{0,8}到着[\s\S]{0,12}お受け?取/],
  ['job', .55, /\b(?:(?:part[- ]?time|remote|online|work from home|easy) (?:job|work|position)|earn\b[^.!?\n]{0,25}(?:per|a|every|each)? ?(?:day|daily|week|hour)|[$£€]\d{2,5}\s?(?:-\s?[$£€]?\d+)? ?(?:per|a|\/) ?(?:day|hour)|recruit(?:er|ing|ment)[^.!?\n]{0,50}(?:whatsapp|telegram|part))\b/i, /(?:副業|在宅ワーク|簡単な(?:仕事|作業)|高収入|日給|高額バイト|闇バイト)[^。\n]{0,30}|(?:月|日|1日)\d+万円?(?:稼|以上)/],
  ['invest', .55, /\b(?:guaranteed (?:returns?|profits?)|double your (?:money|investment)|(?:trading|investment|crypto|stock) (?:group|signals?|opportunity|platform|tips?)|passive income|\d{2,4}% (?:returns?|profits?|gains?))\b/i, /(?:必ず|確実に|絶対)[^。\n]{0,10}(?:儲|利益|稼)|投資[^。\n]{0,20}(?:グループ|限定|無料|情報)|元本保証|(?:株|銘柄)[^。\n]{0,15}(?:推奨|無料|急騰)/],
  ['move', .4, /\b(?:add|contact|message|text|chat|reach|join|dm|write)\b[^.!?\n]{0,30}\b(?:whatsapp|telegram|line id|signal|wechat)\b|\b(?:wa\.me|t\.me)\//i, /LINE[^。\n]{0,14}(?:追加|登録|友だち|友達|ID)|(?:友だち|友達)追加|テレグラム|line\.me\//i],
  ['remote', .8, /\b(?:anydesk|teamviewer|quick ?support|ultraviewer|rustdesk|supremo|\w+\.apk)\b|\b(?:your (?:computer|device|pc) (?:is|has been) (?:infected|hacked|compromised))\b/i, /AnyDesk|TeamViewer|遠隔(?:操作|サポート)|ウイルス[^。\n]{0,8}(?:感染|検出)|\w+\.apk/i],
  ['secret', .5, /\b(?:don'?t|do not) (?:tell|inform|discuss|mention)\b[^.!?\n]{0,30}\b(?:anyone|anybody|family|bank|police|colleagues?)\b|\bkeep (?:this|it) (?:between us|secret|confidential)\b|\bi'?m in a meeting\b[^\n]{0,80}\b(?:need|favou?r|can'?t (?:talk|call))\b/i, /(?:誰にも|家族に|警察に|銀行に)[^。\n]{0,8}(?:言わないで|話さないで|内緒|秘密)/],
  ['blackmail', .85, /\b(?:recorded|filmed|footage|video) (?:of )?you\b[\s\S]{0,300}\b(?:bitcoin|btc|pay|contacts)\b|\bi (?:have )?(?:hacked|access(?:ed)? to) your (?:device|webcam|computer|account)\b/i, /(?:録画|撮影|盗撮|動画)[\s\S]{0,120}(?:ビットコイン|送金|拡散|ばらまか)/],
  ['verify', .35, /\b(?:verify|confirm|update|validate|re-?activate|restore|complete|review|check)\b[^.!?\n]{0,35}\b(?:your|you|the)\b[^.!?\n]{0,25}\b(?:identity|account|details|information|info|kyc|pan(?: card)?|payment|address|billing|activity|profile|transaction|access|permissions?|verification)\b|\b(?:e-?kyc|pan card)\b/i, /(?:本人|お客様|個人|登録|会員|ご?契約|支払い?|カード|アカウント)[^。\n]{0,14}(?:情報)?[^。\n]{0,8}(?:確認|更新|認証|再登録)[^。\n]{0,14}(?:必要|ください|お願い|手続|いただ|下さい)|要返信|(?:情報|安全認証|認証)[^。\n]{0,8}(?:入力|実施|復旧)|重要な(?:お知らせ|確認|ご案内)|大切なお知らせ|(?:お話|ご連絡)したい事/],
  ['click', .15, /\b(?:click|tap|visit|follow|open|go to|log ?in|sign in|call|reply|whatsapp)\b[^.!?\n]{0,30}\b(?:here|link|below|now|at|via|us|back|yes|this|to)\b/i, /(?:こちら|下記|以下|URL|リンク)[^。\n]{0,18}(?:確認|アクセス|クリック|手続|ご覧|ログイン|から|より)|クリック/i],
];
const THEME = new Set(['threat', 'prize', 'refund', 'delivery', 'verify', 'job', 'invest', 'code']);

// ---------- links
const BARE = 'com|net|org|info|biz|io|co|me|jp|uk|us|in|de|fr|ru|cn|tk|ml|ga|cf|gq|ly|gd|gy|gl|gg|at|to|cc|top|xyz|icu|cyou|vip|click|live|buzz|sbs|cfd|rest|monster|bond|lol|online|site|shop|store|app|dev|link|page|pw|work|support|cam|quest|win|loan|eu|ca|au|nl|es|it|tv|asia|mobi|cloud|club|space|website|tech|fun|one|life|world|id|ws|do';
const LINK = new RegExp(String.raw`(?:h(?:tt|xx)ps?:\/\/|www\.)[^\s<>"'\u3000-\u303f\uff00-\uff0f]+|(?<![@\w.\-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}(?:${BARE})(?![\w-]|\.\w)(?:[/:?][^\s<>"'\u3000-\u303f\uff00-\uff0f]*)?`, 'gi');
const near = (a, b) => { if (Math.abs(a.length - b.length) > 1 || a === b) return false; let i = 0; while (a[i] === b[i] && i < a.length) i++; const x = a.slice(i), y = b.slice(i); return x.slice(1) === y.slice(1) || x === y.slice(1) || x.slice(1) === y || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2)); };
const plain = s => s.replace(/0/g, 'o').replace(/[1|]/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/rn/g, 'm').replace(/vv/g, 'w');
const within = (h, d) => h === d || h.endsWith('.' + d);

// Decode punycode, then fold Cyrillic and Greek twins to Latin, to catch an "apple" that is not written with an a.
function puny(label) { if (!label.startsWith('xn--')) return label; const s = label.slice(4), k = s.lastIndexOf('-'), out = [...s.slice(0, Math.max(0, k))]; let n = 128, i = 0, bias = 72;
  for (let at = k + 1; at < s.length;) { const old = i; for (let w = 1, b = 36; ; b += 36) { const c = s.charCodeAt(at++), d = c < 58 ? c - 22 : c - 97; if (!(d >= 0)) return label; i += d * w; const t = b <= bias ? 1 : b >= bias + 26 ? 26 : b - bias; if (d < t) break; w *= 36 - t; }
    const len = out.length + 1; let d = old ? (i - old) >> 1 : Math.floor((i - old) / 700); d += Math.floor(d / len); let g = 0; for (; d > 455; g += 36) d = Math.floor(d / 35); bias = g + Math.floor(36 * d / (d + 38)); n += Math.floor(i / len); i %= len; if (n > 0x10ffff) return label; out.splice(i++, 0, String.fromCodePoint(n)); }
  return out.join(''); }
const TWINS = Object.fromEntries([...'аеорсухіјѕԁһӏνοαιρτκ'].map((c, i) => [c, 'aeopcyxijsdhlvoaiptk'[i]])), latin = s => [...s].map(c => TWINS[c] ?? c).join('');
export const shape = u => '^' + u.toLowerCase().replace(/^(?:https?:\/\/)?(?:www\.)?/, '').replace(/[0-9]/g, '0').slice(0, 120) + '$';
function score(m, grams) { const n = new Map(); for (const g of grams) if (Object.hasOwn(m.w, g)) n.set(g, (n.get(g) ?? 0) + 1); let q = 0, z = 0; for (const [k, c] of n) { const x = (1 + Math.log(c)) * m.w[k][0]; q += x * x; z += x * m.w[k][1]; } return 1 / (1 + Math.exp(-(m.bias + z / (Math.sqrt(q) || 1)))); }
export const linkScore = (m, u) => { const s = shape(u), g = []; for (let k = 2; k < 5; k++) for (let i = 0; i + k <= s.length; i++) g.push(s.slice(i, i + k)); return score(m, g); };

export function checkLink(raw, model = null) {
  let u; const text = raw.replace(/[).,;:!?\]}]+$/, ''), web = text.replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.');
  try { u = new URL(/^https?:/i.test(web) ? web : 'https://' + web); } catch { return { text, host: '', domain: '', brand: null, official: false, signs: [], score: 0 }; }
  const host = u.hostname.toLowerCase().replace(/\.$/, ''), domain = domainOf(host), tld = host.split('.').at(-1), signs = [], add = (id, s, x = '') => signs.push({ id, s, x });
  const path = (u.pathname + u.search).toLowerCase(), free = FREE.find(d => within(host, d)), ip = /^[\d.]+$|^\[/.test(host);
  const owner = BRANDS.find(b => b.domains.some(d => within(host, d))) ?? (/^google\.(?:com?\.)?[a-z]{2}$/.test(host.split('.').slice(-(/\.com?\.[a-z]{2}$/.test(host) ? 3 : 2)).join('.')) ? BRANDS.find(b => b.key === 'google') : undefined), official = !!owner && !free && !SHORT.has(domain) && !u.username;
  let brand = null;
  if (ip) add('l-ip', .8, host);
  if (u.username) add('l-user', .85, host);
  const real = host.split('.').map(puny).join('.'), fold = latin(real); if (real !== host) add('l-puny', fold !== real ? .8 : .3, real);
  if (!owner && !ip) {
    const labels = (free ? host.slice(0, -free.length - 1) : fold.split('.').slice(0, -1).join('.')), parts = labels.split(/[.-]/).filter(Boolean);
    for (const b of BRANDS) {
      const k = b.key; if (k.includes('-') ? labels.includes(k) : parts.includes(k)) { brand = b; add('l-brand', k.length < 4 ? .46 : .85, b.names[0]); break; }
      if (k.length > 4 && parts.some(p => p !== k && (plain(p) === k || p.length > 5 && k.length > 5 && p[0] === k[0] && near(p, k)))) { brand = b; add('l-look', .85, b.names[0]); break; }
      if (k.length > 5 && parts.some(p => p.includes(k))) { brand = b; add('l-brand', .7, b.names[0]); break; }
    }
    if (!brand) { const b = BRANDS.find(b => b.key.length > 4 && new RegExp(`(?:^|[/._=])${b.key}(?:$|[/._])`).test(path)); if (b && /log|sign|verif|secur|account|\.php|\.html?/.test(path)) { brand = b; add('l-path', .5, b.names[0]); } }
  }
  if (!official) {
    if (SHORT.has(domain)) add('l-short', .35, domain);
    if (free) add('l-free', .35, free);
    if (RISKY.has(tld)) add('l-tld', .35, '.' + tld);
    if (/(?:log-?in|sign-?in|verif|secur|account|update|confirm|support|wallet|bank|billing|unlock|redeliver|refund)/.test(host.replace(/\.[^.]+$/, ''))) add('l-word', .3, host);
    else if (/(?:log-?in|sign-?in|verif|webscr|unlock|confirm|account.?update)/.test(path)) add('l-word', .25, path.slice(0, 40));
    if (host.split('.').length > 4 && !ip || (host.match(/-/g) || []).length > 2) add('l-long', .3, host);
    if (/\/wp-(?:includes|admin|content)\/.*(?:\.php|\.html?|\/[a-z0-9]{12,}|login)|\/[0-9a-f]{32,}(?:\/|$)/.test(path)) add('l-hack', .5, path.slice(0, 50));
    if (/\.(?:apk|exe|scr|msi|bat|dmg|iso|jar|vbs)$/i.test(u.pathname)) add('l-file', .65, u.pathname.split('/').at(-1));
    if (model && !ip) { const p = linkScore(model, web); if (p >= model.lo) add('l-model', p >= model.hi ? .46 : .3); }
    if (u.port) add('l-port', .35, ':' + u.port);
  }
  return { text, host, domain, brand: (owner && official ? owner : brand)?.names[0] ?? null, official, signs, score: or(signs.map(s => s.s)) };
}
const or = a => 1 - a.reduce((l, s) => l * (1 - s), 1);

// ---------- learned model (logistic regression over word pairs; trained by scripts/train_everyday.py)
const URLTOK = /(?:https?:\/\/|www\.)\S+|\b[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,6}\.[a-z]{2,8}\/\S*/gi;
export const tokens = t => t.toLowerCase().replace(/’/g, "'").replace(URLTOK, ' xxurl ').replace(/\d+/g, '0').match(/[a-z0-9']+|[£$€]/g) ?? [];
export function predict(model, text) {
  const t = tokens(text), n = new Map(), put = k => { if (Object.hasOwn(model.w, k)) n.set(k, (n.get(k) ?? 0) + 1); };
  t.forEach((w, i) => { put(w); if (i) put(t[i - 1] + ' ' + w); });
  let norm = 0; const v = [...n].map(([k, c]) => { const x = (1 + Math.log(c)) * model.w[k][0]; norm += x * x; return [k, x * model.w[k][1]]; });
  norm = Math.sqrt(norm) || 1; const z = model.bias + v.reduce((s, [, x]) => s + x, 0) / norm;
  return { p: 1 / (1 + Math.exp(-z)), words: v.filter(([k, x]) => x / norm > .12 && !/xxurl|^0$/.test(k)).sort((a, b) => b[1] - a[1]).slice(0, 5).map(x => x[0]), known: v.length / Math.max(1, t.length) };
}

// ---------- the check
const HIDDEN = /[\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a-\u202e\u2066-\u2069]/g;
export function check(input, model = null, linkModel = null) {
  let text = String(input).slice(0, LIMIT); const signs = [], marks = [], add = (id, s, x = '', at = null) => { if (!signs.some(g => g.id === id)) signs.push({ id, s, x }); if (at) marks.push([...at, id]); };
  const invisible = (text.match(/[a-z][\u200b\u200c\u2060\ufeff\u00ad\u202a-\u202e]+[a-z]/gi) || []).length; text = text.replace(HIDDEN, '').normalize('NFKC');
  if (invisible > 1) add('hidden', .5);
  const mixed = text.match(/\b(?=\w*[a-z])[a-z]*[\u0370-\u03ff\u0400-\u04ff][\w\u0370-\u03ff\u0400-\u04ff]*|[\u0370-\u03ff\u0400-\u04ff]+[a-z]+/gi); if (mixed) add('mixed', .6, mixed.slice(0, 3).join(', '));

  const links = []; for (const m of text.matchAll(LINK)) { const l = checkLink(m[0], linkModel); if (!l.host || links.some(k => k.text === l.text)) continue; links.push(l); marks.push([m.index, m.index + l.text.length, l.score >= CAREFUL ? 'bad-link' : 'link']); l.signs.forEach(s => add(s.id, s.s, s.x)); }
  if (links.length > 3) for (const g of signs) if (g.id === 'l-model') g.s = .15;   // newsletters: many links, so one odd-looking address means little
  const only = links.length && text.replace(LINK, '').replace(/[\s.,]/g, '').length < 4, ja = /[\u3040-\u30ff\u4e00-\u9fff]/.test(text);
  if (!only) for (const [id, s, en, jp] of RULES) for (const re of [en, jp]) {
    const m = re.exec(text); if (!m) continue;
    if (id === 'code' && (NEG.test(text.slice(0, m.index)) || NEGAFTER.test(text.slice(m.index + m[0].length - 6)))) continue;
    add(id, re === jp && (id === 'threat' || id === 'delivery') ? .46 : s, m[0].trim().slice(0, 90), [m.index, m.index + m[0].length]);
  }
  const has = id => signs.some(s => s.id === id), odd = links.some(l => !l.official), named = BRANDS.filter(b => b.names.some(n => new RegExp(/[a-z]/i.test(n) ? `(?<![\\w])${n.replace('.', '\\.')}(?![\\w])` : n, n.length < 5 ? '' : 'i').test(text)));
  // A company's name in the text beside a link that is not that company's.
  if (!only && odd && (text.length < 500 ? named.length : named.some(b => b.names.some(n => text.slice(0, 160).includes(n)))) && !links.some(l => l.official) && !signs.some(s => s.id.startsWith('l-brand') || s.id === 'l-look')) add('mismatch', .45, named[0].names[0]);
  // "From: Amazon <info@random.example>"
  const from = /(?:^|\n)\s*(?:from|差出人)\s*[::]\s*"?([^<\n"]{2,60})"?\s*<[^@\s>]+@([^>\s]+)>/i.exec(text);
  if (from) { const b = BRANDS.find(b => b.names.some(n => from[1].toLowerCase().includes(n.toLowerCase()))); if (b && !b.domains.some(d => within(from[2].toLowerCase(), d))) add('from', .8, `${from[1].trim()} → ${from[2]}`); }
  const story = signs.filter(s => THEME.has(s.id)).length;
  if (!only && odd && story) add('push', .4 + .1 * Math.min(2, story - 1));
  const contact = odd || /\+?\d[\d -]{8,}\d/.test(text) || ['click', 'move', 'verify'].some(has);
  // The model only adds weight. On its own it can never call a message a scam, because it cannot explain itself.
  let ai = null; if (model && !only && !ja && tokens(text).length > 4) { ai = predict(model, text); if (ai.p >= model.lo) add('model', ai.p >= model.hi ? (contact ? .52 : .46) : contact ? .46 : .2, ai.words.join(', ')); }
  // Long formal mail collects weak signs easily ("log in to pay your invoice"), so it needs one strong sign before we call it a scam.
  const strong = signs.some(s => s.s >= .5 && s.id !== 'model' && s.id !== 'push'), risk = or(signs.map(s => s.s)), level = risk >= SCAM && (strong || text.length < 400 && signs.some(s => s.s >= .35 && !/model$/.test(s.id))) ? 'scam' : risk >= CAREFUL ? 'careful' : 'clear';
  marks.sort((a, b) => a[0] - b[0] || b[1] - a[1]); let end = 0; const clean = marks.filter(m => m[0] >= end && (end = m[1]));
  return { level, risk, signs: signs.filter(s => s.s >= .15).sort((a, b) => b.s - a.s), links, marks: clean, text, ja, only: !!only, ai: ai?.p ?? null, short: !only && [...text.replace(/\s/g, '')].length < 12 };
}
