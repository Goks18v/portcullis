// Small Markdown renderer. Text is escaped first, so a document can never add its own HTML.
export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const inline = s => s.split(/(`[^`]+`)/).map(p => p[0] === '`' && p.length > 1 ? `<code>${p.slice(1, -1)}</code>` : p.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/(^|[\s(])\*([^*\s][^*]*)\*/g, '$1<em>$2</em>')
  .replace(/\[([^\]]+)\]\(([\w-]+)\.md(?:#[\w-]*)?\)/g, '<a href="#/learn/$2">$1</a>').replace(/\[([^\]]+)\]\((https:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')).join('');
export function md(src) {
  const L = esc(src).split('\n'); let h = '', i = 0; const special = /^(#{1,3} |```|- |\d+\. |\|)/;
  while (i < L.length) { const l = L[i];
    if (l.startsWith('```')) { const b = []; while (++i < L.length && !L[i].startsWith('```')) b.push(L[i]); i++; h += `<pre tabindex="0"><code>${b.join('\n')}</code></pre>`; }
    else if (/^#{1,3} /.test(l)) { const n = l.indexOf(' '); h += `<h${n} class="h">${inline(l.slice(n + 1))}</h${n}>`; i++; }
    else if (l.startsWith('|')) { const r = []; while (L[i]?.startsWith('|')) r.push(L[i++].slice(1, -1).split('|').map(c => inline(c.trim()))); h += `<table><thead><tr>${r[0].map(c => `<th>${c}</th>`).join('')}</tr></thead><tbody>${r.slice(2).map(x => `<tr>${x.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`; }
    else if (/^(- |\d+\. )/.test(l)) { const t = l[0] === '-' ? 'ul' : 'ol', x = []; while (/^(- |\d+\. )/.test(L[i] ?? '')) x.push(L[i++].replace(/^(- |\d+\. )/, '')); h += `<${t}>${x.map(c => `<li>${inline(c)}</li>`).join('')}</${t}>`; }
    else if (!l.trim()) i++; else { const p = []; while (L[i]?.trim() && !(p.length && special.test(L[i]))) p.push(L[i++]); h += `<p>${inline(p.join(' '))}</p>`; } }
  return h; }
