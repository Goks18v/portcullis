// npm run build -> dist/. Everything is served locally: no CDN, so the strict CSP can stay strict.
import { build } from 'esbuild'; import fs from 'fs';
fs.mkdirSync('dist', { recursive: true });
const base = { bundle: true, minify: true, target: 'chrome110' };
await build({ ...base, entryPoints: ['src/app.js', 'src/style.css'], format: 'esm', outdir: 'dist', loader: { '.woff2': 'file' }, assetNames: '[name]' });
await build({ ...base, entryPoints: { everyday: 'everyday/app.js' }, format: 'esm', outdir: 'dist' });
await build({ ...base, entryPoints: { everyday: 'everyday/style.css' }, outdir: 'dist', loader: { '.woff2': 'file' }, assetNames: '[name]' });
await build({ ...base, entryPoints: { scan: 'scan/app.js' }, format: 'esm', outdir: 'dist' });
await build({ ...base, entryPoints: { scan: 'scan/style.css' }, outdir: 'dist', loader: { '.woff2': 'file' }, assetNames: '[name]' });
fs.copyFileSync('scan/index.html', 'dist/scan.html');
fs.copyFileSync('src/index.html', 'dist/index.html');
const page = fs.readFileSync('everyday/index.html', 'utf8');
fs.writeFileSync('dist/everyday.html', page.replace('<button id="lang"', '<a id="dev" href="/" data-t="gateway"></a><button id="lang"'));
// One file with everything inside: double-click it, send it, or host it anywhere. No server needed.
const part = async (entry, format) => (await build({ ...base, entryPoints: [entry], format, write: false, outdir: 'x', loader: { '.woff2': 'dataurl' } })).outputFiles[0].text;
const js = (await part('everyday/app.js', 'iife')).replace(/<\/script/gi, '<\\/script').replace(/<!--/g, '<\\!--'), css = await part('everyday/style.css');
fs.writeFileSync('dist/portcullis.html', page.replace(/<!--css-->[\s\S]*<!--\/css-->/, () => `<style>${css}</style>`).replace(/<!--js-->[\s\S]*<!--\/js-->/, () => `<script>${js}</script>`));
fs.copyFileSync('dist/portcullis.html', '../Portcullis.html');
for (const f of fs.readdirSync('dist')) console.log(f, (fs.statSync('dist/' + f).size / 1024 | 0) + ' KB');
