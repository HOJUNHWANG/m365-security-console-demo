const fs = require('fs'), vm = require('vm');
const html = fs.readFileSync('app/static/index.html', 'utf8');
const js = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]).pop();
const snap = JSON.parse(fs.readFileSync('app/static/demo-summary.json', 'utf8'));

const noop = () => {};
function makeEl() {
  return {
    _html: '', hidden: [],
    set innerHTML(v) { this._html = v; },
    get innerHTML() { return this._html; },
    querySelectorAll: () => [],
    addEventListener: noop, appendChild: noop, removeChild: noop, remove: noop, setAttribute: noop,
    getAttribute: () => null, removeAttribute: noop,
    classList: { add: noop, remove: noop, toggle: noop, contains: () => false },
    style: { setProperty: noop }, textContent: '', value: '', scrollTop: 0, dataset: {},
    querySelector: () => makeEl(), focus: noop, closest: () => null,
  };
}
const els = {};
const doc = makeEl();
doc.documentElement = makeEl(); doc.body = makeEl();
doc.getElementById = id => (els[id] = els[id] || makeEl());
doc.querySelector = () => makeEl();
doc.querySelectorAll = () => [];
doc.createElement = () => makeEl();

const calls = [];
const fetchStub = (url) => {
  calls.push(String(url));
  if (String(url).startsWith('/api/')) return Promise.reject(new TypeError('Failed to fetch'));
  if (String(url).includes('demo-summary.json'))
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(JSON.parse(JSON.stringify(snap))),
                             headers: { get: () => 'application/json' } });
  return Promise.resolve({ ok: false, status: 404, json: () => Promise.resolve({}), headers: { get: () => '' } });
};
const errors = [];
const sb = {
  window: { addEventListener: noop, matchMedia: () => ({ matches: false, addEventListener: noop }) },
  document: doc, location: { hash: '', href: '', protocol: 'https:', pathname: '/' },
  localStorage: { getItem: () => null, setItem: noop },
  setTimeout: noop, clearTimeout: noop, setInterval: noop, clearInterval: noop, history: { replaceState: noop },
  fetch: fetchStub, console: { log: noop, warn: noop, info: noop, error: (...a) => errors.push(a.join(' ')) },
  crypto: require('crypto').webcrypto,
};
sb.globalThis = sb;
const ctx = vm.createContext(sb);

let fail = 0;
const T = (name, ok, extra) => {
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${name}${extra ? '  ' + extra : ''}`);
  if (!ok) fail++;
};
const g = expr => vm.runInContext(expr, ctx);
const tick = () => new Promise(r => setImmediate(r));

(async () => {
  vm.runInContext(js, ctx, { filename: 'app.js' });
  for (let i = 0; i < 20; i++) await tick();

  const ok1 = await g('load(false)');
  const main = els.main ? els.main._html : '';
  T('load() succeeds with no backend', ok1 === true);
  T('falls back to the bundled demo-summary.json', calls.some(u => u.includes('demo-summary.json')));
  T('switches into demo mode', g('DEMO_MODE') === true);
  T('no "Could not load data" notice', !main.includes('Could not load data'), main.slice(0, 120));
  T('the page rendered something', main.length > 1000, String(main.length));
  T('DATA comes from the fixture', g('DATA && DATA._collectedAt') !== undefined);
  T('demo chip is shown', els.demoChip && els.demoChip.style.display === '');

  let toasted = '';
  g('toast = (m) => { globalThis.__toast = m; }');
  const before = calls.length;
  await g('collectNow()');
  toasted = g('globalThis.__toast') || '';
  const after = calls.slice(before);
  T('Collect now never calls the collect API in demo mode', !after.some(u => u.startsWith('/api/collect')), after.join(', '));
  T('Collect now re-reads the fixture', after.some(u => u.includes('demo-summary.json')));
  T('Collect now says no tenant was contacted', /no tenant was contacted/.test(toasted), toasted);
  T('button reads "Reload demo data" afterwards', /Reload demo data/.test(els.refresh.textContent), els.refresh.textContent);
  T('no console errors', errors.length === 0, errors.slice(0, 2).join(' | '));

  console.log(fail ? `\n${fail} FAILURE(S)` : '\nall passed');
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('  FAIL threw: ' + e); process.exit(1); });
