const fs = require('fs'), vm = require('vm');
const html = fs.readFileSync('app/static/index.html', 'utf8');
const js = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]).pop();

const noop = () => {};
const el = () => ({
  set innerHTML(v) {}, get innerHTML() { return ''; },
  querySelectorAll: () => [], addEventListener: noop, appendChild: noop, setAttribute: noop,
  getAttribute: () => null, removeAttribute: noop,
  classList: { add: noop, remove: noop, toggle: noop, contains: () => false },
  style: { setProperty: noop }, textContent: '', value: '', dataset: {},
  querySelector: () => el(), closest: () => null, focus: noop,
});
const doc = el();
doc.documentElement = el(); doc.body = el();
doc.getElementById = () => el(); doc.querySelector = () => el();
doc.querySelectorAll = () => []; doc.createElement = () => el();
const sb = {
  window: { addEventListener: noop, matchMedia: () => ({ matches: false, addEventListener: noop }) },
  document: doc, location: { hash: '', href: '' },
  localStorage: { getItem: () => null, setItem: noop },
  setTimeout: noop, setInterval: noop, clearInterval: noop, history: { replaceState: noop },
  fetch: () => Promise.resolve({ json: () => Promise.resolve({}), ok: true }), console,
};
sb.globalThis = sb;
const ctx = vm.createContext(sb);
vm.runInContext(js, ctx);

let fails = [];
const check = (name, cond) => {
  console.log(`  ${cond ? 'ok  ' : 'FAIL'} ${name}`);
  if (!cond) fails.push(name);
};

const g = (o) => Object.assign({ name: 'Guest', upn: '', mail: 'someone@partner.test', address: 'someone@partner.test',
  state: 'Accepted', enabled: true, invited: '2026-12-07T10:00:00Z', lastActivity: '2026-12-06T00:00:00Z',
  daysIdle: 1, neverSignedIn: false, dormant: false, pending: false, kept: false, keptNote: '' }, o);
const acc = (o) => Object.assign({ available: true, total: 10, enabled: 10, disabled: 0, members: 8, guests: 2,
  guestsPending: 1, guestsDormant: 0, guestsNeverSignedIn: 0, guestsActive: 0, guestsKept: 1,
  guestKeepUnmatched: [], guestKeepErrors: [], dormantDays: 90, guestListTruncated: false,
  guestList: [
    g({ name: 'Review Me', mail: 'review@partner.test', state: 'PendingAcceptance', pending: true, neverSignedIn: true, daysIdle: null, lastActivity: null }),
    g({ name: 'Kept One', mail: 'kept@partner.test', state: 'PendingAcceptance', pending: true, neverSignedIn: true,
        daysIdle: null, lastActivity: null, kept: true, keptNote: 'SF read-only SSO' }),
  ] }, o);
const panelOf = a => { vm.runInContext('globalThis.__a = ' + JSON.stringify(a), ctx); return vm.runInContext('guestPanel(globalThis.__a)', ctx); };
const actionsOf = D => { vm.runInContext('globalThis.__D = ' + JSON.stringify(D), ctx); return vm.runInContext('buildActions(globalThis.__D)', ctx); };

console.log('① 유지 게스트 표시');
vm.runInContext("LANG='en'", ctx);
let h = panelOf(acc());
check('KPI "Kept by decision" 1', /Kept by decision/.test(h));
check('유지 배지 + 메모 title', /title="SF read-only SSO">Kept<\/span>/.test(h));
check('유지 행 미수락 배지는 회색', /badge b-zero" title="Invitation sent but never accepted">Never accepted<\/span> <span class="badge b-info"/.test(h));
check('검토 대상 행은 노랑 그대로', /badge b-med" title="Invitation sent but never accepted">Never accepted<\/span><\/td>|badge b-med" title="Invitation sent but never accepted">Never accepted<\/span>(?! <span)/.test(h));
check('부제 "1 need review"(유지 빠짐)', /2 guest\(s\) · 1 need review/.test(h));
h = panelOf(acc({ guestsKept: 0, guestList: [g({})] }));
check('유지 0 이면 KPI 없음', !/Kept by decision/.test(h));

console.log('② 없는 항목 · 형식 오류');
h = panelOf(acc({ guestKeepUnmatched: ['gone@partner.test'], guestKeepErrors: ['not-an-address'] }));
check('없는 항목 → 지우라는 안내', /gone@partner\.test, which is no longer a guest here/.test(h));
check('형식 오류 → 경고', /not an address and was ignored: not-an-address/.test(h));

console.log('③ 개요 할 일은 서버 수(유지 뺀 값)만 따름');
let A = actionsOf({ accountSummary: acc({ guestsPending: 0, guestsDormant: 0 }) });
check('pending 0 이면 할 일 없음', !A.some(x => /pending guest invite/.test(x[1])), JSON.stringify(A));
A = actionsOf({ accountSummary: acc({ guestsPending: 1 }) });
check('pending 1 이면 할 일', A.some(x => /1 pending guest invite/.test(x[1])));

console.log('④ 한국어');
vm.runInContext("LANG='ko'", ctx);
h = panelOf(acc({ guestKeepUnmatched: ['gone@partner.test'] }));
check('결정으로 유지 · 유지 배지', /결정으로 유지/.test(h) && />유지<\/span>/.test(h));
check('없는 항목 한국어', /gone@partner\.test 는 이제 게스트에 없습니다/.test(h));

console.log(fails.length ? `\n${fails.length} FAILED: ${fails.join(' | ')}` : '\nall passed');
process.exit(fails.length ? 1 : 0);
