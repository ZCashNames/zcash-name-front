// Runs the REAL marketplace list loader lifted verbatim out of js/app.js (by marker, so the test
// breaks if the source moves: loadMarketplaceDomains, up to handleBuyDomain) against stubbed DOM
// and fetch. It renders a page with the user's own listings, with and without the price the
// registrar gives for changing them, and someone else's, and checks that every card is drawn
// (none of the error box), that each button carries the right name and price, and that a click
// hands them on.
//
//   node scripts/market.test.js
const fs = require('fs'), vm = require('vm'), path = require('path');

const src = fs.readFileSync(path.join(__dirname, '..', 'js', 'app.js'), 'utf8');
const from = src.indexOf('async function loadMarketplaceDomains(');
const to = src.indexOf('\nfunction handleBuyDomain(');
if (from < 0 || to < from) {
  throw new Error('markers not found - did app.js change?');
}
const block = src.slice(from, to);

let pass = 0, fail = 0;
const check = (name, cond) => { console.log((cond ? '  PASS  ' : '  FAIL  ') + name); cond ? pass++ : fail++; };

// The attributes of every <button> in the HTML, by class, as a page would read them.
function buttonsIn(html) {
  const out = [];
  for (const m of html.matchAll(/<button\s([^>]*)>/g)) {
    const attrs = {};
    for (const a of m[1].matchAll(/([\w-]+)="([^"]*)"/g)) attrs[a[1]] = a[2];
    const handlers = {};
    out.push({
      classes: (attrs.class || '').split(/\s+/),
      getAttribute: (n) => (n in attrs ? attrs[n] : null),
      addEventListener(ev, fn) { handlers[ev] = fn; },
      click() { handlers.click && handlers.click({}); },
    });
  }
  return out;
}

function el(id) {
  const classes = new Set(['hidden']);
  return {
    id, textContent: '', innerHTML: '', style: { opacity: '0' },
    classList: {
      add: (...c) => c.forEach((x) => classes.add(x)),
      remove: (...c) => c.forEach((x) => classes.delete(x)),
      contains: (c) => classes.has(c),
    },
    querySelector: () => null,
    setAttribute() {},
  };
}
const els = {};
const grid = Object.assign(el('marketDomainGrid'), {
  cards: [],
  buttons: [],
  appendChild(card) { this.cards.push(card); this.buttons.push(...buttonsIn(card.innerHTML)); },
  querySelectorAll(sel) { const c = sel.replace(/^\./, ''); return this.buttons.filter((b) => b.classes.includes(c)); },
});
Object.defineProperty(grid, 'innerHTML', {
  get() { return ''; },
  set(v) { if (v === '') { this.cards = []; this.buttons = []; } },
});
els.marketDomainGrid = grid;

const OWN_KEY = 'AB'.repeat(32);
const calls = { buy: [], list: [], remove: [] };
const errors = [];
let answer = null; // what the next fetch returns
const ctx = {
  document: {
    getElementById: (id) => (els[id] ??= el(id)),
    querySelectorAll: () => [],
    createElement: () => ({ className: '', innerHTML: '' }),
  },
  API_BASE_URL: 'https://registrar.example',
  MARKETPLACE_PAGE_SIZE: 20,
  apiMaxCount: Infinity,
  marketFilters: { sort: 'date', order: 'desc', zone: '' },
  marketCursors: new Map(),
  marketSearchError: el('marketSearchError'),
  RegistrarError: class RegistrarError extends Error {},
  getCachedPublicKey: () => OWN_KEY.toLowerCase(),
  disableListOptions() {},
  isListFilterActive: () => false,
  applyTranslations() {},
  renderMarketPagination() {},
  t: (k) => k,
  zoneBadgeClass: () => 'zone',
  escapeHtml: (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
  formatZats: (v) => (Number(v) / 1e8).toString(),
  handleBuyDomain: (domain, price) => calls.buy.push([domain, price]),
  handleMyNameList: (domain, txPrice) => calls.list.push([domain, txPrice]),
  handleRemoveFromSale: (domain, txPrice) => calls.remove.push([domain, txPrice]),
  console: { error: (...a) => errors.push(a.map(String).join(' ')), log() {} },
  fetch: async () => ({ ok: true, json: async () => answer }),
};
vm.createContext(ctx);
vm.runInContext('let marketRequestId = 0; let listOptionsSupported = true; let currentMarketpage = 1;\n' + block, ctx);

const byDomain = (cls, domain) => grid.querySelectorAll('.' + cls).find((b) => b.getAttribute('data-domain') === domain);

(async () => {
  answer = {
    response: {
      sort: 'date', order: 'desc', count: 3, next: '',
      domains: [
        { domain: 'mine.zcash', price: 250000000, pubkey: OWN_KEY, tx_price: 12345 },
        { domain: 'old.zcash', price: 100000000, pubkey: OWN_KEY },
        { domain: 'theirs.zcash', price: 150000000, pubkey: 'CD'.repeat(32), tx_price: 999 },
      ],
    },
  };
  await ctx.loadMarketplaceDomains(1, '');

  check('the page loads without an error', errors.length === 0);
  if (errors.length) console.log('        ' + errors.join('\n        '));
  check('the error box stays hidden', els.marketError.classList.contains('hidden'));
  check('every listing gets a card', grid.cards.length === 3);
  check('the list is shown', !grid.classList.contains('hidden'));

  const change = byDomain('change-price-btn', 'mine.zcash');
  const remove = byDomain('remove-sale-btn', 'mine.zcash');
  check('an own listing can be repriced and withdrawn', !!change && !!remove);
  check('... both carry the price the registrar gave, in zatoshi',
    !!change && !!remove && change.getAttribute('data-tx-price') === '12345' && remove.getAttribute('data-tx-price') === '12345');
  check('an own listing has no Buy button', !byDomain('buy-domain-btn', 'mine.zcash'));
  remove && remove.click();
  check('withdrawing hands on the name and that price', JSON.stringify(calls.remove) === JSON.stringify([['mine.zcash', 12345]]));
  change && change.click();
  check('repricing hands on the name and that price', JSON.stringify(calls.list) === JSON.stringify([['mine.zcash', 12345]]));

  // No price from the registrar: the attribute is empty, and the handler gets 0, which leaves
  // the price to the price table (updPriceFor takes only a positive integer).
  const oldRemove = byDomain('remove-sale-btn', 'old.zcash');
  const oldChange = byDomain('change-price-btn', 'old.zcash');
  check('an own listing with no price from the registrar carries none',
    !!oldRemove && !!oldChange && oldRemove.getAttribute('data-tx-price') === '' && oldChange.getAttribute('data-tx-price') === '');
  oldRemove && oldRemove.click();
  check('... and withdrawing it hands on 0', JSON.stringify(calls.remove[1]) === JSON.stringify(['old.zcash', 0]));

  const buy = byDomain('buy-domain-btn', 'theirs.zcash');
  check("someone else's listing can be bought, and only that", !!buy && !byDomain('remove-sale-btn', 'theirs.zcash') && !byDomain('change-price-btn', 'theirs.zcash'));
  buy && buy.click();
  check('buying hands on the name and its price in ZEC', JSON.stringify(calls.buy) === JSON.stringify([['theirs.zcash', '1.5']]));

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail === 0 ? 0 : 1);
})();
