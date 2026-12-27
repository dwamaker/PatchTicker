// Thousands separators written one way. Every count function of the word tables
// (tests/fixtures/board/count-texts.json) writes 1728 as "1,728" in ko, en and ja, and a table function with a
// count-named parameter that the list misses fails here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { WORDS, num, answerCounts } from '../web/board.mjs';
import { ROW, TEXT as PAGE_TEXT } from '../edge/page.mjs';
import { TEXT as PRODUCT_TEXT } from '../edge/product.mjs';
import { TEXT as LISTS_TEXT } from '../edge/lists.mjs';
import { WORDS as HOME_WORDS } from '../edge/home.mjs';
import { TEXT as FEED_TEXT } from '../edge/feed.mjs';

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const app = read('web/app.mjs');
// app.mjs runs in a page, so its TEXT is evaluated from the source with what it reads
const APP_TEXT = vm.runInNewContext(`(${app.match(/\nconst TEXT = (\{[\s\S]*?\n\});/)[1]})`, { WORDS, num, ro: () => '로' });
const TABLES = { 'web/app.mjs#TEXT': APP_TEXT, 'web/board.mjs#WORDS': WORDS, 'edge/page.mjs#ROW': ROW, 'edge/page.mjs#TEXT': PAGE_TEXT,
  'edge/product.mjs#TEXT': PRODUCT_TEXT, 'edge/lists.mjs#TEXT': LISTS_TEXT, 'edge/home.mjs#WORDS': HOME_WORDS, 'edge/feed.mjs#TEXT': FEED_TEXT };
const LISTED = JSON.parse(read('tests/fixtures/board/count-texts.json'));
const COUNTS = Object.assign({}, ...Object.entries(LISTED).filter(([k]) => k !== '//').map(([, v]) => v)); // tables spread others
const COUNT_NAMES = new Set(['n', 'count', 'total', 'today', 'week', 'all', 'shown', 'rest']);
const params = (f) => (f.toString().match(/^\s*\(?([^)=]*?)\)?\s*=>/)?.[1] || '').split(',').map((p) => p.trim()).filter(Boolean);
function* functions(block, seen = new Set()) { // nested ones (fp.applyN) by their own key
  for (const [key, v] of Object.entries(block)) {
    if (typeof v === 'function') yield [key, v];
    else if (v && typeof v === 'object' && !Array.isArray(v) && !seen.has(v)) { seen.add(v); yield* functions(v, seen); }
  }
}

test('every count of the word tables is written with its thousands separator, in every language', () => {
  let called = 0;
  for (const [table, langs] of Object.entries(TABLES)) {
    for (const [lang, block] of Object.entries(langs)) {
      for (const [key, f] of functions(block)) {
        const names = params(f);
        if (!(key in COUNTS)) {
          assert.deepEqual(names.filter((p) => COUNT_NAMES.has(p)), [], `${table} ${lang}.${key}: a count function missing from count-texts.json`);
          continue;
        }
        const out = f(...names.map((p) => (COUNTS[key].includes(p) ? 1728 : ['names', 'sites'].includes(p) ? ['A', 'B'] : 'X')));
        assert.match(out, /1,728/, `${table} ${lang}.${key}`);
        assert.doesNotMatch(out, /(^|[^\d,])1728(?!\d)/, `${table} ${lang}.${key}`);
        called++;
      }
    }
  }
  assert.ok(called > 100, String(called));
});

// A count of one is said in the singular in English ("1 Incident shown.", never "1 Incidents shown." or "1
// products"), in every count text of the word tables, not only the ones seen.
test('every English count text says a count of one in the singular', () => {
  const PLURAL = /(?:^|[^\d,.])1 (?:[A-Za-z-]+ ){0,2}?(?:Incidents|CVEs|IDs|plugins|notices|products|days|lines|templates)\b|\b1 are\b/;
  let called = 0;
  for (const [table, langs] of Object.entries(TABLES)) {
    for (const [key, f] of functions(langs.en)) {
      if (!(key in COUNTS)) continue;
      const out = f(...params(f).map((p) => (COUNTS[key].includes(p) ? 1 : ['names', 'sites'].includes(p) ? ['A'] : 'X')));
      assert.doesNotMatch(out, PLURAL, `${table} en.${key}: ${out}`);
      called++;
    }
  }
  assert.ok(called > 50, String(called));
});

// The filtered Board's answer line (app.mjs answerLine) handed the English sentence a formatted string, so its
// singular never held: one result read "Foo: 1 Incidents".
test('the answer line says one Incident in the singular and a thousand with the separator', () => {
  const answerLine = vm.runInNewContext(`(${app.match(/function answerLine[\s\S]*?\n\}/)[0]})`, {
    TEXT: APP_TEXT, lang: 'en', answerCounts, num, pickNames: () => ['Foo'], applied: () => '', filter: { from: '', to: '' },
    olderMonths: [], reach: (week, since, held) => held, defaultView: 'normal' });
  const row = { id: 'CVE-2026-1', cves: ['CVE-2026-1'], cvss: 9.8, kev: false, mentions: [] };
  assert.match(answerLine([row]), /^Foo: 1 Incident in the last 90 days · /);
  assert.match(answerLine(Array.from({ length: 1728 }, () => row)), /^Foo: 1,728 Incidents in the last 90 days · Urgent 1,728 · /);
});
