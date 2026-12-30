// What every Pages Function uses: the site address, escaping, the store read that fails closed, the edge cache, and
// what to do (the page and the feed alike).
import { FIXES_SHOWN, giveJapanese, todoBlocks, useVendors, LANGS, WORDS } from '../web/board.mjs';

export const SITE = 'https://patchticker.com';
export { boardPath } from '../web/board.mjs'; // the Board in a language: English at /en/, else / (edge/home.mjs)
export const SLUG = /^(CVE-\d{4}-\d{4,7}|hn-\d+|u-[0-9a-f]{12})$/; // what slug() in web/board.mjs makes; anything else never reads R2
// The languages offered to search engines (sitemaps, hreflang, canonical). A /ja/ page is the English text under
// Japanese labels (withJapanese): 75 to 82% the same page as its /en/ twin when measured, a third of the sitemap,
// while Google had crawled 1,831 pages and kept them out of its index. It still answers a visitor, with the English
// page as its canonical. Give Japanese back its place here once a page has Japanese text of its own.
export const SEARCH_LANGS = LANGS.filter((l) => l !== 'ja');
export const searchLang = (lang) => (SEARCH_LANGS.includes(lang) ? lang : 'en');

// Only http(s) addresses become links; a link's name falls back to its host.
export const http = (url) => (typeof url === 'string' && /^https?:\/\//i.test(url) ? url : null);
export const host = (url) => { try { return new URL(url).host.replace(/^www\./, ''); } catch { return String(url); } };

// Characters XML 1.0 does not allow (tab, line feed and carriage return stay) are dropped: one in a title from the web
// would make the whole RSS feed unreadable, and the HTML parser counts them as errors too.
export const escapeXml = (s) => String(s ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[c]);

export { titleOf } from '../web/board.mjs';

export async function checkSlug(id) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(id)));
  return [...digest.slice(0, 8)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// bucket: the R2 binding (anything with get(key) -> { text() } or null). A missing document is null. lang 'ja' gets
// the English twin as Japanese (board.mjs giveJapanese, in place: a reviver costs ~5x the parse).
export async function readJson(bucket, key, lang) {
  const obj = await bucket.get(key);
  const doc = obj && JSON.parse(await obj.text());
  return lang === 'ja' ? giveJapanese(doc) : doc;
}

// A document every page needs, kept parsed while this Worker lives and asked for again each time: R2 sends its body only
// when its etag is another one, so a new version is read at once and an unchanged one is not parsed anew. The caller
// never changes it.
const held = new Map(); // key -> { etag, doc }
export async function readHeld(bucket, key) {
  const last = held.get(key);
  const obj = await bucket.get(key, last && { onlyIf: { etagDoesNotMatch: last.etag } });
  if (last && obj && !obj.body) return last.doc;
  const doc = obj && JSON.parse(await obj.text());
  if (obj?.etag) held.set(key, { etag: obj.etag, doc });
  else held.delete(key);
  return doc;
}

// Vendor spellings live with the data: the vendors.json the Publisher uploads at the bucket's root, read before any
// rule that names a Product. Missing or not an object, it fails like any other document the answer needs.
let vendors = null; // the table in use
export async function readVendors(bucket) {
  const doc = await readHeld(bucket, 'vendors.json');
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('vendors.json missing');
  if (doc !== vendors) useVendors(vendors = doc);
}

// Fail closed: a store that cannot be read, or a document the renderer cannot use, answers down() (a 503 note with a
// way on), never a half-rendered answer or a runtime 500.
export async function failClosed(answer, down) {
  try {
    return await answer();
  } catch {
    return down();
  }
}

// The 503 for the feed and the sitemap: a reader or crawler retries later.
export const unavailable = (what) => new Response(`${what} is unavailable right now. ${SITE}/\n`,
  { status: 503, headers: { 'content-type': 'text/plain; charset=utf-8', 'retry-after': '600' } });

// The edge cache in front of a renderer, so a burst of requests (crawlers on expired pages too) reads R2 once per
// cache time. Each answer's cache-control says how long; a 503 is never kept, so the next request tries R2 again.
// A HEAD gets GET's status and headers without the body, read from and kept under GET's entry (the Cache API keeps GETs
// only), so web/_worker.js sends both the same way.
const CACHEABLE = new Set([200, 301, 302, 404, 410]);
export async function cached(context, render) {
  const head = context.request.method === 'HEAD';
  const key = head ? new Request(context.request, { method: 'GET' }) : context.request;
  const cache = globalThis.caches?.default;
  let res = cache && await cache.match(key);
  if (!res) {
    res = await render();
    if (cache && CACHEABLE.has(res.status)) context.waitUntil(cache.put(key, head ? res : res.clone()));
  }
  return head ? new Response(null, res) : res;
}

export const strings = (list) => (Array.isArray(list) ? list.filter((x) => typeof x === 'string' && x) : []);
export const p = (text, cls = '') => (text ? `<p${cls ? ` class="${cls}"` : ''}>${escapeXml(text)}</p>` : '');
export const ul = (items, cls = '') => (items.length ? `<ul${cls ? ` class="${cls}"` : ''}>${items.map((x) => `<li>${x}</li>`).join('')}</ul>` : '');

const code = (text, copy = '', keep = false) => `<p class="command"><code${keep ? ' translate="no"' : ''}>${escapeXml(text)}</code>${copy}</p>`;
// The brand name in escaped HTML, kept from a browser's page translation.
export const keepBrand = (html) => html.replaceAll('Patch Ticker', '<span translate="no">Patch Ticker</span>');

// What to do on the Incident page and in the RSS feed alike: the Board's 대처법 (board.mjs todoBlocks and its words,
// TODO) as HTML. A config line has no invitation to paste it into a terminal, and a warning, as the Board's. lead:
// the Mitigation paragraph's class (the Incident page: 'mitigation', as the Board's opened row draws it). copy: the
// command box's 복사 button (the feeds have none). keep: the Incident page marks the commands, code and fixed versions
// translate="no"; the feeds' HTML stays as it was.
export function whatToDo(i, lang, lead = '', copy = '', keep = false) {
  const w = WORDS[lang];
  const orNewer = (v) => (keep && v ? escapeXml(w.orNewer(v)).replace(escapeXml(v), (m) => `<span translate="no">${m}</span>`) : escapeXml(w.orNewer(v)));
  return todoBlocks(i, lang).map((b) => {
    // Four or more lines: an aligned list, five rows in view; a details after it shows the rest by CSS alone
    // (edge/page.mjs: its scripts show the times and run its two buttons, nothing else); its label follows the state
    // by CSS, as the Board's button does by script: "12 more", then "Show less".
    if (b.table) {
      const rest = (n) => (n >= FIXES_SHOWN ? ' class="rest"' : '');
      // its head with its count
      return `<div class="fix-table"><p class="fix-head">${escapeXml(w.fixesCount(b.table.rows.length))}</p><dl class="fix-list">${b.table.rows
        .map((f, n) => `<dt${rest(n)}>${escapeXml(f.for)}</dt><dd${rest(n)}>${orNewer(f.version)}</dd>`).join('')}</dl>${
        b.table.more ? `<details class="models fix-more"><summary><span class="closed">${escapeXml(w.fixesMore(b.table.more))}</span>`
          + `<span class="opened">${escapeXml(w.foldLess)}</span></summary></details>` : ''}</div>`;
    }
    if (b.fixes) return ul(b.fixes.map((f) => `<strong>${escapeXml(f.for)}</strong> ${orNewer(f.version)}`));
    if (b.code) return code(b.code, b.shell ? copy : '', keep); // a config line: no copy button, as the Board's (app.mjs todoParts)
    if (b.list) return ul(b.list.map(escapeXml));
    return p(b.p, b.cls === 'mitigation' ? lead : b.cls);
  }).join('');
}
