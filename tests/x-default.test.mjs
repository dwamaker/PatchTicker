// Every hreflang x-default the site emits names the document's English address. This walks every emitter: the Board
// (web/index.html, also /en/), the Incident page in ko, en and ja, the list pages (/d/, a day, /p/), a product page,
// and the sitemaps (home, incidents, products).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { pageResponse } from '../edge/page.mjs';
import { dayResponse, daysResponse, productsResponse } from '../edge/lists.mjs';
import { productResponse } from '../edge/product.mjs';
import { sitemapResponse } from '../edge/sitemap.mjs';

const NOW = Date.parse('2026-11-27T12:00:00Z');
const SSH = '3e96ab9cc2cec1ca';
const INCIDENT = {
  id: 'CVE-2026-123158', cves: ['CVE-2026-123158'], first_seen: '2026-11-26T00:46:00Z', published: '2026-11-25T10:00:00Z', cvss: 9.8,
  brief: { text: 'sshole', lead: 'https://www.openssh.com/txt/release-9.9p2' },
  mentions: [{ kind: 'advisory', url: 'https://www.openssh.com/txt/release-9.9p2', title: 'OpenSSH 9.9p2 release notes' }],
  summary: { incident: true, products: ['OpenSSH'],
    ko: { title: 'OpenSSH 인증 우회', easy: '서버가 뚫릴 수 있습니다!', summary: '요약.', conditions: [], mitigation: '업데이트하세요.' },
    en: { title: 'OpenSSH authentication bypass', easy: 'Servers can be broken into!', summary: 'Summary.', conditions: [], mitigation: 'Update.' } },
};
const entry = (n) => ({ id: `CVE-2026-${n}`, url: `https://patchticker.com/i/CVE-2026-${n}`, first_seen: '2026-11-26T02:00:00Z',
  published: '2026-11-20T00:00:00Z', level: 'high', exploited: false, cvss: 7.5, cve_count: 1, cves: [`CVE-2026-${n}`], fixed: '', title_en: `Flaw ${n}`, title_ko: `취약점 ${n}` });
const DOCS = {
  'vendors.json': {},
  'pages/CVE-2026-123158.json': INCIDENT,
  'lists/index.json': { days: { '2026-11-26': 3 }, products: [{ slug: SSH, name: 'OpenSSH', count: 3 }] },
  'lists/d/2026-11-26.json': { day: '2026-11-26', incidents: [entry(1), entry(2), entry(3)] },
  [`check/p/${SSH}.json`]: { product: 'OpenSSH', id: 'openbsd:openssh', incidents: [entry(1), entry(2), entry(3)] },
  'sitemap.json': { pages: { 'CVE-2026-123158': { first_seen: '2026-11-26T00:46:00Z', changed: '2026-11-26T01:00:00Z' } }, products: [SSH] },
};
const bucket = { get: async (key) => (Object.hasOwn(DOCS, key) ? { text: async () => JSON.stringify(DOCS[key]) } : null) };
const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

// Each hreflang set of a document (a page's head, or one sitemap <url>): x-default is there, equals the set's English
// address, and that address is under /en/.
function assertEnglishDefault(where, sets) {
  assert.ok(sets.length, `${where}: no hreflang set`);
  for (const set of sets) {
    const links = Object.fromEntries([...set.matchAll(/hreflang="([^"]+)" href="([^"]+)"/g)].map((m) => [m[1], m[2]]));
    assert.ok(links['x-default'], `${where}: no x-default`);
    assert.equal(links['x-default'], links.en, where);
    assert.match(links.en, /^https:\/\/patchticker\.com\/en\//, where);
  }
}
const head = (html) => [html.split('</head>')[0]];
const urls = (xml) => xml.match(/<url>[\s\S]*?<\/url>/g) || [];

test('every page and sitemap names its English address as x-default', async () => {
  assertEnglishDefault('web/index.html', head(read('web/index.html')));
  assertEnglishDefault('web/sitemap-home.xml', urls(read('web/sitemap-home.xml')));
  for (const lang of ['ko', 'en', 'ja']) {
    assertEnglishDefault(`Incident page ${lang}`, head(await (await pageResponse(bucket, lang, 'CVE-2026-123158', NOW)).text()));
    assertEnglishDefault(`day list ${lang}`, head(await (await dayResponse(bucket, lang, '2026-11-26')).text()));
    assertEnglishDefault(`days list ${lang}`, head(await (await daysResponse(bucket, lang)).text()));
    assertEnglishDefault(`products list ${lang}`, head(await (await productsResponse(bucket, lang)).text()));
    assertEnglishDefault(`product page ${lang}`, head(await (await productResponse(bucket, lang, SSH, NOW)).text()));
  }
  assertEnglishDefault('incidents-0.xml', urls(await (await sitemapResponse(bucket, 'incidents-0.xml', NOW)).text()));
  assertEnglishDefault('products.xml', urls(await (await sitemapResponse(bucket, 'products.xml', NOW)).text()));
});
