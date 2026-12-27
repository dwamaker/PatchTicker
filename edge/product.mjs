// Product pages: /p/<slug> and /en/p/<slug>, one plain document per language from the product's check document, the
// same file /api/check reads, so a page costs one small read. The Incident page's shell, look, head and CSP
// (edge/page.mjs). Names, titles and addresses come from the web and a model: every text is escaped, and only the
// site's own pages and Board rows become links.
import { num, tagHash, WORDS } from '../web/board.mjs';
import { LEVELS } from './check.mjs';
import { document, langMenu, LOCAL_TIME, note, PAGE_CSP, publishedWhen, searchHead } from './page.mjs';
import { SITE, boardPath, escapeXml as esc, failClosed, readJson, searchLang } from './shared.mjs';

export { checkSlug } from './shared.mjs';

// Fewer Incidents than this in 90 days and the page is a thin one: noindex, and no sitemap entry.
export const PRODUCT_PAGE_MIN = 3;
const SLUG = /^[0-9a-f]{16}$/; // Anything else never reads R2

export const TEXT = {
  ko: { ...WORDS.ko, path: '/p/', page: '/i/', feed: '/feed.xml', locale: 'ko_KR',
    heading: (name) => `${name} 보안 사건`, count: (n) => `최근 90일 동안 ${num(n)}건이며 최신순입니다. 대처법과 원문은 각 사건 페이지에 있습니다.`,
    about: (name, n, tally) => `최근 90일 동안 나온 ${name} 보안 사건 ${num(n)}건(${tally})의 위험도, 고친 버전, CVE 번호, 사건 페이지 링크입니다.`,
    tally: (word, n) => `${word} ${num(n)}건`, risk: '위험도', newest: '가장 최근', moreCves: (n) => ` 외 ${num(n)}건`, allProducts: '모든 제품',
    fixed: (v) => `고친 버전 ${v}`, cves: (n) => `CVE ${num(n)}건`, rss: (name) => `${name} RSS 구독`, board: '현황판에서 보기',
    missing: '이 주소에는 제품 페이지가 없습니다.', down: '지금은 제품 페이지를 불러올 수 없습니다. 잠시 뒤 다시 시도하세요.', home: '현황판으로 가기', links: '이 제품 더 보기' },
  en: { ...WORDS.en, path: '/en/p/', page: '/en/i/', feed: '/en/feed.xml', locale: 'en_US',
    heading: (name) => `${name} security Incidents`, count: (n) => `${num(n)} in the last 90 days, newest first. Each Incident page says what to do and links its sources.`,
    about: (name, n, tally) => `${num(n)} security Incident${n === 1 ? '' : 's'} of ${name} in the last 90 days (${tally}): risk level, fixed version, CVE IDs and a link to each Incident page.`,
    tally: (word, n) => `${word} ${num(n)}`, risk: 'Risk', newest: 'Newest', moreCves: (n) => ` and ${num(n)} more`, allProducts: 'All products',
    fixed: (v) => `Fixed in ${v}`, cves: (n) => `${num(n)} CVE${n === 1 ? '' : 's'}`, rss: (name) => `RSS for ${name}`, board: 'Open on the Board',
    missing: 'There is no product page at this address.', down: 'Product pages cannot be loaded right now. Please try again shortly.', home: 'Go to the Board', links: 'More on this product' },
  ja: { ...WORDS.ja, path: '/ja/p/', page: '/ja/i/', feed: '/ja/feed.xml', locale: 'ja_JP',
    heading: (name) => `${name} のセキュリティインシデント`, count: (n) => `過去90日間に${num(n)}件、新しい順。対処法と原文は各インシデントのページにあります。`,
    about: (name, n, tally) => `過去90日間の ${name} に関するセキュリティインシデント${num(n)}件（${tally}）: 危険度、修正バージョン、CVE 番号、インシデントページへのリンク。`,
    tally: (word, n) => `${word}${num(n)}件`, risk: '危険度', newest: '最新', moreCves: (n) => ` ほか${num(n)}件`, allProducts: 'すべての製品',
    fixed: (v) => `修正バージョン ${v}`, cves: (n) => `CVE ${num(n)}件`, rss: (name) => `${name} の RSS`, board: 'ボードで見る',
    missing: 'この URL には製品ページがありません。', down: '現在製品ページを読み込めません。しばらくしてからもう一度お試しください。', home: 'ボードへ戻る', links: 'この製品をもっと見る' },
};

// The list, in the Incident page's look: a framed panel per Incident, its Risk said by the sign alone.
export const CSS = `<style>.lede{color:var(--ink-2)}
.plist{list-style:none;margin:1.25rem 0 0;padding:0;display:grid;gap:.5rem}
.plist li{padding:.75rem 1rem;border:1px solid var(--rule-2);border-radius:var(--r-frame);background:var(--panel)}
.pl-head{display:flex;flex-wrap:wrap;align-items:center;gap:.25rem .625rem;margin:0 0 .375rem;color:var(--ink-2);font-size:calc(.8125rem * var(--ts));font-variant-numeric:tabular-nums}
.pl-title{color:var(--ink);font-weight:700;font-size:calc(1.0625rem * var(--ts));line-height:1.4;text-decoration:none}
@media (hover:hover){.pl-title:hover{text-decoration:underline}}
.pl-sub{margin:.25rem 0 0;color:var(--ink-2);font-size:calc(.875rem * var(--ts));font-variant-numeric:tabular-nums}</style>`;

// An Incident's address on this site: its page in this language, or its Board row; never anything else.
function href(e, t, lang) {
  const page = /^https:\/\/patchticker\.com\/i\/([A-Za-z0-9-]+)$/.exec(typeof e.url === 'string' ? e.url : '');
  return page ? `${t.page}${page[1]}` : `${boardPath(lang)}#i=${encodeURIComponent(String(e.id))}`;
}

const CVE = /^CVE-\d{4}-\d{4,7}$/;
// The CVE IDs an entry carries, and how many more it has, or only the count; as HTML, the ids kept from a browser's
// page translation (CVE allows no character to escape).
function cveText(e, t) {
  const count = Number.isInteger(e.cve_count) ? e.cve_count : 0;
  const ids = Array.isArray(e.cves) ? e.cves.filter((c) => typeof c === 'string' && CVE.test(c)).slice(0, count) : [];
  if (!ids.length) return count ? esc(t.cves(count)) : '';
  return `<span translate="no">${ids.join(', ')}</span>${count > ids.length ? esc(t.moreCves(count - ids.length)) : ''}`;
}

export function item(e, lang, t) {
  const level = LEVELS.includes(e.level) ? e.level : 'notice';
  // the fixed version kept from page translation too, as the Incident page's fix lines (shared.mjs whatToDo) partly
  // fixed: the label alone, as on the Board; "fixed in X" would say X fixes all of it
  const fixed = e.patch_status === 'partial' ? esc(t.patchStates.partial)
    : e.fixed ? esc(t.fixed(e.fixed)).replace(esc(e.fixed), (m) => `<span translate="no">${m}</span>`) : '';
  const sub = [fixed, cveText(e, t)].filter(Boolean).join(' · ');
  const stamp = e.published || e.first_seen;
  // the Board's risk sign (web/board.css .loud): the level's wash and ink
  return `<li class="risk-${level}"><p class="pl-head"><span class="loud risk-${level}"><b class="word">${esc(t.levels[level])}</b></span>`
    + `${e.exploited === true ? ` <span class="kev">${esc(t.kevReason)}</span>` : ''}${typeof stamp === 'string' ? ` ${publishedWhen(e, lang)}` : ''}</p>`
    + `<a class="pl-title" href="${esc(href(e, t, lang))}">${esc(e[`title_${lang}`] || e.title_en || e.id)}</a>${sub ? `<p class="pl-sub">${sub}</p>` : ''}</li>`;
}

// What the list says as a whole, from the check document alone: the Incidents by Risk, how many are attacked, the
// newest. No "newest fixed version" and no CVE total: `fixed` and `cve_count` are the Incident's own, on an Incident
// of several Products partly another Product's (a Windows and Office roll-up of 908 CVEs made 365 Apps "910 CVEs";
// 136 of 651 product pages on 11-27).
function tallies(incidents, t) {
  const levels = [...LEVELS].reverse().map((l) => [t.levels[l], incidents.filter((e) => (LEVELS.includes(e.level) ? e.level : 'notice') === l).length]);
  const attacked = incidents.filter((e) => e.exploited === true).length;
  const stamp = (e) => Date.parse(e.published || e.first_seen); // the newest entry, so a day alone is drawn as its
                                                                // day
  const dated = incidents.filter((e) => typeof (e.published || e.first_seen) === 'string' && !Number.isNaN(stamp(e)));
  const newest = dated.length ? dated.reduce((a, b) => (stamp(b) > stamp(a) ? b : a)) : null;
  return { risk: levels.filter(([, n]) => n).map(([w, n]) => t.tally(w, n)), attacked, newest };
}

export function productHtml(doc, lang, slug) {
  const t = TEXT[lang];
  const name = String(doc.product || '');
  const incidents = Array.isArray(doc.incidents) ? doc.incidents.filter((e) => e && typeof e.id === 'string') : [];
  // Pages with the very same Incidents offer one of them to search engines. Only 참고 Incidents without a page of their
  // own: none is in search, nor is this list.
  const quiet = incidents.every((e) => e.level === 'notice' && !String(e.url).startsWith(`${SITE}/i/`));
  const canon = typeof doc.canonical === 'string' && SLUG.test(doc.canonical) ? doc.canonical : slug;
  const noindex = incidents.length < PRODUCT_PAGE_MIN || quiet;
  const feed = `${t.feed}?products=${encodeURIComponent(name)}`;
  const sum = tallies(incidents, t);
  const about = t.about(name, incidents.length, [...sum.risk, ...(sum.attacked ? [t.tally(t.kevReason, sum.attacked)] : [])].join(', '));
  const facts = [[t.risk, esc(sum.risk.join(' · '))], sum.attacked ? [t.kevReason, esc(t.tally('', sum.attacked).trim())] : null,
    sum.newest ? [t.newest, publishedWhen(sum.newest, lang)] : null].filter(Boolean);
  const head = [`<title>${esc(t.heading(name))} · Patch Ticker</title>`,
    `<meta name="description" content="${esc(about)}">`,
    // a noindex page names only itself canonical, never a same-list page (searchHead)
    ...searchHead(noindex, lang, (l) => `${SITE}${TEXT[l].path}${noindex ? slug : canon}`),
    `<link rel="alternate" type="application/rss+xml" title="${esc(t.rss(name))}" href="${esc(feed)}">`,
    '<meta property="og:type" content="website">',
    '<meta property="og:site_name" content="Patch Ticker">',
    `<meta property="og:url" content="${SITE}${TEXT[searchLang(lang)].path}${slug}">`, // a /ja/ page: its /en/ twin
    `<meta property="og:title" content="${esc(t.heading(name))}">`,
    `<meta property="og:description" content="${esc(about)}">`,
    `<meta property="og:image" content="${SITE}/og.png">`,
    `<meta property="og:locale" content="${t.locale}">`,
    CSS].join('\n');
  const board = typeof doc.id === 'string' && doc.id ? `<a href="${boardPath(lang)}${esc(tagHash({ pick: doc.id }))}">${esc(t.board)}</a>` : '';
  const main = [`<h1>${esc(t.heading(name))}</h1>`, `<p class="lede">${esc(t.count(incidents.length))}</p>`,
    `<dl class="facts">${facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`,
    `<ol class="plist">${incidents.map((e) => item(e, lang, t)).join('')}</ol>`,
    `<script>${LOCAL_TIME}</script>`,
    `<nav class="links" aria-label="${esc(t.links)}">${board}<a href="${esc(feed)}">${esc(t.rss(name))}</a>`
      + `<a href="${t.path}">${esc(t.allProducts)}</a></nav>`].join('\n');
  return document(lang, head, main, langMenu(lang, (l) => `${TEXT[l].path}${slug}`));
}

// bucket: the R2 binding (anything with get(key) -> { text() } or null). The document holds 90 days already.
export async function productResponse(bucket, lang, slug) {
  const t = TEXT[lang];
  const home = `<a href="${boardPath(lang)}">${esc(t.home)}</a>`;
  if (!SLUG.test(slug)) return note(lang, 404, t.missing, [home]);
  return failClosed(async () => {
    const doc = await readJson(bucket, `check/p/${slug}.json`, lang);
    // A Product that turned out to be another's: its old address points there.
    if (doc && typeof doc.moved === 'string' && SLUG.test(doc.moved) && doc.moved !== slug) {
      return new Response(null, { status: 301, headers: { location: `${t.path}${doc.moved}`, 'cache-control': 'public, max-age=3600' } });
    }
    if (!doc || !Array.isArray(doc.incidents) || !doc.incidents.length) return note(lang, 404, t.missing, [home]);
    return new Response(productHtml(doc, lang, slug), {
      headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'public, max-age=300', 'content-security-policy': PAGE_CSP },
    });
  }, () => note(lang, 503, t.down, [`<a href="${SITE}${boardPath(lang)}">${esc(t.home)}</a>`]));
}
