// Which renderer answers which address: the site's one Function (Pages' advanced mode; wrangler bundles it with
// edge/). It replaced an entry file per address: Pages' own router builds the pattern of every entry file anew at
// every request, about 0.4 ms of each cached answer and 5 ms of a new Worker's first one, and the free plan allows 10
// ms. _routes.json names the addresses that reach it, so a file costs no request; an address added here is added
// there (tests/worker.test.mjs).
import { checkResponse } from '../edge/check.mjs';
import { allFeedResponse, feedResponse, productFeedResponse } from '../edge/feed.mjs';
import { homeResponse } from '../edge/home.mjs';
import { dayResponse, daysResponse, productsResponse } from '../edge/lists.mjs';
import { ogResponse } from '../edge/og.mjs';
import { licensesResponse, pageResponse } from '../edge/page.mjs';
import { productResponse } from '../edge/product.mjs';
import { cached } from '../edge/shared.mjs';
import { sitemapResponse } from '../edge/sitemap.mjs';

// By the address after the language: a whole address, or a folder and the one name in it.
const PAGES = {
  '/d': (c, lang) => cached(c, () => daysResponse(c.env.DATA, lang)),
  '/p': (c, lang) => cached(c, () => productsResponse(c.env.DATA, lang)),
  '/licenses': (c, lang) => cached(c, () => licensesResponse(lang)),
  // ?products=<names>: the products feed, like /api/check never kept in the edge cache (asked names are stored nowhere).
  '/feed.xml': (c, lang) => (new URL(c.request.url).searchParams.has('products')
    ? productFeedResponse(c.env.DATA, c.request, lang) : cached(c, () => feedResponse(c.env.DATA, lang))),
  '/feed/all.xml': (c, lang) => cached(c, () => allFeedResponse(c.env.DATA, lang)),
};
const FOLDERS = { i: pageResponse, p: productResponse, d: dayResponse };

// As Pages' router matched them: in any case, with or without one "/" at the end, a name as it is written (undecoded).
const ADDRESS = /^(?:\/(en|ja))?(?:(\/(?:d|p|licenses|feed\.xml|feed\/all\.xml))|\/(i|p|d)\/([^/]+))\/?$/i;
const OG = /^\/og\/([^/]+)\/([^/]+)\/?$/i;
const SITEMAP = /^\/sitemaps\/([^/]+)\/?$/i;
const CHECK = /^\/api\/check\/?$/i;
const ENGLISH = /^\/en\/?$/i;

// c: { request, env, waitUntil }. The answer, or null for what a file answers.
function answer(c) {
  const { pathname } = new URL(c.request.url);
  // Every method: GET and HEAD answer, the rest get a 405. AI: the Workers AI binding that guesses names nothing matches
  // (absent: no guesses).
  if (CHECK.test(pathname)) return checkResponse(c.env.DATA, c.request, Date.now(), c.env.AI);
  if (c.request.method !== 'GET' && c.request.method !== 'HEAD') return null;
  const [, prefix, page, folder, name] = ADDRESS.exec(pathname) || [];
  const lang = prefix ? prefix.toLowerCase() : 'ko';
  if (page) return PAGES[page.toLowerCase()](c, lang);
  if (folder) return cached(c, () => FOLDERS[folder.toLowerCase()](c.env.DATA, lang, name));
  const og = OG.exec(pathname);
  if (og) return cached(c, () => ogResponse(c.env, c.request.url, og[1], og[2]));
  const sitemap = SITEMAP.exec(pathname);
  if (sitemap) return cached(c, () => sitemapResponse(c.env.DATA, sitemap[1]));
  if (pathname === '/' || pathname === '//') return homeResponse(c);
  return ENGLISH.test(pathname) ? homeResponse(c, 'en') : null; // the English Board
}

export default {
  async fetch(request, env, ctx) {
    return await answer({ request, env, waitUntil: (work) => ctx.waitUntil(work) }) || env.ASSETS.fetch(request);
  },
};
