// An Incident page's link-preview card: the PNG the Publisher uploads per page and language at og/<lang>/<slug>.png,
// named by the page's og:image. A card not drawn yet answers the site's own /og.png, so a preview never shows a
// broken picture.
import { SLUG, failClosed, unavailable } from './shared.mjs';

const LANGS = ['ko', 'en']; // a /ja/ page names the en card (edge/page.mjs, searchLang)
const PNG = 'image/png';

// env: { DATA (the R2 binding), ASSETS (Pages' static files) }. url: the request's address. lang, name: the two path
// segments after /og/ (name with its .png).
export async function ogResponse(env, url, lang, name) {
  const slug = String(name).endsWith('.png') ? name.slice(0, -4) : '';
  if (!LANGS.includes(lang) || !SLUG.test(slug)) return new Response('Not found\n', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'public, max-age=60' } });
  return failClosed(async () => {
    const obj = await env.DATA.get(`og/${lang}/${slug}.png`);
    // a card changes at its address when a score arrives: an hour
    if (obj) return new Response(await obj.arrayBuffer(), { headers: { 'content-type': PNG, 'cache-control': 'public, max-age=3600' } });
    // Unconditional, so the answer is always the picture, never a 304; its own headers (the Board's CSP, an etag) left behind.
    const asset = await env.ASSETS.fetch(new Request(new URL('/og.png', url)));
    if (asset.status !== 200) throw new Error(`/og.png answered ${asset.status}`); // never 404.html as a picture
    return new Response(await asset.arrayBuffer(), { headers: { 'content-type': PNG, 'cache-control': 'public, max-age=300' } });
  }, () => unavailable('The picture'));
}
