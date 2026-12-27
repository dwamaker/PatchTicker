// The first paint's fixed texts equal the script's. Every element of web/index.html that app.mjs fills from TEXT
// (pageText, searchPlaceholder: data-t its text, data-t-aria its aria-label, data-t-placeholder its placeholder) and
// that carries a static value: one <span lang> per language, each TEXT[lang][key], or a bare text, TEXT.ko[key]. An
// element left empty (a skeleton, a label the script alone writes) has no first-paint text to compare.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { WORDS, num } from '../web/board.mjs';

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
// app.mjs runs in a page, so its TEXT is evaluated from the source with what it reads (as tests/counts.test.mjs does)
const TEXT = vm.runInNewContext(`(${read('web/app.mjs').match(/\nconst TEXT = (\{[\s\S]*?\n\});/)[1]})`, { WORDS, num, ro: () => '로' });
const html = read('web/index.html');
const decode = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
const strip = (s) => decode(s.replace(/<[^>]*>/g, ''));
// An element's inner HTML, up to its own closing tag (same-name tags nested inside counted).
function inner(at, name) {
  const tags = new RegExp(`<(/?)${name}\\b[^>]*>`, 'g');
  tags.lastIndex = html.indexOf('>', at) + 1;
  const start = tags.lastIndex;
  for (let depth = 1, m; (m = tags.exec(html));) if ((depth += m[1] ? -1 : 1) === 0) return html.slice(start, m.index);
  throw new Error(`unclosed <${name}>`);
}

test('the real index.html: every fixed first-paint text is the one app.mjs draws from TEXT', () => {
  let compared = 0;
  for (const m of html.matchAll(/<([a-z0-9]+)\b([^>]*\bdata-t(?:-[a-z]+)?="[^"]*"[^>]*)>/g)) {
    const [, name, attrs] = m;
    const attr = (a) => attrs.match(new RegExp(`(?:^|\\s)${a}="([^"]*)"`))?.[1];
    for (const [kind, value] of [['data-t', () => inner(m.index, name)], ['data-t-aria', () => attr('aria-label')], ['data-t-placeholder', () => attr('placeholder')]]) {
      const key = attr(kind);
      if (key === undefined) continue;
      const raw = value();
      if (!raw || !strip(raw)) continue; // no static value: the script writes it
      const spans = [...raw.matchAll(/<span lang="(ko|en|ja)">([\s\S]*?)<\/span>/g)];
      if (!spans.length) {
        assert.equal(strip(raw), TEXT.ko[key], `${kind}="${key}"`);
        compared += 1;
        continue;
      }
      assert.equal(spans.map((s) => s[0]).join(''), raw, `${kind}="${key}": only lang spans`);
      for (const [, lang, text] of spans) assert.equal(strip(text), TEXT[lang][key], `${kind}="${key}" ${lang}`);
      compared += 1;
    }
  }
  assert.ok(compared >= 20, `only ${compared} compared`); // 22 on 12-13: the check must not pass by finding none
});
