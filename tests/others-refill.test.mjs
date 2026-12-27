// board/others.json arriving after the first row opened (web/app.mjs ensureOthers): only the built panels are drawn
// again, each once its fold has landed, never the whole Board. ensureOthers is taken out of app.mjs's source as it
// stands and run in node:vm over stand-ins.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n'); // a CRLF checkout too
const code = app.match(/\nfunction ensureOthers\(\) \{\n[\s\S]*?\n\}\n/)[0];

test('the counts redraw no Board: a built panel refills once its fold has landed, an unbuilt one is left alone', async () => {
  const calls = [];
  const frames = [];
  const folding = { body: true };
  const built = { childElementCount: 3, get folding() { return folding.body; }, refill: () => calls.push('built') };
  const unbuilt = { childElementCount: 0, folding: null, refill: () => calls.push('unbuilt') };
  const ctx = {
    othersAsked: false, productCounts: null,
    getJson: () => Promise.resolve({ counts: {} }),
    refreshProducts: () => calls.push('products'), suggest: () => calls.push('suggest'),
    render: () => calls.push('render'), holdPlace: () => calls.push('holdPlace'),
    setTimeout: (f) => f(), requestAnimationFrame: (f) => frames.push(f),
    document: { activeElement: null, querySelectorAll: (sel) => (sel === '.details' ? [built, unbuilt] : []) },
    $: () => ({}),
  };
  runInNewContext(`${code}\nensureOthers();`, ctx);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(calls, ['products'], 'nothing refilled while the panel still folds');
  assert.equal(frames.length, 1);
  folding.body = null; // the fold landed
  frames.shift()();
  assert.deepEqual(calls, ['products', 'built']);
  assert.ok(!calls.includes('render') && !calls.includes('holdPlace'));
});
