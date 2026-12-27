// A redraw the visitor asked for draws its first list items at once and the rest in later tasks (app.mjs render's
// sliced, firstPart, drawLater); every case where the rows in view, the open row or the held row could come later
// stays whole. firstPart is taken out of app.mjs's source by name and run here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { rowKey } from '../web/board.mjs';

const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const source = `${app.match(/\nconst FIRST_ITEMS = .*\n/)[0]}${app.match(/\nfunction firstPart\([\s\S]*?\n\}\n/)[0]}`;
const part = (items, highlights, state) => vm.runInNewContext(`${source}; firstPart(items, highlights, reaches)`,
  { rowKey, document: { activeElement: null }, $: () => ({ children: [] }), reaches: true, updated: true, openRow: null, held: null, highlightedNow: new Set(highlights), items, highlights, ...state });
const rows = Array.from({ length: 40 }, (_, n) => ({ id: `CVE-2026-${n}` }));
const fold = { fold: 'ibm 2026-12-10', vendor: 'ibm', incidents: [{ id: 'IBM-1' }, { id: 'IBM-2' }] };

test('the first part is FIRST_ITEMS from the Board\'s head; a short list or a first part that may not reach the window\'s foot (a reader down the list, no data yet) draw whole', () => {
  const first = Number(/const FIRST_ITEMS = (\d+)/.exec(app)[1]);
  assert.equal(part(rows, []), first);
  assert.equal(part(rows.slice(0, first), []), first);
  // render works out whether the first part reaches 100px past the window's foot from the Board's head (reaches)
  assert.equal(part(rows, [], { reaches: false }), rows.length);
  const rule = /const reaches = sliced && updated && \$\('board-start'\)\.getBoundingClientRect\(\)\.bottom \+ \(FIRST_ITEMS \* standIn\(\)\) \/ 2 >= innerHeight \+ 100;/;
  assert.match(app, rule);
});

test('an open or held row past the first part draws the whole list; one in it, or a pinned copy on top, does not', () => {
  const items = [...rows.slice(0, 30), fold, ...rows.slice(30)];
  assert.equal(part(items, [], { openRow: 'CVE-2026-35' }), items.length);
  assert.equal(part(items, [], { openRow: 'IBM-2' }), items.length); // a member of a later fold
  assert.equal(part(items, [], { held: { key: 'fold:ibm 2026-12-10' } }), items.length);
  assert.equal(part(items, [], { openRow: 'CVE-2026-3' }) < items.length, true);
  // a Highlight's pinned copy keys by its id and is drawn on top: its list copy (list:<id>) waits at its own place
  const pin = rows[25];
  assert.equal(part(items, [pin], { openRow: pin.id }) < items.length, true);
  assert.equal(part(items, [pin], { openRow: `list:${pin.id}` }), items.length);
});

// holdPlace (the week's arrival redraws in parts): a focused or anchor row the new list puts past the first part is
// drawn before the focus goes back and the window is set; a row gone from the list leaves the parts as they are.
// holdPlace runs here over a stand-in Board of keyed rows (each row's view-transition name is its key).
function hold(list) {
  const code = app.match(/\nfunction holdPlace\([\s\S]*?\n\}\n/)[0];
  let drawn = Array.from({ length: 30 }, (_, n) => `k${n}`);
  const ctx = { focused: null, whole: false, owed: [] };
  const li = (vt) => ({ dataset: { vt }, getBoundingClientRect: () => ({ top: 0, bottom: 10 }) });
  const document = {
    activeElement: { matches: () => true, closest: () => li('k20') },
    querySelectorAll: () => drawn.map(li),
    querySelector: (sel) => {
      const [, vt, button] = /data-vt="([^"]+)"\](.*)/.exec(sel);
      if (!drawn.includes(vt)) return null;
      return button ? { focus: () => { ctx.focused = vt; } } : li(vt);
    },
  };
  const redraw = () => { drawn = list.slice(0, 24); ctx.owed = list.slice(24).map((id) => ({ id })); };
  vm.runInNewContext(`${code}; holdPlace(redraw)`, Object.assign(ctx, { document, redraw, rowKey, highlightedNow: new Set(),
    rowNames: new Map(list.map((k) => [k, k])), held: null, holdRow() {}, scrollBy() {},
    drawNow: () => { drawn = list; ctx.owed = []; ctx.whole = true; } })); // the owed rows at once
  return ctx;
}

test('a focused row the redraw puts past the first part is drawn before the focus goes back; one gone keeps the parts', () => {
  const added = Array.from({ length: 20 }, (_, n) => `n${n}`);
  const moved = hold([...added, ...Array.from({ length: 30 }, (_, n) => `k${n}`)]);
  assert.equal(moved.focused, 'k20');
  assert.equal(moved.whole, true);
  const gone = hold([...added, ...Array.from({ length: 30 }, (_, n) => `k${n}`).filter((k) => k !== 'k20')]);
  assert.equal(gone.whole, false);
});
