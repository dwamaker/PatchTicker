// Reads one large Board file away from the page's main thread: fetch, parse, then the Incidents handed to the page a
// few at a time, each message its own task there, and last the document's other keys. app.mjs getJson starts one per
// request (inWorker) and ends it when the last message comes or the request is aborted. A classic script with no
// imports, so it runs wherever workers do; anything that fails is posted as its message.
'use strict';
// Incidents a message: on a PC the worst slice took ~10 ms to take in, so about 40 ms at the 4x slowdown; a smaller
// slice gains little, as that one Incident alone is most of it.
const SLICE = 8;
// board.mjs withJapanese, the same line (tests/json-worker.test.mjs holds them equal): the reviver a Japanese page parses with.
const withJapanese = (_, v) => (v && typeof v === 'object' && !Array.isArray(v) && 'ko' in v && 'en' in v && !('ja' in v) ? { ...v, ja: v.en } : v);

globalThis.onmessage = async ({ data: { url, name, ja } }) => {
  try {
    const res = await fetch(url, { cache: 'no-cache' });
    if (!res.ok) throw new Error(`${name}: HTTP ${res.status}`);
    const text = await res.text();
    const doc = ja ? JSON.parse(text, withJapanese) : JSON.parse(text);
    if (!Array.isArray(doc?.incidents)) return postMessage({ doc }); // not a Board file's shape: whole, as parsed
    const { incidents, ...rest } = doc;
    for (let k = 0; k < incidents.length; k += SLICE) postMessage({ rows: incidents.slice(k, k + SLICE) });
    postMessage({ doc: rest, incidents: true });
  } catch (err) {
    postMessage({ error: String(err?.message ?? err) });
  }
};
