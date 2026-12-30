// The Board's filter: pure, so it runs the same in the browser and under `node --test`.
// first_seen is ISO-8601 UTC ("...Z"), so string order is time order.
// The filter in the page address: ?p=<product id>&p=...&q=<search>. Also the localStorage form.
// The whole filter lives in the address hash: p product/OS picks, q search, and the panel's r risk, k exploited,
// f/t published from/to (YYYY-MM-DD), c minimum CVSS, cv CVE yes/no, h link kinds, s sort.

// Vendor spellings: the vendors.json the Publisher uploads at the data root (the site keeps no copy). The page
// (app.mjs) and the edge (edge/shared.mjs readVendors) hand it in before any rule that names a Product runs. Vendor
// keys come from CVE records: without a prototype, "constructor" or "__proto__" finds no vendor.
let VENDORS = Object.create(null);
let LED_BY = [];
export function useVendors(doc) {
  VENDORS = Object.create(null);
  for (const [key, name] of Object.entries(doc || {})) if (typeof name === 'string' && name) VENDORS[key] = name;
  LED_BY = Object.values(VENDORS).map((v) => `${v.toLowerCase()} `);
  searchTexts = new WeakMap(); // Product ids lose a vendor in front by this table (productKey)
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;
export function filterFromQuery(search) {
  const params = new URLSearchParams(search);
  const day = (key) => (DAY.test(params.get(key) || '') ? params.get(key) : '');
  return {
    picks: [...new Set(params.getAll('p').map(ownId))], query: (params.get('q') || '').trim(), // "#q=+++" is no search
    risk: [...new Set(params.getAll('r').flatMap((r) => RISK_TOKENS[r] || []))], kev: params.get('k') === '1',
    from: day('f'), to: day('t'), cvssMin: [4, 7, 9].includes(Number(params.get('c'))) ? Number(params.get('c')) : 0,
    cve: ['yes', 'no'].includes(params.get('cv')) ? params.get('cv') : '',
    has: params.getAll('h').filter((h) => LINK_KINDS.includes(h)), sort: SORTS.includes(params.get('s')) ? params.get('s') : 'new',
  };
}

export function filterToQuery({ picks, query, risk = [], kev = false, from = '', to = '', cvssMin = 0, cve = '', has = [], sort = 'new' }) {
  const params = new URLSearchParams([...picks.map((p) => ['p', p]), ...risk.map((r) => ['r', r === 'notice' ? 'notice-only' : r]), ...has.map((h) => ['h', h])]);
  if (kev) params.set('k', '1');
  if (from) params.set('f', from);
  if (to) params.set('t', to);
  if (cvssMin) params.set('c', String(cvssMin));
  if (cve) params.set('cv', cve);
  if (sort !== 'new') params.set('s', sort);
  if (query) params.set('q', query);
  return params.toString();
}

export const SORTS = ['new', 'risk', 'cvss'];

// A listbox key: the option index it moves to from `at`, or -1 to leave the key alone. The arrows stop at the ends,
// Home and End jump; `typed` (the characters typed in a short burst) jumps to the next label that starts with it, a
// single character from the option after the current one, so pressing it again cycles.
export function listboxStep(key, at, labels, typed = '') {
  const last = labels.length - 1;
  const moved = { ArrowDown: Math.min(at + 1, last), ArrowUp: Math.max(at - 1, 0), Home: 0, End: last }[key];
  if (moved !== undefined) return moved;
  if (!typed) return -1;
  const from = typed.length === 1 ? at + 1 : at;
  for (let n = 0; n < labels.length; n++) {
    const i = (from + n + labels.length) % labels.length;
    if (labels[i].toLowerCase().startsWith(typed.toLowerCase())) return i;
  }
  return -1;
}
export const LINK_KINDS = ['advisory', 'repo'];

// The risk filter's choices, in risk order: the three risk levels, and Score pending above the lowest.
export const RISKS = ['highest', 'high', 'pending', 'notice'];
// Their tokens in the address and the saved filter. r=notice, saved before Score pending was its own choice, keeps its
// meaning: the lowest level with the pending rows in it; the lowest level alone is written notice-only.
const RISK_TOKENS = { __proto__: null, highest: ['highest'], high: ['high'], pending: ['pending'], 'notice-only': ['notice'], notice: ['pending', 'notice'] };
export const OSES = ['Windows', 'macOS', 'Linux', 'Android', 'iOS'];

const DAY_MS = 24 * 60 * 60 * 1000;

// The picker offers only Products seen in the last 90 days, so it is not cluttered with names that have no Incidents.
// An Incident's Products for the picker, search and the pick filter: NVD's and the CVE record's (vendor:product
// ids), the Summary's product names, and its operating systems ("os:windows"). A Summary name that contains a
// known Product's name is that Product, shown with the Summary's vendor-led name ("SonicOS" -> "SonicWall SonicOS").
// lang shows each Summary product by the name readers of that language know ("Windows 그림판"), as the badges do;
// ids stay language-free so a shared filter works in either language.
// The name a Product shows in this language. A Korean name stays ("Windows 그림판"); a Latin one that differs from the
// Summary's product name is the model shortening it ("Apache Axis2" for "Apache Axis2/Java"), so the product name wins.
const HANGUL = /[\uac00-\ud7a3]/;
function shownName(s, lang, k) {
  const local = s?.[lang]?.names?.[k];
  const product = s?.products?.[k];
  return local && product && !HANGUL.test(local) && local !== product ? product : local || product;
}

// A Summary-named Product's identity: letter case, brackets, company words ("Technology", "Co., Ltd."), a generic
// suffix ("WordPress plugin", "플러그인", "theme") and a known vendor in front ("IBM SevOne …" is "SevOne …") drop out.
// Names are never translated (the Summary prompt), so there is no language step.
const SUFFIX = /\s+(?:(?:for\s+)?wordpress\s+)?(?:plugin|theme|플러그인|테마)(?:\s+for\s+wordpress)?$/u;
const COMPANY = /(^|\s)(?:technology|technologies|inc|corp|corporation|co|ltd|limited|gmbh|llc)\.?(?=\s|$)/gu;
export function productKey(name) {
  const plain = name.toLowerCase().replace(/[(),]/g, ' ').replace(COMPANY, '$1').replace(/\s+/g, ' ').trim();
  const key = plain.replace(SUFFIX, '').trim() || plain;
  const vendor = LED_BY.find((v) => key.startsWith(v) && key.length > v.length);
  return vendor ? key.slice(vendor.length) : key;
}
const nameId = (name) => `name:${productKey(name)}`;
const ownId = (id) => (id.startsWith('name:') ? nameId(id.slice(5)) : id);

export function productsOf(i, lang = 'en') {
  const found = new Map((i.products || []).map((p) => [p.id, p]));
  (i.summary?.products || []).forEach((name, k) => {
    const shown = shownName(i.summary, lang, k);
    const same = [...found.values()].find((p) => name.toLowerCase().includes(p.name.toLowerCase()));
    if (same) found.set(same.id, { ...same, name: shown });
    else found.set(nameId(name), { id: nameId(name), name: shown });
  });
  for (const os of i.summary?.platforms || []) {
    found.delete(`name:${os.toLowerCase()}`); // "Android" as a product and as a platform is one entry
    found.set(`os:${os.toLowerCase()}`, { id: `os:${os.toLowerCase()}`, name: os });
  }
  return [...found.values()];
}

// seen: the Pipeline's board/products.json entries ({id, ko, en}, same 90 days), so a Product with no Incident in the
// loaded week can still be picked and show the all-clear sign; loaded Incidents name the ones they share. What a
// visitor typed in the Product picker, matched like a person would: case does not matter, a whole label or name wins,
// otherwise every Product whose label contains the text. label: the picker's own label (app.mjs).
export function matchProducts(products, text, label = (p) => p.name) {
  const want = text.trim().toLocaleLowerCase();
  if (!want) return [];
  const low = (p) => [label(p).toLocaleLowerCase(), p.name.toLocaleLowerCase()];
  const whole = products.filter((p) => low(p).includes(want));
  return whole.length ? whole : products.filter((p) => low(p).some((n) => n.includes(want)));
}

// The picker's entries: one per Product as a person names it. A CVE record's platform tail ("installed on …", "for
// Windows", "for RHEL 9", "for x64-based Systems (CU9)") drops out of the name, from a closed list of platforms only,
// so "Telerik UI for Blazor", "Snowflake Connector for .NET" and "Firefox for iOS" stay Products of their own.
// Entries of one vendor whose names then agree (productKey) are one entry holding every id; a Summary-named id
// (name:) joins the one vendor entry of its name, if there is exactly one. Ids stay as stored, so links, Incident
// pages and the filter do not change: picking an entry picks all its ids. counts: board/others.json counts, summed
// per entry.
const PLATFORM = /\s+(?:installed\s+on\s+.+|for\s+(?:(?:microsoft\s+)?windows|linux|mac\s?os(?:\s?x)?|os\s?x|rhel\s*\d+|aix|solaris|hp-ux|(?:x64|x86|arm64|32-bit|64-bit)[-\s]based\s+systems)(?=\s|$|\().*)$/iu;
// A servicing branch is the same Product too ("SQL Server 2019 (GDR)", "… 2025 CU10"), and "Windows 10 Version 1607" is
// "Windows 10 1607".
const SERVICING = /\s+(?:\((?:gdr|cu\s?\d+)\)|cu\s?\d+)$/iu;
export const familyName = (name) => name.replace(PLATFORM, '').replace(SERVICING, '').trim() || name;
const familyKey = (name) => productKey(name.replace(/\bversion\s+(?=\d)/giu, ''));
export function pickerEntries(products, counts = {}) {
  const groups = new Map();
  const bySuffix = new Map(); // family key → the non-OS group keys ending in it, so a named Product looks up, not scans
  const add = (key, p, name) => {
    let entry = groups.get(key);
    if (!entry) {
      groups.set(key, entry = { key, name, ids: [], n: 0, os: p.id.startsWith('os:') });
      if (!key.startsWith('os:')) {
        const suffix = key.slice(key.indexOf('|') + 1);
        bySuffix.set(suffix, [...(bySuffix.get(suffix) || []), key]);
      }
    }
    entry.ids.push(p.id);
    entry.n += counts[p.id] || 0;
    if (name.length > entry.name.length) entry.name = name; // "Adobe Photoshop" over "Photoshop"
  };
  const named = [];
  for (const p of products) {
    const name = familyName(p.name);
    if (p.id.startsWith('os:')) add(p.id, p, p.name);
    else if (p.id.startsWith('name:')) named.push([p, name]);
    else add(`${p.id.split(':')[0]}|${familyKey(name)}`, p, name);
  }
  for (const [p, name] of named) {
    const own = familyKey(name);
    const vendors = bySuffix.get(own) || [];
    add(vendors.length === 1 ? vendors[0] : `name|${own}`, p, name);
  }
  return [...groups.values()].sort((a, b) => a.name.localeCompare(b.name) || a.key.localeCompare(b.key));
}

// The suggestions for what was typed, ranked as Astryx PowerSearch ranks its field search (maxSearchResults, 10): a whole
// name first, then names that start with it, then a word inside that starts with it, then any other place; more Incidents
// first among equals. A Korean word the search knows as English names (크롬: Chrome) suggests those names too.
export function rankEntries(entries, text, label = (e) => e.name, limit = 10) {
  const want = text.trim().toLocaleLowerCase();
  if (!want) return [];
  const forms = [want, ...(SEARCH_ALIASES[want] || []).map((n) => n.toLocaleLowerCase())];
  const rank = (name) => Math.min(...forms.map((f) => (name === f ? 0 : name.startsWith(f) ? 1
    : hasWordStart(name, f) ? 2 : name.includes(f) ? 3 : 9)));
  return entries.map((e) => [e, rank(label(e).toLocaleLowerCase())]).filter(([, r]) => r < 9)
    .sort(([a, x], [b, y]) => x - y || b.n - a.n || label(a).localeCompare(label(b))).slice(0, limit).map(([e]) => e);
}
const hasWordStart = (name, f) => name.split(/[^\p{L}\p{N}.]+/u).some((w) => w.startsWith(f));

// Role tags: today's six sets split into tags, each id under one tag. Ids as board/products.json stores them, never
// os: (the OS chips are the filter panel's). The names are app.mjs TEXT roleTags.
export const STARTER_PACKS = [
  { key: 'web', ids: ['f5:nginx_open_source', 'f5:nginx_plus', 'litespeedtech:litespeed_web_server'] },
  { key: 'backend', ids: ['php_group:php', 'nodejs:node', 'name:next.js', 'name:react server components', 'laravel:framework',
    'drupal:drupal_core', 'apache_software_foundation:apache_struts', 'spring:spring_web_services', 'redis:redis'] },
  { key: 'linux', ids: ['linux:linux', 'red_hat:red_hat_enterprise_linux_8', 'red_hat:red_hat_enterprise_linux_9',
    'red_hat:red_hat_enterprise_linux_10', 'the_gnu_c_library:glibc'] },
  { key: 'infra', ids: ['openbsd:openssh', 'exim:exim', 'net-snmp:net-snmp', 'name:perl', 'vmware:vmware_vcenter', 'grafana:grafana_oss'] },
  { key: 'cloud', ids: ['google_cloud:apigee_edge_monetization', 'palo_alto_networks:prisma_access', 'palo_alto_networks:cloud_ngfw',
    'palo_alto_networks:checkov_by_prisma_cloud'] },
  { key: 'container', ids: ['red_hat:red_hat_openshift_container_platform_4', 'red_hat:red_hat_openshift_container_platform_5',
    'red_hat:red_hat_hardened_images', 'google_cloud:gke_fleet'] },
  { key: 'office', ids: ['microsoft:microsoft_365_apps_for_enterprise', 'microsoft:microsoft_office_ltsc_2021',
    'microsoft:microsoft_office_ltsc_2024', 'apache_software_foundation:apache_openoffice'] },
  { key: 'browser', ids: ['google:chrome'] },
  { key: 'windows', ids: ['microsoft:windows_10_version_21h2', 'microsoft:windows_10_version_22h2', 'microsoft:windows_11_version_23h2'] },
  { key: 'nas', ids: ['synology:diskstation_manager_(dsm)'] },
  { key: 'router', ids: ['d-link:dir-820l', 'd-link:dir-x1860z', 'tenda:ac10u', 'tenda:ax9', 'totolink:n350rt', 'trendnet:tew-751dr',
    'beetel:777vr1_broadband_router'] },
  { key: 'firewall', ids: ['fortinet:fortios', 'fortinet:fortimanager', 'fortinet:fortianalyzer', 'palo_alto_networks:pan-os',
    'sonicwall:sonicos', 'sophos:sg_utm'] },
  { key: 'vpn', ids: ['palo_alto_networks:globalprotect_app', 'sonicwall:sma1000', 'citrix_netscaler:gateway', 'citrix_netscaler:adc'] },
];
// The tags the picker can offer now: each named id's whole entry (picking it picks every id behind it, as a suggestion
// does), ids the picker does not hold left out (a Product past its 90 days), a tag with nothing left not offered.
// entryOf: id -> its pickerEntries entry.
export function starterPacks(entryOf, packs = STARTER_PACKS) {
  return packs.map(({ key, ids }) => {
    const entries = [...new Set(ids.map((id) => entryOf.get(ownId(id))).filter(Boolean))];
    return { key, pack: true, entries, ids: [...new Set(entries.flatMap((e) => e.ids))] };
  }).filter((p) => p.entries.length);
}

// A refresh while the page is open: the fresh week replaces what it holds (a Summary or exploited flag may have
// arrived), Incidents the page already had beyond it (older months) stay, and only ids it lacked are new. A row view
// (rows.json, marked rows) replaces a held full Incident only when what its row shows changed: a new KEV listing,
// score, Summary, quick title or HN points must show, but an unchanged one keeps the full object, whose details are
// still right.
export const rowShows = (i) => JSON.stringify([i.summary?.at, i.kev, i.kev_date, exploitReason(i)?.date, i.cvss, i.published, i.published_day, i.mentions?.length,
  Math.max(0, ...(i.mentions || []).map((m) => m.points || 0)), i.summary_error?.final, (i.products || []).map((p) => p.id),
  i.quick_title?.ko?.title, i.quick_title?.en?.title, i.known, i.known_tier, i.known_kind, (i.cves || []).join(), i.top_cve]); // The Lead CVE names the row
// week: fresh is the full week (board/recent.json), the truth for row views; one it does not hold left the week or
// was merged into another Incident, and nothing could ever fill it, so it goes. Full Incidents beyond it (older
// months) stay, and so do row views first seen before `since`, the week's start, which no week holds.
export function mergeIncidents(current, fresh, week = false, since = '') {
  const byId = new Map(current.map((i) => [i.id, i]));
  const added = fresh.filter((i) => !byId.has(i.id)).map((i) => i.id);
  for (const i of fresh) {
    const held = byId.get(i.id);
    if (!i.rows || !held || held.rows || rowShows(i) !== rowShows(held)) byId.set(i.id, i);
  }
  if (week) for (const [id, i] of byId) if (i.rows && !(Date.parse(i.first_seen) < Date.parse(since))) byId.delete(id); // the week's own are full by now
  return { incidents: [...byId.values()], added };
}

export function productList(incidents, now, lang = 'en', seen = []) {
  const since = new Date(now - 90 * DAY_MS).toISOString();
  const found = new Map(seen.map((p) => [ownId(p.id), { id: ownId(p.id), name: p[lang] || p.en }]));
  for (const i of incidents) if (i.first_seen >= since) for (const p of productsOf(i, lang)) found.set(p.id, p);
  return [...found.values()].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}

// Highlights: one score over every 위험-or-above candidate of the week (highlightScore), with no reserved places.
// HIGHLIGHTS of them, the first PINNED shown at first so the newest list starts on the first screens of a phone;
// 주요 사건 더 보기 shows the rest. Unpinned ones stay in 최신순.
export const HIGHLIGHTS = 20;
export const PINNED = 4;
// A labelled row's tier of reach: 1 on most computers or phones, 2 the standard of its field, 3 known inside it. A
// label on no list (a Summary's widely_used), or a row written before the Pipeline carried known_tier, counts as 3; a
// row with no label has none (null).
export const tierOf = (i) => (i.known ? ([1, 2, 3].includes(i.known_tier) ? i.known_tier : 3) : null);
export const sameKeys = (i) => {
  const vendor = vendorOf(i);
  const kind = typeof i.known_kind === 'string' && i.known_kind ? `|${i.known_kind}` : '';
  const name = i.summary?.products?.[0];
  const keys = [vendor && vendor + kind, typeof i.known === 'string' && i.known && `known:${i.known}`,
    typeof name === 'string' && name.trim() && `name:${name.trim().toLowerCase()}`].filter(Boolean);
  return keys.length ? keys : [`id:${i.id}`];
};
const SAME_PENALTY = 10;
// The Highlights of the candidates, sorted in showOrder (filterBoard): the best each time, after the penalty; of equals,
// the first. now: as highlightScore's.
export function pickHighlights(candidates, now) {
  const chosen = [];
  const rest = [...candidates];
  const scored = new Map(candidates.map((i) => [i, highlightScore(i, now)]));
  const keys = new Map(candidates.map((i) => [i, sameKeys(i)]));
  const same = (a, b) => keys.get(a).some((k) => keys.get(b).includes(k));
  const sames = new Map(candidates.map((i) => [i, 0])); // how many chosen rows each is the same as, kept as rows are chosen
  while (rest.length && chosen.length < HIGHLIGHTS) {
    let best = 0;
    let top = -Infinity;
    rest.forEach((i, n) => {
      const value = scored.get(i) - SAME_PENALTY * sames.get(i);
      if (value > top) [best, top] = [n, value];
    });
    const [pick] = rest.splice(best, 1);
    chosen.push(pick);
    for (const i of rest) if (same(pick, i)) sames.set(i, sames.get(i) + 1);
  }
  return chosen;
}
// The one order the candidates, the pins and 주요 사건 더 보기 run in, whatever the visitor's sort: highlightScore, newest
// among equals, then the id, so the visitor's sort and the Pipeline's week order pick the same twin.
export const showOrder = (now) => {
  const scores = new Map(); // each row scored once per sort, not twice per comparison
  const score = (i) => (scores.has(i) ? scores.get(i) : scores.set(i, highlightScore(i, now)).get(i));
  return (a, b) => score(b) - score(a) || newest(a, b) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
};
// The PINNED shown first are the Highlights ranked 1 to 4 in showOrder, and 주요 사건 더 보기 runs on in the same order. The
// different-vendor rule of 11-16 is gone; one product filling the top is held off by SAME_PENALTY in pickHighlights.
// now: the time filterBoard picked the Highlights at (highlightScore's recency).
export function pinOrder(chosen, now, places = PINNED) {
  const order = chosen.toSorted(showOrder(now));
  return { pins: order.slice(0, places), rest: order.slice(places) };
}
// Why a row is pinned, when the row does not already show it: exploited and CVSS 9+ are on the row itself.
export function pinReason(i) {
  if (isExploited(i) || i.cvss >= HIGHEST_CVSS) return null;
  if (i.mentions.some((m) => m.kind === 'curator')) return 'curator';
  if (Math.max(0, ...i.mentions.map((m) => m.points || 0)) >= HN_BUZZ) return 'buzz';
  return null;
}

// The Highlight score:
// - 5 x CVSS; with none, an exploited row counts 9 and a provisional level its band's floor, 9 or 7.
// - wide use: tier 1 +14, tier 2 +10, tier 3 or a label on no list +5 (tierOf), no label 0; none for an uncorroborated
//   row (corroborated): a single record for an end-of-life router or a routine kernel fix wore its vendor's tier.
// - urgency: exploited +12, any other 긴급 row (CVSS 9+ or an advisory's Critical) +3; no automatic place.
// - recency: 15 x 0.5^(age / 2 days), an exponential decay with a half-life of two days (Elasticsearch's exp decay;
//   the shape of Hacker News' gravity): day 1 to 2 costs about one CVSS point, day 6 to 7 almost nothing. 25 in a
//   straight line let a fresh single record beat a named flaw three days old. The gap between two rows of different
//   ages shrinks with time (0.24% in ten minutes), so the Pipeline's pick for rows.json can differ from the page's on
//   a near-tie: that row waits once when opened.
// - attention (attention), up to 8: a national notice 3, a curator issue 2, HN points / 100 up to 3, five or more repos
//   1. Kinds, not counts: a release counts one Mention per CVE. Advisories and write-ups say nothing here, as about half
//   of the week's rows carry an advisory and a third a write-up.
const RECENCY = 15;
const HALF_LIFE_DAYS = 2;
// Rounded to a millionth: the two ports' power functions may differ in the last bit, and the fixtures compare exactly.
const recency = (i, now) => Math.round(1e6 * RECENCY * 0.5 ** (Math.max(0, now - Date.parse(publishedAt(i))) / (HALF_LIFE_DAYS * DAY_MS))) / 1e6;
const SEVERITY_FLOOR = { __proto__: null, highest: 9, high: 7 }; // 9: HIGHEST_CVSS, declared further down
const WIDE_USE = { __proto__: null, 1: 14, 2: 10, 3: 5 };
const ATTENTION_MAX = 8;
export const attention = (i) => {
  const has = (kind) => i.mentions.some((m) => m.kind === kind);
  const points = Math.max(0, ...i.mentions.map((m) => m.points || 0));
  const repos = i.mentions.filter((m) => m.kind === 'repo').length;
  return Math.min(ATTENTION_MAX, (has('notice') ? 3 : 0) + (has('curator') ? 2 : 0) + Math.min(points / 100, 3) + (repos >= 5 ? 1 : 0));
};
// Corroborated: exploited, or told by more than its CVE record, write-ups and repos (an advisory, a national notice, a
// curator issue or a discussion).
const CORROBORATING = ['advisory', 'notice', 'curator', 'discussion'];
export const corroborated = (i) => isExploited(i) || i.mentions.some((m) => CORROBORATING.includes(m.kind));
// now: milliseconds, as filterBoard's.
export function highlightScore(i, now) {
  const exploited = isExploited(i);
  const cvss = i.cvss ?? (exploited ? HIGHEST_CVSS : SEVERITY_FLOOR[provisionalLevel(i)] ?? 0);
  const urgency = exploited ? 12 : riskLevel(i) === 'highest' ? 3 : 0;
  const wide = corroborated(i) ? WIDE_USE[tierOf(i)] ?? 0 : 0;
  return 5 * cvss + wide + urgency + recency(i, now) + attention(i);
}

// HN points from which a story is buzz (pinReason's "HN 화제").
const HN_BUZZ = 100;

// The Summary's text in both languages, Easy view included, so either language finds the Incident.
// Summaries written before the Easy view have no easy, command or stopgap.
const summaryText = (s) => (s ? [...['ko', 'en'].flatMap((l) => [s[l].title, s[l].summary, ...s[l].conditions, s[l].mitigation, s[l].easy || '']),
  ...s.products, s.command || '', s.stopgap || '', ...(s.devices || [])] : []);

// The note under a Brief: a Summary is coming, or the Pipeline gave up after its last rejected try.
export const briefMarker = (i) => (i.summary_error?.final ? 'unavailable' : 'preparing');

// The saved default view; anything else (nothing saved, the old per-Incident list) is the normal view.
export const viewFromStorage = (saved) => (saved === 'easy' ? 'easy' : 'normal');

// Exploited: CISA lists it (KEV), or the Summary reports attacks its sources describe. Both read 악용 발생 and count the
// same everywhere. Only with the source that reports the attacks (exploited_source); Brotli wore 악용 발생 from a
// write-up and PoC repos alone. Summaries from before then have no source and are re-made by the Pipeline.
const sourced = (s) => s?.exploited === true && typeof s.exploited_source === 'string' && Boolean(s.exploited_source);
export const isExploited = (i) => Boolean(i.kev || sourced(i.summary));

// Why a row is 악용 발생, for the panel: the KEV listing (with its day when known), else the source reporting attacks. A
// group's one day stands beside its leading CVE, so it is that CVE's own where kev_cves holds it; kev_date, the
// earliest among its CVEs, otherwise.
export function exploitReason(i) {
  if (i.kev) return { kind: 'kev', date: (i.cves?.length > 1 && kevDayOf(i, i.cves[0])) || i.kev_date || '' };
  return sourced(i.summary) ? { kind: 'source', url: i.summary.exploited_source } : null;
}

// Per CVE (every key optional, so older documents name no CVE and show as before). The KEV catalogue page: its search
// box does not read an address parameter (checked 2026-11-16: ?search_api_fulltext= still lists the whole catalogue),
// so the link is the catalogue itself.
export const KEV_CATALOG = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const kevCves = (i) => (i.kev_cves && typeof i.kev_cves === 'object' ? i.kev_cves : {});const summaryCves = (i) => (sourced(i.summary) && Array.isArray(i.summary.exploited_cves) ? i.summary.exploited_cves : []);
// Why this one CVE is exploited: CISA lists it, else the Summary's source names it as attacked; null otherwise.
export function cveExploit(i, cve) {
  if (Object.hasOwn(kevCves(i), cve)) return { kind: 'kev', url: KEV_CATALOG };
  return summaryCves(i).includes(cve) ? { kind: 'source', url: i.summary.exploited_source } : null;
}
// The Incident's exploited CVEs, in its own (view) order; only ids it holds.
export const exploitedCves = (i) => (i.cves || []).filter((c) => cveExploit(i, c));
// The day CISA listed this one CVE, '' when kev_cves does not hold it.
const kevDayOf = (i, cve) => (Object.hasOwn(kevCves(i), cve) && typeof kevCves(i)[cve] === 'string' ? kevCves(i)[cve] : '');
// What the 공격 발생 row says after its first words, on the Incident page and in the opened row alike: the KEV day and,
// in a group, the attacked CVEs. One day for them all: " · day · CVE-A, CVE-B"; several: each day before its own
// CVEs, " · day CVE-A · day CVE-B", in the CVEs' order, those the source alone names last, with no day. A day and its
// first CVE never part at a line's end: beside the next CVE it would read as that one's. Unbroken parts [{before,
// text, day | id}]: before joins it to the one before it.
export function attackedParts(i) {
  const reason = exploitReason(i);
  if (!reason) return [];
  const hit = i.cves?.length > 1 ? exploitedCves(i) : [];
  const dayOf = (cve) => (reason.kind === 'kev' ? kevDayOf(i, cve) : '');
  const days = [...new Set(hit.map(dayOf).filter(Boolean))];
  const undated = hit.filter((cve) => !dayOf(cve));
  const dayPart = (day) => ({ before: ' ', text: `· ${day}`, day });
  const ids = (cves, dot = '', first = ' ') => cves.map((cve, n) => ({ before: n ? ', ' : first, text: n ? cve : `${dot}${cve}`, id: true }));
  if (!days.length || (days.length === 1 && !undated.length)) {
    const day = days[0] || reason.date;
    return [...(day ? [dayPart(day)] : []), ...ids(hit, '· ')];
  }
  return [...days.flatMap((day) => [dayPart(day), ...ids(hit.filter((cve) => dayOf(cve) === day), '', '\u00a0')]), ...ids(undated, '· ')];
}
// One CVE's own score, null when the Pipeline has none for it.
export const cveScore = (i, cve) => (Number.isFinite(i.cve_scores?.[cve]?.cvss) ? i.cve_scores[cve].cvss : null);
// The CVE the Incident's score (the highest) belongs to, named only in a group: one CVE needs no name. When a page
// raised the shown score (the Pipeline's score_by: the finder's 9.2 under CVSS 4.0 over the record's 8.1 under CVSS
// 3.1), both scores with their CVSS versions, higher first, the score first and its standard in brackets: "CVSS
// 9.2(4.0 기준) / CVSS 8.1(3.1 기준)" (WORDS.scoreIn). Only when both versions are known and differ: a page that wrote
// "CVSS Score: 5.2" gives no version, so the line stays "CVSS 5.2" as for any score. '' otherwise.
export const scorePair = (i, lang = 'en') => {
  const s = i.score_by;
  if (!s || !Number.isFinite(s.cvss) || !Number.isFinite(s.record) || s.cvss !== i.cvss) return '';
  const known = (v) => typeof v === 'string' && /^\d\.\d$/.test(v);
  if (!known(s.version) || !known(s.record_version) || s.version === s.record_version) return '';
  return `${WORDS[lang].scoreIn(s.cvss.toFixed(1), s.version)} / ${WORDS[lang].scoreIn(s.record.toFixed(1), s.record_version)}`;
};
export const scoreCve = (i) => ((i.cves?.length || 0) > 1 && i.cves.includes(i.top_cve) && Number.isFinite(i.cvss) ? i.top_cve : null);

// The searched CVE, when the search names one of the Incident's CVEs that does not lead it, with its line text, its
// own score and whether it is exploited (true, false, or null when the Incident is exploited but its data names no
// CVE: no "No attacks reported" that could be wrong). The first whole CVE id in the query that the Incident holds.
const SEARCHED = /^CVE-\d{4}-\d{4,}$/i;
export function searchedCve(query, i, lang) {
  const cves = i.cves || [];
  const cve = query.split(/\s+/).map((w) => w.toUpperCase()).find((w) => SEARCHED.test(w) && cves.includes(w));
  if (!cve || cve === cves[0]) return null;
  // Every exploited claim of the Incident (the KEV listing, the Summary's source) names its CVEs.
  const attributed = (!i.kev || Object.keys(kevCves(i)).length > 0) && (!sourced(i.summary) || summaryCves(i).length > 0);
  const exploited = cveExploit(i, cve) ? true : attributed ? false : null;
  return { cve, text: cveLines(i, lang).find((l) => l.cve === cve)?.text || '', cvss: cveScore(i, cve), exploited };
}

// While an Incident has no CVSS score, the severity word its own official advisory states (the Pipeline reads it from
// the advisory's page: summary.severity and severity_source) gives a provisional level: Critical the highest, High
// the high one; medium, low or none change nothing. A score, once there, always wins. The row stays drawn as Score
// pending and names the word (severityWhy).
const PROVISIONAL = { __proto__: null, critical: 'highest', high: 'high' };
export const provisionalLevel = (i) => (i.cvss == null && typeof i.summary?.severity_source === 'string' && i.summary.severity_source
  ? PROVISIONAL[i.summary.severity] ?? null : null);

// The Easy view's Risk banner, set by rules: exploited (above), the CVSS score, or else the advisory's word (above).
const HIGHEST_CVSS = 9;
export function riskLevel(i) {
  if (isExploited(i) || i.cvss >= HIGHEST_CVSS || provisionalLevel(i) === 'highest') return 'highest';
  return i.cvss >= 7 || provisionalLevel(i) === 'high' ? 'high' : 'notice';
}

// The advisory's word as the vendor writes it ("Critical", "High"), for a provisional level; '' otherwise.
export const severityWord = (i) => (provisionalLevel(i) ? `${i.summary.severity[0].toUpperCase()}${i.summary.severity.slice(1)}` : '');
// The one reason under a pending row's dashed sign: "제조사 등급" for a provisional level (the badge already says 긴급 or
// 위험, and the opened panel's sentence, vendorRating, names the word and links the advisory), else Score pending. t:
// WORDS[lang], or TEXT[lang] built on it.
export const pendingWhy = (i, t) => (provisionalLevel(i) ? t.vendorRating : t.unratedWhy);

// The risk filter's choice an Incident falls under: its level, or Score pending when it has no score and no attacks.
// The row keeps its level's sign (riskLevel), drawn dashed. A provisional level (provisionalLevel) counts under that
// level, as an exploited row without a score does: someone choosing 긴급 wants the advisory that says Critical.
export const riskChoice = (i) => (riskLevel(i) === 'notice' && i.cvss == null ? 'pending' : riskLevel(i));

// Offered to search engines and the RSS feed: on the Board with a Summary, and at the 위험 level or above, exploited,
// or without a CVE.
export const searchWorthy = (i) => Boolean(i.summary) && onBoard(i) && (riskLevel(i) !== 'notice' || !i.cves.length);

// An Incident page's address part: a CVE ID as is, an HN story as hn-<item>, any other URL ID as u-<12 hex of
// SHA-256>. It never changes, because an Incident's ID never does (a merge keeps the survivor's ID). The Board and
// the Pages Function (edge/) share this one rule.
const CVE_ID = /^CVE-\d{4}-\d{4,7}$/i;
const HN_ITEM = /^https:\/\/news\.ycombinator\.com\/item\?id=(\d+)$/;
export async function slug(id) {
  if (CVE_ID.test(id)) return id.toUpperCase();
  const hn = HN_ITEM.exec(id);
  if (hn) return `hn-${hn[1]}`;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(id)));
  return `u-${[...digest.slice(0, 6)].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
}

// An Incident page lives this long from first seen; edge/page.mjs answers 410 after.
export const PAGE_DAYS = 90;
// Whether a time (an Incident's first seen, a move) is within PAGE_DAYS of now: the Board, the pages and the sitemaps.
export const withinPageDays = (stamp, now) => Date.parse(stamp) >= now - PAGE_DAYS * DAY_MS;
// A page the sitemaps listed stays this long, frozen after PAGE_DAYS.
export const PAGE_KEEP_DAYS = 365;
export const withinKeepDays = (stamp, now) => Date.parse(stamp) >= now - PAGE_KEEP_DAYS * DAY_MS;

// 공유, "share this Incident's link": its Incident page in the visitor's language when it has one (a Summary, on the Board,
// first seen within PAGE_DAYS), else the Board's #i= link. pageSlug is slug(i.id) worked out ahead, so the click writes
// to the clipboard at once (Safari drops the click's permission across an await); undefined means not ready yet.
export function shareLink(i, pageSlug, lang, board, now = Date.now()) {
  return pageSlug && hasPage(i, now) ? new URL(`${langPrefix(lang)}/i/${pageSlug}`, board).href : `${board}#i=${encodeURIComponent(i.id)}`;
}
// The opened row's 공유 and 복사 buttons and the check of their stamp, drawn alike by the Board (web/app.mjs shareLine,
// commandLine, stampCopied) and the Incident page (edge/page.mjs): a share glyph (three linked points, in place of
// the chain), the copy glyph and the check; the 16 box, round ends, currentColor, as the row's other icons.
export const SHARE_ICON = '<svg viewBox="0 0 16 16" aria-hidden="true"><g fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><circle cx="11.75" cy="3.75" r="1.75"/><circle cx="4.25" cy="8" r="1.75"/><circle cx="11.75" cy="12.25" r="1.75"/><path d="m5.8 7.1 4.4-2.45M5.8 8.9l4.4 2.45"/></g></svg>';
// Astryx CodeBlock: one framed block, the code in its own column and Copy a ghost button in the end column beside it
// (src/CodeBlock/CodeBlock.tsx:155-161 rootCorner, 1163 copy IconButton variant="ghost"); ours keeps the word.
export const COPY_ICON = '<span class="ic" aria-hidden="true"><svg viewBox="0 0 16 16"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M10.5 3.5v-.5a1 1 0 0 0-1-1H3.5a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg></span>';
export const CHECK_ICON = '<svg viewBox="0 0 16 16"><path d="m3.5 8.3 2.8 2.8 6.2-6.4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
// Whether the Incident has a page of its own (edge/page.mjs): a Summary, on the Board, first seen within PAGE_DAYS.
// The opened row's 단독으로 보기 link and shareLink both ask it.
export const hasPage = (i, now = Date.now()) => Boolean(i.summary && onBoard(i) && withinPageDays(i.first_seen, now));

// What to do, as a kind the Summary's facts pick: update these devices, run the source's command, update to the fixed
// version, or none; a stop-gap beside any. One rule for both views (the Board's Easy panel, the Incident page and the
// feeds), each drawing it in its own words. Devices are told to update only when a fixed version is known.
export function actionOf(s) {
  const stopgap = s.stopgap || '';
  if (s.devices?.length && (s.fixed || usableFixes(s).length)) return { kind: 'devices', devices: s.devices, fixed: s.fixed, stopgap };
  if (s.command) return { kind: 'command', command: s.command, stopgap };
  if (s.fixed) return { kind: 'version', fixed: s.fixed, stopgap };
  return { kind: 'none', stopgap };
}

// The Board's one order, for 주요 사건 and the rest alike: newest first, or by risk level, or by CVSS score, each falling
// back to newest.
const newest = (a, b) => (publishedAt(a) < publishedAt(b) ? 1 : publishedAt(a) > publishedAt(b) ? -1 : 0);
// No score yet (and not exploited) is not "scored low": it sorts above the scored 참고 rows, below 위험.
const cvssKey = (i) => (i.cvss == null ? 6.95 : i.cvss); // between 7.0 (위험) and 6.9: scores have one decimal
// The 위험도순 rank (Score pending above the lowest level): the risk sort's key, and a vendor fold's member order.
const riskRank = (i) => RISKS.indexOf(riskChoice(i));
export function orderBy(sort) {
  return { __proto__: null, risk: (a, b) => riskRank(a) - riskRank(b) || newest(a, b),
    cvss: (a, b) => cvssKey(b) - cvssKey(a) || newest(a, b) }[sort] || newest;
}

// Korean words people type for systems and devices, matched as the English names sources use. It holds the Hangul
// spellings, nicknames and Latin abbreviations ("k8s") Koreans really type for well-known products and vendors,
// hand-kept: a model asked to draft them invented spellings nobody types. /api/check (edge/check.mjs) reads it too.
// The English names match only Product names, ids and OS tags, as whole words, so an alias only adds hits. No
// prototype: the typed word is the key, and "constructor" must find no alias list.
export const SEARCH_ALIASES = {
  __proto__: null,
  윈도우: ['Windows'], 윈도: ['Windows'], 맥: ['macOS', 'Mac OS'], 맥북: ['macOS'], 리눅스: ['Linux'], 안드로이드: ['Android'],
  아이폰: ['iOS', 'iPhone'], 아이패드: ['iPadOS', 'iPad'], 공유기: ['router'], 라우터: ['router'], 워드프레스: ['WordPress'],
  크롬: ['Chrome'], 엣지: ['Edge'], 파이어폭스: ['Firefox'], 자바: ['Java'], 파이썬: ['Python'], 오픈ssh: ['OpenSSH'],
  // 아파치 and 깃허브 found nothing. Vendor and project names as their vendor keys and Product names write them.
  아파치: ['Apache'], 깃허브: ['GitHub'], 깃랩: ['GitLab'], 도커: ['Docker'], 쿠버네티스: ['Kubernetes'], 엔진엑스: ['nginx'],
  톰캣: ['Tomcat'], 노드: ['Node.js', 'nodejs'], 리액트: ['React'], 스프링: ['Spring'], 시스코: ['Cisco'], 포티넷: ['Fortinet'],
  마이크로소프트: ['Microsoft'], 구글: ['Google'], 애플: ['Apple'],
  // 아웃룩, 엑셀, 줌, 포토샵, 시놀로지 found nothing. Operating systems and browsers:
  우분투: ['Ubuntu'], 데비안: ['Debian'], 레드햇: ['Red Hat'],
  사파리: ['Safari'], 오페라: ['Opera'], 브레이브: ['Brave'], 웨일: ['Whale'], 삼성인터넷: ['Samsung Internet'], 토르: ['Tor'],
  // office, documents and notes
  오피스: ['Office'], 워드: ['Word'], 엑셀: ['Excel'], 파워포인트: ['PowerPoint'], 아웃룩: ['Outlook'], 원노트: ['OneNote'],
  원드라이브: ['OneDrive'], 팀즈: ['Teams'], 익스체인지: ['Exchange'], 셰어포인트: ['SharePoint'], 쉐어포인트: ['SharePoint'],
  리브레오피스: ['LibreOffice'], 한컴: ['Hancom'], 한컴오피스: ['Hancom Office'], 어도비: ['Adobe'], 아크로뱃: ['Acrobat'],
  포토샵: ['Photoshop'], 일러스트레이터: ['Illustrator'], 프리미어: ['Premiere'], 썬더버드: ['Thunderbird'], 노션: ['Notion'],
  옵시디언: ['Obsidian'], 에버노트: ['Evernote'],
  // messengers and meetings
  줌: ['Zoom'], 슬랙: ['Slack'], 디스코드: ['Discord'], 카카오톡: ['KakaoTalk'], 카톡: ['KakaoTalk'], 왓츠앱: ['WhatsApp'],
  텔레그램: ['Telegram'], 위챗: ['WeChat'], 스카이프: ['Skype'], 웹엑스: ['Webex'],
  // desktop apps, games and antivirus
  반디집: ['Bandizip'], 알집: ['ALZip'], 알약: ['ALYac'], 안랩: ['AhnLab'], 곰플레이어: ['GOM Player'], 팟플레이어: ['PotPlayer'],
  푸티: ['PuTTY'], 파일질라: ['FileZilla'], 비트워든: ['Bitwarden'], 팀뷰어: ['TeamViewer'], 애니데스크: ['AnyDesk'],
  스팀: ['Steam'], 마인크래프트: ['Minecraft'], 로블록스: ['Roblox'], 디펜더: ['Defender'], 카스퍼스키: ['Kaspersky'],
  노턴: ['Norton'], 어베스트: ['Avast'],
  // network, security appliances and NAS
  포티게이트: ['FortiGate', 'FortiOS'], 소닉월: ['SonicWall', 'SonicOS'], 팔로알토: ['Palo Alto', 'PAN-OS'], 시트릭스: ['Citrix'],
  주니퍼: ['Juniper', 'Junos'], 이반티: ['Ivanti'], 시놀로지: ['Synology'], 큐냅: ['QNAP'], 아이피타임: ['ipTIME'],
  넷기어: ['Netgear'], 디링크: ['D-Link'], 티피링크: ['TP-Link'], 아수스: ['ASUS'], 에이수스: ['ASUS'], 하이크비전: ['Hikvision'],
  유니파이: ['UniFi'], 미크로틱: ['MikroTik'],
  // languages and runtimes
  삼바: ['Samba'], 루비: ['Ruby'], 러스트: ['Rust'], 닷넷: ['.NET'],
  // web frameworks
  장고: ['Django'], 플라스크: ['Flask'], 라라벨: ['Laravel'], 레일즈: ['Rails'], 앵귤러: ['Angular'], 제이쿼리: ['jQuery'],
  일렉트론: ['Electron'],
  // databases
  오라클: ['Oracle'], 몽고디비: ['MongoDB'], 레디스: ['Redis'], 포스트그레스: ['PostgreSQL'], 마리아디비: ['MariaDB'],
  엘라스틱서치: ['Elasticsearch'], 카프카: ['Kafka'],
  // virtualization, infrastructure and monitoring
  프록스목스: ['Proxmox'], 브이엠웨어: ['VMware'], 버추얼박스: ['VirtualBox'], 앤서블: ['Ansible'], 테라폼: ['Terraform'],
  그라파나: ['Grafana'], 젠킨스: ['Jenkins'], 자빅스: ['Zabbix'], 스플렁크: ['Splunk'], 키클락: ['Keycloak'],
  // developer tools and AI
  깃: ['Git'], 지라: ['Jira'], 컨플루언스: ['Confluence'], 인텔리제이: ['IntelliJ'], 파워셸: ['PowerShell'], 파워쉘: ['PowerShell'],
  챗지피티: ['ChatGPT'], 코파일럿: ['Copilot'], 올라마: ['Ollama'],
  // CMS, shops and self-hosted web apps
  우커머스: ['WooCommerce'], 엘리멘터: ['Elementor'], 드루팔: ['Drupal'], 줌라: ['Joomla'], 마젠토: ['Magento'], 무들: ['Moodle'],
  넥스트클라우드: ['Nextcloud'], 미디어위키: ['MediaWiki'],
  // home and media servers
  홈어시스턴트: ['Home Assistant'], 플렉스: ['Plex'], 젤리핀: ['Jellyfin'], 코디: ['Kodi'],
  // chips and phones
  엔비디아: ['NVIDIA'], 인텔: ['Intel'], 퀄컴: ['Qualcomm'], 삼성: ['Samsung'], 갤럭시: ['Galaxy'], 엑시노스: ['Exynos'],
  스냅드래곤: ['Snapdragon'], 미디어텍: ['MediaTek'],
  // vendors
  세일즈포스: ['Salesforce'], 옥타: ['Okta'], 솔라윈즈: ['SolarWinds'], 델: ['Dell'], 레노버: ['Lenovo'], 화웨이: ['Huawei'],
  지멘스: ['Siemens'], 아마존: ['Amazon'], 모질라: ['Mozilla'], 아틀라시안: ['Atlassian'], 브로드컴: ['Broadcom'], 엘지: ['LG'],
  // what people actually type: nicknames and abbreviations
  파폭: ['Firefox'], 포샵: ['Photoshop'], 일러: ['Illustrator'], 피피티: ['PowerPoint'], 디코: ['Discord'], 텔레: ['Telegram'],
  깃헙: ['GitHub'], 쿠버: ['Kubernetes'], 윈도우즈: ['Windows'], 익스플로러: ['Internet Explorer'], 마소: ['Microsoft'],
  스프링부트: ['Spring Boot'], 몽고: ['MongoDB'], 엘라스틱: ['Elasticsearch'], 포스트그레: ['PostgreSQL'],
  비주얼스튜디오: ['Visual Studio'], 브이에스코드: ['Visual Studio Code'], 노드js: ['Node.js'],
  vscode: ['Visual Studio Code'], k8s: ['Kubernetes'], postgres: ['PostgreSQL'], mssql: ['SQL Server'],
};
// A typed word inside a longer word that names something else is no hit. Asked for by name, JavaScript is still
// found. Also the alias keys measured on 2026-11-11 to sit inside other Korean words (워드 in 워드프레스 and 키워드, 장고 in
// 냉장고); a key typed still finds its own word with a particle after it (워드를, 맥에서).
const NOT_INSIDE = { __proto__: null, 자바: /자바\s?스크립트/g, java: /java\s?script/g,
  워드: /워드프레스|[가-힣]워드/g, 애플: /애플리케이션|애플릿|[가-힣]애플/g, 델: /[가-힣]델|델타/g, 디코: /디코[더딩드]/g,
  일러: /[가-힣]일러/g, 장고: /[가-힣]장고/g, 텔레: /텔레(?!그램)[가-힣]/g, 맥: /[가-힣]맥|맥락/g, 오피스: /백오피스/g,
  깃: /깃(허브|헙|랩)/g, 줌: /줌라/g, 러스트: /[가-힣]러스트/g, 인텔: /인텔리[가-힣]/g };
// Keys a Product is known by, for matching a pick against variants of its name. A CPE-style id gives its vendor and
// product ("chengdu feiyuxing vw2100") and its product alone ("gemcode:gembooking" is the Summary's "GemBooking"),
// unless that is a word every vendor uses ("firmware").
const GENERIC = new Set(['firmware', 'router', 'server', 'app', 'application', 'camera', 'nas', 'web', 'cms', 'core']);
function productKeys(id) {
  if (id.startsWith('name:')) return [productKey(id.slice(5))];
  if (id.startsWith('os:') || !id.includes(':')) return [];
  const [vendor, product] = id.split(':').map((s) => s.replace(/_/g, ' '));
  const alone = productKey(product);
  return [productKey(`${vendor} ${product}`), ...(GENERIC.has(alone) ? [] : [alone])];
}
// Two CPE-style ids are one Product only when equal: two vendors' "Firmware" are not one.
const sameProduct = (a, b) => a === b
  || ((a.startsWith('name:') || b.startsWith('name:')) && productKeys(a).some((k) => productKeys(b).includes(k)));
// A whole word: no letter or digit on either side ("windows" in "microsoft:windows_11", not "java" in "javascript").
const hasWord = (text, word) => new RegExp(`(^|[^\\p{L}\\p{N}])${word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}($|[^\\p{L}\\p{N}])`, 'iu').test(text);
// The search words that were also searched as English names, for the hint under the field ("‘맥’ … macOS").
export function aliasesUsed(query) {
  const key = (n) => n.replace(/\s/g, '').toLowerCase(); // "Mac OS" is said as macOS already
  return [...new Set(query.toLowerCase().split(/\s+/))].filter((w) => SEARCH_ALIASES[w])
    .map((word) => ({ word, names: SEARCH_ALIASES[word].filter((n, k, all) => all.findIndex((x) => key(x) === key(n)) === k) }));
}
// What a search or a pick reads of an Incident: its Products (own), their names and ids (and devices), and all its text in
// lower case (built at the first search). Kept per
// Incident object, as isWordPressPlugin's answer is: fresh data arrives as new objects, never as edits; a new vendors
// table drops them all (useVendors).
let searchTexts = new WeakMap();
// A row view's search text from its day's search file: the Brief's, the Summary's, the CVE ids and the mention
// titles; the Product names and ids are worked out here from the row, as for a whole Incident, and its CVE ids too,
// so a CVE is found with no file. useSearchTexts adds a file's texts.
const fileTexts = new Map();
export function useSearchTexts(texts) {
  for (const [id, text] of Object.entries(texts || {})) if (typeof text === 'string') fileTexts.set(id, text);
  searchTexts = new WeakMap(); // a row view's text read before its file came is read again
}
function searchText(i) {
  if (searchTexts.has(i)) return searchTexts.get(i);
  // Mention titles carry the names people use ("sshole") that a Summary may not. A newsletter's title names only its
  // lead story, yet the newsletter is tied to many Incidents, so its title is left out.
  const own = productsOf(i);
  // the text only when a search asks for it (text): a row view (rows.json) has none, and picks alone need only own
  let text;
  const names = [...own.flatMap((p) => [p.name, p.id]), ...(i.summary?.devices || [])].join('\n');
  searchTexts.set(i, { own, names, get text() {
    if (text === undefined && i.rows) text = [fileTexts.get(i.id) || '', ...i.cves, names].join('\n').toLowerCase();
    if (text === undefined) {
      const titles = (i.mentions || []).filter((m) => m.kind !== 'curator').map((m) => m.title || '');
      text = [i.brief.text, ...summaryText(i.summary), ...i.cves, names, ...titles].join('\n').toLowerCase();
    }
    return text;
  } });
  return searchTexts.get(i);
}
// Search: every word of the query must appear somewhere in the Incident's text, Summary, CVE IDs or Products. Returns
// the visible Incidents newest first, and the Highlights (pickHighlights) of those published (else first seen) in the
// seven days before `now`. Picks: any picked Product and any picked OS, both when both kinds are picked. onlyCount:
// the number of Incidents kept, and nothing else.
export function filterBoard(incidents, picks = [], query = '', now = Date.now(),
  { risk = [], kev = false, from = '', to = '', cvssMin = 0, cve = '', has = [], sort = 'new' } = {}, onlyCount = false) {
  const oses = picks.filter((p) => p.startsWith('os:'));
  const products = picks.filter((p) => !p.startsWith('os:'));
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const variant = new Set(); // shown only through a variant of a picked name ("비슷한 이름 N건도 함께")
  const keep = (i, inText) => {
    const own = picks.length ? searchText(i).own : [];
    if (oses.length && !own.some((p) => oses.includes(p.id))) return false;
    if (products.length && !own.some((p) => products.includes(p.id))) {
      if (!own.some((p) => products.some((q) => sameProduct(q, p.id)))) return false;
      variant.add(i);
    }
    if (risk.length && !risk.includes(riskChoice(i))) return false;
    if (kev && !isExploited(i)) return false;
    const day = publishedDay(i) || publishedAt(i).slice(0, 10); // UTC date; a visitor far from UTC may see a row one day off
    if ((from && day < from) || (to && day > to)) return false;
    if (cvssMin && !(i.cvss >= cvssMin)) return false;
    if ((cve === 'yes' && !i.cves.length) || (cve === 'no' && i.cves.length)) return false;
    if (has.some((kind) => !i.mentions.some((m) => m.kind === kind))) return false;
    // Only a search builds the text (the page fetches the full week first).
    if (!words.length) return true;
    const { names, text } = searchText(i);
    const free = (w) => (NOT_INSIDE[w] ? text.replace(NOT_INSIDE[w], ' ') : text).includes(w);
    return words.every((w) => free(w) || (SEARCH_ALIASES[w] || []).some((x) => hasWord(inText ? text : names, x)));
  };
  let shown = incidents.filter((i) => keep(i, false));
  // 오라클 found nothing while "oracle" found 8, as no Product is named Oracle. Only when nothing is found, an alias
  // name may stand as a whole word anywhere in the text too, and the page says so (inText).
  const inText = !shown.length && words.some((w) => SEARCH_ALIASES[w]) && (shown = incidents.filter((i) => keep(i, true))).length > 0;
  if (onlyCount) return shown.length; // a count (필터 적용 · N건, the empty state's buttons): no order, no Highlights
  const list = shown.sort(orderBy(sort));
  const since = new Date(now - 7 * DAY_MS).toISOString();
  // Published in the window only (Cisco BroadWorks, published 08-19, stood among them).
  const candidates = list.filter((i) => publishedAt(i) >= since && riskLevel(i) !== 'notice' && !oldEvent(i, now))
    .sort(showOrder(now));
  const highlights = pickHighlights(candidates, now);
  // now rides along for pinOrder, which orders the pins by the same scores.
  return { highlights, list, variants: list.filter((i) => variant.has(i)).length, inText, now };
}

// CVSS v3 qualitative rating, as a key the page words per language; null while NVD has not rated it.
export function cvssRating(cvss) {
  if (cvss == null) return null;
  return cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : cvss > 0 ? 'low' : 'none';
}

// An HN story with no CVE is on the Board only once its Summary calls it a real Incident (a flaw, attack or breach in
// something a reader runs); essays and anecdotes stay off. A story whose Summary failed for good is shown: never hide
// by mistake. Every other Incident is always shown. Security news sites: a CVE-less story from one waits for its
// Summary like an HN story.
const NEWS_HOSTS = new Set(['bleepingcomputer.com', 'securityweek.com', 'therecord.media']);
const isNews = (url) => { try { return NEWS_HOSTS.has(new URL(url).hostname.replace(/^www\./, '')); } catch { return false; } };

export function onBoard(i) {
  if (i.cves.length || !(i.id.startsWith('https://news.ycombinator.com/') || isNews(i.id))) return true;
  if (i.summary) return i.summary.incident !== false;
  return Boolean(i.summary_error?.final);
}

// The status line's named counts: first seen since the visitor's own midnight, and inside the week file's window
// (`since`), which stays the week's number after older months join the list.
export function statusCounts(incidents, since, now = new Date()) {
  const midnight = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const shown = incidents.filter(onBoard);
  return { today: shown.filter((i) => Date.parse(i.first_seen) >= midnight).length,
    week: shown.filter((i) => !since || Date.parse(i.first_seen) >= Date.parse(since)).length };
}

// The answer a product or search filter gives: how many Incidents, how many at each Risk level, how many attacked,
// counted from the very list the Board draws under it.
export function answerCounts(list) {
  const counts = { total: list.length, highest: 0, high: 0, notice: 0, exploited: 0 };
  for (const i of list) {
    counts[riskLevel(i)] += 1;
    if (isExploited(i)) counts.exploited += 1;
  }
  return counts;
}

// A command or stopgap a reader may paste into a terminal: it starts with a package manager or service tool.
// Anything else ("PasswordAuthentication no") is a line for a config file and must not look runnable.
const SHELL = /^(sudo\s+)?(apt|apt-get|apk|yum|dnf|zypper|pacman|opkg|brew|port|snap|flatpak|winget|choco|npm|pnpm|yarn|pip3?|pipx|gem|cargo|go|composer|docker|podman|kubectl|helm|systemctl|service|rc-service|launchctl)\s/;
// One plain invocation that installs or restarts: a source's page could chain "&& curl … | sh", quote a hook option,
// install from its own URL or run a package. shortcut: an attacker-named package from a registry still passes; the
// Pipeline must keep only commands from trusted sources.
const UNSAFE = /[;&|`<>\r\n$'"\\]|:\/\/|\s(run|exec|dlx|apply)\s/;
export const isShellCommand = (text) => SHELL.test(text.trim()) && !UNSAFE.test(text);

// One release's CVEs, each with what it does: the Summary's line in this language, else the CVE record's own
// (English) description. A Summary writes lines for its first CVEs only; the rest come later from batches.
export function cveLines(incident, lang) {
  if (incident.cves.length < 2) return [];
  const own = new Map((incident.summary?.[lang]?.cve_lines || []).map((l) => [l.cve, l.text]));
  const texts = incident.cve_texts || {};
  return incident.cves.filter((c) => own.has(c) || texts[c]).map((cve) => ({ cve, text: own.get(cve) || texts[cve] }));
}

// The page's one-line summary (한줄요약): the Summary's one-sentence summary of a language, the one reader of that field
// for the Normal surfaces (the Incident page's lead line and description, the feed), always calm: never "!" at its
// end, "。" for a Japanese "！"; '' when absent. The field is named `easy`, but "쉬운 설명" is the Board's view: that view
// reads the field itself (easyLine).
export const oneLine = (words) => String(words?.easy || '').replace(/!+(\s*)$/, '.$1').replace(/！+(\s*)$/, '。$1');
// The Easy sentence never shouts: "!" everywhere teaches readers to ignore it, and the Easy view has no "!" of its
// own (before it, the fixed attack line and 긴급 kept one). The Japanese "！" too, calmed to "。".
export const easyLine = (text) => text.replace(/!+(\s*)$/, '.$1').replace(/！+(\s*)$/, '。$1');

// The Easy headline names the product. names: the row's first Product as shown (put in front when missing), then its
// other names (the Korean or English one). One word of a name is enough ("Brotli" for Google Brotli, "SonicWall" for
// SonicWall SonicOS); words every plugin shares are not. A word written with separators ("dafoam_mcp_server") also
// counts by its parts of four letters or more ("dafoam"), so a title that names it in its own spelling is not named
// twice; a shorter part ("mcp") names nothing alone.
const SHARED_WORDS = new Set(['wordpress', 'plugin', 'theme', 'the', 'for', 'and', 'of']);
export function namedHeadline(title, names = []) {
  const low = title.toLocaleLowerCase();
  const words = names.flatMap((n) => n.toLocaleLowerCase().split(/\s+/).flatMap((w) => [w, ...w.split(/[_\-./]+/).filter((f) => f !== w && f.length >= 4)]))
    .filter((w) => w && !SHARED_WORDS.has(w));
  return !names.length || words.some((w) => low.includes(w)) ? title : `${names[0]}: ${title}`;
}

// A part other programs build in (Brotli, Qt, an npm or PyPI package): its version is not on any screen the reader
// sees, so the version help says to update the program or ask the host instead. The Summary says so; older Summaries
// and Briefs go by the name: library, SDK, framework, package, module, or Perl's ":". Device firmware is never one
// (IBM's "TS4500 tape library").
const PART_NAME = /\b(librar(y|ies)|lib|sdk|framework|package|module)\b|::/i;
export function isLibrary(i) {
  const s = i.summary;
  if (s?.devices?.length) return false;
  if (s?.library === true) return true;
  return [...(s?.products || []), ...(i.products || []).map((p) => p.name)].some((n) => PART_NAME.test(n));
}

// When the news first broke: the earliest source post time; Incidents stored before 11-08 only have first_seen.
export const publishedAt = (i) => i.published || i.first_seen;
// A source that wrote a day and no time: the day as written, drawn with no clock, and the day every day of the
// Incident is worked out by; its `published` is that day's midnight UTC, an order only. '' otherwise.
export const publishedDay = (i) => (typeof i.published_day === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(i.published_day) ? i.published_day : '');
// Whole calendar days from a written day to the visitor's today (a Date): never below 0, null from 30 on (as relativeAge).
export function dayAge(day, today) {
  const days = Math.round((Date.UTC(today.getFullYear(), today.getMonth(), today.getDate()) - Date.parse(day)) / DAY_MS);
  return days < 30 ? Math.max(0, days) : null;
}
// The calendar day (YYYY-MM-DD) of an instant in the visitor's own zone: the date a row shows (dateCell in app.mjs)
// and the day a vendor fold gathers, so the two never disagree.
export const localDay = (iso) => {
  const d = new Date(iso);
  const two = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
};
// No locale names Korea's (all say "GMT+9"), so Seoul is KST; any other "GMT…" reads "UTC…".
let zoneFormat; // one: a formatter per row costs a redraw (relativeFormats in app.mjs)
export const localTime = (iso) => {
  const d = new Date(iso);
  const two = (n) => String(n).padStart(2, '0');
  const f = (zoneFormat ||= new Intl.DateTimeFormat(undefined, { timeZoneName: 'short' }));
  const z = f.formatToParts(d).find((p) => p.type === 'timeZoneName').value;
  const zone = z.startsWith('GMT') ? (f.resolvedOptions().timeZone === 'Asia/Seoul' ? 'KST' : z.replace('GMT', 'UTC')) : z;
  return `${localDay(iso)} ${two(d.getHours())}:${two(d.getMinutes())} ${zone}`;
};

// The row's name: the first CVE ID and how many more the Incident joins; null before any CVE exists.
export const cveHead = (cves = []) => (cves.length ? { id: cves[0], more: cves.length - 1 } : null);

// The row's 대상 column: the Summary's product names (vendor-led, "SonicWall SonicOS"), else the NVD Products'
// title-cased CPE names, then the Summary's devices; each name once.
// lang picks the Summary's names in that language ("Windows 그림판"); Summaries before 11-08 have none.
// Past this many device models a row shows the product alone; the Easy to-do list folds the models away
// (SNWLID-2026-0014 names 38 SonicWall models).
export const MANY_DEVICES = 4;
// A record Product that is exactly an operating system: its id's product part or its English name is one of OSES
// (linux:linux, "Linux"; never "Windows Server 2022").
const exactOs = (p) => OSES.find((o) => p?.name === o || String(p?.id).slice(String(p?.id).indexOf(':') + 1) === o.toLowerCase());
// A row's operating systems: its Summary's platforms; before any Summary (no products, no platforms yet) its record
// Products that are exactly one.
export function rowPlatforms(i) {
  const s = i.summary;
  if (s?.platforms?.length || s?.products?.length) return s.platforms || [];
  return uniqueNames((i.products || []).map(exactOs).filter(Boolean));
}
// A row's Product names in this language; one that is also one of the operating systems ("Android", shown in Korean as
// "안드로이드") is the OS badge only.
function ownNames(i, lang, systems) {
  const s = i.summary;
  const named = s?.products?.length;
  const names = named ? s.products.map((_, k) => shownName(s, lang, k)) : (i.products || []).map(withVendor);
  const os = new Set(systems.map((p) => p.toLowerCase()));
  return names.filter((_, k) => !os.has(String((named ? s.products[k] : exactOs(i.products[k])) ?? '').toLowerCase()));
}
export const rowTags = (i, lang = 'en') => {
  const s = i.summary;
  const systems = rowPlatforms(i);
  const own = ownNames(i, lang, systems);
  const devices = (s?.devices || []).length > MANY_DEVICES ? [] : s?.devices || [];
  // Known systems in one fixed order on every row (Windows, macOS, Linux, Android, iOS), others after.
  const rank = (p) => { const k = OSES.indexOf(p); return k < 0 ? OSES.length : k; };
  const platforms = systems.toSorted((a, b) => rank(a) - rank(b)); // stable: unknown ones keep their order
  const names = uniqueNames([...platforms, ...own, ...devices]); // operating systems first
  return [...names.filter((n) => !plainTag(n)), ...names.filter(plainTag)];
};
// A name past LONG_NAME characters is a sentence a CVE record wrote as its product ("winhttp.dll is a system dll it
// implements ..."), not a Product: it stays, last, in the tag's shape with no line colour, and filters nothing.
export const LONG_NAME = 60;
export function plainTag(name) { return name.length > LONG_NAME; }
// A row, its opened tag line and the Incident page show at most ROW_TAGS tags; past that, the first four and how many
// more. rowTags keeps every name.
export const ROW_TAGS = 5;
export const foldTags = (tags, max = ROW_TAGS) => (tags.length > max ? { shown: tags.slice(0, max - 1), more: tags.length - max + 1 } : { shown: tags, more: 0 });
// What pressing each of rowTags' names filters the Board by: an operating system or a Product adds a pick (exact,
// stacks, in the address), a name with no Product id (a device model) becomes the search.
export function tagFilters(i, lang = 'en') {
  const os = new Set(rowPlatforms(i));
  const keys = lineKeys(i, lang);
  return rowTags(i, lang).map((name) => {
    if (os.has(name)) return { name, kind: 'os', pick: `os:${name.toLowerCase()}` };
    return keys.has(name) ? { name, kind: 'product', pick: keys.get(name) } : { name, kind: 'query', query: name };
  });
}
// One tagFilters entry as the Board address that applies it alone ("#p=os%3Alinux", "#q=TZ270"): the Incident page's links.
export const tagHash = (tag) => `#${filterToQuery(tag.pick ? { picks: [tag.pick], query: '' } : { picks: [], query: tag.query })}`;
// Under the Mitigation, how many other Incidents the row's first Product had in the last 30 days and the Board
// address filtered to it. others: board/others.json, {since, counts: {Product id: Board Incidents published since}}.
// The Incident itself is taken out when its own Published time is in the window (always, when the document names no
// window). null when none is left, when the first name is a device model rather than a Product, or without the
// document.
export function productOthers(i, lang = 'en', others = null) {
  const counts = others?.counts;
  const tag = tagFilters(i, lang).find((x) => x.kind !== 'os');
  if (tag?.kind !== 'product' || !counts || typeof counts !== 'object' || !Object.hasOwn(counts, tag.pick)) return null;
  const inside = typeof others.since !== 'string' || publishedAt(i) >= others.since;
  const n = Number.isInteger(counts[tag.pick]) ? counts[tag.pick] - (inside ? 1 : 0) : 0;
  return n > 0 ? { n, hash: tagHash(tag) } : null;
}
const CONDITION_IDS = /^(CVE-\d{4}-\d{4,7}(?:, CVE-\d{4}-\d{4,7})*): (\S[\s\S]*)$/;
// Under a group's 해당 조건, when every entry names the CVEs it holds for
// and they are not all of the group's, one quiet line in a fixed form says so ("조건이 확인된 CVE만 적었습니다 (568건 중
// 3건)"); an entry with no ids holds for the whole group, and then the line would be false: none. conditions: the entries
// the renderer draws. A Summary gives the conditions of its first CONDITION_CVES CVEs alone (the pipeline's cves_in_full); each
// other CVE's stands in its own line of 포함된 CVE, and the line points there.
export const CONDITIONS_OPEN = 5; // in view; the rest folded
const CONDITION_CVES = 12;
export function conditionsNote(i, conditions, lang) {
  const cves = i.cves || [];
  if (cves.length < 2 || !conditions.length) return '';
  const named = conditions.map((c) => conditionIds(c, cves).ids);
  const n = new Set(named.flat()).size;
  if (n === cves.length) return '';
  if (cves.length > CONDITION_CVES) return WORDS[lang].conditionsRest; // an entry for the whole group too: the rest still have theirs below
  return named.some((ids) => !ids.length) ? '' : WORDS[lang].conditionsNote(cves.length, n);
}
// That line of a CVE's own comes after the Summary, by a batch: until then its row says it is awaited, as long as the
// pipeline still asks for it (the document's lines_pending); a CVE whose record has no description yet is asked
// nothing.
export const conditionPending = (i, cve, lang) => Boolean(i.lines_pending) && i.cves.length > CONDITION_CVES
  && Boolean(i.cve_texts?.[cve]) && !(i.summary?.[lang]?.cve_lines || []).some((l) => l.cve === cve);
export function conditionIds(entry, cves = []) {
  const found = CONDITION_IDS.exec(entry);
  const ids = found ? found[1].split(', ') : [];
  return found && ids.every((id) => cves.includes(id)) ? { ids, text: found[2] } : { ids: [], text: entry };
}
// The Distribution table the Pipeline writes (distro_rows, distro_credits), as plain lines for the opened row's
// Normal view and the Incident page; null without rows. A row's state in words, an unknown one as written; its CVEs
// only when the Incident has several and the row holds for some of them. Release, package, distribution and source
// names are shown as given, never translated.
export function distroTable(i, lang = 'en') {
  const w = WORDS[lang];
  const str = (x) => (typeof x === 'string' ? x : '');
  const rows = (Array.isArray(i.distro_rows) ? i.distro_rows : []).filter((r) => r && typeof r === 'object' && str(r.label));
  if (!rows.length) return null;
  const all = Array.isArray(i.cves) ? i.cves : [];
  const stateOf = (r) => {
    if (r.state === 'fixed' && str(r.version)) return w.distroStates.fixed(r.version);
    return r.state !== 'fixed' && Object.hasOwn(w.distroStates, r.state) ? w.distroStates[r.state] : str(r.state);
  };
  // A fixed row's later update, a regression notice of Ubuntu's (USN-N-k), linked to its notice page; an id of
  // another shape stays text, never an address.
  const laterOf = (x) => (x && typeof x === 'object' && str(x.version) && str(x.notice)
    ? { version: x.version, notice: x.notice, url: /^USN-\d+-\d+$/.test(x.notice) ? `https://ubuntu.com/security/notices/${x.notice}` : '' } : null);
  const lines = rows.map((r) => {
    const cves = Array.isArray(r.cves) ? r.cves.filter((c) => typeof c === 'string') : [];
    const some = all.length > 1 && !all.every((c) => cves.includes(c));
    // distro: the group it falls in, its label where a row names none; kind: the state as written, for the groups
    return { label: r.label, url: str(r.url), package: str(r.package), state: stateOf(r), ids: some ? cves : [], later: laterOf(r.later),
      version: r.state === 'fixed' ? str(r.version) : '', distro: str(r.distro) || r.label, kind: str(r.state) };
  });
  const credits = (Array.isArray(i.distro_credits) ? i.distro_credits : []).filter((c) => c && typeof c === 'object' && str(c.name))
    .map((c) => ({ name: c.name, url: str(c.url), licence: str(c.licence), licenceUrl: str(c.licence_url) }));
  return { title: w.distroTable(lines.length), lines, credits };
}
// The catalog's pieces of the listed CVEs (`kev_fields` {CVE: {ransomware, due, action}}, as the catalog writes
// them), one key's values grouped in the CVEs' order: [{value, cves}]; a value `ok` refuses is left out.
function kevGroups(i, key, ok) {
  const fields = i.kev_fields && typeof i.kev_fields === 'object' && !Array.isArray(i.kev_fields) ? i.kev_fields : {};
  const groups = [];
  for (const cve of i.cves || []) {
    const value = fields[cve] && typeof fields[cve] === 'object' ? fields[cve][key] : undefined;
    if (!ok(value)) continue;
    const found = groups.find((g) => g.value === value);
    if (found) found.cves.push(cve);
    else groups.push({ value, cves: [cve] });
  }
  return groups;
}
// The Easy view's facts at its foot: the catalog's ransomware word only when Known, named by its CVEs unless every
// CVE of the Incident holds it; Unknown and the due day are the Incident page's sentences (detailSentences).
export function kevFacts(i, lang = 'en') {
  const w = WORDS[lang];
  const [known] = kevGroups(i, 'ransomware', (v) => v === 'Known');
  if (!known) return [];
  return [[w.ransomwareHead, known.cves.length === i.cves.length ? w.ransomwareKnown : known.cves.map((c) => `${c} ${w.ransomwareKnown}`).join(' · ')]];
}
// FIRST's EPSS from the page's own file, epss/<slug>.json ({score_date, model_version, cves: {CVE: {epss,
// percentile}}}, the values FIRST's text), read when the row opens or the page is asked for, never in the page's
// document. The highest score with its percentile and FIRST's day ({cve, score, rank, day}, the score and rank as
// written for a reader, never rounded up to 100); null with no file, no value, or a value that is no probability (a
// file whose `cves` is {} draws nothing either). The one reading of a probability FIRST writes: a string or a number
// in [0, 1], else null.
export const epssProb = (x) => { const n = typeof x === 'number' ? x : typeof x === 'string' && x.trim() ? Number(x) : NaN; return n >= 0 && n <= 1 ? n : null; };
function epssTop(i, doc) {
  const cves = doc && typeof doc.cves === 'object' && doc.cves ? doc.cves : {};
  const found = (i.cves || []).map((cve) => ({ cve, score: epssProb(cves[cve]?.epss), rank: epssProb(cves[cve]?.percentile) })).filter((x) => x.score !== null);
  if (!found.length) return null;
  const top = found.reduce((a, b) => (b.score > a.score ? b : a));
  return { cve: top.cve, score: (top.score * 100).toFixed(2), rank: top.rank === null ? '' : (Math.floor(top.rank * 1000) / 10).toFixed(1),
    day: typeof doc.score_date === 'string' && DAY.test(doc.score_date.slice(0, 10)) ? doc.score_date.slice(0, 10) : '' };
}
// EPSS rise: the Publisher writes was / now (the score on the day it rose) on a CVE with a shown rise, in
// epss/<slug>.json and in board/epss-rises.json. The amount drawn is now - was, as recorded, in percentage points:
// whole numbers, one decimal under 1. {amount, was, now} as written for a reader (was and now in the same short
// form), or null when either value is no probability or the amount is not positive (or rounds to nothing).
const shortPct = (n) => (n < 0.95 ? n.toFixed(1) : String(Math.round(n)));
export function epssRiseOf(r) {
  const was = epssProb(r?.was), now = epssProb(r?.now);
  const d = was === null || now === null ? NaN : Math.round((now - was) * 1e7) / 1e5; // points, past float noise (FIRST writes five places)
  return d >= 0.05 ? { amount: shortPct(d), was: shortPct(was * 100), now: shortPct(now * 100), d } : null;
}
// An Incident's rise from its EPSS file: of its CVEs with a rise, the largest, then the latest (now_date); none on an
// attacked Incident (the Publisher leaves those out of the list; the file still carries the fields). A group whose
// risen CVE is not its top-scoring one keeps its rise.
export function epssRise(i, doc) {
  const cves = doc && typeof doc.cves === 'object' && doc.cves ? doc.cves : {};
  if (isExploited(i)) return null;
  const found = (i.cves || []).map((cve) => ({ rise: epssRiseOf(cves[cve]), day: String(cves[cve]?.now_date ?? '') })).filter((x) => x.rise);
  return found.length ? found.reduce((a, b) => (b.rise.d > a.rise.d || (b.rise.d === a.rise.d && b.day > a.day) ? b : a)).rise : null;
}
// The rise badge's words, one maker for the Board (app.mjs epssBadge) and the Incident page (edge/page.mjs facts):
// the amount on the tag, its tooltip and the visually hidden text saying both values. No arrow.
export const epssWords = (rise, lang = 'en') => ({ amount: `+${rise.amount}${WORDS[lang].epssUnit}`, said: WORDS[lang].epssRose(rise.was, rise.now),
  title: WORDS[lang].epssRoseTitle(rise.was, rise.now, rise.amount) });
// The trending-up mark inside the rise badge, in the 12 box of the tag's text
export const TREND_ICON = '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M1.5 9 4.5 6l2 2 4-4M7.5 4H10.5V7" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
// The opened row's EPSS fact: today's highest score alone; [2] the rise (epssRise) when there is one, drawn as the
// badge alone. The rank, the CVE and FIRST's day stay in the 세부 정보 sentence.
export function epssFact(i, doc) {
  const top = epssTop(i, doc);
  const rise = top && epssRise(i, doc);
  return top && ['EPSS', `${top.score}%`, ...(rise ? [rise] : [])];
}
// The Summarizer's patch status in words, for the values the Pipeline writes besides "unknown"; '' for "unknown" and
// any other value (vendor_side is never written: no word is guessed).
export const patchWord = (i, lang = 'en') => (typeof i.patch_status === 'string' && Object.hasOwn(WORDS[lang].patchStates, i.patch_status) ? WORDS[lang].patchStates[i.patch_status] : '');

// The record's facts of `cve_facts` {CVE: {cwes, vectors, ...}}. The vector of the shown score: one the record writes
// for the scored CVE (top_cve, else the only one), CVSS 3.x or 4.0, whose score is the shown one, a tie as the
// Pipeline picks the score (pipeline/scores.py TIES: 3.1, 3.0, 4.0, then the first written); none where a page raised
// the score (score_by), as no record vector holds that number. {cve, version, parts} or null.
const VECTOR_TIES = ['3.1', '3.0', '4.0'];
const recordOf = (i, cve) => {
  const facts = i.cve_facts && typeof i.cve_facts === 'object' && !Array.isArray(i.cve_facts) ? i.cve_facts : {};
  return facts[cve] && typeof facts[cve] === 'object' ? facts[cve] : {};
};
function shownVector(i) {
  const cve = i.cves?.length > 1 ? i.top_cve : i.cves?.[0];
  const vectors = Array.isArray(recordOf(i, cve).vectors) ? recordOf(i, cve).vectors : [];
  const tie = (v) => (VECTOR_TIES.includes(v.version) ? VECTOR_TIES.indexOf(v.version) : VECTOR_TIES.length);
  const [held] = i.score_by ? [] : vectors.map((v, n) => [v, n]).filter(([v]) => v && typeof v === 'object' && /^[34]\./.test(String(v.version))
    && v.score === i.cvss && v.parts && typeof v.parts === 'object').sort(([a, m], [b, n]) => tie(a) - tie(b) || m - n);
  return held ? { cve, version: String(held[0].version), parts: held[0].parts } : null;
}
// The CNA's CWEs (`cwes`), each id once over the CVEs, with the record's own English text, its id not said twice:
// [[id, text or '']]. The record's text is never translated; a Korean or Japanese row or page names an id from its
// table instead (web/cwe-names.mjs): the name comes from the id, never from the text.
export function cweNames(i) {
  const cwes = new Map();
  for (const c of i.cves || []) {
    for (const x of Array.isArray(recordOf(i, c).cwes) ? recordOf(i, c).cwes : []) {
      if (!x || typeof x.cweId !== 'string' || !x.cweId || cwes.has(x.cweId)) continue;
      const text = typeof x.description === 'string' ? x.description.trim() : '';
      cwes.set(x.cweId, text.startsWith(x.cweId) ? text.slice(x.cweId.length).replace(/^[\s:–-]+/, '') : text);
    }
  }
  return [...cwes];
}

const lead = (i, cves, text) => (cves.length === (i.cves || []).length ? text : `${cves.join(', ')}: ${text}`);
// The shown vector's parts as one list, label and value, in place of the two sentences; on a group headed by its CVE
// ("CVE-… 기준 (CVSS 3.1)"), alone by its version. CVSS 3.x: the eight base metrics, Scope among them; 4.0: its own,
// the other systems' impact only where one is not None (as the sentence was). The words that make an attack easier
// keep their mark. A value outside the words: no list at all, never a guess.
const METRICS3 = ['AV', 'PR', 'UI', 'AC', 'S', 'C', 'I', 'A'];
const METRICS4 = ['AV', 'PR', 'UI', 'AC', 'AT', 'VC', 'VI', 'VA'];
function attackUnit(i, lang) {
  const v = shownVector(i);
  if (!v) return [];
  const d = WORDS[lang].detail;
  const four = v.version === '4.0';
  const table = (key) => (/^[VS]?[CIA]$/.test(key) && key !== 'AC' ? d.values.impact : key === 'UI' ? d.values[four ? 'UI4' : 'UI3'] : d.values[key]);
  const value = (key) => (typeof v.parts[key] === 'string' && Object.hasOwn(table(key), v.parts[key]) ? table(key)[v.parts[key]] : null);
  const other = four && ['SC', 'SI', 'SA'].some((k) => v.parts[k] !== 'N') ? ['SC', 'SI', 'SA'] : [];
  const keys = [...(four ? METRICS4 : METRICS3), ...other];
  if (keys.some((k) => value(k) === null)) return [];
  const label = (k) => d.metrics[k.length === 2 && k[0] === 'V' ? k[1] : k];
  return [{ dl: { head: d.vectorOf((i.cves || []).length > 1 ? v.cve : '', v.version), rows: keys.map((k) => [label(k), value(k)]) } }];
}
// names: web/cwe-names.mjs's table, handed in by the Incident page and the Board once loaded, or null. An id of the
// table on a Korean or Japanese page: the id, then its name strong, no brackets, no English text. The caption says
// how many types and CVEs, and how many CVEs carry none (no CWE in the document for them). Up to CWE_OPEN rows open;
// past it, CWE_SHOWN open and the rest in a second table under a fold. One CVE with one or two types keeps its
// sentence.
const CWE_OPEN = 7;
const CWE_SHOWN = 5;
const idNumber = (id) => (/\d+/.test(id) ? Number(id.match(/\d+/)[0]) : Infinity);
function cweSentences(i, lang, epss, names) {
  const d = WORDS[lang].detail;
  const list = cweNames(i);
  const named = (id) => (names && Object.hasOwn(names, id) && names[id][lang]) || '';
  const cves = i.cves || [];
  if (!list.length) return [];
  if (cves.length <= 1 && list.length <= 2) return [d.cwe(list.map(([id, text]) => (named(id) ? `${id} ${strong(named(id))}` : d.cweItem(strong(id), text))).join(d.comma))];
  const counts = new Map();
  let none = 0;
  for (const c of cves) {
    const ids = new Set((Array.isArray(recordOf(i, c).cwes) ? recordOf(i, c).cwes : []).map((x) => x?.cweId).filter((id) => typeof id === 'string' && id));
    if (!ids.size) none += 1;
    for (const id of ids) counts.set(id, (counts.get(id) || 0) + 1);
  }
  const group = cves.length > 1;
  const english = (text) => (text && lang !== 'en' ? `\uE006${text}\uE007` : text);
  const rows = list.toSorted(([a], [b]) => (counts.get(b) || 0) - (counts.get(a) || 0) || idNumber(a) - idNumber(b))
    .map(([id, text]) => [named(id) || english(text), id, ...(group ? [num(counts.get(id) || 0)] : [])]);
  return [{ table: { cls: 'cwe', caption: d.cweCaption(list.length, cves.length, none), cols: group ? d.cweCols : d.cweCols.slice(0, 2), rows,
    open: rows.length <= CWE_OPEN ? rows.length : CWE_SHOWN, rest: rows.length <= CWE_OPEN ? '' : d.cweRest(rows.length - CWE_SHOWN) } }];
}
// A list in a sentence: the first LISTED and how many more.
const LISTED = 3;
// The other CVSS versions the record writes for the shown vector's CVE, after its impact, each version once in the
// record's order; led by the CVE only when the attack run before it said nothing.
function otherVersionSentences(i, lang) {
  const v = shownVector(i);
  if (!v) return [];
  const d = WORDS[lang].detail;
  const seen = new Set([v.version]);
  const others = recordOf(i, v.cve).vectors.filter((x) => x && /^[34]\.\d$/.test(String(x.version)) && Number.isFinite(x.score)
    && !seen.has(String(x.version)) && seen.add(String(x.version)));
  if (!others.length) return [];
  const text = d.otherVersion(others.map((x) => d.version(x.version, x.score.toFixed(1))).join(d.comma));
  return [attackUnit(i, lang).length ? text : lead(i, [v.cve], text)];
}
// A group's CVE scores: up to three scored each with its score, four or more on the range and the scored CVE; none
// for one CVE or none scored. Some unscored: the scored ones, said as such.
function scoreSentences(i, lang) {
  const d = WORDS[lang].detail;
  const cves = i.cves || [];
  const scored = cves.filter((c) => cveScore(i, c) !== null);
  if (cves.length < 2 || !scored.length) return [];
  const all = scored.map((c) => cveScore(i, c));
  const list = scored.length <= LISTED ? scored.map((c) => d.scoreItem(c, cveScore(i, c).toFixed(1))).join(d.comma)
    : scoreCve(i) && d.scoreRange(Math.min(...all).toFixed(1), Math.max(...all).toFixed(1), scoreCve(i));
  if (!list) return [];
  return [scored.length < cves.length ? d.scoresOf(cves.length, scored.length, list) : d.scores(cves.length, list),
    ...(scored.length >= BANDS_FROM ? [bandsTable(i, lang)] : [])];
}
// A group with five or more scored CVEs gets, under the range, its CVEs by CVSS band, each row its count and its
// share of all the group's CVEs as text and a bar beside it (aria-hidden: the number says it). The bands are FIRST's,
// labelled by their numbers only (no severity words beside the site's own 긴급/위험/참고); a score of 0.0 is no pending
// score: a row of its own, as 점수 대기, only when it holds any.
const BANDS_FROM = 5;
const BAND_FLOORS = [9, 7, 4, 0.1];
function bandsTable(i, lang) {
  const d = WORDS[lang].detail;
  const cves = i.cves || [];
  const at = (c) => { const s = cveScore(i, c); return s === null ? null : Math.round(s * 10) / 10; };
  const band = (s) => (s === null ? 'pending' : s === 0 ? 'zero' : BAND_FLOORS.findIndex((low) => s >= low));
  const counts = new Map();
  for (const c of cves) counts.set(band(at(c)), (counts.get(band(at(c))) || 0) + 1);
  const row = (label, n) => {
    const share = Math.round((n / cves.length) * 1000) / 10;
    return [label, num(n), [{ tag: 'pct', kids: [`${share.toFixed(1)}%`] }, { tag: 'bar', share, kids: [] }]];
  };
  const rows = [...d.bands.map((label, k) => row(label, counts.get(k) || 0)),
    ...(counts.get('zero') ? [row('0.0', counts.get('zero'))] : []), ...(counts.get('pending') ? [row(WORDS[lang].unratedWhy, counts.get('pending'))] : [])];
  return { table: { cls: 'bands', caption: d.bandsCaption(cves.length), cols: d.bandsCols, rows, open: rows.length, rest: '' } };
}
// The patch status, a fixed one joined to its version: by line for one to three lines, the one version without lines;
// from four lines the first three and how many more. The versions strong and unbroken.
function patchSentences(i, lang) {
  const d = WORDS[lang].detail;
  if (typeof i.patch_status !== 'string' || !Object.hasOwn(d.patch, i.patch_status)) return [];
  // Fixed, with the table of fixed versions under 대처법, it says nothing the table does not; unpatched, end of life, or
  // fixed without that table, it stays. Partly fixed says that alone, no version.
  if (i.patch_status === 'fixed' && fixTable(i.summary)) return [];
  const lines = usableFixes(i.summary || {});
  const fixed = typeof i.summary?.fixed === 'string' ? i.summary.fixed.trim() : '';
  const line = (f) => `${f.for} ${strong(unbroken(f.version))}`;
  if (i.patch_status === 'fixed' && lines.length > LISTED) return [d.fixedSome(lines.slice(0, LISTED).map(line).join(d.comma), lines.length - LISTED)];
  const version = i.patch_status !== 'fixed' ? '' : lines.length ? lines.map(line).join(d.comma) : fixed && strong(unbroken(fixed));
  return [version ? d.fixedIn(version) : d.patch[i.patch_status]];
}
// The distribution rows (distroTable's, each as the table writes it) by distribution, in the order the rows come, the
// distributions with a not-fixed row first; inside one, the rows' own order (the Pipeline's table order). [{name,
// rows, late}], late: its not-fixed rows.
const groupRows = (lines) => {
  const groups = [];
  for (const l of lines) {
    const found = groups.find((g) => g.name === l.distro);
    if (found) found.rows.push(l);
    else groups.push({ name: l.distro, rows: [l] });
  }
  for (const g of groups) g.late = g.rows.filter((r) => r.kind === 'not_fixed').length;
  return [...groups.filter((g) => g.late), ...groups.filter((g) => !g.late)];
};
// The distributions with a not-fixed row, in the groups' order: the last line of 대처법 names them (todoBlocks).
const notFixedDistros = (i) => groupRows(distroTable(i)?.lines || []).filter((g) => g.late).map((g) => g.name);
// From this many rows each group is a fold; folded, the one or two groups with a not-fixed row stand open.
export const DISTRO_FOLD = 7;
// 수정 현황's distribution unit, one against DETAILS_MAX as the list was: the lead (the packages, one to three by name,
// four or more as a count), the groups, whether they fold, whether the rows name their packages, and the credit line.
// A group: its name, its state in a few words on its line (folded or not), open or not, and its rows: the release
// (the label without the distribution's name in front, when something is left: "Ubuntu 24.04 LTS" under Ubuntu is
// "24.04 LTS", "Arch Linux" stays), its tracker page, its state (a fixed version unbroken), the state's weight (nf,
// quiet), a later update and the CVEs it holds for, as the fold's rows had them. No row, no unit.
function distroUnit(i, lang) {
  const table = distroTable(i, lang);
  if (!table) return [];
  const w = WORDS[lang];
  const packages = [...new Set(table.lines.map((l) => l.package).filter(Boolean))];
  const several = packages.length > 1;
  const fold = table.lines.length >= DISTRO_FOLD;
  const groups = groupRows(table.lines);
  const late = groups.filter((g) => g.late);
  const count = (g, kind) => g.rows.filter((r) => r.kind === kind).length;
  const s = w.distroGroupStates;
  // a group of states the Pipeline never writes says none (its rows say theirs as written)
  const stateOf = (g) => (g.late ? s.not_fixed(g.late) : count(g, 'wont_fix') ? s.wont_fix(count(g, 'wont_fix'))
    : count(g, 'fixed') ? s.fixed : count(g, 'not_affected') ? s.not_affected : '');
  const release = (g, label) => (label.startsWith(`${g.name} `) && label.length > g.name.length + 1 ? label.slice(g.name.length + 1) : label);
  const weight = { not_fixed: 'nf', wont_fix: 'quiet', not_affected: 'quiet' };
  return [{
    lead: !packages.length ? '' : packages.length > LISTED ? w.detail.packagesCount(packages.length) : w.detail.distroLead(packages),
    fold, several, credits: table.credits,
    groups: groups.map((g) => ({ name: g.name, state: stateOf(g), open: fold && late.length <= 2 && late.includes(g),
      rows: g.rows.map((l) => ({ label: several && l.package ? `${release(g, l.label)} · ${l.package}` : release(g, l.label), url: l.url,
        state: l.version ? w.distroStates.fixed(unbroken(l.version)) : l.state, cls: Object.hasOwn(weight, l.kind) ? weight[l.kind] : '',
        later: l.later && { ...l.later, version: unbroken(l.later.version) }, ids: l.ids })) })),
  }];
}
function epssSentences(i, lang, epss) {
  const top = epssTop(i, epss);
  return top ? [lead(i, [top.cve], WORDS[lang].detail.epss(top.day, top.score, top.rank))] : [];
}
// Whether a CVE of the Incident is Known in the catalog's ransomware field: the page's 공격 발생 row says it too.
export const ransomwareKnown = (i) => kevGroups(i, 'ransomware', (v) => v === 'Known').length > 0;
const ransomwareSentences = (i, lang) => kevGroups(i, 'ransomware', (v) => Object.hasOwn(WORDS[lang].detail.ransomware, String(v)))
  .map((g) => lead(i, g.cves, WORDS[lang].detail.ransomware[g.value]));
const dueSentences = (i, lang) => kevGroups(i, 'due', (v) => typeof v === 'string' && DAY.test(v)).map((g) => lead(i, g.cves, WORDS[lang].detail.due(strong(g.value))));
// The links' section's head, 참고 자료 and the Incident's sources by kind beside the CVE record ("참고 자료 · 보안 공지 3건 · 분석 글
// 1건"); the opened row and the Incident page alike. Counted from the links that section lists (listedMentions), so
// each count is its kind's links there; an advisory a CVE row links is in the CVE block, not counted here (a release
// group whose advisories are all per CVE counts none here). The links 참고 자료 shows: the Lead's own line, then the
// listed Mentions; the Lead once (a group's Lead is often an advisory a CVE row links, which listedMentions leaves
// out, and the head then counted one link fewer than it showed).
function shownRefs(i, lang) {
  const listed = listedMentions(i, lang);
  const lead = i.mentions.find((m) => m.url === i.brief?.lead && /^https?:\/\//i.test(m.url));
  return lead && !listed.includes(lead) ? [lead, ...listed] : listed;
}
export function refsHead(i, lang) {
  const d = WORDS[lang].detail;
  const listed = shownRefs(i, lang).filter((m) => m.kind !== 'cve_record' && Object.hasOwn(WORDS[lang].mentionKinds, m.kind));
  return [d.groups.refs, ...mentionGroups(listed).map((g) => d.refsCount(g.kind, g.list.length))].join(' · ');
}
// Under 대처법, the official notice's own link when 참고 자료 lists one, else a jump to 참고 자료 with their number ("공식 보안 공지
// 3건 보기"); the same count as refsHead's. null without one.
export function officialNotice(i, lang) {
  const list = shownRefs(i, lang).filter((m) => m.kind === 'advisory');
  return list.length === 1 ? { url: list[0].url } : list.length ? { n: list.length } : null;
}
// The Easy view's only links: of the links 참고 자료 shows, the vendor's notices and 보호나라's; the rest (write-ups,
// discussions, repositories, the CVE records) stay in the Normal view.
export const officialRefs = (i, lang) => shownRefs(i, lang).filter((m) => m.kind === 'advisory' || m.kind === 'notice');
// One block of a group's CVEs, every id once, with its line where the Summary or the record has one (cveLines): three
// or more CVEs list them all, two only when one has a line, one none.
export function cveRows(i, lang) {
  const lines = new Map(cveLines(i, lang).map((l) => [l.cve, l.text]));
  return i.cves.length > 2 || lines.size ? i.cves.map((cve) => ({ cve, text: lines.get(cve) || '' })) : [];
}
// Each under its own label, so 공격 특성 holds the one CVE's list alone.
const DETAILS = [['attack', [attackUnit, otherVersionSentences]], ['types', [cweSentences]], ['scores', [scoreSentences]],
  ['fix', [patchSentences, distroUnit]],
  ['risk', [epssSentences, ransomwareSentences, dueSentences]]];
const CUT_FIRST = [otherVersionSentences, scoreSentences];
export const DETAILS_MAX = 10;
// A mark in a document's text would read as the code's (a forged <strong>): every string of it loses them first.
// Almost no text holds one, so the marks are looked for first; without one the text is read as it is, never changed.
const unmarked = (x) => (x == null || JSON.stringify(x).search(MARKS) < 0 ? x
  : JSON.parse(JSON.stringify(x), (key, v) => (typeof v === 'string' ? v.replace(MARKS, '') : v)));
// epss: the page's epss/<slug>.json, or null; cweLocal: web/cwe-names.mjs's table, or null (the Board's, until loaded).
// [{key, label, units}], an empty group left out; a unit is a sentence or the distribution unit (distroUnit), its
// values marked (strong, unbroken, judge) for edge/page.mjs.
export function detailGroups(doc, lang = 'en', epssDoc = null, cweLocal = null) {
  const i = unmarked(doc);
  const epss = unmarked(epssDoc);
  const made = new Map(DETAILS.flatMap(([, makers]) => makers).map((make) => [make, make(i, lang, epss, cweLocal)]));
  const count = () => [...made.values()].flat().length;
  for (const make of CUT_FIRST) if (count() > DETAILS_MAX) made.set(make, []);
  let room = DETAILS_MAX;
  return DETAILS.map(([key, makers]) => {
    // starts: where a paragraph of its own begins: the CWE sentence, and a group's CVE scores whenever a sentence
    // stands before them
    const units = [];
    const starts = [];
    for (const make of makers) {
      const said = made.get(make).slice(0, room - units.length);
      if (said.length && (make === cweSentences || (make === scoreSentences && units.length))) starts.push(units.length);
      units.push(...said);
    }
    room -= units.length;
    return { key, label: WORDS[lang].detail.groups[key], units, starts };
  }).filter((g) => g.units.length);
}
// The units as plain text, marks dropped: a sentence a string, the distribution unit with its lead and rows' states and
// later versions plain.
const plain = (unit) => (typeof unit === 'string' ? unit.replace(MARKS, '') : unit.dl || unit.table ? unmarked(unit)
  : { ...unit, lead: plain(unit.lead), groups: unit.groups.map((g) => ({ ...g, rows: g.rows.map((r) => ({ ...r, state: plain(r.state),
    later: r.later && { ...r.later, version: plain(r.later.version) } })) })) });
export const detailSentences = (i, lang = 'en', epss = null) => detailGroups(i, lang, epss).flatMap((g) => g.units.map(plain));
// 세부 정보 as the Board's opened row (Normal view) and the Incident page both draw it, its `fix` group a section of its
// own right under 요약: each group its key, label and blocks, {p: runs} or {ul: [runs]}; a run of sentences one
// paragraph (Japanese sentences run on after 。), a paragraph of its own where `starts` says, the distribution unit
// its lead and {distro} (its groups, each row's state and later version as runs), and the exploitation group a list
// when it says two or more. Runs: text, and {tag, kids} for a strong value, a judge word, an unbroken part (a CVE or
// CWE id, a day, a marked version) and the record's English text, marked only for an id outside the names table on a
// Korean or Japanese row. cweLocal: web/cwe-names.mjs's table, or null while the Board has not loaded it.
const WHOLE = /CVE-\d{4}-\d{4,}|CWE-\d+|\d{4}-\d{2}-\d{2}/g;
const OPENS = { '\uE000': 'strong', '\uE002': 'nw', '\uE004': 'judge', '\uE006': 'en' };
function runs(text) {
  const root = [];
  const stack = [root];
  for (const part of text.split(/([\uE000-\uE007])/)) {
    if (Object.hasOwn(OPENS, part)) {
      const node = { tag: OPENS[part], kids: [] };
      stack.at(-1).push(node);
      stack.push(node.kids);
    } else if (/^[\uE001\uE003\uE005\uE007]$/.test(part)) {
      if (stack.length > 1) stack.pop();
    } else if (part) {
      let at = 0;
      for (const m of part.matchAll(WHOLE)) {
        if (m.index > at) stack.at(-1).push(part.slice(at, m.index));
        stack.at(-1).push({ tag: 'nw', kids: [m[0]] });
        at = m.index + m[0].length;
      }
      if (at < part.length) stack.at(-1).push(part.slice(at));
    }
  }
  return root;
}
export function detailParts(doc, lang = 'en', epssDoc = null, cweLocal = null) {
  // the record's English text, first place each; one holding an id or a day is left unmarked, as its parts are unbroken
  const english = lang === 'en' ? [] : cweNames(unmarked(doc)).filter(([id]) => !(cweLocal && Object.hasOwn(cweLocal, id)))
    .map(([, text]) => text).filter((text) => text && !text.match(WHOLE));
  const tree = (text) => runs(english.reduce((out, e) => out.replace(e, () => `\uE006${e}\uE007`), text));
  return detailGroups(doc, lang, epssDoc, cweLocal).map(({ key, label, units, starts }) => {
    const blocks = [];
    const para = (said) => blocks.push({ p: tree(said.join(lang === 'ja' ? '' : ' ')) });
    if (key === 'risk' && units.length > 1) return { key, label, blocks: [{ ul: units.map(tree) }] };
    let run = [];
    for (const [n, unit] of units.entries()) {
      if (starts.includes(n) && run.length) { para(run); run = []; } // a paragraph of its own
      if (typeof unit === 'string') { run.push(unit); continue; }
      if (run.length) para(run);
      run = [];
      // The attack's list and the types' table, each cell as runs
      if (unit.dl) { blocks.push({ dl: { head: unit.dl.head, rows: unit.dl.rows.map(([k, v]) => [k, runs(v)]) } }); continue; }
      if (unit.table) { blocks.push({ table: { ...unit.table, rows: unit.table.rows.map((r) => r.map((c) => (typeof c === 'string' ? runs(c) : c))) } }); continue; }
      if (unit.lead) para([unit.lead]);
      blocks.push({ distro: { ...unit, groups: unit.groups.map((g) => ({ ...g, rows: g.rows.map((r) => ({ ...r, state: runs(r.state),
        later: r.later && { ...r.later, version: runs(r.later.version) } })) })) } });
    }
    if (run.length) para(run);
    return { key, label, blocks };
  });
}
// The Mentions an opened row lists, the Board's Normal view and the Incident page alike: every http(s) link but the
// cve.org records of a group's CVEs (its CVE fold links them; a record elsewhere, NVD, stays) and an advisory or
// write-up a drawn CVE line links.
export function listedMentions(i, lang) {
  const onLines = new Set(cveLines(i, lang).flatMap((l) => (i.cve_links?.[l.cve] || []).map((x) => x.url)));
  const folded = new Set(i.cves.length > 2 ? i.cves.map(cveUrl) : []);
  return i.mentions.filter((m) => typeof m.url === 'string' && /^https?:\/\//i.test(m.url) && !folded.has(m.url)
    && !(['advisory', 'writeup'].includes(m.kind) && onLines.has(m.url)));
}
// Each Nuclei template's page (`nuclei_templates` {CVE: [page]}), http(s) only, in the CVEs' order.
export function nucleiPages(i) {
  const pages = i.nuclei_templates && typeof i.nuclei_templates === 'object' ? i.nuclei_templates : {};
  return i.cves.flatMap((c) => (Array.isArray(pages[c]) ? pages[c] : []).filter((url) => typeof url === 'string' && /^https?:\/\//i.test(url)));
}
// The timeline's steps an opened row draws, each a row of its own in the document's order (never sorted: a day with
// no clock or a KEV day against a time cannot be ordered without claiming more than the data says): a point with
// words and a date that is a day or a time; the KEV step (kev_date) left out when the 공격 발생 row shows that day or the
// CVEs' own days in its place; 처음 확인 only where nothing says the publish time, from the Incident when no step holds
// it. [{point, date}].
const STEPS = ['published', 'kev_listed', 'first_seen'];
export function timelineSteps(i) {
  const shown = i.kev ? [i.kev_date, ...attackedParts(i).map((p) => p.day)] : [];
  const points = (Array.isArray(i.timeline) ? i.timeline : []).filter((x) => x && STEPS.includes(x.point) && typeof x.date === 'string'
    && (DAY.test(x.date) || Number.isFinite(Date.parse(x.date))) && !(x.point === 'kev_listed' && shown.includes(x.date)));
  const dated = Boolean(i.published) || points.some((x) => x.point === 'published');
  const steps = points.filter((x) => !(dated && x.point === 'first_seen'));
  if (!dated && !points.some((x) => x.point === 'first_seen')) steps.push({ point: 'first_seen', date: i.first_seen });
  return steps;
}
// The timeline's rows as the Incident page's facts and the Board's opened row both draw them: [label, {day, noTime} |
// {at}]; a day the source wrote alone for the publish step carries the "시각 없음" mark, a KEV day none.
const STEP_WORDS = { published: 'publishedStep', kev_listed: 'kevListed', first_seen: 'firstSeenStep' };
export const stepRows = (i, lang) => timelineSteps(i).map((x) => [WORDS[lang][STEP_WORDS[x.point]],
  DAY.test(x.date) ? { day: x.date, noTime: x.point === 'published' } : { at: x.date }]);
// The Lead CVE's Public date, which the Pipeline writes only when it is not the Published day; '' else.
export const publicDay = (i) => (typeof i.public_date === 'string' && DAY.test(i.public_date) ? i.public_date : '');

// The row's first Product that is not an operating system: what an update line, headline or fold line names.
export const firstProduct = (i, lang = 'en') => rowTags(i, lang).find((n) => !OSES.includes(n));

// An Incident's title in this language: the Summary's, else the quick title, else the source's own line, else its id.
export const titleOf = (i, lang) => i.summary?.[lang]?.title || i.quick_title?.[lang]?.title || i.brief?.text || i.id;

// The list as the Board shows it, to paste into Slack, Notion or Jira: one line per Incident in the list's order, a
// vendor fold's members at the fold's place in theirs, as a Markdown table or a CSV (RFC 4180). The 기본 view's words
// and titles whatever the view. link(i): the Incident's address (app.mjs: shareLink).
const FORMULA = /^[=+\-@\t]/;
export function listTable(items, format, lang, link) {
  const w = WORDS[lang];
  const rows = items.flatMap((i) => (i.fold ? i.incidents : [i])).map((i) => [
    w.levels[riskLevel(i)] + (isExploited(i) ? ` · ${w.kevReason}` : ''), titleOf(i, lang), (i.cves || []).join(' '),
    i.cvss == null ? '' : i.cvss.toFixed(1), rowTags(i, lang).join(', '), publishedDay(i) || localDay(publishedAt(i)), link(i)]); // the day the row draws (dateCell)
  const lines = [w.listHead, ...rows].map((r) => r.map((c) => c.replace(/\s*[\r\n]+\s*/g, ' '))); // a cell is one line
  if (format === 'csv') {
    // titles are source text: a cell a spreadsheet would run as a formula starts with an apostrophe
    const cell = (c) => (FORMULA.test(c) ? `'${c}` : c).replace(/^.*[",].*$/s, (s) => `"${s.replace(/"/g, '""')}"`);
    return lines.map((r) => r.map(cell).join(',')).join('\r\n');
  }
  const [head, ...body] = lines;
  return [head, head.map(() => '---'), ...body].map((r) => `| ${r.map((c) => c.replace(/\|/g, '\\|')).join(' | ')} |`).join('\n');
}

// Mentions are listed by kind in this order (the Lead order), on the Board and the Incident page alike.
export const MENTION_ORDER = ['advisory', 'writeup', 'cve_record', 'discussion', 'curator', 'notice', 'repo'];
// The Mentions a source list shows, by kind in that order (kinds not in it after, as met), each with its sites in
// order of appearance (www. dropped). A kind with more than MENTIONS_SHOWN links folds into one line ("분석 글 15건:
// aikido.dev, hadrian.io 외"), whatever its sites; the Lead has its own line above the list and never folds.
export const MENTIONS_SHOWN = 2;
// The links' fixed order in 참고 자료 (official notice, national CERT notice, analyses, discussions, repositories), the
// rest after in MENTION_ORDER's
const FOOT_ORDER = ['advisory', 'notice', 'writeup', 'discussion', 'repo'];
const siteOf = (url) => (URL.canParse(url) ? new URL(url).host.replace(/^www\./, '') : url);
export function mentionGroups(mentions) {
  const kinds = [...new Set([...FOOT_ORDER, ...MENTION_ORDER, ...mentions.map((m) => m.kind)])];
  return kinds.map((kind) => {
    const list = mentions.filter((m) => m.kind === kind);
    return { kind, list, sites: [...new Set(list.map((m) => siteOf(m.url)))], fold: list.length > MENTIONS_SHOWN };
  }).filter((g) => g.list.length);
}

// The site's languages, in the order the language menu lists them. Korean lives at the root, the others under
// /<lang>/. Japanese is the interface only: the Pipeline writes Summaries in Korean and English, so a Japanese page
// shows the English Summary (withJapanese).
export const LANGS = ['ko', 'en', 'ja'];
export const langPrefix = (lang) => (lang === 'ko' ? '' : `/${lang}`);
// The Board's two addresses: English at /en/, Korean and Japanese at /. A visitor with no saved choice gets the
// address's language, so a search engine reads / in Korean and /en/ in English whatever its browser says; only a
// Japanese browser at / gets Japanese (no search engine renders in Japanese).
export const boardPath = (lang) => (lang === 'en' ? '/en/' : '/');
export const boardLang = (path, browser) => (path === '/en/' ? 'en' : String(browser || '').toLowerCase().startsWith('ja') ? 'ja' : 'ko');
// A JSON.parse reviver for the documents a Japanese page reads (the Board uses it only then: it makes a parse ~5x slower;
// the edge parses plainly and calls giveJapanese): an object with Korean and English twins and no Japanese one (a Summary, its quick title, a product's
// names, a CVE line) gets the English as its Japanese, so each reader's `x[lang]` finds text without a language step.
export const withJapanese = (_, v) => (v && typeof v === 'object' && !Array.isArray(v) && 'ko' in v && 'en' in v && !('ja' in v) ? { ...v, ja: v.en } : v);
// The same twins given in place to a document parsed without the reviver: a Board that turns Japanese after loading, the edge.
export function giveJapanese(v) {
  if (!v || typeof v !== 'object') return v;
  for (const k in v) giveJapanese(v[k]);
  if (!Array.isArray(v) && 'ko' in v && 'en' in v && !('ja' in v)) v.ja = v.en;
  return v;
}

// A count in any language is written one way, "1,728": every count function of the word tables (here, app.mjs TEXT,
// edge/) writes its number through num; tests/fixtures/board/count-texts.json lists them.
const NUMBER = new Intl.NumberFormat('en'); // made once: a formatter per row cost a redraw ~17 ms (app.mjs relativeFormats)
export const num = (n) => NUMBER.format(n);

// A source's kind in an English sentence, one and many; WORDS.en.detail. In Japanese, です follows a list that ends in
// Japanese with no space, one that ends in ASCII with one ("10.6p2 です", "(…) です", "ほか2件です"); a value's marks are not
// read. 세부 정보's marks: a strong value and an unbroken version, put around a value by the code; detailParts turns them
// into a tree each renderer draws (edge/page.mjs as HTML, web/app.mjs as nodes); detailSentences drops them. A
// seventh pair marks the record's English text in a Korean or Japanese sentence.
const MARKS = /[\uE000-\uE007]/g;
const strong = (x) => `\uE000${x}\uE001`;
const unbroken = (x) => `\uE002${x}\uE003`;
// The CVSS words that make an attack easier, a pair of their own, drawn as <strong class="judge">: their look is one
// CSS rule, apart from the strong values.
const judge = (x) => `\uE004${x}\uE005`;
const desu = (x) => `${x}${/[\x21-\x7e]$/.test(x.replace(MARKS, '')) ? ' ' : ''}です`;
const EN_KINDS = { advisory: ['advisory', 'advisories'], writeup: ['write-up', 'write-ups'], discussion: ['discussion', 'discussions'],
  repo: ['repository', 'repositories'], curator: ['newsletter', 'newsletters'], notice: ['KISA notice', 'KISA notices'] };
// The words the Board (web/app.mjs), the Incident page and the RSS feed share, written once so they never drift apart.
// `langName` and `langShort` name the language itself, in itself, for the language menu.
export const WORDS = {
  ko: {
    title: 'Patch Ticker · 실시간 보안 취약점 현황판', langName: '한국어', langShort: '한', langMenu: '언어',
    // The Easy view's own lines (its 대처법: web/app.mjs easyAnswer and settingLine, fixesLead below), apart from the
    // shared ones, so whatever takes WORDS takes no Easy line with it.
    easy: {
      command: '이 명령으로 업데이트하세요:', commandFor: (w) => `${w} 이 명령으로 업데이트하세요:`, devices: '이 기기들을 지금 업데이트하세요.',
      version: (v, p) => `${p ? `${p} ` : ''}${v} 이상으로 업데이트하세요.`, fixedIn: (v) => `${v} 버전에서 고쳐졌습니다.`,
      fixesIntro: '내 제품에 맞는 버전 이상으로 업데이트하세요:', stopgap: '당장 못 하면:',
      setting: '설정 파일에 이 줄을 넣으세요:', settingIn: (f) => `설정 파일 ${f}에 이 줄을 넣으세요:`,
    },
    fixesTitle: '제품별 수정 버전', officialMany: (n) => `공식 보안 공지 ${num(n)}건 보기`, relatedHead: '관련 사건', fixesCount: (n) => `제품별 수정 버전 ${num(n)}개`, fixesMore: (n) => `${num(n)}줄 더 보기`, fixesFold: (n) => `제품별 수정 버전 보기 (${num(n)}개)`, foldLess: '접기',
    levels: { highest: '긴급', high: '위험', pending: '점수 대기', notice: '참고' }, kevReason: '공격 발생', kevListed: 'CISA KEV 등재', attackSource: '공격 보고:', poc: '공격 코드 공개됨',
    unrated: 'CVSS 점수 대기', unratedWhy: '점수 대기', vendorRating: '제조사 등급', conditions: '해당 조건', published: '처음 게시', noTime: '시각 없음', publishedStep: '처음 게시', firstSeenStep: '처음 확인',
    publicDate: '공개일', conditionsNote: (total, n) => `조건이 확인된 CVE만 적었습니다 (${num(total)}건 중 ${num(n)}건)`, conditionsRest: '나머지 CVE 조건은 하단에서 확인하세요', conditionPending: '조건 대기중입니다', conditionsMore: (n) => `${num(n)}개 더 보기`, productOthers: (n) => `최근 30일 동안 이 제품의 다른 사건 ${num(n)}건`,
    distroTable: (n) => `배포판별 패키지 (${num(n)})`, distroSources: '출처:',
    distroStates: { fixed: (v) => `${v}에서 수정됨`, not_affected: '영향 없음', not_fixed: '아직 수정 안 됨', wont_fix: '수정 계획 없음' },
    // a distribution's line in 수정 현황: its not-fixed rows, else its will-not-fix rows, else fixed, else not affected
    distroGroupStates: { not_fixed: (n) => `아직 수정 안 됨 ${num(n)}건`, wont_fix: (n) => `수정 계획 없음 ${num(n)}건`, fixed: '수정됨', not_affected: '영향 없음' },
    scoreOf: (cve) => `${cve}의 점수`, scoreIn: (score, v) => `CVSS ${score}(${v} 기준)`, kevSource: 'CISA KEV',
    none: '아직 확인된 수정 버전이 없습니다. 아래 원문 링크를 확인하세요.', orNewer: (v) => `${v}\u00a0이상`, ransomwareTag: '랜섬웨어 악용 확인',
    mentionKinds: { advisory: '보안 공지', writeup: '분석 글', cve_record: 'CVE 기록', discussion: '토론', curator: '뉴스레터', notice: '보호나라 공지', repo: '저장소' },
    mentionsMany: (label, sites, n) => `${label} ${num(n)}건: ${sites.slice(0, 2).join(', ')}${sites.length > 2 ? ' 외' : ''}`,
    newTab: ' (새 탭에서 열림)', report: '틀린 내용 알리기', tagsMore: (n) => `외 ${num(n)}개`, tagsRest: (n) => `나머지 ${num(n)}개 보기`,
    distroLater: '이후 업데이트:',
    // the opened row's foot and command box, the Board's and the Incident page's alike: the button's word, its name
    // (what is shared, the word in it)
    share: '공유', shareLabel: '이 사건 링크 공유', copy: '복사', copied: '복사됨', copyFailed: '복사하지 못했습니다. 선택된 명령을 직접 복사하세요.',
    ransomwareHead: '랜섬웨어 사용', ransomwareKnown: '확인됨',
    // the EPSS rise badge (epssWords): its unit after the amount, and both values in words
    epssUnit: '%p', epssRose: (from, to) => `EPSS ${from}%에서 ${to}%로 상승`, epssRoseTitle: (from, to) => `EPSS ${from}%에서 ${to}%로 상승`,
    // `detailSentences`.
    detail: {
      head: '세부 정보', comma: ', ',
      groups: { attack: '공격 특성', types: '취약점 유형', scores: 'CVSS 점수 분포', fix: '수정 현황', risk: '악용 위험', refs: '참고 자료' },
      cwe: (list) => `CVE 기록의 취약점 유형은 ${list}입니다.`, cweItem: (id, text) => (text ? `${id}(${text})` : id),
      patch: { fixed: '수정 버전이 나와 있습니다.', partial: '일부만 수정된 상태입니다.', unpatched: '아직 확인된 수정 버전이 없습니다.', eol: '제조사 지원이 종료된 상태입니다.' },
      epss: (day, p, rank) => `${day ? `${day} ` : ''}FIRST EPSS 기준 30일 내 악용 예측 확률은 ${strong(`${p}%`)}${rank ? `(백분위 ${rank})` : ''}입니다.`,
      ransomware: { Known: `CISA KEV 목록에서 ${strong('랜섬웨어 악용 사례가 확인된')} 취약점입니다.`, Unknown: 'CISA KEV 목록에서 랜섬웨어 악용 여부는 알려지지 않았습니다.' },
      due: (day) => `CISA가 미국 연방 기관에 정한 조치 기한은 ${day}입니다.`,
      more: (n) => `외 ${num(n)}개`,
      otherVersion: (list) => `다른 버전 점수로 ${list}도 기록되어 있습니다.`, version: (v, s) => `CVSS ${v} ${s}`,
      scores: (n, list) => `묶인 ${num(n)}건은 ${list}입니다.`, scoreItem: (cve, s) => `${cve}(${s})`, scoreRange: (min, max, top) => `CVSS ${strong(`${min}~${max}`)}, 최고점 ${top}`,
      scoresOf: (total, scored, list) => `묶인 ${num(total)}건 중 점수가 확인된 ${num(scored)}건은 ${list}입니다.`,
      fixedIn: (list) => `수정 버전은 ${list}입니다.`, fixedSome: (list, n) => `수정 버전은 ${list} 외 ${num(n)}개 계열입니다.`,
      // the distribution groups' lead: one to three packages by name, four or more as a count
      distroLead: (packages) => `배포판별 ${packages.join(', ')} 패키지:`, packagesCount: (n) => `배포판별 패키지 (${num(n)}개):`,
      // The weakness types' table, the attack's list
      cweCaption: (types, cves, none) => `취약점 유형 ${num(types)}종${cves > 1 ? ` (CVE ${num(cves)}건, 한 CVE에 여러 유형이 있을 수 있음${none ? `, 유형 미기재 ${num(none)}건` : ''})` : ''}`,
      cweCols: ['유형', 'CWE', 'CVE 수'], cweRest: (n) => `나머지 ${num(n)}종 보기`, refsCount: (kind, n) => `${WORDS.ko.mentionKinds[kind]} ${num(n)}건`,
      bandsCaption: (n) => `CVSS 점수 구간별 CVE ${num(n)}건`, bandsCols: ['점수 구간', 'CVE 수', '비율'], bands: ['9.0~10.0', '7.0~8.9', '4.0~6.9', '0.1~3.9'],
      vectorOf: (cve, v) => (cve ? `${cve} 기준 (CVSS ${v})` : `CVSS ${v} 기준`),
      metrics: { AV: '공격 경로', PR: '필요 권한', UI: '사용자 동작', AC: '복잡도', AT: '사전 조건', S: '영향 범위', C: '기밀성', I: '무결성', A: '가용성',
        SC: '다른 시스템 기밀성', SI: '다른 시스템 무결성', SA: '다른 시스템 가용성' },
      values: { AV: { N: '네트워크', A: '인접 네트워크', L: '로컬', P: '물리적 접근' }, PR: { N: judge('필요 없음'), L: '낮음', H: '높음' },
        UI3: { N: judge('필요 없음'), R: '필요함' }, UI4: { N: judge('필요 없음'), P: '수동 동작 필요', A: '능동 동작 필요' },
        AC: { L: '낮음', H: '높음' }, AT: { N: '없음', P: '있음' }, S: { U: '변경 없음', C: '변경됨' }, impact: { H: judge('높음'), L: '낮음', N: '없음' } },
    },
    patchHead: '패치 상태', patchStates: { fixed: '수정 버전 있음', partial: '일부만 수정', unpatched: '수정 버전 아직 없음', eol: '수정 안 함' }, nucleiHead: 'Nuclei 템플릿',
    listHead: ['위험 단계', '제목', 'CVE', 'CVSS', '제품', '게시일', '링크'],
  },
  en: {
    title: 'Patch Ticker · live vulnerability tracker', langName: 'English', langShort: 'EN', langMenu: 'Language',
    easy: {
      command: 'Run this to update:', commandFor: (w) => `${w}, run this to update:`, devices: 'Update these devices now.',
      version: (v, p) => `Update ${p ? `${p} ` : ''}to ${v} or later.`, fixedIn: (v) => `Fixed in version ${v}.`,
      fixesIntro: 'Update to at least the version for your product:', stopgap: "Can't update yet?",
      setting: 'Add this line to the config file:', settingIn: (f) => `Add this line to ${f}:`,
    },
    fixesTitle: 'Fixed version by product', officialMany: (n) => `See the ${num(n)} official security notice${n === 1 ? '' : 's'}`, relatedHead: 'Related incidents', fixesCount: (n) => `Fixed version by product (${num(n)})`, fixesMore: (n) => `${num(n)} more`, fixesFold: (n) => `Fixed version by product (${num(n)})`, foldLess: 'Show less',
    levels: { highest: 'Urgent', high: 'Elevated', pending: 'Score pending', notice: 'Notice' }, kevReason: 'Attacked', kevListed: 'Listed in CISA KEV', attackSource: 'Attacks reported:', poc: 'Exploit code is public',
    unrated: 'CVSS score pending', unratedWhy: 'Score pending', vendorRating: 'Vendor rating', conditions: 'Affected when', published: 'First published', noTime: 'no time', publishedStep: 'Published', firstSeenStep: 'First seen',
    publicDate: 'Public date', conditionsNote: (total, n) => `Only the CVEs with a known condition are listed (${num(n)} of ${num(total)})`, conditionsRest: 'See below for the conditions of the other CVEs', conditionPending: 'Conditions pending', conditionsMore: (n) => `Show ${num(n)} more`, productOthers: (n) => `${num(n)} other Incident${n === 1 ? '' : 's'} of this product in the last 30 days`,
    distroTable: (n) => `Distribution packages (${num(n)})`, distroSources: 'Sources:',
    distroStates: { fixed: (v) => `fixed in ${v}`, not_affected: 'not affected', not_fixed: 'not fixed yet', wont_fix: 'will not be fixed' },
    distroGroupStates: { not_fixed: (n) => `${num(n)} not fixed yet`, wont_fix: (n) => `${num(n)} will not be fixed`, fixed: 'fixed', not_affected: 'not affected' },
    scoreOf: (cve) => `Score of ${cve}`, scoreIn: (score, v) => `CVSS ${score} (v${v})`, kevSource: 'CISA KEV',
    none: 'No fixed version has been confirmed yet. Check the source links below.', orNewer: (v) => `${v}\u00a0or\u00a0later`, ransomwareTag: 'Known ransomware use',
    mentionKinds: { advisory: 'Advisory', writeup: 'Write-up', cve_record: 'CVE record', discussion: 'Discussion', curator: 'Newsletter', notice: 'KISA notice', repo: 'Repository' },
    mentionsMany: (label, sites, n) => `${label} (${num(n)}): ${sites.slice(0, 2).join(', ')}${sites.length > 2 ? ' and more' : ''}`,
    newTab: ' (opens in a new tab)', report: 'Report a mistake', tagsMore: (n) => `+${num(n)} more`, tagsRest: (n) => `Show ${num(n)} more`,
    distroLater: 'later update:',
    share: 'Share', shareLabel: 'Share this Incident\'s link', copy: 'Copy', copied: 'Copied', copyFailed: 'Could not copy. The command is selected: copy it yourself.',
    ransomwareHead: 'Ransomware use', ransomwareKnown: 'Known',
    epssUnit: ' pts', epssRose: (from, to) => `EPSS rose from ${from}% to ${to}%`, epssRoseTitle: (from, to, d) => `EPSS rose from ${from}% to ${to}%, +${d} percentage points`,
    detail: {
      head: 'Details', comma: ', ',
      groups: { attack: 'Attack profile', types: 'Weakness types', scores: 'CVSS scores', fix: 'Fix status', risk: 'Exploitation risk', refs: 'References' },
      cwe: (list) => `The CVE record gives the weakness type as ${list}.`, cweItem: (id, text) => (text ? `${id} (${text})` : id),
      patch: { fixed: 'A fixed version is available.', partial: 'It is only partly fixed.', unpatched: 'No fixed version has been confirmed yet.', eol: 'Vendor support has ended.' },
      epss: (day, p, rank) => `Under FIRST EPSS${day ? ` (${day})` : ''}, the predicted probability of exploitation within 30 days is ${strong(`${p}%`)}${rank ? ` (percentile ${rank})` : ''}.`,
      ransomware: { Known: `The CISA KEV catalog records ${strong('known ransomware use')}.`, Unknown: 'The CISA KEV catalog lists ransomware use as unknown.' },
      due: (day) => `The due date CISA set for US federal agencies is ${day}.`,
      more: (n) => `and ${num(n)} more`,
      otherVersion: (list) => `The record also lists ${list}.`, version: (v, s) => `CVSS ${v} ${s}`,
      scores: (n, list) => `The ${num(n)} CVE${n === 1 ? '' : 's'} score ${list}.`, scoreItem: (cve, s) => `${cve} (${s})`, scoreRange: (min, max, top) => `CVSS ${strong(`${min}–${max}`)}, led by ${top}`,
      scoresOf: (total, scored, list) => `Of the ${num(total)} CVE${total === 1 ? '' : 's'}, ${num(scored)} ${scored === 1 ? 'is' : 'are'} scored: ${list}.`,
      fixedIn: (list) => `Fixed in ${list}.`, fixedSome: (list, n) => `Fixed in ${list}, and ${num(n)} more product line${n === 1 ? '' : 's'}.`,
      distroLead: (packages) => `Distribution tracking for ${packages.join(', ')}:`, packagesCount: (n) => `Distribution packages (${num(n)}):`,
      cweCaption: (types, cves, none) => `${num(types)} weakness type${types === 1 ? '' : 's'}${cves > 1 ? ` (${num(cves)} CVEs; one CVE can have several${none ? `; ${num(none)} with none recorded` : ''})` : ''}`,
      cweCols: ['Type', 'CWE', 'CVEs'], cweRest: (n) => `Show ${num(n)} more`, refsCount: (kind, n) => `${num(n)} ${(EN_KINDS[kind] || [kind, kind])[n === 1 ? 0 : 1]}`,
      bandsCaption: (n) => `${num(n)} CVE${n === 1 ? '' : 's'} by CVSS score band`, bandsCols: ['Score band', 'CVEs', 'Share'], bands: ['9.0–10.0', '7.0–8.9', '4.0–6.9', '0.1–3.9'],
      vectorOf: (cve, v) => (cve ? `${cve} (CVSS ${v})` : `CVSS ${v}`),
      metrics: { AV: 'Attack vector', PR: 'Privileges required', UI: 'User interaction', AC: 'Attack complexity', AT: 'Attack requirements', S: 'Scope',
        C: 'Confidentiality', I: 'Integrity', A: 'Availability', SC: 'Confidentiality, other systems', SI: 'Integrity, other systems', SA: 'Availability, other systems' },
      values: { AV: { N: 'Network', A: 'Adjacent network', L: 'Local', P: 'Physical' }, PR: { N: judge('None'), L: 'Low', H: 'High' },
        UI3: { N: judge('None'), R: 'Required' }, UI4: { N: judge('None'), P: 'Passive', A: 'Active' },
        AC: { L: 'Low', H: 'High' }, AT: { N: 'None', P: 'Present' }, S: { U: 'Unchanged', C: 'Changed' }, impact: { H: judge('High'), L: 'Low', N: 'None' } },
    },
    patchHead: 'Patch status', patchStates: { fixed: 'Fix available', partial: 'Partly fixed', unpatched: 'No fix yet', eol: "Won't be fixed" }, nucleiHead: 'Nuclei template',
    listHead: ['Risk', 'Title', 'CVE', 'CVSS', 'Products', 'Published', 'Link'],
  },
  ja: {
    title: 'Patch Ticker · リアルタイム脆弱性ボード', langName: '日本語', langShort: '日', langMenu: '言語',
    easy: {
      command: 'このコマンドで更新してください:', commandFor: (w) => `${w}、このコマンドで更新してください:`, devices: '次の機器を今すぐ更新してください。',
      version: (v, p) => `${p ? `${p} を ` : ''}${v} 以降に更新してください。`, fixedIn: (v) => `バージョン ${v} で修正されました。`,
      fixesIntro: 'お使いの製品に対応するバージョン以降に更新してください:', stopgap: 'すぐに更新できないときは:',
      setting: '設定ファイルにこの行を追加してください:', settingIn: (f) => `設定ファイル ${f} にこの行を追加してください:`,
    },
    fixesTitle: '製品別の修正バージョン', officialMany: (n) => `公式セキュリティアドバイザリ ${num(n)}件を見る`, relatedHead: '関連インシデント', fixesCount: (n) => `製品別の修正バージョン ${num(n)}件`, fixesMore: (n) => `あと${num(n)}行を表示`, fixesFold: (n) => `製品別の修正バージョンを表示（${num(n)}）`, foldLess: '閉じる',
    levels: { highest: '緊急', high: '警戒', pending: 'スコア待ち', notice: '参考' }, kevReason: '攻撃確認済み', kevListed: 'CISA KEV 掲載', attackSource: '攻撃の報告:', poc: '攻撃コード公開済み',
    unrated: 'CVSS スコア待ち', unratedWhy: 'スコア待ち', vendorRating: 'ベンダー評価', conditions: '該当する条件', published: '初回公開', noTime: '時刻なし', publishedStep: '初回公開', firstSeenStep: '初回確認',
    publicDate: '公開日', conditionsNote: (total, n) => `条件が確認された CVE のみ記載しています（${num(total)}件中${num(n)}件）`, conditionsRest: '残りの CVE の条件は下部で確認してください', conditionPending: '条件は準備中です', conditionsMore: (n) => `あと${num(n)}件を表示`, productOthers: (n) => `この製品のほかのインシデント ${num(n)}件（過去30日間）`,
    distroTable: (n) => `ディストリビューション別パッケージ（${num(n)}）`, distroSources: '出典:',
    distroStates: { fixed: (v) => `${v} で修正済み`, not_affected: '影響なし', not_fixed: '未修正', wont_fix: '修正予定なし' },
    distroGroupStates: { not_fixed: (n) => `未修正 ${num(n)}件`, wont_fix: (n) => `修正予定なし ${num(n)}件`, fixed: '修正済み', not_affected: '影響なし' },
    scoreOf: (cve) => `${cve} のスコア`, scoreIn: (score, v) => `CVSS ${score} (v${v})`, kevSource: 'CISA KEV',
    none: '修正バージョンはまだ確認されていません。下の原文リンクを確認してください。', orNewer: (v) => `${v}\u00a0以降`, ransomwareTag: 'ランサムウェア悪用確認',
    mentionKinds: { advisory: 'セキュリティアドバイザリ', writeup: '解説記事', cve_record: 'CVE レコード', discussion: 'ディスカッション', curator: 'ニュースレター', notice: 'KISA 告知', repo: 'リポジトリ' },
    mentionsMany: (label, sites, n) => `${label} ${num(n)}件: ${sites.slice(0, 2).join('、')}${sites.length > 2 ? ' ほか' : ''}`,
    newTab: '（新しいタブで開きます）', report: '誤りを報告', tagsMore: (n) => `ほか${num(n)}件`, tagsRest: (n) => `残り${num(n)}件を表示`,
    distroLater: 'その後の更新:',
    share: '共有', shareLabel: 'このインシデントのリンクを共有', copy: 'コピー', copied: 'コピー済み', copyFailed: 'コピーできませんでした。選択されたコマンドを手動でコピーしてください。',
    ransomwareHead: 'ランサムウェア悪用', ransomwareKnown: '確認済み',
    epssUnit: 'pt', epssRose: (from, to) => `EPSS ${from}% から ${to}% に上昇`, epssRoseTitle: (from, to) => `EPSS ${from}% から ${to}% に上昇`,
    detail: {
      head: '詳細', comma: '、',
      groups: { attack: '攻撃の特性', types: '脆弱性タイプ', scores: 'CVSS スコア分布', fix: '修正状況', risk: '悪用リスク', refs: '参考情報' },
      cwe: (list) => `CVE レコードの脆弱性タイプは ${desu(list)}。`, cweItem: (id, text) => (text ? `${id} (${text})` : id),
      patch: { fixed: '修正バージョンが提供されています。', partial: '一部のみ修正されています。', unpatched: '修正バージョンはまだ確認されていません。', eol: 'ベンダーのサポートが終了しています。' },
      epss: (day, p, rank) => `${day ? `${day} 時点の ` : ''}FIRST EPSS では、30日以内に悪用される予測確率は ${desu(`${strong(`${p}%`)}${rank ? `(パーセンタイル ${rank})` : ''}`)}。`,
      ransomware: { Known: `CISA KEV カタログで、${strong('ランサムウェアによる悪用が確認')}されています。`, Unknown: 'CISA KEV カタログでは、ランサムウェアによる悪用の有無は不明です。' },
      due: (day) => `CISA が米国連邦機関に定めた対応期限は ${desu(day)}。`,
      // "ほかN件" the site's tagsMore.
      more: (n) => `ほか${num(n)}件`,
      otherVersion: (list) => `別バージョンのスコアとして ${list} も記録されています。`, version: (v, s) => `CVSS ${v} ${s}`,
      scores: (n, list) => `含まれる CVE ${num(n)}件は ${desu(list)}。`, scoreItem: (cve, s) => `${cve} (${s})`,
      scoresOf: (total, scored, list) => `含まれる CVE ${num(total)}件のうち、スコアが確認された${num(scored)}件は ${desu(list)}。`,
      scoreRange: (min, max, top) => `CVSS ${strong(`${min}〜${max}`)}、最高 ${top}`,
      fixedIn: (list) => `修正バージョンは ${desu(list)}。`, fixedSome: (list, n) => `修正バージョンは ${list} ほか${num(n)}系統です。`,
      distroLead: (packages) => `ディストリビューション別の ${packages.join('、')} パッケージ:`, packagesCount: (n) => `ディストリビューション別パッケージ (${num(n)}件):`,
      cweCaption: (types, cves, none) => `脆弱性タイプ ${num(types)}種${cves > 1 ? ` (CVE ${num(cves)}件、1つの CVE に複数該当する場合あり${none ? `、タイプ未記載 ${num(none)}件` : ''})` : ''}`,
      cweCols: ['タイプ', 'CWE', 'CVE 数'], cweRest: (n) => `残り${num(n)}種を表示`, refsCount: (kind, n) => `${WORDS.ja.mentionKinds[kind]} ${num(n)}件`,
      bandsCaption: (n) => `CVSS スコア帯別の CVE ${num(n)}件`, bandsCols: ['スコア帯', 'CVE 数', '割合'], bands: ['9.0〜10.0', '7.0〜8.9', '4.0〜6.9', '0.1〜3.9'],
      vectorOf: (cve, v) => (cve ? `${cve} (CVSS ${v})` : `CVSS ${v}`),
      metrics: { AV: '攻撃経路', PR: '必要な権限', UI: 'ユーザー操作', AC: '攻撃の複雑度', AT: '攻撃要件', S: '影響範囲', C: '機密性', I: '完全性', A: '可用性',
        SC: '他システムの機密性', SI: '他システムの完全性', SA: '他システムの可用性' },
      values: { AV: { N: 'ネットワーク', A: '隣接ネットワーク', L: 'ローカル', P: '物理アクセス' }, PR: { N: judge('不要'), L: '低', H: '高' },
        UI3: { N: judge('不要'), R: '必要' }, UI4: { N: judge('不要'), P: '受動的な操作が必要', A: '能動的な操作が必要' },
        AC: { L: '低', H: '高' }, AT: { N: 'なし', P: 'あり' }, S: { U: '変更なし', C: '変更あり' }, impact: { H: judge('高'), L: '低', N: 'なし' } },
    },
    patchHead: 'パッチ状況', patchStates: { fixed: '修正バージョンあり', partial: '一部のみ修正', unpatched: '修正バージョン未提供', eol: 'サポート終了' }, nucleiHead: 'Nuclei テンプレート',
    listHead: ['危険度', 'タイトル', 'CVE', 'CVSS', '製品', '公開日', 'リンク'],
  },
};

export const cveUrl = (cve) => `https://www.cve.org/CVERecord?id=${encodeURIComponent(cve)}`;

// The Summary's per-line fixes a reader can act on: a product line and its version, both given.
export const usableFixes = (s) => (Array.isArray(s.fixes) ? s.fixes : [])
  .filter((f) => typeof f?.for === 'string' && typeof f?.version === 'string' && f.for && f.version);
// From four product lines on, the fixed versions are an aligned list ("제품별 수정 버전") in the order the Summary gives,
// FIXES_SHOWN rows in view and the rest (`more`) behind one disclosure; with fewer, null (the pairs stay as they
// were).
export const FIXES_SHOWN = 5;
export const fixTable = (s) => {
  const rows = usableFixes(s || {});
  return rows.length >= 4 ? { rows, more: Math.max(0, rows.length - FIXES_SHOWN) } : null;
};
// On the Board a table past FIXES_SHOWN rows folds whole, and the Easy panel leads with the Summary's one plain
// action over it ("Windows와 Office를 … 설치하세요."); a shorter table stays open under the intro line.
export const fixesLead = (s, lang) => (fixTable(s)?.more && s[lang]?.easy_action) || WORDS[lang].easy.fixesIntro;

// 대처법's own lines in the Normal voice: the Board's opened row (Normal view), the Incident page and the feeds alike.
// None is taken from WORDS.easy, the Easy view's lines; the lines both views say alike are WORDS's (fixesTitle,
// fixesMore, foldLess, orNewer, none).
export const TODO = {
  ko: {
    fixesIntro: '제품별 수정 버전:',
    version: (v, p) => `${p ? `${p} ` : ''}${v} 이상으로 업데이트하세요.`,
    command: '이 명령으로 업데이트하세요:', commandFor: (w) => `${w} 이 명령으로 업데이트하세요:`,
    devices: '다음 기기를 업데이트하세요:', fixedIn: (v) => `${v} 버전에서 수정되었습니다.`,
    devicesNoFix: '수정 버전 공지 미확인 기기:',
    stopgap: '즉시 업데이트할 수 없는 경우:',
    setting: '설정 파일에 다음 줄을 추가하세요:', settingIn: (f) => `설정 파일 ${f}에 다음 줄을 추가하세요:`,
    caution: '설정을 잘못 변경하면 서비스가 중단되거나 접속이 차단될 수 있습니다. 변경 전에 아래 원문 링크를 확인하세요.',
    distrosNotFixed: (names, more) => `아직 수정되지 않은 배포판 패키지가 있습니다: ${names}${more > 0 ? ` 외 ${num(more)}개` : ''}.`,
  },
  en: {
    fixesIntro: 'Fixed version by product:',
    version: (v, p) => `Update ${p ? `${p} ` : ''}to ${v} or later.`,
    command: 'Run this to update:', commandFor: (w) => `${w}, run this to update:`,
    devices: 'Update these devices:', fixedIn: (v) => `Fixed in version ${v}.`,
    devicesNoFix: 'Devices with no fix announcement found:',
    stopgap: 'If you cannot update immediately:',
    setting: 'Add this line to the config file:', settingIn: (f) => `Add this line to ${f}:`,
    caution: 'An incorrect setting can stop the service or block access. Check the source links below before making changes.',
    distrosNotFixed: (names, more) => `Distribution packages are not fixed yet for ${names}${more > 0 ? `, and ${num(more)} more` : ''}.`,
  },
  ja: {
    fixesIntro: '製品別の修正バージョン:',
    version: (v, p) => `${p ? `${p} を ` : ''}${v} 以降に更新してください。`,
    command: 'このコマンドで更新してください:', commandFor: (w) => `${w}、このコマンドで更新してください:`,
    devices: '次の機器を更新してください:', fixedIn: (v) => `バージョン ${v} で修正されました。`,
    devicesNoFix: '修正バージョンの発表が未確認の機器:',
    stopgap: 'すぐに更新できない場合:',
    setting: '設定ファイルにこの行を追加してください:', settingIn: (f) => `設定ファイル ${f} にこの行を追加してください:`,
    caution: '設定を誤るとサービスが止まったり、接続できなくなったりすることがあります。変更する前に下の原文リンクを確認してください。',
    distrosNotFixed: (names, more) => `未修正のディストリビューションパッケージがあります（${names}${more > 0 ? ` ほか${num(more)}件` : ''}）。`,
  },
};
// What to do, in blocks each renderer draws (web/app.mjs todoParts, edge/shared.mjs whatToDo): the Summary's
// mitigation, then the block its facts pick (actionOf, the Easy view's rule too): the fixed versions (a table from
// four lines, a list of two or three, else the one version when no mitigation says it), a command or a config line
// with its warning, the devices, the none line, a stop-gap; the devices named with no fixed version known; last,
// where the Summary has a mitigation and a distribution row is not fixed, those distributions by name, three and how
// many more (a will-not-fix row is not named). {p, cls}, {table}, {fixes}, {code, shell}, {list}.
const texts = (list) => (Array.isArray(list) ? list.filter((x) => typeof x === 'string' && x) : []);
export function todoBlocks(i, lang) {
  const t = TODO[lang];
  const sum = i.summary;
  const s = sum[lang] || {};
  const action = actionOf(sum);
  const out = [{ p: s.mitigation, cls: 'mitigation' }];
  const fixes = usableFixes(sum);
  const table = fixTable(sum);
  const setting = (text, file) => [{ p: typeof file === 'string' && file ? t.settingIn(file) : t.setting }, { code: text }, { p: t.caution, cls: 'caution' }];
  if (table) out.push({ table });
  else if (fixes.length > 1) out.push({ p: t.fixesIntro }, { fixes });
  else if (action.kind === 'version' && !s.mitigation) out.push({ p: t.version(action.fixed, firstProduct(i, lang)) });
  if (action.kind === 'command') {
    const cmd = String(action.command);
    out.push(...(isShellCommand(cmd) ? [{ p: s.command_for ? t.commandFor(s.command_for) : t.command }, { code: cmd, shell: true }] : setting(cmd, '')));
  }
  // the one-version line only where no table or list of fixed versions is drawn: under one it read as every line's
  // fix (CVE-2026-0322: 23 product lines, then "12.2.4 버전에서 수정되었습니다.")
  const listed = Boolean(table) || fixes.length > 1;
  // nor beside 일부만 수정: it would say the version fixes all of it
  if (action.kind === 'devices') out.push({ p: t.devices }, { list: texts(action.devices) }, { p: action.fixed && !listed && i.patch_status !== 'partial' ? t.fixedIn(action.fixed) : '' });
  if (action.kind === 'none' && !s.mitigation) out.push({ p: WORDS[lang].none });
  if (action.stopgap) {
    const stop = String(action.stopgap);
    out.push({ p: t.stopgap }, ...(isShellCommand(stop) ? [{ code: stop, shell: true }] : setting(stop, sum.stopgap_file)), { p: s.stopgap_then });
  }
  const devices = texts(sum.devices);
  if (devices.length && action.kind !== 'devices') out.push({ p: t.devicesNoFix }, { list: devices });
  const late = notFixedDistros(i);
  if (s.mitigation && late.length) out.push({ p: t.distrosNotFixed(late.slice(0, LISTED).join(WORDS[lang].detail.comma), late.length - LISTED) });
  return out.filter((b) => ('p' in b ? b.p : !b.list || b.list.length));
}

// 틀린 내용 알리기: a new issue in the public repository with the Incident filled in; link is where the visitor saw it (the
// Board's #i= address or its Incident page). Korean then English in both languages, so anyone can follow it. The
// title names the Incident by its page slug (slug): a CVE-less Incident's id is a whole source URL.
const ISSUES = 'https://github.com/dwamaker/PatchTicker/issues/new';
export function reportUrl(i, lang, link, slug) {
  const body = [`사건 / Incident: ${i.id}`, `제목: ${titleOf(i, 'ko')}`, `Title: ${titleOf(i, 'en')}`, `링크 / Link: ${link}`, '',
    '무엇이 틀렸나요? / What is wrong?', '(예: 위험도, 영향받는 제품이나 버전, 요약 내용 / e.g. the risk level, the affected products or versions, the summary)',
    '', '', '근거가 있다면 링크를 적어 주세요. / Please add a link to your source if you have one.', ''].join('\n');
  return `${ISSUES}?${new URLSearchParams({ title: `[오류 제보 / Mistake] ${slug}: ${titleOf(i, lang)}`, body })}`;
}

// A vendor as people write it, from the id's vendor part. Spellings live in vendors.json (the Pipeline reads it too
// and lists vendors it lacks in unknown_vendors.json). A fold line still needs a name for the rest: short codes in
// capitals (acme → ACME), else one capital (sonatype → Sonatype). An npm scope reads without its "@" (vendorOf:
// "@fastify" -> "Fastify").
export const vendorName = (v) => {
  const bare = v.replace(/^@/, '');
  return VENDORS[v] || (bare.length <= 4 ? bare.toUpperCase() : bare[0].toUpperCase() + bare.slice(1));
};
// The vendor's own spelling, or '' when vendors.json lacks it: titles are never led by a guessed name.
export const knownVendor = (v) => VENDORS[v] || '';
// An NVD or CVE-record name without its known vendor gets it in front ("Storage Scale" → "IBM Storage Scale"), so a
// badge or fold line never names a product alone. Vendors not in the file are left as they are ("grav", not "Getgrav
// grav"): guessed casing mangles brands (D-Link, ownCloud), so they wait in unknown_vendors.json instead.
const withVendor = (p) => {
  const vendor = VENDORS[p.id.split(':')[0]];
  return vendor && !p.name.toLowerCase().includes(vendor.toLowerCase()) ? `${vendor} ${p.name}` : p.name;
};

// A vendor fold's member names its vendor in the title: the bare product name in the title becomes the vendor-led
// one, else the vendor-led name leads ("IBM Foo: …").
export function vendorLedTitle(title, vendor, product = '') {
  const low = title.toLowerCase();
  if (!vendor || low.includes(vendor.toLowerCase())) return title;
  const led = product.toLowerCase().startsWith(vendor.toLowerCase()) ? product : `${vendor} ${product}`.trim();
  const bare = led.slice(vendor.length).trim().toLowerCase();
  // the whole bare name, else its first word ("Db2" of "Db2 for Linux") when that is a name, not a short word
  const at = [bare, bare.split(' ')[0]].filter((n) => n.length >= 3).map((n) => low.indexOf(n)).find((k) => k >= 0) ?? -1;
  return at >= 0 ? `${title.slice(0, at)}${vendor} ${title.slice(at)}` : `${led}: ${title}`;
}

// Each name once, ignoring letter case (NVD gives "Qiskit SDK" and "Qiskit Sdk"): the first spelling stays.
export const uniqueNames = (names) => {
  const seen = new Set();
  return names.filter((n) => { const k = n.toLocaleLowerCase(); return !seen.has(k) && seen.add(k); });
};

// Line colours for Product badges, after the Seoul subway map: fill and the text colour that reads on it. No red,
// amber or grey hues, so a badge is never mistaken for a risk dot. Eight lines at least 0.13 apart in OKLab (11
// before, but blue/navy, sky/periwinkle, teal/dark green and green/olive read as the same line at badge size). Teal
// darkened for white text (4.95). A pill is never the release group's teal nor the fold's violet (--patch-edge,
// --fold-edge), nor reads as one: violet, teal, sky (0.096 from the night teal) and purple (0.144 from the violet,
// seen as violet) left the palette; plum (#960078, 0.17+ from every line, group colour, Clear Green and risk colour)
// joined. Five lines.
export const LINES = [
  { bg: '#0052a4', ink: '#ffffff' }, { bg: '#00a84d', ink: '#0d0f12' }, { bg: '#b0ce18', ink: '#0d0f12' },
  { bg: '#c25bb8', ink: '#0d0f12' }, { bg: '#960078', ink: '#ffffff' },
];

// A line from a fixed key (nameLine's "name:openssh"), so it is the same on every visit and row. FNV-1a, then a final
// mix: plain FNV-1a mod 8 put six of ten real Products on one line. WordPress keeps the pink line whatever key names
// it: hashed, its keys landed on two colours. Keyed by the id's vendor, or the name of a name-only Product; the value
// is the line's index in LINES.
const OWN_LINES = Object.assign(Object.create(null), { wordpress: 3 });
export function productLine(key) {
  const own = OWN_LINES[String(key).toLowerCase().replace(/^name:/, '').split(':')[0]];
  if (own !== undefined) return LINES[own];
  let h = 0x811c9dc5;
  for (const ch of key) h = Math.imul(h ^ ch.codePointAt(0), 0x01000193);
  h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
  h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
  return LINES[((h ^ (h >>> 16)) >>> 0) % LINES.length];
}
// A badge's line from the name it shows: keyed by the Product id, one name showed in two colours on one screen
// ("N-able N-central" as n-able:n-central and as a name-only Product; "Newsletters" of two vendors). The name goes
// through productKey, so case, a company word or a known vendor in front ("Chrome", "Google Chrome") keep one line.
// Names are never translated, so the line is the same in every language, except a Product the Summary names in
// Hangul.
export const nameLine = (name) => productLine(`name:${productKey(name)}`);

// Each row badge's line key: the Product id behind a shown name (a Summary name in either language, an NVD name);
// a name with no Product (a device model) has none and keys by itself.
export function lineKeys(i, lang = 'en') {
  return new Map(productsOf(i, lang).flatMap((p) => [[p.name, p.id], [withVendor(p), p.id]])); // "IBM Storage Scale" keeps ibm:storage_scale's line
}

// How long ago, as a value and unit for Intl.RelativeTimeFormat; null from 30 days on (the date is shown instead).
export function relativeAge(iso, now) {
  const minutes = Math.max(1, Math.floor((now - Date.parse(iso)) / 60000));
  if (minutes < 60) return { value: -minutes, unit: 'minute' };
  if (minutes < 24 * 60) return { value: -Math.floor(minutes / 60), unit: 'hour' };
  if (minutes < 30 * 24 * 60) return { value: -Math.floor(minutes / (24 * 60)), unit: 'day' };
  return null;
}

// One vendor's bulk push (IBM put about 30 CVEs over 20 products in 80 minutes) folds into one list item once this
// many of its rows share a publish day; each row stays its own Incident inside. 0 turns the fold off. 3, not 5, so a
// smaller push folds too (Red Hat's three GStreamer CVEs in one minute).
export const VENDOR_FOLD_MIN = 3;
// An npm package keyed by its own name ("@fastify/express:@fastify/express") has its scope as vendor ("@fastify"), so
// one project's packages of a day fold like a vendor's push, each still its own Incident.
export const vendorOf = (i) => (i.products?.[0]?.id || '').split(':')[0].replace(/^(@[^/]+)\/.*/, '$1');
// WordPress plugins and themes are about a quarter of the list, so they fold as one pseudo-vendor, ahead of their own
// vendor's fold (one fold per row). WordPress itself is not a plugin.
export const WORDPRESS = 'wordpress';
// WooCommerce and what is made for it count too, and an extension or add-on "for ... WordPress".
const WP_PLUGIN = /(?:wordpress|워드프레스)[^.;:!?\n]{0,40}?(?:plugin|theme|플러그인|테마)|(?:plugin|theme|extension|add-?on)s?\s+for\s+[^.;:!?\n]{0,40}?wordpress|\bwoocommerce\b|우커머스/i;
// Kept per Incident object: every redraw folds ~2,000 rows, and this regex over their text took half of a phone's
// view switch. Fresh data arrives as new objects (mergeIncidents), never as edits, so a kept answer stays true.
const wpPlugin = new WeakMap();
export const isWordPressPlugin = (i) => {
  if (typeof i.wp_plugin === 'boolean') return i.wp_plugin; // a row view (rows.json) lacks the text: the Pipeline's
                                                            // answer
  if (wpPlugin.has(i)) return wpPlugin.get(i);
  const s = i.summary;
  const words = [i.brief?.text, ...['en', 'ko'].flatMap((l) => ['title', 'summary', 'easy_title', 'easy'].map((k) => s?.[l]?.[k])), ...(i.products || []).map((p) => p.id)];
  const answer = String(s?.products?.[0] ?? '').toLowerCase() !== WORDPRESS && WP_PLUGIN.test(words.filter(Boolean).join('\n'));
  wpPlugin.set(i, answer);
  return answer;
};
// Inside the WordPress fold the plugin words are said once, by the fold: "JWT Auth 워드프레스 플러그인" reads "JWT Auth".
export const pluginName = (n) => n.replace(/\s+(?:(?:for\s+)?(?:wordpress|워드프레스)\s+)?(?:plugin|theme|플러그인|테마)(?:\s+for\s+wordpress)?$/iu, '');
const foldKeyOf = (i) => (isWordPressPlugin(i) ? WORDPRESS : vendorOf(i));
// The Incident page's <h1> led by its vendor as a vendor fold's row reads it (app.mjs row: knownVendor of the fold's
// key, the row's first Product), so both read "Microsoft Windows ..."; <title>, og and JSON-LD keep the Summary's
// title.
export const ledTitle = (i, lang) => vendorLedTitle(titleOf(i, lang), knownVendor(foldKeyOf(i)), firstProduct(i, lang) || '');

// Where an Incident stands in the drawn list (rows and vendor folds; a fold member counts at its fold's place) and
// how many items `shown` must reach, in whole pages, to draw it; null when the list does not hold it. For #i= links.
export function linkedPlace(items, id, page) {
  const index = items.findIndex((x) => (x.fold ? x.incidents.some((i) => i.id === id) : x.id === id));
  return index < 0 ? null : { index, shown: (Math.floor(index / page) + 1) * page };
}

// The list under the pinned Highlights is the whole Board, so a pinned Incident is drawn twice. The key of a row's
// open state and view-transition name: the pinned copy (which #i= links open) keys by its id; the list copy of any
// Highlight keys apart ("list:<id>") whether it is pinned now or behind 주요 사건 더 보기, so pressing 더 보기 never moves the
// open state from one copy to the other; every other row keys by its id.
export const rowKey = (i, highlights, pinned) => (!pinned && highlights.has(i) ? `list:${i.id}` : i.id);
// dayOf: the publish day's function, the visitor's day by default (tests name a zone). keep: rows that never fold
// (the fold holds the rest, or unfolds below min).
export function foldByVendor(rows, min = VENDOR_FOLD_MIN, dayOf = localDay, keep = () => false) {
  if (!min) return rows;
  const keyOf = (i) => { const f = foldKeyOf(i); return f && !keep(i) ? `${f} ${publishedDay(i) || dayOf(publishedAt(i))}` : ''; };
  const keys = rows.map(keyOf); // once per row: it was worked out three times
  const count = new Map();
  for (const k of keys) if (k) count.set(k, (count.get(k) || 0) + 1);
  const out = [];
  const folds = new Map();
  for (const [n, i] of rows.entries()) {
    const k = keys[n];
    if (!k || count.get(k) < min) {
      out.push(i);
      continue;
    }
    if (!folds.has(k)) {
      const fold = { fold: k, vendor: foldKeyOf(i), incidents: [] };
      folds.set(k, fold);
      out.push(fold); // at the place of its first row in the visitor's order
    }
    folds.get(k).incidents.push(i);
  }
  // The fold row shows its gravest member's sign and highest ring, so opened, the gravest member leads, by the 위험도순
  // rank alone: sort is stable, so members of one rank keep the visitor's order (newest first, or the chosen sort).
  for (const fold of folds.values()) fold.incidents.sort((a, b) => riskRank(a) - riskRank(b));
  return out;
}
// The fold row's date, whatever order its members stand in.
export const foldNewest = (fold) => fold.incidents.reduce((a, b) => (publishedAt(b) > publishedAt(a) ? b : a));

// 한 화면 위로 / 아래로: one screen is the window's height below the frozen search row, less 13% so the line the reader was
// on stays in view; never less than a line's 40px.
export const STEP_SHARE = 0.87;
export const stepDistance = (viewHeight, frozen) => Math.max(40, Math.round((viewHeight - frozen) * STEP_SHARE));

// 더 보기: the next page of list items to add under the drawn ones, or null when the Board changed since it was drawn
// (new data, the minute's Highlights, folds, the pinned Highlights) and is drawn whole again. drawn: { result,
// folding, pinAll, items, shown }; now: the first three.
export function nextPage(drawn, now, page) {
  if (!drawn.items || ['result', 'folding', 'pinAll'].some((k) => drawn[k] !== now[k])) return null;
  return drawn.items.slice(drawn.shown, drawn.shown + page);
}

// An old event is no Highlight, though it stays on the Board with its level and flag. A CVE Incident whose CVE ids
// are all two or more years before now's year (CVE-2024-... in 2026), or a Summary whose event_date is more than 14
// days before now. No date: not old.
export function oldEvent(i, now = Date.now()) {
  const years = (i.cves || []).map((c) => /^CVE-(\d{4})-/i.exec(String(c))?.[1]).filter(Boolean).map(Number);
  if (years.length && Math.max(...years) <= new Date(now).getUTCFullYear() - 2) return true;
  const day = i.summary?.event_date;
  return typeof day === 'string' && day !== '' && day < new Date(now - 14 * DAY_MS).toISOString().slice(0, 10);
}

// The collection notice. Collection began on the day in index.html's <html data-collected-since>, the one place the
// date lives; the sentence that says so holds while the store is younger than its KEEP_DAYS (the head script there
// hides the notice by the same cut-off). An Incident is never removed because a patch shipped; the store keeps it
// KEEP_DAYS.
export const KEEP_DAYS = 90;
export const sinceStillTrue = (since, now) => {
  const start = Date.parse(`${since}T00:00:00Z`);
  return Number.isFinite(start) && now < start + KEEP_DAYS * DAY_MS;
};

// The RSS feeds in the header's menu: the main feed, the whole Board, and the visitor's picked Products, each in the
// page's language. The products feed takes names as /api/check does (edge/check.mjs readQuery: comma-separated, at
// most FEED_NAMES names), so a name's own comma would split it: it becomes a space, which productKey drops anyway.
// Two names with one productKey ask for the same thing and are sent once; past FEED_NAMES the first ones go, the rest
// are counted in left so the menu can say so.
export const FEED_NAMES = 30;
export const feedPath = (lang, kind = 'main') => `${langPrefix(lang)}/${kind === 'all' ? 'feed/all.xml' : 'feed.xml'}`;
export function productFeed(names, lang) {
  const keys = new Set();
  const unique = names.map((n) => String(n).replace(/,/g, ' ').replace(/\s+/g, ' ').trim())
    .filter((n) => n && !keys.has(productKey(n)) && keys.add(productKey(n)));
  if (!unique.length) return null;
  const used = unique.slice(0, FEED_NAMES);
  return { href: `${feedPath(lang)}?products=${used.map(encodeURIComponent).join(',')}`, names: used, left: unique.length - used.length };
}

// Astryx ButtonGroup, Best Practices: "Single Tab stop; arrows move between members, Home/End to ends (APG roving
// tabindex)". Where a key moves the focus in a group of `count` controls from member `index`: the new index, or -1
// when the key is left to the browser. `wrap`: the last member's next is the first (a two-way switch). A roving
// group's one Tab stop while the focus is elsewhere: its first member that can act, so Tab never lands on a dimmed
// end step alone.
export const restingStop = (disabled) => Math.max(0, disabled.indexOf(false));
export function groupKey(key, index, count, { prev = ['ArrowLeft'], next = ['ArrowRight'], ends = true, wrap = false } = {}) {
  if (index < 0 || count < 1) return -1;
  if (prev.includes(key)) return index > 0 ? index - 1 : wrap ? count - 1 : 0;
  if (next.includes(key)) return index < count - 1 ? index + 1 : wrap ? 0 : count - 1;
  if (ends && key === 'Home') return 0;
  if (ends && key === 'End') return count - 1;
  return -1;
}
