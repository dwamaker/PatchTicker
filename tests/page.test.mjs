// Incident pages: a request's slug plus a fake R2 binding in, a Response out.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { slug } from '../web/board.mjs';
import { PAGE_CSP, clip, note, pageLinks, pageResponse } from '../edge/page.mjs';
import { licensesHtml } from '../edge/page.mjs';
import { cached, readJson } from '../edge/shared.mjs';
import { COPY_SCRIPT } from '../edge/page.mjs';
import { WORDS, SHARE_ICON, COPY_ICON, CHECK_ICON } from '../web/board.mjs';
import { escapeXml } from '../edge/shared.mjs';

const NOW = Date.parse('2026-11-09T12:00:00Z');
const reads = [];
// The vendors.json the Publisher uploads at the bucket's root: the edge reads it before naming a Product.
const VENDORS = { ibm: 'IBM', microsoft: 'Microsoft', sonicwall: 'SonicWall', google: 'Google', apache: 'Apache' };
const bucket = (docs) => ({ get: async (key) => { reads.push(key); const all = { 'vendors.json': VENDORS, ...docs }; return key in all ? { text: async () => JSON.stringify(all[key]) } : null; } });
const page = async (doc, lang = 'ko', name = 'CVE-2026-123158') => pageResponse(bucket({ [`pages/${name}.json`]: doc }), lang, name, NOW);

const SSHOLE = {
  id: 'CVE-2026-123158', cves: ['CVE-2026-123158'], first_seen: '2026-11-06T00:46:00Z', published: '2026-11-05T10:00:00Z', cvss: 9.8,
  kev: true, kev_date: '2026-11-07',
  brief: { text: 'sshole', lead: 'https://www.openssh.com/txt/release-9.9p2' },
  mentions: [
    { kind: 'advisory', url: 'https://www.openssh.com/txt/release-9.9p2', title: 'OpenSSH 9.9p2 release notes' },
    { kind: 'cve_record', url: 'https://www.cve.org/CVERecord?id=CVE-2026-123158' },
    { kind: 'notice', url: 'https://www.boho.or.kr/kr/bbs/view.do?nttId=71234', title: 'OpenSSH 보안 업데이트 권고' },
  ],
  products: [{ id: 'openbsd:openssh', name: 'OpenSSH' }],
  summary: {
    incident: true, products: ['OpenSSH'], platforms: ['Linux'], command: 'sudo apk upgrade openssh', fixed: '9.9p2', stopgap: 'PasswordAuthentication no', stopgap_file: '/etc/ssh/sshd_config',
    ko: { title: 'OpenSSH sshd 인증 우회 (sshole)', easy: '리눅스 서버가 뚫릴 수 있습니다!', summary: 'musl 기반에서만 해당합니다.', conditions: ['Alpine 리눅스에서 sshd를 켜 둔 경우'], mitigation: '9.9p2로 업데이트하세요.' },
    en: { title: 'OpenSSH sshd authentication bypass (sshole)', easy: 'Linux servers can be broken into!', summary: 'Only musl-based systems.', conditions: ['sshd runs on Alpine Linux'], mitigation: 'Update to 9.9p2.' },
  },
};
// The page draws the Board's opened row (web/app.mjs details) with web/board.css.
const mentionsOf = (html) => (html.split('<ul class="mentions">')[1] || '').split('<p class="share">')[0];
const tagsOf = (html) => html.split('<div class="tag-line">')[1].split('</div>')[0];
const factsOf = (html) => html.split('<dl class="facts">')[1].split('</dl>')[0];
const linesOf = (html) => (html.split('<h2 class="cve-lines-head">')[1] || '').split('<h2 class="sec-head" id="refs">')[0]; // the CVE block
const NOTICE = { ...SSHOLE, id: 'CVE-2026-55555', cves: ['CVE-2026-55555'], cvss: 5.3, kev: false, kev_date: undefined };

test('slugs match the Pipeline: one shared fixture', async () => {
  const kase = JSON.parse(readFileSync(new URL('./fixtures/board/slug-case.json', import.meta.url), 'utf8'));
  for (const c of kase.cases) assert.equal(await slug(c.id), c.slug, c.id);
});

test('the Korean page names itself canonical, links the English one and previews the Incident', async () => {
  const res = await page(SSHOLE);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'text/html; charset=utf-8');
  assert.match(res.headers.get('cache-control'), /public, max-age=300/);
  const html = await res.text();
  assert.match(html, /<html lang="ko">/);
  assert.match(html, /<link rel="canonical" href="https:\/\/patchticker.com\/i\/CVE-2026-123158">/);
  assert.match(html, /<link rel="alternate" hreflang="ko" href="https:\/\/patchticker.com\/i\/CVE-2026-123158">/);
  assert.match(html, /<link rel="alternate" hreflang="en" href="https:\/\/patchticker.com\/en\/i\/CVE-2026-123158">/);
  assert.match(html, /<link rel="alternate" hreflang="x-default" href="https:\/\/patchticker.com\/en\/i\/CVE-2026-123158">/);
  assert.match(html, /<meta property="og:title" content="OpenSSH sshd 인증 우회 \(sshole\)">/);
  // The one-line summary, then the Summary's first sentence (the line alone was too short for a search result).
  assert.match(html, /<meta property="og:description" content="리눅스 서버가 뚫릴 수 있습니다\. musl 기반에서만 해당합니다.">/);
  assert.match(html, /<meta name="description" content="리눅스 서버가 뚫릴 수 있습니다\. musl 기반에서만 해당합니다.">/);
  assert.match(html, /<meta property="og:image" content="https:\/\/patchticker.com\/og\/ko\/CVE-2026-123158.png">/); // its own card (edge/og.mjs)
  assert.match(html, /<meta property="og:locale" content="ko_KR">/);
  assert.doesNotMatch(html, /noindex/); // exploited: search-worthy
  assert.equal(html.match(/<script(?! type="application\/ld\+json")/gi).length, 3); // the stored choices', the times' and the
                                                                                    // two buttons'; the JSON-LD block runs
                                                                                    // nothing
  assert.equal(html.match(/<h1/g).length, 1);
  assert.match(html, /<h1 class="title">OpenSSH sshd 인증 우회 \(sshole\)<\/h1>/);
  assert.match(html, /<link rel="stylesheet" href="\/board\.css">/); // the Board's own stylesheet, one source
});

// One block, 포함된 CVE N건, three in view and the rest folded, every ID linked once
test('a long CVE list is one block of every ID, each linked once, and the facts give the first and how many more', async () => {
  const cves = Array.from({ length: 25 }, (_, n) => `CVE-2026-${10001 + n}`);
  for (const [lang, head, line, more] of [['ko', '포함된 CVE 25건', 'CVE-2026-10001 외 24건', '22건 더 보기'], ['en', '25 CVEs included', 'CVE-2026-10001 and 24 more', 'Show 22 more']]) {
    const html = await (await page({ ...SSHOLE, id: cves[0], cves }, lang, cves[0])).text();
    const block = linesOf(html);
    assert.match(block, new RegExp(`^${head}<span class="sr-only">`));
    assert.match(block, new RegExp(`<summary>${more}</summary>`));
    for (const cve of cves) assert.equal(html.match(new RegExp(`CVERecord\\?id=${cve}"`, 'g')).length, 1, cve); // every one in the HTML, once
    assert.match(factsOf(html), new RegExp(`<dd>${line.replace(/^(\S+)/, '<span class="nw" translate="no">$1</span>')}</dd>`)); // the id unbroken
  }
  assert.doesNotMatch(await (await page(SSHOLE)).text(), /<h2 class="cve-lines-head">|cve-fold/); // one ID: no block
});

test('a CVE record the CVE fold already links is not listed again under Sources', async () => {
  const other = 'https://nvd.nist.gov/vuln/detail/CVE-2026-123158';
  const cves = ['CVE-2026-123158', 'CVE-2026-123159', 'CVE-2026-123160']; // a group: more than two, as on the Board
  const sources = mentionsOf(await (await page({ ...SSHOLE, cves, mentions: [...SSHOLE.mentions, { kind: 'cve_record', url: other }] })).text());
  assert.doesNotMatch(sources, /cve\.org\/CVERecord/); // already in the CVE fold
  assert.match(sources, /CVE 기록: <a href="https:\/\/nvd\.nist\.gov/); // a record elsewhere stays
});

test('three or more untitled links of one kind are named by the last part of their address, a titled one keeps its title', async () => {
  const at = (n) => `https://news.typo3.com/article/typo3-core-sa-2026-02${n}`;
  const mentions = [{ kind: 'advisory', url: at(5) }, { kind: 'advisory', url: at(6) }, { kind: 'advisory', url: at(7), title: 'TYPO3-CORE-SA-2026-027' }];
  const sources = mentionsOf(await (await page({ ...SSHOLE, mentions })).text());
  assert.match(sources, />typo3-core-sa-2026-025<span/);
  assert.match(sources, />TYPO3-CORE-SA-2026-027<span/);
  assert.doesNotMatch(sources, />news\.typo3\.com</);
  assert.match(sources, /<details class="models"><summary>보안 공지 3건: news\.typo3\.com<\/summary><ul>/); // folded past two
  const two = mentionsOf(await (await page({ ...SSHOLE, mentions: mentions.slice(0, 2) })).text());
  assert.match(two, />news\.typo3\.com</); // two are told apart well enough by their site
});

test('the Lead has its own line above the Sources, as on the Board, so its kind may fold below it', async () => {
  const lead = 'https://www.openssh.com/txt/release-9.9p2';
  const mentions = [lead, 'https://a.example/1', 'https://b.example/2', 'https://c.example/3'].map((url) => ({ kind: 'advisory', url }));
  const html = await (await page({ ...SSHOLE, mentions })).text();
  assert.match(html, /<p class="lead"><a href="https:\/\/www\.openssh\.com\/txt\/release-9\.9p2"[^>]*>공식 공지 읽기 · openssh\.com<span/);
  assert.ok(html.indexOf('<p class="lead"><a ') < html.indexOf('<ul class="mentions">'));
  assert.match(mentionsOf(html), /<summary>보안 공지 4건: openssh\.com, a\.example 외<\/summary>/);
  const few = mentionsOf(await (await page({ ...SSHOLE, mentions: mentions.slice(0, 2) })).text());
  assert.match(few, /<li>보안 공지: <a href="https:\/\/www\.openssh\.com[\s\S]*<li>보안 공지: <a href="https:\/\/a\.example/); // unfolded: a line each
});

test('a one-CVE Incident whose only Mention is its CVE record still shows Sources', async () => {
  const html = await (await page({ ...SSHOLE, mentions: [{ kind: 'cve_record', url: 'https://www.cve.org/CVERecord?id=CVE-2026-123158' }] })).text();
  assert.match(mentionsOf(html), /CVE 기록: <a href="https:\/\/www.cve.org\/CVERecord\?id=CVE-2026-123158"/);
});

test('a group whose only Mentions are its CVE records links each from its CVE block, and keeps its Lead line', async () => {
  const cves = ['CVE-2026-123158', 'CVE-2026-123159', 'CVE-2026-123160'];
  const mentions = cves.map((c) => ({ kind: 'cve_record', url: `https://www.cve.org/CVERecord?id=${c}` }));
  for (const lang of ['ko', 'en']) {
    const html = await (await page({ ...SSHOLE, cves, mentions, brief: { ...SSHOLE.brief, lead: mentions[0].url } }, lang)).text();
    for (const c of cves) assert.match(linesOf(html), new RegExp(`CVERecord\\?id=${c}"`), lang);
    assert.match(html, /<p class="lead"><a href="https:\/\/www\.cve\.org\/CVERecord\?id=CVE-2026-123158"/, lang);
    assert.doesNotMatch(html, /<ul class="mentions">/, lang); // nothing left to list
  }
});

// No score, the product's advisory rates it Critical: 긴급, still dashed as pending, the word named.
test('an Incident its advisory rates Critical shows a dashed 긴급, the vendor word, and the advisory link', async () => {
  const rated = { ...SSHOLE, kev: false, cvss: undefined, summary: { ...SSHOLE.summary, exploited: false, exploited_source: '',
    severity: 'critical', severity_source: 'https://www.openssh.com/txt/release-9.9p2' } };
  const html = await (await page(rated)).text();
  assert.match(html, /<span class="c-risk risk-highest loud unrated"><b class="word">긴급<\/b> <small class="why unrated">제조사 등급<\/small><\/span>/); // one reason under the sign
  assert.match(factsOf(html), /<dt>제조사 등급<\/dt><dd>Critical · <a href="https:\/\/www\.openssh\.com\/txt\/release-9\.9p2"/); // the sentence with its link
});

test('the page shows what the Board panel shows, with the Board rules', async () => {
  const html = await (await page(SSHOLE)).text();
  assert.match(html, />긴급</); // riskLevel: KEV
  assert.match(html, /공격 발생/);
  assert.match(html, /<dt>공격 발생<\/dt><dd>CISA KEV 등재 <span class="nw">· 2026-11-07<\/span><\/dd>/); // exploitReason, among the facts
  assert.match(html, /9\.8/);
  assert.match(html, /musl 기반에서만 해당합니다\./);
  assert.match(html, /Alpine 리눅스에서 sshd를 켜 둔 경우/);
  assert.match(html, /<code translate="no">sudo apk upgrade openssh<\/code>/); // actionOf: the command
  assert.match(html, /<code translate="no">PasswordAuthentication no<\/code>/); // the stopgap, a config line
  assert.match(html, /\/etc\/ssh\/sshd_config/);
  assert.match(html, />Linux</);
  assert.match(html, />OpenSSH</);
  assert.match(html, /href="https:\/\/www.cve.org\/CVERecord\?id=CVE-2026-123158"/);
  assert.match(html, /보호나라 공지[\s\S]*OpenSSH 보안 업데이트 권고/); // the KISA notice among the Mentions
  assert.match(html, /<time datetime="2026-11-05T10:00:00.000Z">2026-11-05 19:00 KST<\/time>/); // published, Korean time
  assert.doesNotMatch(html, /<time datetime="2026-11-06T00:46:00.000Z">/); // first seen: not beside a publish time
  assert.match(html, /href="\/#i=CVE-2026-123158"/); // open on the Board
  assert.match(html, /href="\/en\/i\/CVE-2026-123158" hreflang="en" lang="en">English</);
  assert.match(html, /href="https:\/\/github.com\/dwamaker\/PatchTicker\/issues\/new\?[^"]*"/);
  // The footer is one link, 라이선스; the notices' whole text is on /licenses (tests/shell.test.mjs)
  assert.match(html, /<footer><div class="wrap"><p><a href="\/licenses">라이선스<\/a><\/p><\/div><\/footer>/);
  assert.doesNotMatch(html, /The MITRE Corporation/);
  // the opened row's order: what to do, then what it is, then when it applies
  assert.ok(html.indexOf('>대처법</h2>') < html.indexOf('>요약</h2>') && html.indexOf('>요약</h2>') < html.indexOf('>해당 조건</h2>'));
  // one or two IDs are linked among the facts, so the record is reached without a cve_record Mention too
  const bare = factsOf(await (await page({ ...SSHOLE, mentions: [SSHOLE.mentions[0]] })).text());
  assert.match(bare, /<dt>CVE<\/dt><dd><a href="https:\/\/www\.cve\.org\/CVERecord\?id=CVE-2026-123158"[^>]*><span translate="no">CVE-2026-123158<\/span><span class="sr-only">/);
  // no publish time: the head row shows no date (first seen is among the facts, said as such)
  const unpublished = await (await page({ ...SSHOLE, published: undefined })).text();
  assert.doesNotMatch(unpublished.split('<p class="lead">')[0], /class="c-date"/);
  assert.match(factsOf(unpublished), /<dt>처음 확인<\/dt><dd><time datetime="2026-11-06T00:46:00.000Z">/);
});

test('no score and no exploit: the sign is dashed and says the score is pending, as on the Board', async () => {
  const unrated = { ...NOTICE, cvss: undefined };
  const ko = await (await page(unrated, 'ko', 'CVE-2026-55555')).text();
  assert.match(ko, /<span class="c-risk risk-notice loud unrated"><b class="word">참고<\/b> <small class="why unrated">점수 대기<\/small><\/span>/);
  assert.match(ko, /<span class="gauge unrated" role="img"/);
  assert.match(await (await page(unrated, 'en', 'CVE-2026-55555')).text(), /<small class="why unrated">Score pending<\/small>/);
  const exploited = await (await page({ ...SSHOLE, cvss: undefined })).text();
  assert.doesNotMatch(exploited, /class="why unrated"|loud unrated/); // the ring alone still says "CVSS 점수 대기"
  assert.match(exploited, /<small class="why kev">공격 발생<\/small>/);
});

test('public exploit code is a red line after the summary, as on the Board', async () => {
  const html = await (await page({ ...NOTICE, summary: { ...NOTICE.summary, poc_public: true } }, 'ko', 'CVE-2026-55555')).text();
  assert.match(html, /<p class="summary">[^<]*<\/p>\n<p class="kev">/);
  assert.doesNotMatch(await (await page({ ...SSHOLE, summary: { ...SSHOLE.summary, poc_public: true } })).text(), /<p class="kev">/); // attacked says more
});

test('source links open in a new tab and say so, as on the Board; the Board and language links stay in the tab', async () => {
  const html = await (await page(SSHOLE)).text();
  assert.match(html, /<a href="https:\/\/www.openssh.com\/txt\/release-9.9p2" target="_blank" rel="noopener noreferrer">OpenSSH 9.9p2 release notes<span class="sr-only"> \(새 탭에서 열림\)<\/span><\/a>/);
  assert.match(html, /<a href="https:\/\/www.cve.org\/CVERecord\?id=CVE-2026-123158" target="_blank" rel="noopener noreferrer">cve\.org</);
  assert.match(html, /<a class="btn" href="https:\/\/github.com\/dwamaker\/PatchTicker\/issues\/new\?[^"]*" target="_blank" rel="noopener noreferrer"><svg [^>]*aria-hidden="true">[\s\S]*?<\/svg><span>틀린 내용 알리기<\/span>/);
  assert.match(html, /<a class="btn" href="\/#i=CVE-2026-123158">/);
  assert.match(html, /<a class="mi" href="\/en\/i\/CVE-2026-123158" hreflang="en"/);
  assert.match(await (await page(SSHOLE, 'en')).text(), /<span class="sr-only"> \(opens in a new tab\)<\/span>/);
});

test('each tag links to the Board with that one filter, in the same tab, with a name that says so', async () => {
  const doc = { ...SSHOLE, summary: { ...SSHOLE.summary, devices: ['SonicWall TZ270', '<b>"x</b>'] } };
  const ko = tagsOf(await (await page(doc)).text());
  assert.deepEqual(ko.match(/<a [^>]*>/g), [
    '<a class="tag-btn" href="/#p=os%3Alinux" aria-label="현황판에서 Linux 사건 보기">',
    '<a class="tag-btn" href="/#p=openbsd%3Aopenssh" aria-label="현황판에서 OpenSSH 사건 보기">',
    '<a class="tag-btn" href="/#q=SonicWall+TZ270" aria-label="현황판에서 SonicWall TZ270 사건 보기">',
    '<a class="tag-btn" href="/#q=%3Cb%3E%22x%3C%2Fb%3E" aria-label="현황판에서 &lt;b&gt;&quot;x&lt;/b&gt; 사건 보기">',
  ]);
  assert.match(ko, /<span class="ln os" title="Linux"><span class="ln-t">Linux<\/span><\/span>/); // the Board's badges
  assert.match(ko, /<span class="ln" title="OpenSSH" style="--line:#[0-9a-f]{6};--line-ink:#[0-9a-f]{6}"><span class="ln-t">OpenSSH<\/span><\/span>/);
  assert.match(ko, />&lt;b&gt;&quot;x&lt;\/b&gt;<\/span>/);
  assert.doesNotMatch(ko, /target=|<b>/);
  assert.match(tagsOf(await (await page(doc, 'en')).text()), /aria-label="See OpenSSH Incidents on the Board"/);
});

test('past five tags the page shows the first four and folds the rest, as the Board row does (CVE-2024-36309 had 51)', async () => {
  const names = Array.from({ length: 7 }, (_, k) => `AMD Ryzen ${k + 1}000`);
  const many = { ...SSHOLE, summary: { ...SSHOLE.summary, products: names } }; // Linux + 7 Products: 8 tags
  for (const [lang, more] of [['ko', '나머지 4개 보기'], ['en', 'Show 4 more']]) {
    const [open, folded] = tagsOf(await (await page(many, lang)).text()).split('<details');
    assert.equal((open.match(/<a /g) || []).length, 4);
    assert.match(open, /<span class="ln-t">Linux<\/span>[\s\S]*AMD Ryzen 3000/); // operating systems first
    assert.equal((folded.match(/<a /g) || []).length, 4);
    assert.match(folded, new RegExp(`^ class="models"><summary>${more}</summary><a `));
  }
  const tags = tagsOf(await (await page({ ...SSHOLE, summary: { ...SSHOLE.summary, products: names.slice(0, 2) } })).text()); // Linux + 2
  assert.equal((tags.match(/<a /g) || []).length, 3);
  assert.doesNotMatch(tags, /<details/);
});

test('the English page is the English Summary, canonical to itself', async () => {
  const html = await (await page(SSHOLE, 'en')).text();
  assert.match(html, /<html lang="en">/);
  assert.match(html, /<link rel="canonical" href="https:\/\/patchticker.com\/en\/i\/CVE-2026-123158">/);
  assert.match(html, /<link rel="alternate" hreflang="x-default" href="https:\/\/patchticker.com\/en\/i\/CVE-2026-123158">/);
  assert.match(html, /<h1 class="title">OpenSSH sshd authentication bypass \(sshole\)<\/h1>/);
  assert.match(html, /<meta property="og:locale" content="en_US">/);
  assert.match(html, />Urgent</);
  assert.match(html, /Listed in CISA KEV/);
  assert.match(html, /<time datetime="2026-11-05T10:00:00.000Z">2026-11-05 10:00 UTC<\/time>/);
  assert.match(html.split('</header>')[0], /<summary class="btn lang" aria-label="Language: English">[\s\S]*?<span class="full">English<\/span><span class="short">EN<\/span><\/summary>/);
  assert.match(html.split('</header>')[0], /<a class="mi" href="\/i\/CVE-2026-123158" hreflang="ko" lang="ko">한국어<\/a>/);
});

test('where scripts run, the times show in the visitor zone, by the scripts the page policy allows by their hashes', async () => {
  const res = await page(SSHOLE);
  // the stored theme and text size in the head, then the times', then the two buttons'
  const scripts = [...(await res.text()).matchAll(/<script>([^<]*)<\/script>/g)].map((m) => m[1]);
  assert.equal(scripts.length, 3);
  assert.equal(scripts[2], COPY_SCRIPT);
  const script = scripts[1];
  // Besides its own scripts, only the Web Analytics beacon Cloudflare injects (as web/_headers allows on the Board).
  const csp = res.headers.get('content-security-policy');
  assert.equal(csp.match(/script-src ([^;]*)/)[1], `${scripts.map((s) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`).join(' ')} https://static.cloudflareinsights.com`);
  assert.equal(csp.match(/connect-src ([^;]*)/)[1], 'https://cloudflareinsights.com');
  assert.equal(csp.match(/font-src ([^;]*)/)?.[1], "'self'"); // board.css's self-hosted Pretendard
  // The visitor's zone by its name where the browser's locale has one (JST, EST), KST in Korea (no locale names it),
  // else its offset from UTC; never "GMT"
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone; // restored as it was: deleting TZ would keep the last
  try {
    const seen = {};
    for (const tz of ['Asia/Seoul', 'UTC', 'Asia/Kolkata', 'Asia/Tokyo', 'America/New_York', 'Europe/London']) {
      process.env.TZ = tz;
      const times = ['2026-11-05T10:00:00Z', 'not a date'].map((dateTime) => ({ dateTime, textContent: 'fixed' }));
      runInNewContext(script, { document: { querySelectorAll: () => times } });
      assert.equal(times[1].textContent, 'fixed'); // a time the browser cannot read keeps the server's text
      seen[tz] = times[0].textContent;
      // the Board writes it alike (a module of its own per zone: board.mjs keeps its zone's formatter)
      const { localTime } = await import(`../web/board.mjs?tz=${tz}`);
      assert.equal(localTime('2026-11-05T10:00:00Z'), seen[tz], tz);
    }
    assert.deepEqual([seen['Asia/Seoul'], seen.UTC, seen['Asia/Kolkata']], ['2026-11-05 19:00 KST', '2026-11-05 10:00 UTC', '2026-11-05 15:30 UTC+5:30']);
    for (const text of Object.values(seen)) assert.doesNotMatch(text, /GMT/, text);
  } finally {
    process.env.TZ = zone;
  }
  // the short notes keep the stored choices and have no times
  assert.deepEqual([...(await (await page(null)).text()).matchAll(/<script>([^<]*)<\/script>/g)].map((m) => m[1]), [scripts[0]]);
});

test('the header carries the logo home and the language switch; the panel ends with the Board and report buttons', async () => {
  const html = await (await page(SSHOLE)).text();
  const header = html.split('</header>')[0].split('<header class="top">')[1];
  assert.match(header, /<a class="home" href="\/"><svg viewBox="102 121 307 269" aria-hidden="true"><defs><linearGradient id="pt-logo-page"[\s\S]*?fill="url\(#pt-logo-page\)"\/><\/svg><span translate="no">Patch Ticker<\/span><\/a>/);
  assert.doesNotMatch(html, /viewBox="0 0 64 56"/); // the old mark (before 12-13) nowhere
  // The language menu: a details naming the page's language, its list linking this page in every language.
  assert.match(header, /<details class="langs"><summary class="btn lang" aria-label="언어: 한국어">[\s\S]*?<span class="full">한국어<\/span><span class="short">한<\/span><\/summary>/);
  assert.deepEqual(header.split('<ul>')[1].match(/<a [^>]*>[^<]*/g), ['<a class="mi" href="/i/CVE-2026-123158" hreflang="ko" lang="ko" aria-current="page">한국어',
    '<a class="mi" href="/en/i/CVE-2026-123158" hreflang="en" lang="en">English', '<a class="mi" href="/ja/i/CVE-2026-123158" hreflang="ja" lang="ja">日本語']);
  const share = html.split('<p class="share">')[1].split('</p>')[0];
  assert.deepEqual(share.match(/<a class="btn" href="[^"]*/g).map((a) => a.slice(21).split('?')[0]), ['/#i=CVE-2026-123158', 'https://github.com/dwamaker/PatchTicker/issues/new']);
  assert.doesNotMatch(share, /hreflang/); // the language switch is in the header
  assert.match(html, /<body class="page">/);
  // The Board's skip link (web/index.html .skip), first in the body, onto <main>, in the page's language
  assert.match(html, /<body class="page">\n<a class="skip" href="#content">본문으로 건너뛰기<\/a>\n<header /);
  assert.match(html, /<main class="wrap" id="content" tabindex="-1">/);
  for (const [lang, said] of [['en', 'Skip to the content'], ['ja', '本文へスキップ']]) {
    assert.match(await (await pageResponse(bucket({ 'pages/CVE-2026-123158.json': SSHOLE }), lang, 'CVE-2026-123158', NOW)).text(), new RegExp(`<a class="skip" href="#content">${said}</a>`));
  }
});

test('the Japanese page is the interface in Japanese with the English Summary, and names the English page canonical', async () => {
  const html = await (await page(SSHOLE, 'ja')).text();
  assert.match(html, /<html lang="ja">/);
  // Its text is the English page's, so search engines get the English address and no Japanese alternate.
  assert.match(html, /<link rel="canonical" href="https:\/\/patchticker.com\/en\/i\/CVE-2026-123158">/);
  assert.doesNotMatch(html, /<link rel="alternate" hreflang="ja"/);
  assert.match(html, /<link rel="alternate" hreflang="en" href="https:\/\/patchticker.com\/en\/i\/CVE-2026-123158">/);
  assert.match(html, /<meta property="og:locale" content="ja_JP">/);
  assert.match(html, /<h1 class="title">OpenSSH sshd authentication bypass \(sshole\)<\/h1>/); // the English Summary
  assert.match(html, />緊急</);
  assert.match(html, /CISA KEV 掲載/);
  assert.match(html, /<time datetime="2026-11-05T10:00:00.000Z">2026-11-05 19:00 JST<\/time>/);
  assert.match(html, /<span class="full">日本語<\/span>/);
});

test('a note (404) keeps the logo header but has no language switch', async () => {
  const html = await (await pageResponse(bucket({}), 'ko', 'CVE-2026-99999', NOW)).text();
  assert.match(html, /<header class="top"><div class="wrap"><a class="home" href="\/"><svg viewBox="102 121 307 269"[\s\S]*?Patch Ticker<\/span><\/a><\/div><\/header>/);
  assert.doesNotMatch(html, /hreflang|class="lang"/);
});

test('a 참고 page with a CVE is for sharing only: noindex', async () => {
  const html = await (await page(NOTICE, 'ko', 'CVE-2026-55555')).text();
  assert.match(html, /<meta name="robots" content="noindex">/);
  assert.match(html, />참고</);
  // A noindex page is in no hreflang set, and names no other page canonical (Google: do not mix the two)
  assert.doesNotMatch(html, /<link rel="alternate" hreflang=/);
  assert.match(html, /<link rel="canonical" href="https:\/\/patchticker.com\/i\/CVE-2026-55555">/);
  const ja = await (await page(NOTICE, 'ja', 'CVE-2026-55555')).text();
  assert.match(ja, /<meta name="robots" content="noindex">/);
  assert.doesNotMatch(ja, /rel="canonical"|<link rel="alternate" hreflang=/);
});

test('hostile text is escaped and only http(s) links are kept', async () => {
  const hostile = {
    ...SSHOLE, kev: false,
    mentions: [{ kind: 'advisory', url: 'javascript:alert(1)', title: 'click me' }, { kind: 'writeup', url: 'https://example.com/"><script>x</script>', title: '<img src=x onerror=alert(1)>' }],
    summary: { ...SSHOLE.summary, exploited: true, exploited_source: 'javascript:alert(2)', ko: { ...SSHOLE.summary.ko, title: '</title><script>alert(1)</script>', easy: '"><script>alert(3)</script>' } },
  };
  const html = await (await page(hostile)).text();
  assert.deepEqual(html.match(/<script(?! type="application\/ld\+json")|<img /gi), ['<script', '<script', '<script']); // the stored choices', the times' and the
                                                                                                                       // two buttons'
  const ld = /<script type="application\/ld\+json">([^<]*)<\/script>/.exec(html)[1]; // no '<' at all inside: it cannot close early
  assert.equal(JSON.parse(ld).headline, '</title><script>alert(1)</script>');
  assert.doesNotMatch(html, /javascript:/i);
  assert.match(html, /&lt;\/title&gt;&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /href="https:\/\/example.com\/&quot;&gt;&lt;script&gt;x&lt;\/script&gt;"/);
});

test('410 past 90 days from first seen, with the Board and the CVE record', async () => {
  const res = await page({ ...SSHOLE, first_seen: '2026-08-10T00:00:00Z' });
  assert.equal(res.status, 410);
  const html = await res.text();
  assert.match(html, /보관 기간이 지나 이 사건 페이지는/);
  assert.doesNotMatch(html, /href="\/#i=/); // its home instead: the Board holds it no more
  assert.match(html, /href="https:\/\/www.cve.org\/CVERecord\?id=CVE-2026-123158"/);
  assert.match(html, /noindex/);
  assert.equal((await page({ ...SSHOLE, first_seen: '2026-08-12T00:00:00Z' })).status, 200);
});

test('404 for an unknown slug, a malformed one (no store read) and an Incident that is not on the Board', async () => {
  const missing = await pageResponse(bucket({}), 'ko', 'CVE-2026-99999', NOW);
  assert.equal(missing.status, 404);
  // the notes run the theme script too, so they carry the pages' policy
  for (const res of [missing, note('en', 410, 'Gone.', []), note('ja', 503, 'Later.', [])]) assert.equal(res.headers.get('content-security-policy'), PAGE_CSP);
  reads.length = 0;
  assert.equal((await pageResponse(bucket({}), 'en', '../board/feed', NOW)).status, 404);
  assert.deepEqual(reads, []);
  const essay = { ...SSHOLE, id: 'https://news.ycombinator.com/item?id=77', cves: [], summary: { ...SSHOLE.summary, incident: false } };
  assert.equal((await page(essay, 'ko', 'hn-77')).status, 404);
  assert.equal((await page({ ...SSHOLE, summary: undefined })).status, 404);
});

// The Pipeline leaves this in place of an absorbed Incident's page.
const MOVED = { id: 'CVE-2026-1002', moved_to: 'CVE-2026-123158', moved_to_id: 'CVE-2026-123158', moved: '2026-11-08T00:00:00Z' };
const moved = (doc, target = SSHOLE, lang = 'ko') => pageResponse(bucket({ 'pages/CVE-2026-1002.json': doc, ...(target ? { 'pages/CVE-2026-123158.json': target } : {}) }), lang, 'CVE-2026-1002', NOW);

test('a merged Incident answers 301 to the survivor in the same language', async () => {
  const ko = await moved(MOVED);
  assert.equal(ko.status, 301);
  assert.equal(ko.headers.get('location'), 'https://patchticker.com/i/CVE-2026-123158');
  const en = await moved(MOVED, SSHOLE, 'en');
  assert.equal(en.status, 301);
  assert.equal(en.headers.get('location'), 'https://patchticker.com/en/i/CVE-2026-123158');
});

test('410 when the move or the survivor is past 90 days, unless the survivor is a kept page', async () => {
  const old = { ...SSHOLE, first_seen: '2026-08-10T00:00:00Z' };
  for (const [doc, target] of [[{ ...MOVED, moved: '2026-08-10T00:00:00Z' }, old], [MOVED, old]]) {
    const res = await moved(doc, target);
    assert.equal(res.status, 410);
    const html = await res.text();
    assert.match(html, /보관 기간이 지나 이 사건 페이지는/);
    assert.match(html, /noindex/);
  }
  assert.equal((await moved({ ...MOVED, moved: '2026-08-12T00:00:00Z' })).status, 301);
  // A survivor the sitemaps listed (its month's document) stays a year, so the move does too
  const keptStore = bucket({ 'pages/CVE-2026-1002.json': { ...MOVED, moved: '2026-08-10T00:00:00Z' }, 'pages/CVE-2026-123158.json': old,
    'sitemaps/2026-08.json': { 'CVE-2026-123158': { first_seen: '2026-08-10T00:00:00Z' } } });
  assert.equal((await pageResponse(keptStore, 'ko', 'CVE-2026-1002', NOW)).status, 301);
});

// A page the sitemaps listed lives a year, frozen and saying so; any other page ends at 90 days as before; a listed
// page ends at 365 days.
test('a listed page past 90 days stays a year with a frozen line; an unlisted one answers 410', async () => {
  const old = { ...SSHOLE, first_seen: '2026-08-10T00:00:00Z' };
  const month = { 'CVE-2026-123158': { first_seen: '2026-08-10T00:00:00Z' } };
  const res = await pageResponse(bucket({ 'pages/CVE-2026-123158.json': old, 'sitemaps/2026-08.json': month }), 'ko', 'CVE-2026-123158', NOW);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /<p class="caution frozen">이 기록은 2026-11-08 이후 갱신되지 않습니다\. 이후 수정 사항은 제조사 공지를 확인하세요\.<\/p>/);
  // its Board row is gone past 90 days: the button leads to the Board itself
  const frozenHtml = await (await pageResponse(bucket({ 'pages/CVE-2026-123158.json': old, 'sitemaps/2026-08.json': month }), 'ko', 'CVE-2026-123158', NOW)).text();
  assert.match(frozenHtml, /<p class="share"><a class="btn" href="\/"><svg [^]*?<\/svg><span>현황판으로 가기<\/span><\/a>/); // its list icon
  assert.doesNotMatch(frozenHtml, /href="\/#i=/);
  assert.equal((await pageResponse(bucket({ 'pages/CVE-2026-123158.json': old }), 'ko', 'CVE-2026-123158', NOW)).status, 410);
  assert.equal((await pageResponse(bucket({ 'pages/CVE-2026-123158.json': old, 'sitemaps/2026-08.json': month }), 'ko', 'CVE-2026-123158',
    Date.parse('2027-08-11T00:00:00Z'))).status, 410); // past 365 days
  const fresh = await (await pageResponse(bucket({ 'pages/CVE-2026-123158.json': SSHOLE }), 'ko', 'CVE-2026-123158', NOW)).text();
  assert.doesNotMatch(fresh, /class="caution frozen"/);
  reads.length = 0;
  await pageResponse(bucket({ 'pages/CVE-2026-123158.json': SSHOLE }), 'ko', 'CVE-2026-123158', NOW);
  assert.ok(!reads.some((k) => k.startsWith('sitemaps/'))); // a page within 90 days never reads the month
});

test('302 to the survivor on the Board while the survivor has no page yet', async () => {
  const story = { ...MOVED, moved_to: 'hn-77', moved_to_id: 'https://news.ycombinator.com/item?id=77' };
  for (const [doc, target] of [[MOVED, null], [MOVED, { ...SSHOLE, summary: undefined }], [story, null]]) {
    const res = await moved(doc, target, 'en');
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), `https://patchticker.com/en/#i=${encodeURIComponent(doc.moved_to_id)}`); // the English Board
    assert.match(res.headers.get('cache-control'), /public, max-age=300/);
  }
});

test('a moved document never renders as a page, and a malformed target is never read', async () => {
  reads.length = 0;
  const res = await moved({ ...MOVED, moved_to: '../board/feed' });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://patchticker.com/#i=CVE-2026-123158');
  assert.deepEqual(reads, ['pages/CVE-2026-1002.json']);
});

test('503 when the store cannot be read', async () => {
  const res = await pageResponse({ get: async () => { throw new Error('R2 down'); } }, 'ko', 'CVE-2026-123158', NOW);
  assert.equal(res.status, 503);
  assert.equal(res.headers.get('cache-control'), null);
  assert.match(await res.text(), /patchticker.com/);
});

test('503, never a runtime error or half a page, for a document the page cannot use', async () => {
  for (const doc of [{ ...SSHOLE, mentions: undefined }, { ...SSHOLE, cves: 'CVE-2026-123158' }, { ...MOVED, moved_to_id: undefined }]) {
    const res = await page(doc, 'ko', 'CVE-2026-1002');
    assert.equal(res.status, 503);
    assert.match(await res.text(), /지금은 사건 페이지를 불러올 수 없습니다/);
  }
});

test('expired, missing and moved answers carry a short cache time too, a 404 the shortest', async () => {
  const age = async (res) => Number(/max-age=(\d+)/.exec(res.headers.get('cache-control'))[1]);
  assert.equal(await age(await page({ ...SSHOLE, first_seen: '2026-08-10T00:00:00Z' })), 300);
  assert.equal(await age(await pageResponse(bucket({}), 'ko', 'CVE-2026-99999', NOW)), 60);
  assert.equal(await age(await pageResponse(bucket({}), 'ko', '../x', NOW)), 60);
  assert.equal(await age(await moved(MOVED)), 300);
});

test('the edge cache keeps 200, 301, 302, 404 and 410 answers, never a 503', async () => {
  const stored = [];
  const saved = globalThis.caches;
  globalThis.caches = { default: { match: async () => undefined, put: async (req, res) => { stored.push(res.status); } } };
  try {
    for (const status of [200, 301, 302, 404, 410, 503]) {
      const pending = [];
      const res = await cached({ request: new Request('https://patchticker.com/i/x'), waitUntil: (p) => pending.push(p) }, async () => new Response(null, { status }));
      await Promise.all(pending);
      assert.equal(res.status, status);
    }
  } finally {
    globalThis.caches = saved;
  }
  assert.deepEqual(stored, [200, 301, 302, 404, 410]);
});

// HEAD (link checkers, feed validators, preview bots): every entry file answers it as GET does, without the body.
// Without a HEAD handler Pages served index.html for it: 200, text/html, for a feed, a sitemap or an unknown slug.
const entry = async (path) => (await import(`../functions/${path}`));
const context = (url, method, docs, params = {}) => ({ request: new Request(url, { method }), env: { DATA: bucket(docs) }, params, waitUntil: () => {} });
async function headLikeGet(path, url, docs, params) {
  const fn = await entry(path);
  const get = await fn.onRequestGet(context(url, 'GET', docs, params));
  const head = await fn.onRequestHead(context(url, 'HEAD', docs, params));
  assert.equal(head.status, get.status, url);
  assert.deepEqual([...head.headers], [...get.headers], url);
  assert.equal(await head.text(), '', url);
  return get;
}

test('HEAD answers as GET does, without the body, on every function', async () => {
  const today = new Date().toISOString(); // the entry files render at the real time
  const live = { ...SSHOLE, first_seen: today };
  const feed = { 'board/feed.json': { incidents: [live] } };
  for (const [path, url] of [['feed.xml.js', 'https://patchticker.com/feed.xml'], ['en/feed.xml.js', 'https://patchticker.com/en/feed.xml']]) {
    const get = await headLikeGet(path, url, feed);
    assert.equal(get.status, 200);
    assert.match(get.headers.get('content-type'), /xml/);
  }
  const sitemap = await headLikeGet('sitemaps/[name].js', 'https://patchticker.com/sitemaps/incidents-0.xml',
    { 'sitemap.json': { pages: { 'CVE-2026-123158': { first_seen: today, changed: today } } } }, { name: 'incidents-0.xml' });
  assert.equal(sitemap.status, 200);
  assert.match(await sitemap.text(), /CVE-2026-123158/);
  const docs = { 'pages/CVE-2026-123158.json': live, 'pages/CVE-2026-1002.json': { ...MOVED, moved: today } };
  for (const [path, url, name, status] of [
    ['i/[slug].js', 'https://patchticker.com/i/CVE-2026-123158', 'CVE-2026-123158', 200],
    ['en/i/[slug].js', 'https://patchticker.com/en/i/CVE-2026-123158', 'CVE-2026-123158', 200],
    ['i/[slug].js', 'https://patchticker.com/i/CVE-2026-99999', 'CVE-2026-99999', 404],
    ['i/[slug].js', 'https://patchticker.com/i/CVE-2026-1002', 'CVE-2026-1002', 301],
  ]) assert.equal((await headLikeGet(path, url, docs, { slug: name })).status, status, url);
  assert.equal((await headLikeGet('feed.xml.js', 'https://patchticker.com/feed.xml', {})).status, 503); // Retry-After too
});

test('a HEAD shares the cache entry of a GET, and never stores a bodiless answer', async () => {
  // As the Workers Cache API: put() refuses anything but GET, match() finds GETs only.
  const store = new Map();
  const saved = globalThis.caches;
  globalThis.caches = { default: {
    match: async (req) => (req.method === 'GET' ? store.get(req.url)?.clone() : undefined),
    put: async (req, res) => { if (req.method !== 'GET') throw new TypeError('Cannot cache a non-GET request'); store.set(req.url, res); },
  } };
  try {
    let renders = 0;
    const render = async () => { renders += 1; return new Response('<rss/>', { headers: { 'content-type': 'application/rss+xml' } }); };
    const ask = async (method) => {
      const pending = [];
      const res = await cached({ request: new Request('https://patchticker.com/feed.xml', { method }), waitUntil: (p) => pending.push(p) }, render);
      await Promise.all(pending);
      return res;
    };
    assert.equal(await (await ask('HEAD')).text(), '');
    assert.equal(await (await ask('GET')).text(), '<rss/>'); // what the HEAD stored is the full answer
    assert.equal(await (await ask('HEAD')).text(), '');
    assert.equal(renders, 1);
    assert.equal((await ask('HEAD')).headers.get('content-type'), 'application/rss+xml');
  } finally {
    globalThis.caches = saved;
  }
});

test('a group page shows every CVE in one block, with the Summary\'s line else the record\'s', async () => {
  const cves = Array.from({ length: 14 }, (_, n) => `CVE-2026-${1000 + n}`);
  const lines = [{ cve: cves[0], text: '첫 번째 줄' }];
  const group = { ...SSHOLE, cves, cve_texts: { [cves[1]]: 'Record <b>text</b>', [cves[13]]: 'Last one' },
    summary: { ...SSHOLE.summary, ko: { ...SSHOLE.summary.ko, cve_lines: lines } } };
  const html = await (await page(group)).text();
  const block = linesOf(html);
  assert.match(block, /^포함된 CVE 14건<span class="sr-only">/); // every CVE
  assert.match(block, /<ul class="cve-lines"><li><strong translate="no"><a href="https:\/\/www\.cve\.org\/CVERecord\?id=CVE-2026-1000"[^>]*>CVE-2026-1000<\/a><\/strong> 첫 번째 줄<\/li>/);
  assert.match(block, />CVE-2026-1001<\/a><\/strong> Record &lt;b&gt;text&lt;\/b&gt;<\/li>/); // escaped
  assert.match(block, />CVE-2026-1013<\/a><\/strong> Last one<\/li>/);
  assert.match(block, /<summary>11건 더 보기<\/summary>/); // three in view
  assert.match(block, />CVE-2026-1002<\/a><\/strong><\/li>/); // a CVE with no line keeps its id, in the block
});

// Five conditions in view, the rest folded, and past twelve CVEs a line under them says where the others are; a CVE whose own
// line has not come says so beside its score.
test('a big group folds its conditions past five, points below, and marks a CVE whose condition is awaited', async () => {
  const cves = Array.from({ length: 14 }, (_, n) => `CVE-2026-${1000 + n}`);
  const ko = { ...SSHOLE.summary.ko, conditions: cves.slice(0, 7).map((cve, n) => `${cve}: 조건 ${n}`), cve_lines: cves.slice(0, 13).map((cve) => ({ cve, text: '줄' })) };
  const group = { ...SSHOLE, lines_pending: true, cves, cve_texts: { [cves[13]]: 'A flaw.' }, summary: { ...SSHOLE.summary, ko } };
  const html = await (await page(group)).text();
  const [, open, folded] = html.split('<ul class="cond-list">').map((part) => part.split('</ul>')[0]);
  assert.deepEqual([open, folded].map((list) => list.match(/조건 \d/g)), [['조건 0', '조건 1', '조건 2', '조건 3', '조건 4'], ['조건 5', '조건 6']]);
  assert.match(html, /<summary>2개 더 보기<\/summary>/);
  assert.match(html, /<p class="cond-note">나머지 CVE 조건은 하단에서 확인하세요<\/p>/);
  assert.match(linesOf(html), />CVE-2026-1013<\/a><\/strong> <span class="orig nw">조건 대기중입니다<\/span> A flaw\./);
  assert.equal(html.split('조건 대기중입니다').length, 2); // the one CVE with no line
});

// Three groups with the keys the Pipeline adds (tests/fixtures/board/step4-groups.json).
const STEP4 = JSON.parse(readFileSync(new URL('./fixtures/board/step4-groups.json', import.meta.url), 'utf8')).groups.map((g) => g.full);
const KEV_LINK = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const before = (i) => {
  const { cve_scores, kev_cves, top_cve, ...rest } = i;
  const { exploited_cves, ...summary } = i.summary;
  return { ...rest, summary };
};
const cveSection = linesOf;

test('the score names its CVE in a group and not in a one-CVE Incident', async () => {
  const [chrome] = STEP4;
  const ko = await (await page(chrome, 'ko', chrome.id)).text();
  assert.match(ko, /aria-label="CVSS 9\.6 · CVE-2026-125345의 점수"/);
  assert.match(factsOf(ko), /<dt>점수<\/dt><dd>CVSS 9\.6 · <span translate="no">CVE-2026-125345<\/span><\/dd>/);
  const en = await (await page(chrome, 'en', chrome.id)).text();
  assert.match(factsOf(en), /<dt>Score<\/dt><dd>CVSS 9\.6 · <span translate="no">CVE-2026-125345<\/span><\/dd>/);
  const one = await (await page({ ...SSHOLE, top_cve: 'CVE-2026-123158', cve_scores: { 'CVE-2026-123158': { cvss: 9.8, vector: 'CVSS:3.1/AV:N' } } })).text();
  assert.doesNotMatch(one, /의 점수/);
});

// The score's text is in the row's own ink, coloured by neither the level nor the band (the ring alone carries the
// band), and the judgment words in the sentences stay in their own ink.
test("no rule colours the score's text by the level or the band, nor the judgment words", () => {
  const css = readFileSync(new URL('../web/board.css', import.meta.url), 'utf8');
  assert.doesNotMatch(css, /score-text/);
  for (const [, selector, body] of css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]*)\{([^{}]*)\}/g)) {
    if (/\.facts\b/.test(selector)) assert.ok(!/(risk-|sev-)/.test(selector) || !/(^|[;\s])color:/.test(body), selector);
  }
  assert.doesNotMatch(css, /\.judge \{ color/);
  assert.match(css, /\.details \.detail-group \.judge \{\s*font-weight: 600;\s*color: inherit;\s*\}/);
});

test('only the exploited CVE wears the mark, with the KEV link, and the reason names it', async () => {
  const [chrome] = STEP4;
  for (const [lang, word, listed] of [['ko', '공격 발생', 'CISA KEV 등재'], ['en', 'Attacked', 'Listed in CISA KEV']]) {
    const html = await (await page(chrome, lang, chrome.id)).text();
    const cves = cveSection(html);
    assert.equal(cves.match(/class="kev"/g).length, 1, lang);
    assert.match(cves, new RegExp(`^[^]*?<li><strong translate="no"><a href="https://www.cve.org/CVERecord[?]id=CVE-2026-125350"[^]*?</strong>[^<]*(<span class="cve-src">[^<]*</span> · )?<span class="cve-src"><span class="kev">${word}</span> <a href="${KEV_LINK}"[^>]*><span class="sr-only">[^<]*</span>CISA KEV<`)); // the Lead first
    assert.match(factsOf(html), new RegExp(`<dd>${listed} <span class="nw">· 2026-11-10</span> <span class="nw" translate="no">· CVE-2026-125350</span></dd>`));
  }
  // An attack the Summary's source names: its own link beside the CVE.
  const [, , fortios] = STEP4;
  const told = { ...fortios, summary: { ...fortios.summary, exploited: true, exploited_source: 'https://example.com/attacks', exploited_cves: ['CVE-2026-126255'] } };
  const cves = cveSection(await (await page(told, 'en', told.id)).text());
  assert.match(cves, /CVE-2026-126255<\/a><\/strong>[^]*?<span class="kev">Attacked<\/span> <a href="https:\/\/example\.com\/attacks"[^>]*><span class="sr-only">[^<]*<\/span>example\.com</);
});

// Each attacked CVE beside its own KEV day; board.mjs attackedParts, the Board's opened row the same.
test('the attack row gives each attacked CVE its own KEV day, and the timeline no second one', async () => {
  const [first, second, third] = ['CVE-2026-139968', 'CVE-2026-144980', 'CVE-2026-154040'];
  const doc = { ...SSHOLE, id: second, cves: [first, second, third], kev_date: '2026-12-23', kev_cves: { [second]: '2026-12-23', [first]: '2026-12-28' },
    timeline: [{ point: 'kev_listed', date: '2026-12-23' }] };
  const day = (d) => `<span class="nw">· ${d}</span>`;
  const id = (c, dot = '') => `<span class="nw" translate="no">${dot}${c}</span>`;
  const attacked = async (extra, lang) => factsOf(await (await page({ ...doc, ...extra }, lang, second)).text());
  for (const [lang, word, listed] of [['ko', '공격 발생', 'CISA KEV 등재'], ['en', 'Attacked', 'Listed in CISA KEV'], ['ja', '攻撃確認済み', 'CISA KEV 掲載']]) {
    const two = await attacked({}, lang);
    assert.ok(two.includes(`<dt>${word}</dt><dd>${listed} ${day('2026-12-28')}\u00a0${id(first)} ${day('2026-12-23')}\u00a0${id(second)}</dd>`), `${lang}: ${two}`);
    assert.ok(!two.includes(`<dt>${listed}</dt>`), lang); // the timeline's step
    const same = await attacked({ kev_cves: { [second]: '2026-12-23', [first]: '2026-12-23' } }, lang);
    assert.ok(same.includes(`<dd>${listed} ${day('2026-12-23')} ${id(first, '· ')}, ${id(second)}</dd>`), `${lang}: ${same}`);
    const old = await attacked({ kev_cves: undefined }, lang);
    assert.ok(old.includes(`<dd>${listed} ${day('2026-12-23')}</dd>`), `${lang}: ${old}`);
  }
  const told = await attacked({ kev_cves: { [second]: '2026-12-23' }, summary: { ...SSHOLE.summary, exploited: true, exploited_source: 'https://example.com/attacks', exploited_cves: [third] } }, 'ko');
  assert.ok(told.includes(`<dd>CISA KEV 등재 ${day('2026-12-23')}\u00a0${id(second)} ${id(third, '· ')}</dd>`), told);
  // a day is source text: escaped
  assert.ok((await attacked({ kev_cves: { [first]: '<b>', [second]: '2026-12-23' } }, 'ko')).includes('· &lt;b&gt;</span>'));
});

test('a document without the per-CVE keys shows no CVE beside the score and no mark', async () => {
  for (const doc of STEP4.map(before)) {
    const html = await (await page(doc, 'ko', doc.id)).text();
    assert.doesNotMatch(html, /의 점수/, doc.id);
    assert.doesNotMatch(cveSection(html), /class="kev"/, doc.id);
    assert.doesNotMatch(factsOf(html), /<span class="nw" translate="no">· CVE-/, doc.id); // no attacked CVE named
  }
});

// The Public date among the times, and the other Incidents link under the Mitigation. The counts come from
// board/others.json, read beside the page document.
const OTHERS = { since: '2026-10-10T12:00:00Z', counts: { 'openbsd:openssh': 5 } };
const withOthers = (doc, lang, others) => pageResponse(bucket({ 'pages/CVE-2026-123158.json': doc, 'board/others.json': others }), lang, 'CVE-2026-123158', NOW);

test('the page shows the Public date among the facts and links the product\'s other Incidents after the conditions', async () => {
  const doc = { ...SSHOLE, public_date: '2026-10-30' };
  const ko = await (await withOthers(doc, 'ko', OTHERS)).text();
  // Section titles are headings, so heading navigation reaches 대처법, 요약 and the rest; the page's one h1 stays.
  assert.match(ko, /<h2 class="sec-head">대처법<\/h2>/);
  assert.equal(ko.match(/<h1\b/g).length, 1);
  assert.match(factsOf(ko), /<dt>공개일<\/dt><dd>2026-10-30<\/dd>/);
  assert.match(ko, /<h2 class="sec-head">관련 사건<\/h2><p class="others"><a href="\/#p=openbsd%3Aopenssh">최근 30일 동안 이 제품의 다른 사건 4건<\/a><\/p>/);
  const en = await (await withOthers(doc, 'en', OTHERS)).text();
  assert.match(en, /<dt>Public date<\/dt><dd>2026-10-30<\/dd>/);
  assert.match(en, />4 other Incidents of this product in the last 30 days<\/a>/);
});

// The vendor spellings are the uploaded vendors.json at the bucket's root, the site's own copy gone. Without it a
// page would name Products otherwise than /api/check and the Publisher key them: it fails closed, as an unreadable
// store.
test('an Incident page names Products with the uploaded vendors.json, and answers 503 without it', async () => {
  const doc = { ...SSHOLE, products: [{ id: 'acme_corp:thing', name: 'Thing' }], summary: { ...SSHOLE.summary, products: [] } };
  const at = (vendors) => ({ get: async (key) => (key === 'pages/CVE-2026-123158.json' ? { text: async () => JSON.stringify(doc) }
    : key === 'vendors.json' && vendors ? { text: async () => JSON.stringify(vendors) } : null) });
  const named = await pageResponse(at({ acme_corp: 'Acme Widgets' }), 'en', 'CVE-2026-123158', NOW);
  assert.equal(named.status, 200);
  assert.match(await named.text(), /Acme Widgets Thing/);
  for (const vendors of [null, ['acme']]) assert.equal((await pageResponse(at(vendors), 'en', 'CVE-2026-123158', NOW)).status, 503);
});

test('the page reads the counts once, and a missing or broken counts document only drops the link', async () => {
  reads.length = 0;
  await withOthers(SSHOLE, 'ko', OTHERS);
  // then the linked product's check document and the day's list read side by side after the page, so in no fixed
  // order
  assert.deepEqual([reads[0], ...reads.slice(1).sort()], ['pages/CVE-2026-123158.json', 'board/others.json', 'check/p/3e96ab9cc2cec1ca.json', 'epss/CVE-2026-123158.json', 'lists/d/2026-11-06.json', 'vendors.json']);
  const broken = { get: async (key) => (key === 'board/others.json' ? { text: async () => '{not json' } : { text: async () => JSON.stringify(SSHOLE) }) };
  const failing = { get: async (key) => { if (key === 'board/others.json') throw new Error('R2 down'); return { text: async () => JSON.stringify(SSHOLE) }; } };
  for (const store of [bucket({ 'pages/CVE-2026-123158.json': SSHOLE }), broken, failing]) {
    const res = await pageResponse(store, 'ko', 'CVE-2026-123158', NOW);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /OpenSSH sshd 인증 우회/);
    assert.doesNotMatch(html, /다른 사건/);
  }
});

test('a page without the new keys, or with unreadable ones, shows neither line', async () => {
  for (const [doc, others] of [[SSHOLE, undefined], [{ ...SSHOLE, public_date: '2026-10-30T00:00:00Z' }, { ...OTHERS, counts: { 'openbsd:openssh': 1 } }]]) {
    const html = await (await withOthers(doc, 'ko', others)).text();
    assert.doesNotMatch(html, /공개일|다른 사건/);
  }
});

// A group's condition of some CVEs only opens with their ids; the page shows them as a mark.
test('a group\'s condition shows the ids it holds for as a mark before its text, and an entry without them as today', async () => {
  const group = { ...SSHOLE, cves: ['CVE-2026-123158', 'CVE-2026-123159', 'CVE-2026-123160'],
    summary: { ...SSHOLE.summary, en: { ...SSHOLE.summary.en, conditions: [
      'CVE-2026-123159, CVE-2026-123160: the renderer process must first be compromised', 'Windows: version 11',
      'CVE-2026-999999: an id not of this Incident'] } } };
  const html = await (await page(group, 'en')).text();
  const conditions = html.split('<ul class="cond-list">')[1].split('</ul>')[0];
  assert.match(conditions, /<li><span class="cve-src" translate="no">CVE-2026-123159<\/span>, <span class="cve-src" translate="no">CVE-2026-123160<\/span> the renderer process must first be compromised<\/li>/);
  assert.match(conditions, /<li>Windows: version 11<\/li>/);
  assert.match(conditions, /<li>CVE-2026-999999: an id not of this Incident<\/li>/);
});

// The distribution rows in 세부 정보's 수정 현황, grouped by distribution, with the credit line under them
// (fixtures/board/distro-case.json); the fold under the links went.
const DISTRO = JSON.parse(readFileSync(new URL('./fixtures/board/distro-case.json', import.meta.url), 'utf8'));
// 수정 현황's distribution block
const distroOf = (html) => { const at = html.indexOf('<div class="distro">'); return at < 0 ? '' : html.slice(at, html.indexOf('</div>', at) + 6); };

test('the page shows the distribution groups in 수정 현황, the credit line under them, in both languages', async () => {
  const doc = { ...SSHOLE, distro_rows: DISTRO.one.distro_rows, distro_credits: DISTRO.one.distro_credits };
  const html = await (await page(doc, 'ko')).text();
  assert.doesNotMatch(html, /<details class="models"><summary>배포판별 패키지/); // the separate fold is gone
  const ko = distroOf(html);
  // two packages: the lead names them, each release its package; three rows stand open, no fold
  assert.ok(html.includes('<p class="detail-text">배포판별 openssh, openssh-ssh1 패키지:</p><div class="distro"><span class="sr-only">'));
  assert.match(ko, /<p class="dg-name">Ubuntu <span class="dg-state">· 수정 계획 없음 1건<\/span><\/p><dl class="dg-rows multi">/);
  assert.match(ko, /<dt><a href="https:\/\/ubuntu.com\/security\/CVE-2026-123158"[^>]*>24.04 LTS · openssh<\/a><\/dt><dd class="quiet">영향 없음<\/dd>/);
  assert.match(ko, /<dt><a [^>]*>24.04 LTS · openssh-ssh1<\/a><\/dt><dd class="quiet">수정 계획 없음<\/dd>/);
  assert.match(ko, /<p class="dg-name">Alpine <span class="dg-state">· 수정됨<\/span><\/p>.*>3.24 · openssh<\/a><\/dt><dd><span class="nw" translate="no">10\.3_p1-r2<\/span>에서 수정됨<\/dd><\/dl>/);
  // the credit line: each source with its licence a unit, the licence bound to its brackets, " · " opening every unit
  // after the first
  assert.match(ko, /<\/dl><p class="credits"><span class="cr"><span class="src">출처: <a href="https:\/\/security-tracker.debian.org\/tracker\/"[^>]*>Debian Security Tracker<\/a><\/span>/);
  assert.match(ko, /<span class="src"><span class="sep"> · <\/span><a [^>]*>Ubuntu Security Notices \(Canonical\)<\/a> <span class="nw">\(<a href="https:\/\/creativecommons.org\/licenses\/by-sa\/4.0\/"[^>]*>CC BY-SA 4.0<\/a>\)<\/span><\/span><\/span><\/p><\/div>$/);
  // its text as before: "출처: A · B (licence)"
  assert.match(ko.replace(/<[^>]+>/g, ''), /출처: Debian Security Tracker · Ubuntu Security Notices \(Canonical\) \(CC BY-SA 4\.0\)$/);
  assert.doesNotMatch(ko, /cve-src|<details/); // one CVE: no ids on a row; under seven rows: no fold
  const en = distroOf(await (await page(doc, 'en')).text());
  assert.match(en, /<dd class="quiet">will not be fixed<\/dd>/);
  assert.match(en, /<p class="credits"><span class="cr"><span class="src">Sources: /);
});

test('from seven rows each group is a native details, the one or two with a not-fixed row open', async () => {
  const dr = (distro, label, state) => ({ distro, label, package: 'openssh', state, ...(state === 'fixed' ? { version: '1.0-1' } : {}) });
  const rows = [dr('Debian', 'Debian 13 (trixie)', 'fixed'), dr('Debian', 'Debian 12 (bookworm)', 'fixed'), dr('Ubuntu', 'Ubuntu 24.04 LTS', 'not_fixed'),
    dr('Ubuntu', 'Ubuntu 22.04 LTS', 'not_fixed'), dr('Alpine', 'Alpine 3.24', 'fixed'), dr('Alpine', 'Alpine 3.23', 'fixed'), dr('Alpine', 'Alpine 3.22', 'fixed')];
  const html = await (await page({ ...SSHOLE, distro_rows: rows }, 'ko')).text();
  const ko = distroOf(html);
  assert.deepEqual([...ko.matchAll(/<details class="models dg"( open)?><summary>([^<]*) <span class="dg-state">· ([^<]*)<\/span><\/summary>/g)].map((m) => [m[2], m[3], Boolean(m[1])]),
    [['Ubuntu', '아직 수정 안 됨 2건', true], ['Debian', '수정됨', false], ['Alpine', '수정됨', false]]);
  assert.match(ko, /<dt>24.04 LTS<\/dt><dd class="nf">아직 수정 안 됨<\/dd>/); // no tracker page: the release as text
  assert.doesNotMatch(ko, /class="credits"/); // no credits given: no line
  // 대처법's last line names it (the Summary has a mitigation)
  assert.match(html, /<p>아직 수정되지 않은 배포판 패키지가 있습니다: Ubuntu\.<\/p>(<p class="official">[^\n]*<\/p>)?\n<h2 class="sec-head">요약<\/h2>/);
});

test('a grouped Incident\'s rows keep each differing version with the ids it holds for', async () => {
  const doc = { ...SSHOLE, cves: DISTRO.group.cves, distro_rows: DISTRO.group.distro_rows, distro_credits: DISTRO.group.distro_credits };
  const en = distroOf(await (await page(doc, 'en')).text());
  assert.match(en, /<dd>fixed in <span class="nw" translate="no">6\.1\.192-1<\/span> <span class="cve-src" translate="no">CVE-2026-99218<\/span><\/dd>/);
  assert.match(en, /<dd>fixed in <span class="nw" translate="no">6\.1\.76-1<\/span> <span class="cve-src" translate="no">CVE-2024-1086<\/span><\/dd>/);
  assert.match(en, />22.04 LTS · linux-hwe-6\.2<\/a><\/dt><dd class="quiet">will not be fixed<\/dd>/); // holds for both: no ids
  assert.match(en, /^<div class="distro"><span class="sr-only">[^<]*<\/span><p class="dg-name">Ubuntu <span class="dg-state">· 1 not fixed yet<\/span>/); // the not-fixed first
});

// EPSS read from epss/<slug>.json beside the page when it is asked for; FIRST named in the notices. EPSS and the
// catalog's fields are sentences of 세부 정보, right under the Summary, in the server's HTML; the table keeps CVE, score,
// attack and timeline. the section's HTML after its head (one line of the page), and its groups by label as their
// text
const detailsOf = (html) => (html.split(/<h2 class="sec-head">(?:세부 정보|Details|詳細)<\/h2>/)[1] || '').split('\n')[0];
const groupsOf = (html) => [...detailsOf(html).matchAll(/<div class="detail-group"><h3 class="detail-label">([^<]*)<\/h3>(.*?)<\/div>(?=<div|$)/g)].map((m) => `${m[1]}: ${m[2]}`);
// 수정 현황, a section of its own right under 요약: its HTML
const fixOf = (html) => /<h2 class="sec-head">요약<\/h2><p class="summary">[^\n]*<\/p>\n<h2 class="sec-head">수정 현황<\/h2><div class="detail-group">(.*)<\/div>\n/.exec(html)?.[1] || '';
test('the page says EPSS from its own file and the catalog\'s fields as sentences under the Summary', async () => {
  const doc = { ...SSHOLE, kev_fields: { 'CVE-2026-123158': { ransomware: 'Known', due: '2026-11-28', action: 'Apply mitigations per vendor instructions.' } } };
  const epss = { model_version: 'v2026.06.15', score_date: '2026-12-02T12:00:21Z', cves: { 'CVE-2026-123158': { epss: '0.94501', percentile: '0.99912' } } };
  const res = await pageResponse(bucket({ 'pages/CVE-2026-123158.json': doc, 'epss/CVE-2026-123158.json': epss }), 'ko', 'CVE-2026-123158', NOW);
  const html = await res.text();
  const facts = factsOf(html);
  assert.doesNotMatch(facts, /EPSS|조치 기한/);
  // the catalog's Known also ends the 공격 발생 row; the sentence stays
  assert.match(facts, /<dt>공격 발생<\/dt><dd>CISA KEV 등재 <span class="nw">· 2026-11-07<\/span> <span class="nw">· 랜섬웨어 악용 확인<\/span><\/dd>/); // never "확인" alone
  // the exploitation group a list of its sentences, its values strong
  assert.deepEqual(groupsOf(html), [
    '악용 위험: <ul class="detail-list"><li><span class="nw" translate="no">2026-12-02</span> FIRST EPSS 기준 30일 내 악용 예측 확률은 <strong>94.50%</strong>(백분위 99.9)입니다.</li>'
    + '<li>CISA KEV 목록에서 <strong>랜섬웨어 악용 사례가 확인된</strong> 취약점입니다.</li>'
    + '<li>CISA가 미국 연방 기관에 정한 조치 기한은 <strong><span class="nw" translate="no">2026-11-28</span></strong>입니다.</li></ul>']);
  // The counts head the links' section instead
  assert.ok(html.includes('<h2 class="sec-head" id="refs">참고 자료 · 보안 공지 1건 · 보호나라 공지 1건</h2>\n<p class="lead">'));
  // The one official notice under 대처법, named as the Lead names it
  assert.match(html, /<p class="official"><a href="https:\/\/www\.openssh\.com\/[^"]*"[^>]*>공식 공지 읽기 · openssh\.com/);
  for (const [lang, tag] of [['en', 'Listed in CISA KEV <span class="nw">· 2026-11-07</span> <span class="nw">· Known ransomware use</span>'], ['ja', 'CISA KEV 掲載 <span class="nw">· 2026-11-07</span> <span class="nw">· ランサムウェア悪用確認</span>']]) {
    const other = await (await pageResponse(bucket({ 'pages/CVE-2026-123158.json': doc }), lang, 'CVE-2026-123158', NOW)).text();
    assert.ok(factsOf(other).includes(`<dd>${tag}</dd>`), lang);
  }
  const unknown = { ...doc, kev_fields: { 'CVE-2026-123158': { ransomware: 'Unknown' } } };
  assert.doesNotMatch(factsOf(await (await page(unknown)).text()), /랜섬웨어/); // Unknown: the row as before
  // 대처법, 요약, 해당 조건, then 세부 정보
  const at = (head) => html.indexOf(`>${head}</h2>`);
  assert.ok(at('대처법') < at('요약') && at('요약') < at('해당 조건') && at('해당 조건') < at('세부 정보') && at('대처법') > 0, String(['대처법', '요약', '해당 조건', '세부 정보'].map(at)));
  assert.doesNotMatch(html, /Apply mitigations/); // the required action: not shown
  assert.match(licensesHtml('ko'), /FIRST/); // the attribution among the notices
  assert.ok(reads.includes('epss/CVE-2026-123158.json'));
  // no file, or a file with no value: no line, and the page answers as before
  const bare = await (await page(SSHOLE)).text();
  assert.doesNotMatch(bare, /EPSS|랜섬웨어/);
  const nothing = { ...SSHOLE, products: [], summary: { ...SSHOLE.summary, products: [], platforms: [] }, mentions: SSHOLE.mentions.filter((m) => m.kind === 'cve_record') };
  assert.doesNotMatch(await (await page(nothing)).text(), /세부 정보/); // no sentence: no section
  const none = await pageResponse(bucket({ 'pages/CVE-2026-123158.json': SSHOLE, 'epss/CVE-2026-123158.json': { ...epss, cves: {} } }), 'en', 'CVE-2026-123158', NOW);
  assert.equal(none.status, 200);
  assert.doesNotMatch(factsOf(await none.text()), /EPSS/);
  const broken = { get: async (key) => (key === 'epss/CVE-2026-123158.json' ? { text: async () => '{' } : bucket({ 'pages/CVE-2026-123158.json': SSHOLE }).get(key)) };
  assert.equal((await pageResponse(broken, 'en', 'CVE-2026-123158', NOW)).status, 200); // unreadable: left out, never a 503
});

// The shown score's vector as a list and the CNA's CWE as a sentence of 세부 정보, the record's English CWE text marked
// English on the other pages; none in the table.
test("the page says the shown score's vector as a list and the record's CWE as a sentence, the English text marked", async () => {
  const vector = { by: 'x', version: '3.1', score: 9.8, parts: { A: 'H', AC: 'L', AV: 'N', C: 'H', I: 'H', PR: 'N', S: 'U', UI: 'N' } };
  const doc = { ...SSHOLE, cve_facts: { 'CVE-2026-123158': { vectors: [vector], cwes: [{ cweId: 'CWE-287', description: 'CWE-287 Improper <Authentication>', lang: 'en', type: 'CWE' }] } } };
  const html = await (await page(doc)).text();
  assert.doesNotMatch(factsOf(html), /공격 조건|영향|CWE/);
  const strongs = (x) => `<strong class="judge">${x}</strong>`;
  assert.deepEqual(groupsOf(html), ['공격 특성: <p class="dl-head">CVSS 3.1 기준</p><dl class="metrics"><dt>공격 경로</dt><dd>네트워크</dd>'
    + `<dt>필요 권한</dt><dd>${strongs('필요 없음')}</dd><dt>사용자 동작</dt><dd>${strongs('필요 없음')}</dd><dt>복잡도</dt><dd>낮음</dd><dt>영향 범위</dt><dd>변경 없음</dd>`
    + `<dt>기밀성</dt><dd>${strongs('높음')}</dd><dt>무결성</dt><dd>${strongs('높음')}</dd><dt>가용성</dt><dd>${strongs('높음')}</dd></dl>`,
    '취약점 유형: <p class="detail-text">CVE 기록의 취약점 유형은 <span class="nw" translate="no">CWE-287</span> <strong>부적절한 인증</strong>입니다.</p>']); // the table's name
  const en = await (await pageResponse(bucket({ 'pages/CVE-2026-123158.json': doc }), 'en', 'CVE-2026-123158', NOW)).text();
  assert.match(en, /<h2 class="sec-head">Details<\/h2><div class="detail-group"><h3 class="detail-label">Attack profile<\/h3><p class="dl-head">CVSS 3\.1<\/p><dl class="metrics"><dt>Attack vector<\/dt><dd>Network<\/dd><dt>Privileges required<\/dt><dd><strong class="judge">None<\/strong><\/dd>.*<\/dl><\/div><div class="detail-group"><h3 class="detail-label">Weakness types<\/h3><p class="detail-text">The CVE record gives the weakness type as <strong><span class="nw" translate="no">CWE-287<\/span><\/strong> \(Improper &lt;Authentication&gt;\)\.<\/p><\/div>\n/); // no mark needed
});

test('a group\'s CWE table and the CVE scores\' paragraph stand apart', async () => {
  const cves = ['CVE-2026-123158', 'CVE-2026-123159'];
  const group = { ...SSHOLE, cves, top_cve: cves[0], cve_scores: { [cves[0]]: { cvss: 9.8 }, [cves[1]]: { cvss: 4 } } };
  const cwe = { cve_facts: { [cves[0]]: { cwes: [{ cweId: 'CWE-287', description: 'CWE-287 Improper Authentication', lang: 'en', type: 'CWE' }] } } };
  assert.equal(groupsOf(await (await page({ ...group, ...cwe })).text()).join(''), '취약점 유형: <table class="detail-table cwe"><caption>취약점 유형 1종 (CVE 2건, 한 CVE에 여러 유형이 있을 수 있음, 유형 미기재 1건)</caption>'
    + '<thead><tr><th>유형</th><th>CWE</th><th>CVE 수</th></tr></thead><tbody><tr><th>부적절한 인증</th><td><span class="nw" translate="no">CWE-287</span></td><td>1</td></tr></tbody></table>'
    + 'CVSS 점수 분포: <p class="detail-text">묶인 2건은 <span class="nw" translate="no">CVE-2026-123158</span>(9.8), <span class="nw" translate="no">CVE-2026-123159</span>(4.0)입니다.</p>');
  assert.equal(groupsOf(await (await page(group)).text())[0], 'CVSS 점수 분포: '
    + '<p class="detail-text">묶인 2건은 <span class="nw" translate="no">CVE-2026-123158</span>(9.8), <span class="nw" translate="no">CVE-2026-123159</span>(4.0)입니다.</p>');
});

// The values that make an attack easier, PR:N, UI:N and an impact at H, in <strong class="judge"> (600 in the text's
// ink by one CSS rule) in the attack's list, never a value that makes it harder.
test('세부 정보 strongs the CVSS words that make an attack easier, in three languages, and only those', async () => {
  const at = async (parts, lang, version = '3.1', extra = {}) => {
    const doc = { ...SSHOLE, ...extra, cve_facts: { 'CVE-2026-123158': { vectors: [{ by: 'x', version, score: 9.8, parts }] } } };
    return groupsOf(await (await pageResponse(bucket({ 'pages/CVE-2026-123158.json': doc }), lang, 'CVE-2026-123158', NOW)).text())[0];
  };
  const easiest = { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' };
  const judged = (html) => [...html.matchAll(/<strong class="judge">([^<]*)<\/strong>/g)].map((m) => m[1]);
  assert.deepEqual(judged(await at(easiest, 'ko')), ['필요 없음', '필요 없음', '높음', '높음', '높음']);
  assert.deepEqual(judged(await at(easiest, 'en')), ['None', 'None', 'High', 'High', 'High']);
  assert.deepEqual(judged(await at(easiest, 'ja')), ['不要', '不要', '高', '高', '高']);
  // some metrics at H: those alone
  assert.deepEqual(judged(await at({ ...easiest, C: 'H', I: 'L', A: 'N' }, 'ko')), ['필요 없음', '필요 없음', '높음']);
  // what makes it harder is never strong
  const hardest = { AV: 'L', AC: 'H', PR: 'H', UI: 'R', S: 'U', C: 'L', I: 'L', A: 'N' };
  for (const lang of ['ko', 'en', 'ja']) assert.deepEqual(judged(await at(hardest, lang)), [], lang);
  // CVSS 4.0: UI:N and the other systems' impact at H too
  const four = { AV: 'N', AC: 'L', AT: 'N', PR: 'L', UI: 'N', VC: 'L', VI: 'L', VA: 'L', SC: 'H', SI: 'N', SA: 'N' };
  assert.deepEqual(judged(await at(four, 'en', '4.0')), ['None', 'High']);
});

// The patch status as a fact; the timeline as one fact in its order, a day alone as text, in the place of the 처음 확인
// row it holds; each Nuclei template's page among the sources, http(s) only. The patch status is a sentence now, in
// 수정 현황 under 요약; the timeline stays in the table.
test("the page shows the patch status, the timeline and the Nuclei template's link", async () => {
  const doc = { ...SSHOLE, patch_status: 'fixed',
    timeline: [{ point: 'published', date: '2026-11-05T10:00:00Z' }, { point: 'kev_listed', date: '2026-11-07' }, { point: 'first_seen', date: '2026-11-06T00:46:00Z' }, { point: 'fix_seen', date: '2026-11-08' }],
    nuclei_templates: { 'CVE-2026-123158': ['https://github.com/projectdiscovery/nuclei-templates/blob/main/network/cves/2026/CVE-2026-123158.yaml', 'javascript:alert(1)'] } };
  const html = await (await page(doc)).text();
  const facts = factsOf(html);
  assert.doesNotMatch(facts, /패치 상태/);
  // the fixed version joined to the status, strong and unbroken; http(s) templates only, said with the sources (the
  // template's link stays below)
  assert.equal(fixOf(html), '<p class="detail-text">수정 버전은 <strong><span class="nw" translate="no">9.9p2</span></strong>입니다.</p>');
  assert.deepEqual(groupsOf(html), []); // said once: 세부 정보 has no group left
  // The KEV step left out while the 공격 발생 row shows its day.
  assert.match(facts, /<dt>공격 발생<\/dt><dd>CISA KEV 등재 <span class="nw">· 2026-11-07<\/span><\/dd><dt>처음 게시<\/dt><dd><time datetime="2026-11-05T10:00:00.000Z">[^<]*<\/time><\/dd>$/);
  assert.doesNotMatch(facts, /경과|→|<dt>CISA KEV 등재<\/dt>|처음 확인/);
  // a KEV day the 공격 발생 row does not show is a row with its words
  const later = factsOf(await (await page({ ...doc, timeline: [{ point: 'kev_listed', date: '2026-11-08' }] })).text());
  assert.match(later, /<dt>CISA KEV 등재<\/dt><dd><span class="nw">2026-11-08<\/span><\/dd>$/);
  // a 처음 게시 step is a publish time too, with no head date; only a page with neither keeps 처음 확인, once
  const stepOnly = factsOf(await (await page({ ...doc, published: undefined })).text());
  assert.match(stepOnly, /<dt>처음 게시<\/dt>/);
  assert.doesNotMatch(stepOnly, /처음 확인/);
  const undated = factsOf(await (await page({ ...doc, published: undefined, timeline: doc.timeline.filter((x) => x.point !== 'published') })).text());
  assert.equal(undated.match(/<dt>처음 확인<\/dt><dd><time datetime="2026-11-06T00:46:00.000Z">/g).length, 1);
  assert.match(factsOf(await (await page(doc, 'en')).text()), /<dt>Published<\/dt><dd><time /); // this table's own word
  assert.doesNotMatch(html, /fix_seen|javascript:/); // a point the page has no word for, and an address that is no http(s): left out
  assert.match(html, /Nuclei 템플릿: <a href="https:\/\/github.com\/projectdiscovery\/nuclei-templates\/blob\/main\/network\/cves\/2026\/CVE-2026-123158.yaml"[^>]*>CVE-2026-123158.yaml</);
  // unknown, no timeline, no templates: as before
  const bare = await (await page({ ...SSHOLE, patch_status: 'unknown' })).text();
  assert.doesNotMatch(factsOf(bare), /패치 상태|경과|처음 확인/); // its head shows the publish time
  assert.doesNotMatch(bare, /Nuclei/);
});

// Values strong or unbroken, a value holding "<" escaped, a mark in the document's text no strong; the distribution
// rows in their groups, a later update on its row alone.
test('수정 현황 says the distribution groups, its values escaped, none from the document', async () => {
  const row = (label, version) => ({ distro: 'U', label, package: 'openssh', state: 'fixed', version });
  const doc = { ...SSHOLE, patch_status: 'fixed', summary: { ...SSHOLE.summary, fixed: '9<9p2', products: ['OpenSSH'] },
    distro_rows: [{ ...row('U <24>', '1:9.6p1-3ubuntu13.14'), later: { version: '1:9.6p1-3ubuntu13.15', notice: 'USN-1-2' } }, row('U 22', '1:8.9')] };
  const html = await (await page(doc)).text();
  const fix = fixOf(html);
  assert.ok(fix.startsWith('<p class="detail-text">수정 버전은 <strong><span class="nw" translate="no">9&lt;9p2</span></strong>입니다.</p>'
    + '<p class="detail-text">배포판별 openssh 패키지:</p><div class="distro">'), fix);
  assert.ok(fix.includes('<p class="dg-name">U <span class="dg-state">· 수정됨</span></p><dl class="dg-rows"><dt>&lt;24&gt;</dt><dd><span class="nw" translate="no">1:9.6p1-3ubuntu13.14</span>에서 수정됨'
    + ' <span class="nw">· 이후 업데이트:</span> <span class="nw" translate="no">1:9.6p1-3ubuntu13.15</span> <span class="nw">(<a href="https://ubuntu.com/security/notices/USN-1-2" target="_blank" rel="noopener noreferrer">USN-1-2</a>)</span></dd><dt>22</dt><dd><span class="nw" translate="no">1:8.9</span>에서 수정됨</dd></dl></div>'), fix);
  assert.ok(fix.endsWith('</dl></div>'), fix); // no sentence after the groups says it again
  assert.equal(groupsOf(html).length, 0); // no products sentence
});

// The range of a group's scores and the Known phrase in Japanese strong; one exploitation sentence a paragraph, no list.
test('세부 정보 strongs a group\'s score range and the Japanese Known phrase; one exploitation sentence is a paragraph', async () => {
  const cves = ['CVE-2026-123158', 'CVE-2026-1', 'CVE-2026-2', 'CVE-2026-3'];
  const group = { ...SSHOLE, cves, top_cve: cves[0], cvss: 9.8, cve_scores: Object.fromEntries(cves.map((c, k) => [c, { cvss: [9.8, 4, 6, 2.8][k] }])) };
  const en = groupsOf(await (await pageResponse(bucket({ 'pages/CVE-2026-123158.json': group }), 'en', 'CVE-2026-123158', NOW)).text());
  assert.match(en[0], /The 4 CVEs score CVSS <strong>2\.8–9\.8<\/strong>, led by <span class="nw" translate="no">CVE-2026-123158<\/span>\.<\/p>$/);
  const known = { ...SSHOLE, kev_fields: { 'CVE-2026-123158': { ransomware: 'Known' } } };
  const ja = groupsOf(await (await pageResponse(bucket({ 'pages/CVE-2026-123158.json': known }), 'ja', 'CVE-2026-123158', NOW)).text());
  assert.ok(ja.includes('悪用リスク: <p class="detail-text">CISA KEV カタログで、<strong>ランサムウェアによる悪用が確認</strong>されています。</p>'), ja.join('\n'));
});

// The later update after the fixed state, its notice linked, its version unbroken as the fixed one; a row without one
// reads as before.
test('a fixed row with a later update says so after its state, the notice linked; a row without one is unchanged', async () => {
  const row = { distro: 'Ubuntu', label: 'Ubuntu 24.04 LTS', package: 'exim4', state: 'fixed', version: '4.97-4ubuntu4.3', url: 'https://ubuntu.com/security/CVE-2026-123158' };
  const doc = { ...SSHOLE, distro_rows: [{ ...row, later: { version: '4.97-4ubuntu4.4', notice: 'USN-8228-2' } }, row] };
  const ko = distroOf(await (await page(doc, 'ko')).text());
  assert.match(ko, /4\.97-4ubuntu4\.3<\/span>에서 수정됨 <span class="nw">· 이후 업데이트:<\/span> <span class="nw" translate="no">4\.97-4ubuntu4\.4<\/span> <span class="nw">\(<a href="https:\/\/ubuntu\.com\/security\/notices\/USN-8228-2"[^>]*>USN-8228-2<\/a>\)<\/span><\/dd>/);
  assert.match(ko, /4\.97-4ubuntu4\.3<\/span>에서 수정됨<\/dd><\/dl>/); // the second row: as today
  const en = distroOf(await (await page(doc, 'en')).text());
  assert.match(en, /fixed in <span class="nw" translate="no">4\.97-4ubuntu4\.3<\/span> <span class="nw">· later update:<\/span> <span class="nw" translate="no">4\.97-4ubuntu4\.4<\/span> <span class="nw">\(<a [^>]*>USN-8228-2<\/a>\)<\/span>/);
  const plain = distroOf(await (await page({ ...SSHOLE, distro_rows: DISTRO.one.distro_rows }, 'ko')).text());
  assert.doesNotMatch(plain, /이후 업데이트/);
});

test('a page without the table keys is unchanged, and an unknown state is plain text', async () => {
  const plain = await (await page(SSHOLE, 'ko')).text();
  assert.doesNotMatch(plain, /배포판별|class="credits"|class="distro"/);
  const odd = { ...SSHOLE, distro_rows: [{ distro: 'Red Hat', label: 'RHEL 9', package: 'openssh', state: '<b>under_review</b>', url: 'javascript:alert(1)' }] };
  const res = await page(odd, 'en');
  assert.equal(res.status, 200);
  // no link, no credits, and the group's line names no state it has no word for
  assert.match(distroOf(await res.text()), /<p class="dg-name">Red Hat<\/p><dl class="dg-rows"><dt>RHEL 9<\/dt><dd>&lt;b&gt;under_review&lt;\/b&gt;<\/dd><\/dl><\/div>$/);
});

// Four or more fixed lines show on the page as an aligned list under the Mitigation, five in view.
const withFixes = (n) => ({ ...SSHOLE, summary: { ...SSHOLE.summary, command: '', stopgap: '',
  fixes: Array.from({ length: n }, (_, k) => ({ for: `Windows Server 20${10 + k}`, version: `10.0.${k}.1` })) } });
test('four or more fixed lines are an aligned list, five in view and the rest behind one disclosure', async () => {
  const ko = await (await page(withFixes(17), 'ko')).text();
  const todo = ko.slice(ko.indexOf('>대처법</h2>'), ko.indexOf('>요약</h2>'));
  assert.match(todo, /<div class="fix-table"><p class="fix-head">제품별 수정 버전 17개<\/p><dl class="fix-list"><dt>Windows Server 2010<\/dt><dd><span translate="no">10\.0\.0\.1<\/span>\u00a0이상<\/dd>/); // the Board's words (WORDS.orNewer),
                                                                                                                                                                                                   // no-break space and all
  assert.equal((todo.match(/<dt>/g) || []).length, 5);
  assert.equal((todo.match(/<dt class="rest">/g) || []).length, 12);
  // The label follows the state by CSS: "12줄 더 보기" closed, "접기" open.
  assert.match(todo, /<\/dl><details class="models fix-more"><summary><span class="closed">12줄 더 보기<\/span><span class="opened">접기<\/span><\/summary><\/details><\/div>/);
  assert.doesNotMatch(todo, /해당 제품에 맞는 버전/); // one list, not two
  const en = await (await page(withFixes(5), 'en')).text();
  assert.match(en, /<p class="fix-head">Fixed version by product \(5\)<\/p>/); // its count
  assert.match(en, /<dd><span translate="no">10\.0\.4\.1<\/span>\u00a0or\u00a0later<\/dd><\/dl><\/div>/); // five: all shown, no disclosure
  const three = await (await page(withFixes(3), 'ko')).text();
  assert.doesNotMatch(three, /class="fix-list"/);
  assert.match(three, /<p>제품별 수정 버전:<\/p><ul><li><strong>Windows Server 2010<\/strong>/); // the header as the table's
});

// Search engines and agents read what the page states as schema.org data, in a block that runs nothing (the CSP's
// script-src does not apply to it) and holds no '<', so no text from the web or a model can close it.
test('an Incident page states its headline, description, dates, language and address as JSON-LD', async () => {
  const html = await (await page(SSHOLE)).text();
  const ld = JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(html)[1]);
  assert.deepEqual(ld, { '@context': 'https://schema.org', '@type': 'Article', headline: 'OpenSSH sshd 인증 우회 (sshole)',
    description: '리눅스 서버가 뚫릴 수 있습니다. musl 기반에서만 해당합니다.', datePublished: '2026-11-05T10:00:00Z', dateCreated: '2026-11-06T00:46:00Z', inLanguage: 'ko',
    url: 'https://patchticker.com/i/CVE-2026-123158', mainEntityOfPage: 'https://patchticker.com/i/CVE-2026-123158',
    image: 'https://patchticker.com/og.png', author: { '@type': 'Organization', name: 'Patch Ticker', url: 'https://patchticker.com/' },
    isAccessibleForFree: true, publisher: { '@type': 'Organization', name: 'Patch Ticker', url: 'https://patchticker.com/' } });
  // The Pipeline's stamp of the page's last change is its dateModified; anything else is not.
  const ldOf = async (changed) => JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(await (await page({ ...SSHOLE, changed })).text())[1]);
  assert.equal((await ldOf('2026-11-07T01:02:03Z')).dateModified, '2026-11-07T01:02:03Z');
  assert.equal('dateModified' in (await ldOf('yesterday')), false);
  const en = JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(await (await page(SSHOLE, 'en')).text())[1]);
  assert.equal(en.inLanguage, 'en');
  // A /ja/ page (English text under Japanese labels) names its canonical /en/ twin in og:url and the JSON-LD, in
  // English, as its canonical link does.
  const jaHtml = await (await page(SSHOLE, 'ja')).text();
  const ja = JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(jaHtml)[1]);
  assert.deepEqual([ja.inLanguage, ja.url, ja.mainEntityOfPage], ['en', 'https://patchticker.com/en/i/CVE-2026-123158', 'https://patchticker.com/en/i/CVE-2026-123158']);
  assert.match(jaHtml, /<meta property="og:url" content="https:\/\/patchticker.com\/en\/i\/CVE-2026-123158">/);
  assert.match(jaHtml, /<link rel="canonical" href="https:\/\/patchticker.com\/en\/i\/CVE-2026-123158">/);
  assert.equal(en.url, 'https://patchticker.com/en/i/CVE-2026-123158');
});

// Each Incident page's link preview is its own card (edge/og.mjs), the English one on a /ja/ page; its size stays,
// and the JSON-LD image (read by search engines) stays the site's og.png.
test('an Incident page names its own card in its language as og:image; the JSON-LD image stays og.png', async () => {
  for (const [lang, card] of [['ko', 'ko'], ['en', 'en'], ['ja', 'en']]) {
    const html = await (await page(SSHOLE, lang)).text();
    assert.equal(html.match(/<meta property="og:image" [^>]*>/g).join(''), `<meta property="og:image" content="https://patchticker.com/og/${card}/CVE-2026-123158.png">`, lang);
    assert.match(html, /<meta property="og:image:width" content="1200">\n<meta property="og:image:height" content="630">/, lang);
    assert.equal(JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(html)[1]).image, 'https://patchticker.com/og.png', lang);
  }
});

test('readJson gives the Japanese twins only to a Japanese reader: Korean, English and no language parse plain', async () => {
  const bucket = { get: async () => ({ text: async () => '{"summary":{"ko":{"title":"가"},"en":{"title":"A"}}}' }) };
  for (const lang of ['ko', 'en', undefined]) assert.equal('ja' in (await readJson(bucket, 'k', lang)).summary, false);
  assert.equal((await readJson(bucket, 'k', 'ja')).summary.ja.title, 'A');
  assert.equal(await readJson({ get: async () => null }, 'k', 'ja'), null);
});

// A note in place of a page has Astryx EmptyState's anatomy: an icon, its first sentence the title, the rest the
// description, then the way on.
test('a note page: an icon, the first sentence as the title, the rest as its description, then the links', async () => {
  const html = await note('ko', 503, '지금은 사건 페이지를 불러올 수 없습니다. 잠시 뒤 다시 시도하세요.', ['<a href="/">현황판</a>']).text();
  assert.match(html, /<div class="gone"><svg class="gone-icon"[^>]*aria-hidden="true">.*?<\/svg><h1>지금은 사건 페이지를 불러올 수 없습니다\.<\/h1><p>잠시 뒤 다시 시도하세요\.<\/p><nav class="links"><a href="\/">현황판<\/a><\/nav><\/div>/s);
  const one = await note('en', 404, 'There is no Incident page at this address.', []).text();
  assert.match(one, /<h1>There is no Incident page at this address\.<\/h1><nav class="links"><\/nav>/);
});

test('a note splits at a sentence end only, never at a dot inside a word', async () => {
  const html = await note('en', 503, 'Node.js 1.2 pages cannot load. Try again.', []).text();
  assert.match(html, /<h1>Node\.js 1\.2 pages cannot load\.<\/h1><p>Try again\.<\/p>/);
  const ja = await note('ja', 503, '読み込めません。しばらくしてからお試しください。', []).text();
  assert.match(ja, /<h1>読み込めません。<\/h1><p>しばらくしてからお試しください。<\/p>/);
});

// Under a table or list of fixed versions the devices block says no one version.
test('the devices block leaves out its one-version line when fixed versions are listed', async () => {
  const devices = { devices: ['SonicWall TZ270'], fixed: '7.3.4' };
  const one = await (await page({ ...SSHOLE, summary: { ...SSHOLE.summary, ...devices } })).text();
  assert.ok(one.includes('<p>다음 기기를 업데이트하세요:</p><ul><li>SonicWall TZ270</li></ul><p>7.3.4 버전에서 수정되었습니다.</p>'));
  const lines = (n) => ({ fixes: Array.from({ length: n }, (_, k) => ({ for: `Gen${k + 6}`, version: `${k + 6}.0.1` })) });
  for (const n of [2, 4]) { // a list, a table
    const html = await (await page({ ...SSHOLE, summary: { ...SSHOLE.summary, ...devices, ...lines(n) } })).text();
    assert.ok(html.includes('<p>다음 기기를 업데이트하세요:</p><ul><li>SonicWall TZ270</li></ul>'), n);
    assert.doesNotMatch(html, /버전에서 수정되었습니다/, n);
  }
});

// Devices the Summary names with no fixed version known come back last in 대처법, under a line that says no fix
// announcement is confirmed; never "update".
test('devices with no fixed version come back under a line that says no fix is confirmed', async () => {
  const nofix = { ...SSHOLE, summary: { ...SSHOLE.summary, devices: ['SonicWall TZ270', 'SonicWall NSa 2700'], fixed: undefined } };
  const said = { ko: '수정 버전 공지 미확인 기기:', en: 'Devices with no fix announcement found:',
    ja: '修正バージョンの発表が未確認の機器:' };
  for (const [lang, line] of Object.entries(said)) {
    const html = await (await page(nofix, lang)).text();
    assert.ok(html.includes(`<p>${line}</p><ul><li>SonicWall TZ270</li><li>SonicWall NSa 2700</li></ul>`), lang);
    assert.ok(html.indexOf(line) > html.indexOf('<code translate="no">PasswordAuthentication no</code>'), lang); // after all the block drew
    assert.doesNotMatch(html, /다음 기기를 업데이트하세요|Update these devices|次の機器を更新してください/, lang);
  }
  // a fixed version known: the devices kind, as before, and no such line
  const fixed = await (await page({ ...SSHOLE, summary: { ...SSHOLE.summary, devices: ['SonicWall TZ270'] } })).text();
  assert.ok(fixed.includes('<p>다음 기기를 업데이트하세요:</p>'));
  assert.doesNotMatch(fixed, /수정 버전 공지가 확인되지/);
});

// The page is not the Easy view, so its lead line, description (meta, og, JSON-LD) and devices line end calmly at 긴급
// too (and the Board's Easy view, since 12-14, has no "!" either).
test('a 긴급 page ends its lead line, description and devices line with a period, never "!"', async () => {
  const doc = { ...SSHOLE, summary: { ...SSHOLE.summary, devices: ['SonicWall TZ270'] } };
  const said = { ko: ['리눅스 서버가 뚫릴 수 있습니다.', '다음 기기를 업데이트하세요:'], en: ['Linux servers can be broken into.', 'Update these devices:'],
    ja: ['Linux servers can be broken into.', '次の機器を更新してください:'] };
  for (const [lang, [lead, devices]] of Object.entries(said)) {
    const html = await (await page(doc, lang)).text();
    assert.match(html, /class="p-head risk-highest"/, lang);
    assert.ok(html.includes(`<p class="lead">${lead}</p>`), lang);
    assert.ok(html.includes(`<p>${devices}</p><ul><li>SonicWall TZ270</li></ul>`), lang);
    const description = /<meta name="description" content="([^"]*)">/.exec(html)[1];
    assert.ok(description.startsWith(`${lead} `), description);
    assert.ok(html.includes(`<meta property="og:description" content="${description}">`), lang);
    assert.equal(JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(html)[1]).description, description, lang);
    assert.doesNotMatch(html.replace(/<script[^>]*>[^<]*<\/script>|<!/g, ''), /[!！]/, lang); // the text a reader sees
  }
});

// What a search result shows under the title.
test('the description is the one-line summary and the first Summary sentence, cut at a word\'s end when it is long', async () => {
  const long = 'A flaw in how the server handles one header lets an unauthenticated attacker who knows only a login name redirect password-reset links to their own host and take over the account.';
  const en = await (await page({ ...SSHOLE, summary: { ...SSHOLE.summary, en: { ...SSHOLE.summary.en, summary: `${long} A second sentence.` } } }, 'en')).text();
  const said = /<meta name="description" content="([^"]*)">/.exec(en)[1];
  assert.ok(said.startsWith('Linux servers can be broken into. A flaw in how the server handles one header'), said);
  assert.ok([...said].length <= 160 && said.endsWith('…') && !said.includes('A second sentence'), said);
  assert.doesNotMatch(said, /\s…$/); // cut at the end of a word
  assert.equal(clip('가'.repeat(160)), '가'.repeat(160)); // at the limit: as it is
  assert.equal(clip('가'.repeat(161)), `${'가'.repeat(159)}…`); // no space to cut at: by characters
  assert.equal(clip('word '.repeat(40)).length <= 160, true);
  // no one-line summary: the first Summary sentence alone; no Summary: the source's own line
  const plain = await (await page({ ...SSHOLE, summary: { ...SSHOLE.summary, ko: { ...SSHOLE.summary.ko, easy: '' } } }, 'ko')).text();
  assert.match(plain, /<meta name="description" content="musl 기반에서만 해당합니다.">/);
});

// The page links the first product's other recent Incidents that have a page, the day list when the Incident is on
// it, and a merged product at its new address; a same-list page keeps its own.
test('an Incident page links its product\'s recent Incidents, its day list, and a moved product at its new address', async () => {
  const ssh = '3e96ab9cc2cec1ca';
  const entry = (n, url) => ({ id: `CVE-2026-${10000 + n}`, url, title_ko: `사건 ${n}`, title_en: `Incident ${n}` });
  const own = (n) => entry(n, `https://patchticker.com/i/CVE-2026-${10000 + n}`);
  const docs = { 'pages/CVE-2026-123158.json': SSHOLE,
    [`check/p/${ssh}.json`]: { product: 'OpenSSH', incidents: [own(1), entry(2, 'https://patchticker.com/#i=CVE-2026-10002'), { ...own(3), id: 'CVE-2026-123158' }, own(4), own(5), own(6), own(7), own(8), own(9)] },
    'lists/d/2026-11-06.json': { day: '2026-11-06', incidents: [{ id: 'CVE-2026-123158' }] } };
  const ko = await (await pageResponse(bucket(docs), 'ko', 'CVE-2026-123158', NOW)).text();
  const related = /<p class="others">OpenSSH의 다른 최근 사건<\/p><ul class="mentions related">(.*?)<\/ul>/.exec(ko)[1];
  // itself and a row without a page left out, five at most, newest first
  assert.deepEqual([...related.matchAll(/href="([^"]+)">([^<]+)</g)].map((m) => [m[1], m[2]]),
    [['/i/CVE-2026-10001', '사건 1'], ['/i/CVE-2026-10004', '사건 4'], ['/i/CVE-2026-10005', '사건 5'], ['/i/CVE-2026-10006', '사건 6'], ['/i/CVE-2026-10007', '사건 7']]);
  assert.match(ko, /<p class="others"><a href="\/d\/2026-11-06">2026-11-06 보안 사건 모두 보기<\/a><\/p>/);
  const ja = await (await pageResponse(bucket(docs), 'ja', 'CVE-2026-123158', NOW)).text();
  assert.match(ja, /<a href="\/ja\/i\/CVE-2026-10001">Incident 1<\/a>/); // English titles under Japanese labels, as the lists
  assert.match(ja, /<a href="\/ja\/d\/2026-11-06">/);

  // not on the day list: no day link; the product merged into another: linked there, its list read from there
  const moved = { ...docs, 'lists/d/2026-11-06.json': { incidents: [{ id: 'CVE-2026-10009' }] }, [`check/p/${ssh}.json`]: { moved: 'aaaaaaaaaaaaaaaa' },
    'check/p/aaaaaaaaaaaaaaaa.json': { product: 'OpenSSH', incidents: [own(11)] } };
  const html = await (await pageResponse(bucket(moved), 'ko', 'CVE-2026-123158', NOW)).text();
  assert.match(html, /<a href="\/p\/aaaaaaaaaaaaaaaa">OpenSSH<\/a>/);
  assert.doesNotMatch(html, new RegExp(`/p/${ssh}`));
  assert.match(html, /<a href="\/i\/CVE-2026-10011">사건 11<\/a>/);
  assert.doesNotMatch(html, /보안 사건 모두 보기/);
  // a same-list page (it names another canonical) keeps its own address: it names the visitor's model
  const same = { ...docs, [`check/p/${ssh}.json`]: { ...docs[`check/p/${ssh}.json`], canonical: 'bbbbbbbbbbbbbbbb' } };
  assert.match(await (await pageResponse(bucket(same), 'ko', 'CVE-2026-123158', NOW)).text(), new RegExp(`<a href="/p/${ssh}">OpenSSH</a>`));
  // hostile entries stay text and never become another site's link
  const evil = { ...docs, [`check/p/${ssh}.json`]: { incidents: [{ id: 'x', url: 'https://patchticker.com/i/"><script>', title_ko: 't' }, { id: 'y', url: 'https://evil.example/i/CVE-1', title_ko: 'e' }] } };
  const bad = await (await pageResponse(bucket(evil), 'ko', 'CVE-2026-123158', NOW)).text();
  assert.doesNotMatch(bad, /"><script>|evil\.example|class="mentions related"/); // the page's own <script> aside
});

// A CVE inside another Incident has no page; its address answers 301 to that Incident's page, from the Pipeline's
// map, which is read only when no page document is found.
test('the address of a CVE inside another Incident answers 301 to that Incident\'s page', async () => {
  const docs = { 'pages/CVE-2026-123158.json': SSHOLE, 'cve_map/2026/124.json': { 'CVE-2026-124001': 'CVE-2026-123158', 'CVE-2026-124002': '../x' } };
  for (const [lang, to] of [['ko', 'https://patchticker.com/i/CVE-2026-123158'], ['en', 'https://patchticker.com/en/i/CVE-2026-123158']]) {
    const res = await pageResponse(bucket(docs), lang, 'CVE-2026-124001', NOW);
    assert.equal(res.status, 301);
    assert.equal(res.headers.get('location'), to);
  }
  for (const slug of ['CVE-2026-124002', 'CVE-2026-124003', 'hn-12']) { // a bad target, no entry, not a CVE: 404
    assert.equal((await pageResponse(bucket(docs), 'ko', slug, NOW)).status, 404, slug);
  }
  reads.length = 0;
  await pageResponse(bucket(docs), 'ko', 'CVE-2026-123158', NOW);
  assert.ok(!reads.some((k) => k.startsWith('cve_map/'))); // a page that exists never reads the map
  const down = { get: async (key) => { if (key.startsWith('cve_map/')) throw new Error('R2 down'); return null; } };
  assert.equal((await pageResponse(down, 'ko', 'CVE-2026-124001', NOW)).status, 404); // an unreadable map: as before
});

test('a moved product that lands on one the Incident also names is linked once', async () => {
  const docs = { 'check/p/aaaaaaaaaaaaaaaa.json': { moved: 'bbbbbbbbbbbbbbbb' }, 'check/p/bbbbbbbbbbbbbbbb.json': { incidents: [{ id: 'CVE-2026-1' }] } };
  const { pages } = await pageLinks(bucket(docs), { id: 'CVE-2026-123158', first_seen: '2026-11-06T00:46:00Z' },
    [{ name: 'Chrome', slug: 'aaaaaaaaaaaaaaaa' }, { name: 'Google Chrome', slug: 'bbbbbbbbbbbbbbbb' }]);
  assert.deepEqual(pages, [{ name: 'Chrome', slug: 'bbbbbbbbbbbbbbbb' }]);
});

// The <h1> is led by the vendor as the Board's vendor-fold row reads it (board.mjs ledTitle, vendorLedTitle);
// <title>, og and JSON-LD keep the Summary's title.
test('the page title is led by its vendor as the Board\'s row, the head\'s title as written', async () => {
  // Its first Product "Windows 10 Version 1607", whose first word the title holds
  const doc = { ...SSHOLE, products: [{ id: 'microsoft:windows_10', name: 'Windows 10 Version 1607' }],
    summary: { ...SSHOLE.summary, products: ['Windows 10 Version 1607'], ko: { ...SSHOLE.summary.ko, title: 'Windows 여러 구성 요소 원격 코드 실행' } } };
  const html = await (await page(doc, 'ko')).text();
  assert.match(html, /<h1 class="title">Microsoft Windows 여러 구성 요소 원격 코드 실행<\/h1>/);
  assert.match(html, /<title>Windows 여러 구성 요소 원격 코드 실행/);
  assert.match(html, /<meta property="og:title" content="Windows 여러 구성 요소 원격 코드 실행">/);
  assert.match(await (await page(SSHOLE, 'ko')).text(), /<h1 class="title">OpenSSH sshd 인증 우회 \(sshole\)<\/h1>/); // no known vendor: as written
});

// A product's page is linked under 관련 사건 only when another Incident carries the product; a page listing this Incident
// alone, an empty one or an unreadable one is no link.
test('a product page is linked only when another Incident carries the product', async () => {
  const at = (slug) => `check/p/${slug}.json`;
  const docs = { [at('aaaaaaaaaaaaaaaa')]: { incidents: [{ id: 'CVE-2026-123158' }] }, [at('bbbbbbbbbbbbbbbb')]: { incidents: [{ id: 'CVE-2026-123158' }, { id: 'CVE-2026-2' }] },
    [at('cccccccccccccccc')]: { incidents: [] } };
  const { pages } = await pageLinks(bucket(docs), { id: 'CVE-2026-123158', first_seen: '2026-11-06T00:46:00Z' },
    ['a', 'b', 'c', 'd'].map((k) => ({ name: k, slug: k.repeat(16) })));
  assert.deepEqual(pages.map((x) => x.name), ['b']);
});

// A CVE whose own page ended (past 90 days, not kept) and that now lives inside another Incident answers 301 there,
// not 410; with no map entry it still answers 410.
test('a CVE whose own page ended answers 301 to the Incident it is now part of', async () => {
  const old = { ...SSHOLE, first_seen: '2026-08-10T00:00:00Z' };
  const docs = { 'pages/CVE-2026-123158.json': old, 'cve_map/2026/123.json': { 'CVE-2026-123158': 'hn-12' } };
  const res = await pageResponse(bucket(docs), 'en', 'CVE-2026-123158', NOW);
  assert.equal(res.status, 301);
  assert.equal(res.headers.get('location'), 'https://patchticker.com/en/i/hn-12');
  assert.equal((await pageResponse(bucket({ 'pages/CVE-2026-123158.json': old }), 'ko', 'CVE-2026-123158', NOW)).status, 410);
});

// The Board's 공유 button between 현황판에서 보기 and the report link, sharing this page's own address in its language; the
// command box's 복사 button; both `hidden` until COPY_SCRIPT shows them (with no script nothing dead shows); each with
// its 복사됨 stamp as a second face in it and the live region in the HTML; the words and icons the Board's
// (web/board.mjs).
test('the page draws the Board\'s 공유 and 복사 buttons, hidden until its script shows them', async () => {
  for (const [lang, path] of [['ko', '/i/'], ['en', '/en/i/'], ['ja', '/ja/i/']]) {
    const html = await (await page(SSHOLE, lang)).text();
    const w = WORDS[lang];
    const share = /<p class="share">(.*?)<\/p>/.exec(html)[1];
    const faces = (icon, word) => `<span>${icon}<span>${word}</span></span><span><span class="ok" aria-hidden="true">${CHECK_ICON}</span><span>${w.copied}</span></span>`;
    const button = `<button class="btn faces" type="button" data-share="https://patchticker.com${path}CVE-2026-123158" data-title="`;
    assert.ok(share.startsWith('<a class="btn" href="') && share.includes(`</a>${button}`), share);
    assert.ok(share.includes(`" aria-label="${escapeXml(w.shareLabel)}" hidden>${faces(SHARE_ICON, w.share)}</button><a class="btn" href="https://github.com/`), share);
    assert.ok(html.includes(`<p class="command"><code translate="no">sudo apk upgrade openssh</code><button class="copy faces" type="button" data-failed="${escapeXml(w.copyFailed)}" hidden>${faces(COPY_ICON, w.copy)}</button></p>`), lang);
    assert.ok(html.includes('</div>\n<p id="announce" class="sr-only" aria-live="polite"></p>') && !html.includes('<template'), lang);
    const buttons = [...html.matchAll(/<button\b[^>]*>/g)].map((m) => m[0]);
    assert.deepEqual([buttons.length, buttons.every((b) => b.endsWith(' hidden>'))], [2, true], lang); // the stopgap is a config line: no copy
    assert.ok(html.includes('<p class="command"><code translate="no">PasswordAuthentication no</code></p>'), lang);
  }
  assert.ok(!/링크 복사|Copy link|リンクをコピー/.test(JSON.stringify(WORDS)));
});
