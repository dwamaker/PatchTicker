// Incident pages. The Pages Function reads the Pipeline's pages/<slug>.json from R2 and renders one plain document
// per language, whose scripts take the reader's stored theme and text size, show the times in the reader's zone and
// run its 공유 and 복사 buttons. The rules (risk level, exploited reason, easy action, Product names, on the Board,
// search-worthy) are the Board's own, imported from web/board.mjs, and so are the shared words (WORDS); only the
// page's own words live here. Titles, Summaries and URLs come from the web and a model: every text is escaped and
// only http(s) addresses become links.
import { num, conditionIds, cveExploit, cveHead, cveLines, cveScore, cveUrl, cvssRating, exploitedCves, exploitReason, scoreCve, foldTags, isExploited, mentionGroups, MENTIONS_SHOWN, onBoard, nameLine, pendingWhy, productOthers, provisionalLevel, severityWord, productsOf, publicDay, publishedDay, reportUrl, riskLevel, scorePair, searchWorthy, tagFilters, tagHash, withinKeepDays, withinPageDays, PAGE_DAYS, WORDS, LANGS, oneLine } from '../web/board.mjs';
import { CONDITIONS_OPEN, conditionPending, conditionsNote, cveRows, detailParts, ledTitle, plainTag, listedMentions, nucleiPages, officialNotice, ransomwareKnown, refsHead, stepRows } from '../web/board.mjs';
import { epssFact, epssWords, TREND_ICON } from '../web/board.mjs'; // EPSS rise
import { SHARE_ICON, COPY_ICON, CHECK_ICON } from '../web/board.mjs'; // The Board's 공유 and 복사 buttons, drawn alike
import { CWE_NAMES } from '../web/cwe-names.mjs';
import { SEARCH_LANGS, SITE, SLUG, boardPath, checkSlug, escapeXml as esc, failClosed, host, http, keepBrand, p, readJson, readVendors, searchLang, strings, titleOf, ul, whatToDo } from './shared.mjs';

const NEW_TAB = ' target="_blank" rel="noopener noreferrer"';
// The Board's logo symbol (index.html #home) and its 틀린 내용 알리기 icon (app.mjs reportLink).
const LOGO = '<svg viewBox="102 121 307 269" aria-hidden="true"><defs><linearGradient id="pt-logo-page" x1="102" y1="390" x2="409" y2="121" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#1350B2"/><stop offset="45%" stop-color="#147BE5"/><stop offset="75%" stop-color="#00D2FF"/><stop offset="92%" stop-color="#5AA9FF"/><stop offset="100%" stop-color="#00D4FF"/></linearGradient></defs><path d="M 112 186 L 162 186 Q 172 186 177.6 194.3 L 259.4 315.7 Q 265 324 265 334 L 265 380 Q 265 390 255 390 L 194 390 Q 184 390 184 380 L 184 261 Q 184 249 172 249 L 112 249 Q 102 249 102 239 L 102 196 Q 102 186 112 186 Z" fill="url(#pt-logo-page)"/><path fill-rule="evenodd" d="M 194 121 L 313 121 A 96 96 0 0 1 313 313 L 288 313 Q 278 313 272.4 304.7 L 189.6 181.3 Q 184 173 184 163 L 184 131 Q 184 121 194 121 Z M 313 171 A 46 46 0 1 0 313 263 A 46 46 0 1 0 313 171 Z" fill="url(#pt-logo-page)"/></svg>';
// 현황판에서 보기: a list, the Board, in the site's 16 px box and 1.5 stroke; none of the site's icons drew a list
const BOARD_ICON = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M6 4h7.5M6 8h7.5M6 12h7.5M2.5 4h.5M2.5 8h.5M2.5 12h.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';
const REPORT_ICON = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2.5 14 13H2Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M8 6.5v3M8 11.2v.1" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>';
const NVD_EN = 'This product uses data from the NVD API but is not endorsed or certified by the NVD.';
const MITRE = 'CVE&reg; records: Copyright &copy; 1999&ndash;2026, The MITRE Corporation. CVE is a registered trademark of The MITRE Corporation. CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE&reg;). Any copy you make for such purposes is authorized provided that you reproduce MITRE\'s copyright designation and this license in any such copy. <a href="https://www.cve.org/Legal/TermsOfUse">CVE Terms of Use</a>';

// The shared words (web/board.mjs WORDS) for what the page shows, plus the page's own.
// The opened row's own words (web/app.mjs TEXT), word for word, so a heading or a link reads the same on the Board and here.
export const ROW = {
  ko: { mitigationHead: '대처법', aboutHead: '요약', scoreHead: '점수', cveHead: 'CVE', tagsHead: '제품', patchTag: '함께 공개',
    moreIds: (n) => ` 외 ${num(n)}건`, cveCount: (n) => `CVE ${num(n)}건`, cveLinesHead: (n) => `포함된 CVE ${num(n)}건`, moreLines: (n) => `${num(n)}건 더 보기`,
    linkKind: { advisory: '공지', writeup: '분석' }, newTabAll: ' (아래 링크는 모두 새 탭에서 열림)',
    lead: { advisory: '공식 공지 읽기', writeup: '분석 글 읽기', cve_record: 'CVE 기록 읽기', discussion: '토론 읽기', curator: '뉴스레터 읽기', notice: '보호나라 공지 읽기', repo: '저장소 보기', other: '원문 읽기' } },
  en: { mitigationHead: 'Mitigation', aboutHead: 'Summary', scoreHead: 'Score', cveHead: 'CVE', tagsHead: 'Products', patchTag: 'Disclosed together',
    moreIds: (n) => ` and ${num(n)} more`, cveCount: (n) => `${num(n)} CVE${n === 1 ? '' : 's'}`, cveLinesHead: (n) => `${num(n)} CVE${n === 1 ? '' : 's'} included`, moreLines: (n) => `Show ${num(n)} more`,
    linkKind: { advisory: 'advisory', writeup: 'write-up' }, newTabAll: ' (every link below opens in a new tab)',
    lead: { advisory: 'Read the advisory', writeup: 'Read the write-up', cve_record: 'Read the CVE record', discussion: 'Read the discussion', curator: 'Read the newsletter', notice: 'Read the KISA notice', repo: 'See the repository', other: 'Read the source' } },
  ja: { mitigationHead: '対処法', aboutHead: '要約', scoreHead: 'スコア', cveHead: 'CVE', tagsHead: '製品', patchTag: '同時公開',
    moreIds: (n) => ` ほか${num(n)}件`, cveCount: (n) => `CVE ${num(n)}件`, cveLinesHead: (n) => `含まれる CVE ${num(n)}件`, moreLines: (n) => `あと${num(n)}件を表示`,
    linkKind: { advisory: 'アドバイザリ', writeup: '解説' }, newTabAll: '（下のリンクはすべて新しいタブで開きます）',
    lead: { advisory: '公式アドバイザリを読む', writeup: '解説記事を読む', cve_record: 'CVE レコードを読む', discussion: 'ディスカッションを読む', curator: 'ニュースレターを読む', notice: 'KISA の告知を読む', repo: 'リポジトリを見る', other: '原文を読む' } },
};

export const TEXT = {
  ko: {
    ...WORDS.ko,
    ...ROW.ko,
    path: '/i/', productPath: '/p/', dayPath: '/d/', locale: 'ko_KR',
    frozen: (day) => `이 기록은 ${day} 이후 갱신되지 않습니다. 이후 수정 사항은 제조사 공지를 확인하세요.`,
    related: (name) => `${name}의 다른 최근 사건`, dayLink: (day) => `${day} 보안 사건 모두 보기`,
    rating: { critical: '심각', high: '높음', medium: '보통', low: '낮음', none: '없음' },
    productPages: '제품별 사건', summary: '요약', todo: '대처법', products: '대상 제품과 운영체제', cves: 'CVE 번호', moreCves: (n) => `CVE ${num(n)}건 더 보기`, mentions: '원문 링크', times: '시각', links: '이 사건 더 보기',
    zone: ' KST',
    board: '현황판에서 보기', cveRecord: 'CVE 기록 보기', tagLink: (name) => `현황판에서 ${name} 사건 보기`,
    expired: '보관 기간이 지나 이 사건 페이지는 더 이상 없습니다.', missing: '이 주소에는 사건 페이지가 없습니다.',
    down: '지금은 사건 페이지를 불러올 수 없습니다. 잠시 뒤 다시 시도하세요.', home: '현황판으로 가기',
    // the notices' own page: its link, its title, its first line and the EPSS line
    licensesPath: '/licenses', licenses: '라이선스', licensesTitle: '데이터 라이선스', licensesLead: 'Patch Ticker가 쓰는 공개 보안 데이터의 출처와 라이선스입니다.',
    licensesEpss: '악용 예측 점수(EPSS)는 FIRST가 매일 공개하는 데이터를 씁니다. (first.org/epss)',
    skipMain: '본문으로 건너뛰기', // the shell's skip link, as the Board's 현황판으로 건너뛰기
  },
  en: {
    ...WORDS.en,
    ...ROW.en,
    path: '/en/i/', productPath: '/en/p/', dayPath: '/en/d/', locale: 'en_US',
    frozen: (day) => `This record has not been updated since ${day}. Check the vendor's advisory for later fixes.`,
    related: (name) => `Other recent Incidents of ${name}`, dayLink: (day) => `All Incidents of ${day}`,
    rating: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', none: 'None' },
    productPages: 'Incidents by product', summary: 'Summary', todo: 'What to do', products: 'Products and platforms', cves: 'CVE IDs', moreCves: (n) => `${num(n)} more CVE ID${n === 1 ? '' : 's'}`, mentions: 'Sources', times: 'Times', links: 'More on this Incident',
    zone: ' UTC',
    board: 'Open on the Board', cveRecord: 'See the CVE record', tagLink: (name) => `See ${name} Incidents on the Board`,
    expired: 'This Incident page has expired: its retention period is over.', missing: 'There is no Incident page at this address.',
    down: 'Incident pages cannot be loaded right now. Please try again shortly.', home: 'Go to the Board',
    licensesPath: '/en/licenses', licenses: 'Licenses', licensesTitle: 'Data licenses', licensesLead: 'The sources and licenses of the public security data Patch Ticker uses.',
    licensesEpss: 'Exploit prediction scores (EPSS) use daily data published by FIRST (first.org/epss).',
    skipMain: 'Skip to the content',
  },
  // Japanese: the interface only; the Summary is the English one (board.mjs withJapanese).
  ja: {
    ...WORDS.ja,
    ...ROW.ja,
    path: '/ja/i/', productPath: '/ja/p/', dayPath: '/ja/d/', locale: 'ja_JP',
    frozen: (day) => `この記録は ${day} 以降更新されていません。その後の修正はベンダーの発表を確認してください。`,
    related: (name) => `${name} のほかの最近のインシデント`, dayLink: (day) => `${day} のインシデント一覧`,
    rating: { critical: '緊急', high: '重要', medium: '警告', low: '注意', none: 'なし' },
    productPages: '製品別のインシデント', summary: '要約', todo: '対処法', products: '対象の製品と OS', cves: 'CVE 番号', moreCves: (n) => `CVE をあと${num(n)}件表示`, mentions: '原文リンク', times: '日時', links: 'このインシデントをもっと見る',
    zone: ' JST',
    board: 'ボードで見る', cveRecord: 'CVE レコードを見る', tagLink: (name) => `ボードで ${name} のインシデントを見る`,
    expired: '保存期間を過ぎたため、このインシデントのページはもうありません。', missing: 'この URL にはインシデントのページがありません。',
    down: '現在インシデントのページを読み込めません。しばらくしてからもう一度お試しください。', home: 'ボードへ戻る',
    licensesPath: '/ja/licenses', licenses: 'ライセンス', licensesTitle: 'データライセンス', licensesLead: 'Patch Ticker が使う公開セキュリティデータの出典とライセンスです。',
    licensesEpss: '悪用予測スコア（EPSS）には、FIRST が毎日公開するデータを使っています。（first.org/epss）',
    skipMain: '本文へスキップ',
  },
};

// The page's own rules. Everything else is the Board's web/board.css, which every page links: the Incident page draws
// the opened row's markup and classes (web/app.mjs details), so a design change on the Board reaches it. Here only
// what the Board has no part for: the page's header, its title, the place of the language menu as a details (its
// button and menu are the Board's .btn, .menu and .mi), the closing links' row (each link the Board's button,
// web/board.css `.btn, .links a`) and the short notes.
const CSS = `.page .wrap{max-width:52rem}
.page .top .wrap{display:flex;align-items:center;justify-content:space-between;gap:.75rem;min-height:4rem}
.home{display:inline-flex;align-items:center;gap:.625rem;min-height:var(--tap);color:var(--ink);font:700 calc(1.25rem * var(--ts))/1 var(--sans);letter-spacing:-0.02em;text-decoration:none}
.home svg{flex:none;height:1em;width:auto;fill:var(--focus)}
.page main.wrap{min-height:0;padding-block:2rem}
.page main h1{display:block;margin:0 0 1rem;font:700 calc(1.5rem * var(--ts))/1.3 var(--sans);letter-spacing:-0.02em;white-space:normal;text-wrap:balance}
.p-head{display:grid;grid-template-columns:max-content minmax(0,1fr) max-content;align-items:center;gap:.5rem 1rem}
.p-head>*{grid-area:auto}
.page .p-head h1.title{margin:0;font-size:calc(1.375rem * var(--ts));line-height:1.35}
.p-head .sub{margin:.25rem 0 0;color:var(--ink-2);font-size:calc(var(--fs-meta) * var(--ts));font-variant-numeric:tabular-nums}
@media (max-width:599px){.p-head{grid-template-columns:minmax(0,1fr) max-content}.p-head .c-title{grid-column:1/-1;grid-row:2}}
.page article>.lead{margin:1rem 0 0;font-size:calc(1.0625rem * var(--ts));font-weight:600}
.page .details{margin-top:1.5rem;padding:0}
.page .details :is(h2.sec-head,h2.cve-lines-head){color:var(--ink)}
.page .details .others{margin:.75rem 0 0}
.page .details .detail-group+:not(.detail-group){margin-top:1.5rem}
.fix-list:has(+ .fix-more:not([open])) > .rest{display:none}
.fix-more[open] .closed,.fix-more:not([open]) .opened{display:none}
.links svg{flex:none;width:16px;height:16px}
.lang .short{display:none}
.langs{position:relative;min-width:0}
.langs summary{cursor:pointer;list-style:none}
.langs summary::-webkit-details-marker{display:none}
.langs summary svg{flex:none;width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.4}
:where(.langs:not([open]))>.btn{background:none}
.langs[open]>.btn{background:var(--ctl-on)}
.langs .menu{position:absolute;right:0;top:100%;z-index:5;min-width:9rem;margin-top:.25rem}
.langs .mi{text-decoration:none}
@media (max-width:599px){.lang .full{display:none}.lang .short{display:inline}}
.links{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:2rem;padding-top:1rem;border-top:1px solid var(--rule)}
/* a note in place of a page (note()): Astryx EmptyState, centred, 32/24 padding, 16 gap, an icon over the title, the description in Secondary Ink, the way on one row */
.gone{display:flex;flex-direction:column;align-items:center;gap:1rem;padding:2rem 1.5rem;text-align:center}
.gone-icon{width:2rem;height:2rem;color:var(--ink-3)}
.page .gone h1{margin:0;font-size:calc(1.25rem * var(--ts))}
.gone p{margin:-.5rem 0 0;max-width:30rem;color:var(--ink-2)}
.gone .links{justify-content:center;margin:.25rem 0 0;padding:0;border:0}
.page footer{padding-bottom:2.5rem}
/* The facts' CVE record link and the footer's link reach 24px under a mouse and 44px on a phone: padding
   on the inline link grows its box (the content area is at least 1em) and moves no line */
:is(.facts dd a[href*="CVERecord"],.page footer a){padding-block:max(0px,calc((24px - 1em) / 2))}
@media (max-width:599px){:is(.facts dd a[href*="CVERecord"],.page footer a){padding-block:max(0px,calc((var(--tap) - 1em) / 2))}}
.notices p{max-width:46rem;margin:.75rem 0 0}`;

// A source link opens in a new tab, as on the Board, and says so to screen readers. keep: the text is a CVE id, which
// a browser's page translation must leave as it is; the note is translated.
const link = (url, text, t, keep = false) => (http(url) ? `<a href="${esc(url)}"${NEW_TAB}>${keep ? `<span translate="no">${esc(text)}</span>` : esc(text)}<span class="sr-only">${esc(t.newTab)}</span></a>` : '');
// A link the opened row draws without its own new-tab note (app.mjs anchor(url, text, false)): its list says it once.
const quiet = (url, text, before = '') => (http(url) ? `<a href="${esc(url)}"${NEW_TAB}>${before ? `<span class="sr-only">${esc(before)}</span>` : ''}${esc(text)}</a>` : '');
const secHead = (text) => `<h2 class="sec-head">${esc(text)}</h2>`;
const fold = (summary, body, cls = 'models') => `<details class="${cls}"><summary>${summary}</summary>${body}</details>`;

// The CVE line (app.mjs idLine): one or two IDs, else the first and how many more. The ids, CVE ids elsewhere on the
// page, commands, code and fixed versions are translate="no".
const idLine = (cves, t) => (cves.length > 2 ? `<span class="nw" translate="no">${esc(cveHead(cves).id)}</span>${esc(t.moreIds(cveHead(cves).more))}`
  : cves.map((c) => `<span class="nw" translate="no">${esc(c)}</span>`).join(', ')); // An id never breaks at its hyphens

// One block, 포함된 CVE N건 (board.mjs cveRows; app.mjs cveList): each CVE's ID linked to its record, what it does, its
// score and attack marks and its own links; three in view, the rest folded. Every link stays in the HTML for search
// engines; <details> needs no script.
function cveLineList(i, lang, t) {
  const lines = cveRows(i, lang);
  if (!lines.length) return '';
  const item = (line) => {
    const marks = [];
    if (i.cve_scores) {
      const score = cveScore(i, line.cve);
      marks.push(`<span class="cve-src">${esc(score == null ? t.unratedWhy : `CVSS ${score.toFixed(1)}`)}</span>`);
    }
    const hit = cveExploit(i, line.cve);
    if (hit) marks.push(`<span class="cve-src"><span class="kev">${esc(t.kevReason)}</span> ${quiet(hit.url, hit.kind === 'kev' ? t.kevSource : host(hit.url), `${line.cve} ${t.kevReason}: `)}</span>`);
    const own = (i.cve_links?.[line.cve] || []).filter((l) => http(l.url));
    const seen = {};
    const many = (kind) => own.filter((l) => l.kind === kind).length > 1; // two advisories read 공지 1 · 공지 2
    const links = own.map((l) => {
      seen[l.kind] = (seen[l.kind] || 0) + 1;
      const name = t.linkKind[l.kind] || host(l.url);
      return quiet(l.url, many(l.kind) ? `${name} ${seen[l.kind]}` : name, `${line.cve} `);
    });
    return `<strong translate="no">${quiet(cveUrl(line.cve), line.cve)}</strong>${conditionPending(i, line.cve, lang) ? ` <span class="orig nw">${esc(WORDS[lang].conditionPending)}</span>` : ''}${line.text ? ` ${esc(line.text)}` : ''}${marks.length ? ` ${marks.join(' · ')}` : ''}`
      + `${links.length ? ` <span class="cve-src">${links.join(' · ')}</span>` : ''}`;
  };
  return `<h2 class="cve-lines-head">${esc(t.cveLinesHead(lines.length))}<span class="sr-only">${esc(t.newTabAll)}</span></h2>`
    + ul(lines.slice(0, 3).map(item), 'cve-lines')
    + (lines.length > 3 ? fold(esc(t.moreLines(lines.length - 3)), ul(lines.slice(3).map(item), 'cve-lines')) : '');
}
const pageUrl = (lang, slug) => `${SITE}${TEXT[lang].path}${slug}`;

// Without script, Korean and Japanese pages say their time (UTC+9, no daylight saving), English ones UTC. datetime is the instant in
// UTC, so the browser below reads the same one even from a stamp without a zone.
export function when(stamp, lang) {
  const at = Date.parse(stamp);
  if (Number.isNaN(at)) return esc(stamp);
  const d = new Date(at + (lang === 'en' ? 0 : 9 * 60 * 60 * 1000)).toISOString();
  return `<time datetime="${new Date(at).toISOString()}">${d.slice(0, 10)} ${d.slice(11, 16)}${TEXT[lang].zone}</time>`;
}
// When an entry was published: a day the source wrote alone is that day, in a <time> with no datetime, so LOCAL_TIME
// leaves it as it is (a date is valid <time> content), and "시각 없음" where the clock stands, one line as a time is;
// else the moment, published or first seen.
const dayAlone = (day, lang, cls = '') => `<span><time${cls ? ` class="${cls}"` : ''}>${day}</time> ${esc(TEXT[lang].noTime)}</span>`;
export const publishedWhen = (e, lang) => (e.published && publishedDay(e) ? dayAlone(publishedDay(e), lang) : when(e.published || e.first_seen, lang));
// The browser then shows each time in the visitor's zone with its name, as the Board does (board.mjs localTime, the
// same rule: "KST", "JST", "UTC+5:30", never "GMT"); a time it cannot read keeps the text above. A string, not a
// function: the bundler rewrites code, and the CSP pins these bytes.
export const LOCAL_TIME = 'for(const t of document.querySelectorAll("time[datetime]"))try{const d=new Date(t.dateTime),two=(n)=>String(n).padStart(2,"0"),f=new Intl.DateTimeFormat(undefined,{timeZoneName:"short"}),z=f.formatToParts(d).find((p)=>p.type==="timeZoneName").value;t.textContent=d.getFullYear()+"-"+two(d.getMonth()+1)+"-"+two(d.getDate())+" "+two(d.getHours())+":"+two(d.getMinutes())+" "+(z.startsWith("GMT")?(f.resolvedOptions().timeZone==="Asia/Seoul"?"KST":z.replace("GMT","UTC")):z)}catch{}';
const LOCAL_TIME_SHA256 = 'G8QiXAZATBYBtGeiS/noXfXlLLJ1kZtgbynd9TmZN+A='; // tests/page.test.mjs recomputes it
// The theme and text size the reader chose on the Board (web/app.mjs vr-theme, vr-text-pct; the same origin's
// storage), applied in the head before the first paint, as web/index.html's head script does, and both theme-color
// metas set to the chosen ground (app.mjs paintBar). No '<' in it: the tests find inline scripts by [^<]*.
export const PREFS = 'try{const t=localStorage.getItem("vr-theme");if(t==="light"||t==="dark"){document.documentElement.dataset.theme=t;for(const m of document.querySelectorAll("meta[name=theme-color]"))m.content=t==="dark"?"#121417":"#f4f5f7"}const s=Number(localStorage.getItem("vr-text-pct"));if([87.5,112.5,125,150].includes(s))document.documentElement.style.setProperty("--ts",s/100)}catch{}';
const PREFS_SHA256 = 'qOkwi4nuouKG6oa/TmD6Doa54062C6evtQPWydc3xrc='; // tests/shell.test.mjs recomputes it from the drawn pages
// The page's 공유 button and its command box's 복사 button, as the Board's (web/app.mjs shareLine, commandLine): each
// shown by this script (in the HTML `hidden`, so with no script nothing dead shows); a click copies and stamps 복사됨
// (the button's second face, shown in its first one's place, said in the page's live region), the clipboard blocked:
// the address in a selected field, the command selected and the failure said; under a finger with a share sheet, the
// sheet (a closed one does nothing, another failure copies). Reduced motion: no drawing in. A button's two faces, its
// word and the 복사됨 stamp, in one grid cell, the hidden one holding the room, so a stamp never changes its width in
// any language (board.css .faces; web/app.mjs faces).
const faces = (icon, word, t) => `<span>${icon}<span>${esc(word)}</span></span><span><span class="ok" aria-hidden="true">${CHECK_ICON}</span><span>${esc(t.copied)}</span></span>`;
export const COPY_SCRIPT = 'const A=document.getElementById("announce"),still=!matchMedia("(prefers-reduced-motion: no-preference)").matches,E="cubic-bezier(0.16, 1, 0.3, 1)";function stamp(b,done){const s=b.lastElementChild;b.classList.add("stamped");A.textContent=s.textContent;if(!still){const p=s.querySelector("path");p.setAttribute("pathLength","1");p.style.strokeDasharray="1";p.animate([{strokeDashoffset:1},{strokeDashoffset:0}],{duration:280,easing:E,fill:"backwards"});s.lastElementChild.animate([{opacity:0,transform:"translateX(-4px)"},{opacity:1,transform:"none"}],{duration:200,easing:E})}clearTimeout(b.settle);b.settle=setTimeout(()=>{b.classList.remove("stamped");if(done)done()},2000)}for(const b of document.querySelectorAll("button[data-share]")){const p=b.parentNode,url=b.dataset.share;b.hidden=false;const copy=async()=>{try{await navigator.clipboard.writeText(url);stamp(b)}catch{const f=p.querySelector("input")||Object.assign(document.createElement("input"),{readOnly:true,className:"share-url"});f.value=url;f.setAttribute("aria-label",b.getAttribute("aria-label"));p.append(f);f.select()}};b.addEventListener("click",()=>{const d={url,title:b.dataset.title};if(matchMedia("(pointer: coarse)").matches&&navigator.share&&(!navigator.canShare||navigator.canShare(d))){navigator.share(d).catch((e)=>{if(!e||e.name!=="AbortError")copy()});return}copy()})}for(const b of document.querySelectorAll(".command button.copy")){const p=b.parentNode,c=p.querySelector("code");b.hidden=false;b.addEventListener("click",async()=>{try{await navigator.clipboard.writeText(c.textContent);stamp(b,()=>p.classList.remove("stamped"));p.classList.add("stamped")}catch{getSelection().selectAllChildren(c);A.textContent=b.dataset.failed}})}';
const COPY_SCRIPT_SHA256 = 'zqR85zFQoYaBWzUfiPQe+08EQ+N589X38waXHrs6avA='; // tests/page.test.mjs recomputes it
// Three scripts, PREFS, LOCAL_TIME and COPY_SCRIPT, by their hashes; the Board's web/board.css and the page's own inline
// styles and line colours. The product and list pages' too.
export const PAGE_CSP = `default-src 'none'; script-src 'sha256-${PREFS_SHA256}' 'sha256-${LOCAL_TIME_SHA256}' 'sha256-${COPY_SCRIPT_SHA256}' https://static.cloudflareinsights.com; connect-src https://cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;

// The row's risk sign (app.mjs riskCell): the level word, with why it is that high or that its score is pending.
function riskSign(i, t) {
  const level = riskLevel(i);
  const pending = !isExploited(i) && !cvssRating(i.cvss); // dashed like the empty ring, 점수 대기 under it
  const under = isExploited(i) ? ` <small class="why kev">${esc(t.kevReason)}</small>` : pending ? ` <small class="why unrated">${esc(pendingWhy(i, t))}</small>` : '';
  return `<span class="c-risk risk-${level} loud${pending ? ' unrated' : ''}"><b class="word">${esc(t.levels[level])}</b>${under}</span>`;
}

// The CVSS ring (app.mjs scoreCell): its arc to the score out of 10, coloured by rating, never filled; a dashed dash
// while unscored. In a group the score names its CVE in the label.
function ring(i, t) {
  const rating = cvssRating(i.cvss);
  if (!rating) return `<span class="c-score"><span class="gauge unrated" role="img" aria-label="${esc(t.unrated)}" title="${esc(t.unrated)}">—</span></span>`;
  const top = scoreCve(i);
  const named = `CVSS ${i.cvss.toFixed(1)}${top ? ` · ${t.scoreOf(top)}` : ''}`;
  return `<span class="c-score"><span class="gauge sev-${rating}" role="img" aria-label="${esc(named)}" title="${esc(named)}" style="--fill:${(Math.min(i.cvss, 10) / 10).toFixed(3)}">`
    + '<svg viewBox="0 0 40 40" aria-hidden="true"><circle class="track" cx="20" cy="20" r="17" pathLength="1"/><circle class="arc" cx="20" cy="20" r="17" pathLength="1"/></svg>'
    + `<b class="num">${i.cvss.toFixed(1)}</b></span></span>`;
}

// The opened row's facts (app.mjs details): the CVE line, the score with the CVE it belongs to, the Public date, why
// it is attacked, a vendor's own rating; and, the page's own, when Patch Ticker first saw it (the Board's date
// tooltip). The Public date is a day as the CVE record gives it (UTC), so it is text, not a <time> the script
// rewrites. EPSS, the vector, the CWE, the catalog's fields and the patch status left this table for 수정 현황 under 요약
// (fixSection); the timeline stays. EPSS rise: with a rise the EPSS fact comes back after 점수, its value the rise
// badge alone, as the Board's opened row (app.mjs withEpss, epssBadge).
function facts(i, lang, t, epss = null) {
  const rows = [];
  // One or two IDs: each linked to its record here, since no CVE fold does it (the Board's row is a button, its IDs text;
  // 30 of 22,911 pages on 11-27 had no other link to their CVE record).
  if (i.cves.length) rows.push([t.cveHead, i.cves.length > 2 ? idLine(i.cves, t) : i.cves.map((c) => link(cveUrl(c), c, t, true)).join(', ')]);
  const top = scoreCve(i);
  const pair = scorePair(i, lang); // a score a page raised: both standards' scores, higher first
  // in the row's own ink: no colour
  if (pair || Number.isFinite(i.cvss)) rows.push([t.scoreHead, [esc(pair || `CVSS ${i.cvss.toFixed(1)}`), top && `<span translate="no">${esc(top)}</span>`].filter(Boolean).join(' · ')]);
  const rise = epssFact(i, epss)?.[2];
  if (rise) {
    const said = epssWords(rise, lang);
    rows.push(['EPSS', `<span class="fix-tag epss-badge" title="${esc(said.title)}">${TREND_ICON}<span>${esc(said.amount)}</span><span class="sr-only"> ${esc(said.said)}</span></span>`]);
  }
  if (publicDay(i)) rows.push([t.publicDate, esc(publicDay(i))]);
  const reason = exploitReason(i);
  if (reason) {
    const hit = i.cves.length > 1 ? exploitedCves(i) : []; // which CVEs of a group are attacked; older data names none
    // a " · " travels with what follows it, inside its unbroken span, so it never hangs at a line's end
    let why = reason.kind === 'kev' ? `${esc(t.kevListed)}${reason.date ? ` <span class="nw">· ${esc(reason.date)}</span>` : ''}` : link(reason.url, host(reason.url), t);
    if (hit.length) why += ` ${hit.map((c, n) => `<span class="nw" translate="no">${n ? '' : '· '}${esc(c)}</span>`).join(', ')}`;
    // The catalog's Known, as 세부 정보 says it; unbroken
    if (ransomwareKnown(i)) why += ` <span class="nw">· ${esc(t.ransomwareTag)}</span>`;
    rows.push([reason.kind === 'kev' ? t.kevReason : t.attackSource.replace(/[:：]\s*$/, ''), why]);
  }
  const src = provisionalLevel(i) ? i.summary.severity_source : ''; // With the advisory's link
  if (src) rows.push([t.vendorRating, `${esc(severityWord(i))} · ${link(src, host(src), t)}`]);
  // Each step of the timeline [{point, date}] a row of its own, its words the label and its date the value, in the
  // document's order (never sorted: a day with no clock or a KEV day against a time in the reader's zone cannot be
  // ordered without claiming more than the data says); no arrow. A point the page has no word for or a date that is
  // none is left out, and so is the KEV step when the 공격 발생 row above already shows that day. A time may break before
  // its zone; a bare day never breaks at its hyphens. 처음 확인, step or row, only on a page that shows no publish time
  // (the head's date, a 처음 게시 step), as its one "when", as the Board's row says the first sighting only then (app.mjs
  // dateCell). The steps are the Board's pick, and its rows the opened row's.
  const value = (v) => (v.at ? when(v.at, lang) : v.noTime ? dayAlone(v.day, lang, 'nw') : `<span class="nw">${esc(v.day)}</span>`);
  for (const [label, v] of stepRows(i, lang)) rows.push([label, value(v)]);
  return `<dl class="facts">${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
}

// After 해당 조건, 세부 정보, the facts as sentences in the server's HTML for search engines; none, no section. The Board's
// own section (board.mjs detailParts) as HTML: the groups under their labels, the runs' marks as tags after the text
// is escaped. epss: the page's epss/<slug>.json, read beside it (pageResponse). nw: an unbroken part, a CVE or CWE
// id, a day or a version (board.mjs runs), which page translation leaves as it is (web/app.mjs runNodes marks the
// same)
const RUN_TAGS = { strong: ['<strong>', '</strong>'], judge: ['<strong class="judge">', '</strong>'], nw: ['<span class="nw" translate="no">', '</span>'], en: ['<span lang="en">', '</span>'],
  pct: ['<span class="pct">', '</span>'] };
// A band's bar, its width the share (the number beside it says it)
const runsHtml = (runs) => runs.map((x) => (typeof x === 'string' ? esc(x) : x.tag === 'bar' ? `<span class="bar" aria-hidden="true" style="--share:${Number(x.share)}"></span>`
  : `${RUN_TAGS[x.tag][0]}${runsHtml(x.kids)}${RUN_TAGS[x.tag][1]}`)).join('');
// 수정 현황's distribution groups (board.mjs distroUnit), each a native <details> when they fold (its text stays in the
// HTML for search engines), the name line and its rows' grid, the release linking the distribution's own page for the
// CVE; the credit line once under them. The separate "배포판별 패키지 (N)" fold under the links went: what it held is here.
function distroGroups(d, t) {
  const line = (g) => `${esc(g.name)}${g.state ? ` <span class="dg-state">· ${esc(g.state)}</span>` : ''}`;
  const row = (r) => `<dt>${quiet(r.url, r.label) || esc(r.label)}</dt><dd${r.cls ? ` class="${r.cls}"` : ''}>${runsHtml(r.state)}`
    // the " · " with its words and the notice in its brackets each unbroken (web/app.mjs distroBox)
    + `${r.later ? ` <span class="nw">· ${esc(t.distroLater)}</span> ${runsHtml(r.later.version)} <span class="nw">(${quiet(r.later.url, r.later.notice) || esc(r.later.notice)})</span>` : ''}`
    + `${r.ids.length ? ` ${idMark(r.ids)}` : ''}</dd>`;
  const rows = (g) => `<dl class="dg-rows${d.several ? ' multi' : ''}">${g.rows.map(row).join('')}</dl>`;
  const groups = d.groups.map((g) => (d.fold ? `<details class="models dg"${g.open ? ' open' : ''}><summary>${line(g)}</summary>${rows(g)}</details>`
    : `<p class="dg-name">${line(g)}</p>${rows(g)}`));
  // the credit line: each source with its licence one unit, the " · " opening it (web/app.mjs creditLine)
  const credits = d.credits.map((c, n) => `<span class="src">${n ? '<span class="sep"> · </span>' : `${esc(t.distroSources)} `}${quiet(c.url, c.name) || esc(c.name)}`
    + `${c.licence ? ` <span class="nw">(${quiet(c.licenceUrl, c.licence) || esc(c.licence)})</span>` : ''}</span>`);
  return `<div class="distro"><span class="sr-only">${esc(t.newTabAll)}</span>${groups.join('')}`
    + `${credits.length ? `<p class="credits"><span class="cr">${credits.join('')}</span></p>` : ''}</div>`;
}
// A table, its caption, its head and its rows (the first cell the row's head); past `open` rows the rest in a second
// table of the same columns under a fold, its head out of sight only; and the attack's list under its head.
function detailTable(b) {
  const rows = (list) => list.map(([first, ...rest]) => `<tr><th>${runsHtml(first)}</th>${rest.map((c) => `<td>${runsHtml(c)}</td>`).join('')}</tr>`).join('');
  const table = (caption, list, headCls) => `<table class="detail-table ${b.cls}">${caption ? `<caption>${esc(caption)}</caption>` : ''}`
    + `<thead${headCls ? ` class="${headCls}"` : ''}><tr>${b.cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${rows(list)}</tbody></table>`;
  return table(b.caption, b.rows.slice(0, b.open), '')
    + (b.open < b.rows.length ? fold(esc(b.rest), `<div class="table-rest">${table('', b.rows.slice(b.open), 'vh')}</div>`, 'models table-more') : '');
}
const detailList = (b) => `<p class="dl-head">${esc(b.head)}</p><dl class="metrics">${b.rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${runsHtml(v)}</dd>`).join('')}</dl>`;
const detailBlocks = (blocks, lang) => blocks.map((b) => (b.distro ? distroGroups(b.distro, TEXT[lang]) : b.table ? detailTable(b.table) : b.dl ? detailList(b.dl)
  : b.ul ? `<ul class="detail-list">${b.ul.map((x) => `<li>${runsHtml(x)}</li>`).join('')}</ul>` : `<p class="detail-text">${runsHtml(b.p)}</p>`)).join('');
// 수정 현황 right under 요약, as the opened row's
function fixSection(i, lang) {
  const fix = detailParts(i, lang).find((g) => g.key === 'fix');
  return fix ? `${secHead(fix.label)}<div class="detail-group">${detailBlocks(fix.blocks, lang)}</div>` : '';
}
function detailsSection(i, lang, epss) {
  const groups = detailParts(i, lang, epss, CWE_NAMES).filter((g) => g.key !== 'fix');
  if (!groups.length) return '';
  return `${secHead(WORDS[lang].detail.head)}${groups.map((g) => `<div class="detail-group"><h3 class="detail-label">${esc(g.label)}</h3>${detailBlocks(g.blocks, lang)}</div>`).join('')}`;
}

// The opened row's 제품 line (app.mjs tagLine), each tag a link to the Board with that one filter where the Board has a
// button; past five, the first four in view and the rest folded (foldTags). A release group's 함께 공개 leads.
function tagLine(i, lang, t) {
  const tags = tagFilters(i, lang);
  if (!tags.length) return '';
  const badge = (tag) => {
    if (tag.kind === 'os') return `<span class="ln os" title="${esc(tag.name)}"><span class="ln-t">${esc(tag.name)}</span></span>`;
    const { bg, ink } = nameLine(tag.name); // the Board's fixed colour table, by the shown name
    return `<span class="ln" title="${esc(tag.name)}" style="--line:${bg};--line-ink:${ink}"><span class="ln-t">${esc(tag.name)}</span></span>`;
  };
  const item = (tag) => (plainTag(tag.name) ? `<span class="ln plain"><span class="ln-t">${esc(tag.name)}</span></span>` // no Product, no link
    : `<a class="tag-btn" href="${boardPath(lang)}${esc(tagHash(tag))}" aria-label="${esc(t.tagLink(tag.name))}">${badge(tag)}</a>`);
  const { shown, more } = foldTags(tags);
  const rest = more ? ` ${fold(esc(t.tagsRest(more)), tags.slice(shown.length).map(item).join(' '))}` : '';
  const group = i.cves.length > 2 ? `<span class="grp grp-patch">${esc(t.patchTag)}</span> ` : '';
  return `<div class="p-prod"><span class="p-label">${esc(t.tagsHead)}</span><div class="tag-line">${group}${shown.map(item).join(' ')}${rest}</div></div>`;
}

// Under the tags, each product's page (/p/<slug>, edge/product.mjs), operating systems aside. pages: [{ name, slug }]
// worked out by pageResponse (the slug is a hash, so async).
const productPages = (pages, t) => (pages.length
  ? `<p class="others">${esc(t.productPages)}: ${pages.map((x) => `<a href="${t.productPath}${x.slug}">${esc(x.name)}</a>`).join(' · ')}</p>` : '');
const PRODUCT_LINKS = 5;
export const productPageList = async (i, lang) => Promise.all(productsOf(i, lang).filter((x) => !x.id.startsWith('os:')).slice(0, PRODUCT_LINKS)
  .map(async (x) => ({ name: x.name, slug: await checkSlug(x.id) })));

// What the page links besides its products, read from the Pipeline's documents. pages: productPageList's answer. A
// product page that moved is linked at its new address, not through a 301; one that names another canonical
// (same_lists) keeps its own, which names the visitor's model. related: up to RELATED other Incidents of the first
// product that have a page, newest first (the check document's order). day: the day list when the Incident is on it.
// Anything unreadable is left out, never an error.
const RELATED = 5;
// the day the store let the Incident go (PAGE_DAYS after first sight): the page's last update
const frozenDay = (firstSeen, lang) => new Date(Date.parse(firstSeen) + PAGE_DAYS * 864e5 + (lang === 'en' ? 0 : LIST_DAY_MS)).toISOString().slice(0, 10); // KST but in English
const PRODUCT_SLUG = /^[0-9a-f]{16}$/;
const LIST_DAY_MS = 9 * 3600e3;
export async function pageLinks(bucket, i, pages) {
  const read = (key) => readJson(bucket, key).catch(() => null);
  const day = Number.isFinite(Date.parse(i.first_seen)) ? new Date(Date.parse(i.first_seen) + LIST_DAY_MS).toISOString().slice(0, 10) : null;
  const [list, ...docs] = await Promise.all([day ? read(`lists/d/${day}.json`) : null, ...pages.map((x) => read(`check/p/${x.slug}.json`))]);
  // a moved product can land on one the Incident also names: one link each
  const linked = pages.map((x, k) => (typeof docs[k]?.moved === 'string' && PRODUCT_SLUG.test(docs[k].moved) ? { ...x, slug: docs[k].moved } : x))
    .filter((x, k, all) => all.findIndex((y) => y.slug === x.slug) === k);
  // each linked page's own list (a moved one's read where it moved)
  const bySlug = new Map(pages.map((x, k) => [x.slug, docs[k]]));
  const unread = linked.filter((x) => !bySlug.has(x.slug));
  (await Promise.all(unread.map((x) => read(`check/p/${x.slug}.json`)))).forEach((doc, k) => bySlug.set(unread[k].slug, doc));
  const first = linked.length ? bySlug.get(linked[0].slug) : null;
  // A product's page is linked only when another Incident carries the product; a link that leads back to this page
  // alone is no link
  const carried = (x) => Array.isArray(bySlug.get(x.slug)?.incidents) && bySlug.get(x.slug).incidents.some((e) => e && e.id !== i.id);
  const own = `${SITE}/i/`;
  const related = linked.length && Array.isArray(first?.incidents) ? first.incidents.filter((e) => e && e.id !== i.id
    && typeof e.url === 'string' && e.url.startsWith(own) && SLUG.test(e.url.slice(own.length))).slice(0, RELATED) : [];
  const listed = Array.isArray(list?.incidents) && list.incidents.some((e) => e?.id === i.id);
  return { pages: linked.filter(carried), related: related.length ? { name: linked[0].name, items: related } : null, day: listed ? day : null };
}
const relatedBlock = (related, lang, t) => (related ? `<p class="others">${esc(t.related(related.name))}</p><ul class="mentions related">`
  + related.items.map((e) => `<li><a href="${t.path}${esc(e.url.slice(`${SITE}/i/`.length))}">${esc(String((lang === 'ko' ? e.title_ko : e.title_en) || e.id))}</a></li>`).join('')
  + '</ul>' : '');
const dayLine = (day, t) => (day ? `<p class="others"><a href="${t.dayPath}${day}">${esc(t.dayLink(day))}</a></p>` : '');

// Under the Mitigation, the Board filtered to the first Product when it had other Incidents lately.
function othersLink(i, lang, t, others) {
  const found = productOthers(i, lang, others);
  return found ? `<p class="others"><a href="${boardPath(lang)}${esc(found.hash)}">${esc(t.productOthers(found.n))}</a></p>` : '';
}

// A group's condition of some CVEs only shows their ids as a small mark before its text, as the Board's opened row
// does; any other entry is its text as written. translate="no", in a condition and in 수정 현황's distribution rows
// alike, as web/app.mjs idMarks
const idMark = (ids) => ids.map((id) => `<span class="cve-src" translate="no">${esc(id)}</span>`).join(', ');
function condition(entry, cves) {
  const { ids, text } = conditionIds(entry, cves);
  return ids.length ? `${idMark(ids)} ${esc(text)}` : esc(entry);
}

// Under 대처법, the one official notice's link, or a jump to 참고 자료 (board.mjs officialNotice)
function officialLine(i, lang, t) {
  const o = officialNotice(i, lang);
  return !o ? '' : `<p class="official">${o.url ? link(o.url, `${t.lead.advisory} · ${host(o.url)}`, t) : `<a href="#refs">${esc(WORDS[lang].officialMany(o.n))}</a>`}</p>`;
}

// The Lead mention (app.mjs leadLine): always the rule-based one, named by what it is, then where.
function leadLine(i, t) {
  const lead = i.brief?.lead;
  if (!http(lead)) return '';
  const kind = i.mentions.find((m) => m.url === lead)?.kind;
  return `<p class="lead">${link(lead, `${t.lead[kind] || t.lead.other} · ${host(lead)}`, t)}</p>`;
}

// Every Mention by kind (app.mjs details), in the Lead order; a kind with more links than MENTIONS_SHOWN folds into
// one line (mentionGroups). A group's cve.org records are linked from its CVE fold, and an advisory or write-up a CVE
// line links is left out; a record elsewhere (NVD) stays, which the Board's panel drops. On the Korean page an
// English title shows the Summary's Korean line, the original in its title.
function mentions(i, lang, t) {
  const glosses = Array.isArray(i.summary?.titles_ko) ? i.summary.titles_ko : [];
  const linkOf = (m, fallback) => {
    const gloss = lang === 'ko' && m.title && glosses.find((g) => g?.url === m.url && typeof g.title === 'string')?.title;
    const text = gloss || m.title || fallback;
    const a = link(m.url, text, t, /^CVE-\d{4}-\d{4,}$/.test(text)); // a record named by its id (lastPart) keeps it untranslated
    return gloss ? a.replace('<a ', `<a title="${esc(m.title)}" `) : a;
  };
  const lastPart = (url) => {
    try {
      const u = new URL(url);
      return u.searchParams.get('id') || decodeURIComponent(u.pathname.split('/').filter(Boolean).pop() || ''); // cve.org: ?id=CVE-…
    } catch {
      return '';
    }
  };
  const items = mentionGroups(listedMentions(i, lang)).flatMap(({ kind, list, sites, fold: folded }) => {
    const label = t.mentionKinds[kind] ?? kind;
    if (!folded) return list.map((m) => `${esc(label)}: ${linkOf(m, host(m.url))}`);
    const inner = list.map((m) => linkOf(m, (list.filter((x) => host(x.url) === host(m.url)).length > 1 && lastPart(m.url)) || host(m.url)));
    return [fold(esc(t.mentionsMany(label, sites, list.length)), ul(inner))];
  });
  // Each Nuclei template's page, named by its file (board.mjs nucleiPages)
  items.push(...nucleiPages(i).map((url) => `${esc(t.nucleiHead)}: ${link(url, lastPart(url) || host(url), t)}`));
  return items.length ? ul(items, 'mentions') : '';
}

// Every footer is one link, 라이선스, to the notices' own page (licensesHtml), as the Board's footer is (web/index.html);
// that page draws none to itself.
const footer = (t) => `<footer><div class="wrap"><p><a href="${t.licensesPath}">${esc(t.licenses)}</a></p></div></footer>`;
// /licenses, /en/licenses, /ja/licenses: the first line; NVD with the API's required sentence; CVE
// with MITRE's copyright, licence and terms link; EPSS in one line. The English blocks verbatim (tests/shell.test.mjs
// holds them). Out of search.
const notices = (t) => `${keepBrand(p(t.licensesLead))}${secHead('NVD')}<p lang="en">${NVD_EN}</p>${secHead('CVE')}<p lang="en">${MITRE}</p>${secHead('EPSS')}${p(t.licensesEpss)}`;
export function licensesHtml(lang) {
  const t = TEXT[lang];
  const head = [`<title>${esc(t.licensesTitle)} · Patch Ticker</title>`, ...searchHead(true, lang, (l) => `${SITE}${TEXT[l].licensesPath}`)].join('\n');
  return document(lang, head, `<h1>${esc(t.licensesTitle)}</h1><div class="notices">${notices(t)}</div>`, langMenu(lang, (l) => TEXT[l].licensesPath), false);
}
export const licensesResponse = (lang) => new Response(licensesHtml(lang), {
  headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': CACHE, 'content-security-policy': PAGE_CSP } });

// The header's language menu, without script: a details whose list links this document in every language, each named
// in itself. path(l): this document's address in language l.
export function langMenu(lang, path) {
  const t = TEXT[lang];
  const globe = '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="6.25"/><path d="M1.75 8h12.5M8 1.75c-3.2 3.4-3.2 9.1 0 12.5M8 1.75c3.2 3.4 3.2 9.1 0 12.5"/></svg>';
  const items = LANGS.map((l) => `<li><a class="mi" href="${esc(path(l))}" hreflang="${l}" lang="${l}"${l === lang ? ' aria-current="page"' : ''}>${esc(WORDS[l].langName)}</a></li>`);
  return `<details class="langs"><summary class="btn lang" aria-label="${esc(`${t.langMenu}: ${t.langName}`)}">${globe}`
    + `<span class="full">${esc(t.langName)}</span><span class="short">${esc(t.langShort)}</span></summary><div class="menu"><ul>${items.join('')}</ul></div></details>`;
}
// Each search language's address of one document, for hreflang (SEARCH_LANGS: no Japanese): English is also the
// x-default (the same rule on every page and sitemap).
export const alternates = (url) => [...SEARCH_LANGS.map((l) => `<link rel="alternate" hreflang="${l}" href="${url(l)}">`),
  `<link rel="alternate" hreflang="x-default" href="${url('en')}">`];
// A page's search lines: canonical and hreflang, or for a noindex page the noindex alone, with a canonical only to
// itself (a page out of the index is in no hreflang set). url(lang): the document's address in that language.
export function searchHead(noindex, lang, url) {
  const canonical = `<link rel="canonical" href="${url(searchLang(lang))}">`;
  if (!noindex) return [canonical, ...alternates(url)];
  return ['<meta name="robots" content="noindex">', ...(searchLang(lang) === lang ? [canonical] : [])];
}

// other: the language menu for the header; the short notes have none. foot: false on /licenses, which needs no link to
// itself. Also the product page's shell (edge/product.mjs).
export function document(lang, head, main, other = '', foot = true) {
  const t = TEXT[lang];
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${head}
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<meta name="theme-color" content="#f4f5f7" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#121417" media="(prefers-color-scheme: dark)">
<script>${PREFS}</script>
<link rel="stylesheet" href="/board.css">
<style>${CSS}</style>
</head>
<body class="page">
<a class="skip" href="#content">${esc(t.skipMain)}</a>
<header class="top"><div class="wrap"><a class="home" href="${boardPath(lang)}">${LOGO}<span translate="no">Patch Ticker</span></a>${other}</div></header>
<main class="wrap" id="content" tabindex="-1">${main}</main>
${foot ? footer(t) : ''}
</body>
</html>`;
}

// What the page states, as schema.org data for search engines and agents. A data block runs nothing, so the CSP's
// script-src does not apply to it; '<', '>', '&' and the two line separators are written as \u escapes, so no text
// from the web or a model can close the element or read as markup.
const LD_UNSAFE = new RegExp(`[<>&${String.fromCharCode(0x2028, 0x2029)}]`, 'g');
const jsonLd = (data) => `<script type="application/ld+json">${JSON.stringify(data)
  .replace(LD_UNSAFE, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}</script>`;

// A description for a search result: at most DESCRIPTION_MAX characters, cut at a word's end with an ellipsis (search
// engines cut near there anyway, in the middle of a word; English first sentences ran to 326 characters).
const DESCRIPTION_MAX = 160;
const CHANGED = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/; // The stamp of the page's last change
export function clip(text, max = DESCRIPTION_MAX) {
  const chars = [...String(text)]; // by code point: never half an emoji or a surrogate pair
  if (chars.length <= max) return chars.join('');
  const cut = chars.slice(0, max - 1).join('');
  const space = cut.lastIndexOf(' ');
  return `${(space > max / 2 ? cut.slice(0, space) : cut).replace(/[\s,;:·(\[-]+$/, '')}…`;
}

// others: board/others.json, or null. pages: productPageList's answer (the products' pages), or none.
export function pageHtml(i, lang, slug, others = null, pages = [], links = {}) {
  const t = TEXT[lang];
  const s = i.summary?.[lang] || {};
  const level = riskLevel(i);
  const title = titleOf(i, lang);
  const lead = oneLine(s); // the page's one-line summary (한줄요약), calm at every level
  // The one-line summary and the Summary's first sentence, in that order. The line alone was 28 to 46 characters on
  // Korean pages and often names no product (Bing: "meta descriptions too short"); the Summary's first sentence names
  // the product and the version. Both are text the page already shows.
  const description = clip([lead, String(s.summary || '').split(/(?<=[.!?])\s/)[0]].filter(Boolean).join(' ') || i.brief?.text || title);
  // The page's own address for the report link; its canonical one (a /ja/ page's /en/ twin) for og:url and the
  // JSON-LD, which had named the /ja/ address and Japanese as the language of an English text.
  const self = pageUrl(lang, slug);
  const canon = pageUrl(searchLang(lang), slug);
  const head = [`<title>${esc(title)} · Patch Ticker</title>`,
    `<meta name="description" content="${esc(description)}">`,
    ...searchHead(!searchWorthy(i), lang, (l) => pageUrl(l, slug)),
    '<meta property="og:type" content="article">',
    '<meta property="og:site_name" content="Patch Ticker">',
    `<meta property="og:url" content="${canon}">`,
    `<meta property="og:title" content="${esc(title)}">`,
    `<meta property="og:description" content="${esc(description)}">`,
    // the page's own card (edge/og.mjs); the JSON-LD image stays og.png, the line search engines read
    `<meta property="og:image" content="${SITE}/og/${searchLang(lang)}/${slug}.png">`,
    '<meta property="og:image:width" content="1200">',
    '<meta property="og:image:height" content="630">',
    `<meta property="og:locale" content="${t.locale}">`,
    ...LANGS.filter((l) => l !== lang).map((l) => `<meta property="og:locale:alternate" content="${TEXT[l].locale}">`),
    '<meta name="twitter:card" content="summary_large_image">',
    jsonLd({ '@context': 'https://schema.org', '@type': 'Article', headline: title, description,
      datePublished: publishedDay(i) || i.published || i.first_seen, dateCreated: i.first_seen, inLanguage: searchLang(lang), url: canon, mainEntityOfPage: canon,
      // Google's Article guide recommends image and author (with a url); dateModified when the Pipeline last changed
      // the page.
      ...(CHANGED.test(i.changed || '') ? { dateModified: i.changed } : {}), image: `${SITE}/og.png`,
      author: { '@type': 'Organization', name: 'Patch Ticker', url: `${SITE}/` },
      isAccessibleForFree: true, publisher: { '@type': 'Organization', name: 'Patch Ticker', url: `${SITE}/` } })].join('\n');
  // The Board's row and its opened panel (web/app.mjs row, details) in the Normal view, in that order: what to do
  // first, then what it is and when it applies, the links last.
  const conditions = strings(s.conditions);
  const poc = i.summary?.poc_public === true && !isExploited(i); // a red line after the summary, as the Board's
  const main = ['<article>',
    `<div class="p-head risk-${level}">${riskSign(i, t)}<div class="c-title"><h1 class="title">${esc(ledTitle(i, lang))}</h1>`
      + `${i.cves.length ? `<p class="sub"><span class="cve">${idLine(i.cves, t)}</span></p>` : ''}</div>`
      // the publish time only: a first sighting is never passed off as one (app.mjs dateCell); the facts say 처음 확인
      + `${i.published ? `<span class="c-date">${publishedWhen(i, lang)}</span>` : ''}</div>`,
    links.frozen ? `<p class="caution frozen">${esc(t.frozen(frozenDay(i.first_seen, lang)))}</p>` : '',
    p(lead, 'lead'),
    '<div class="details">',
    `<div class="p-top">${facts(i, lang, t, links.epss)}<div class="p-side">${ring(i, t)}${tagLine(i, lang, t)}</div></div>`,
    // Everything the page said to do before, the command and the stopgap too, which the Board's Normal panel leaves to its
    // Easy view: a page is read on its own, often from a search, with no second view to switch to.
    secHead(t.mitigationHead) + whatToDo(i, lang, 'mitigation', `<button class="copy faces" type="button" data-failed="${esc(t.copyFailed)}" hidden>${faces(COPY_ICON, t.copy, t)}</button>`, true)
      + officialLine(i, lang, t),
    s.summary ? secHead(t.aboutHead) + p(s.summary, 'summary') : '',
    poc ? `<p class="kev">${esc(t.poc)}</p>` : '',
    fixSection(i, lang),
    conditions.length ? secHead(t.conditions) + (conditions.length === 1 ? `<p class="conditions">${condition(conditions[0], i.cves)}</p>`
      : ul(conditions.slice(0, CONDITIONS_OPEN).map((c) => condition(c, i.cves)), 'cond-list')
        + (conditions.length > CONDITIONS_OPEN ? fold(esc(WORDS[lang].conditionsMore(conditions.length - CONDITIONS_OPEN)), ul(conditions.slice(CONDITIONS_OPEN).map((c) => condition(c, i.cves)), 'cond-list')) : '')) + p(conditionsNote(i, conditions, lang), 'cond-note') : '',
    detailsSection(i, lang, links.epss), // after 해당 조건
    cveLineList(i, lang, t),
    // 참고 자료, the outside sources, with their counts (the opened row's alike), then 관련 사건, the site's own links
    `<h2 class="sec-head" id="refs">${esc(refsHead(i, lang))}</h2>`,
    leadLine(i, t),
    mentions(i, lang, t),
    ((x) => (x ? secHead(WORDS[lang].relatedHead) + x : ''))(othersLink(i, lang, t, others) + productPages(pages, t) + relatedBlock(links.related, lang, t) + dayLine(links.day, t)),
    `<p class="share">${links.frozen ? `<a class="btn" href="${boardPath(lang)}">${BOARD_ICON}<span>${esc(t.home)}</span></a>` // past 90 days the Board no longer holds
                                                                                                                               // it
      : `<a class="btn" href="${boardPath(lang)}#i=${esc(encodeURIComponent(i.id))}">${BOARD_ICON}<span>${esc(t.board)}</span></a>`}`
      // 공유 between them, as the Board's row has it: this page's own address in its language, the title for a sheet
      + `<button class="btn faces" type="button" data-share="${esc(self)}" data-title="${esc(title)}" aria-label="${esc(t.shareLabel)}" hidden>${faces(SHARE_ICON, t.share, t)}</button>`
      + `<a class="btn" href="${esc(reportUrl(i, lang, self, slug))}"${NEW_TAB}>${REPORT_ICON}<span>${esc(t.report)}</span></a></p>`,
    '</div>',
    // where COPY_SCRIPT says a stamp (empty until then)
    '<p id="announce" class="sr-only" aria-live="polite"></p>',
    `<script>${LOCAL_TIME}</script>`,
    `<script>${COPY_SCRIPT}</script>`,
    '</article>'].filter(Boolean).join('\n');
  return document(lang, head, main, langMenu(lang, (l) => `${TEXT[l].path}${slug}`));
}

// Edge cache times: a page, a move and an expired page change at most once a cycle; a missing page may appear sooner.
const CACHE = 'public, max-age=300';
const CACHE_404 = 'public, max-age=60';

const GONE_PAGE = '<path d="M6 2.75h8l4.25 4.25V21.25H6Z M13.75 2.75V7.25h4.5M9.5 12.5l5 5m0-5-5 5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>';
const GONE_DOWN = '<path d="M12 3.5 21.5 20h-19Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M12 9.5v4.5M12 16.75v.1" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>';
// A short note in place of a page (404, 410, 503): never indexed, always a way on. A 503 is never cached. It runs the
// stored theme's script, so it is sent with the pages' policy.
export function note(lang, status, text, links) {
  const head = `<title>Patch Ticker</title>\n<meta name="robots" content="noindex">`;
  // the first sentence is the title, the rest its description; a dot inside a word (Node.js, 1.2) ends no sentence
  const [, title, desc] = /^(.+?(?:\.(?=\s)|。))\s*(.*)$/s.exec(text) || [, text, ''];
  const body = `<div class="gone"><svg class="gone-icon" viewBox="0 0 24 24" aria-hidden="true">${status === 503 ? GONE_DOWN : GONE_PAGE}</svg>`
    + `<h1>${esc(title)}</h1>${desc ? `<p>${esc(desc)}</p>` : ''}<nav class="links">${links.join('')}</nav></div>`;
  const extra = { 503: { 'retry-after': '600' }, 404: { 'cache-control': CACHE_404 }, 410: { 'cache-control': CACHE } }[status];
  return new Response(document(lang, head, body), { status, headers: { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': PAGE_CSP, ...extra } });
}

// A CVE inside another Incident has no page of its own; its address answers 301 to that Incident's page, from the
// Pipeline's small map, read only when no page is found. A page past PAGE_DAYS lives on, frozen, until PAGE_KEEP_DAYS
// when the sitemaps listed it: its slug in the month's document, read only for such a page.
async function kept(bucket, slug, firstSeen, now) {
  if (!withinKeepDays(firstSeen, now) || !/^\d{4}-\d{2}/.test(firstSeen)) return false;
  const month = await readJson(bucket, `sitemaps/${firstSeen.slice(0, 7)}.json`).catch(() => null);
  return Boolean(month && typeof month === 'object' && Object.hasOwn(month, slug));
}
async function groupedIn(bucket, slug) {
  const found = /^CVE-(\d{4})-(\d{4,7})$/.exec(slug);
  if (!found) return null;
  const map = await readJson(bucket, `cve_map/${found[1]}/${Math.floor(Number(found[2]) / 1000)}.json`).catch(() => null);
  const page = map?.[slug];
  return typeof page === 'string' && SLUG.test(page) && page !== slug ? page : null;
}
const redirect = (status, location) => new Response(null, { status, headers: { location, 'cache-control': CACHE } });

// bucket: the R2 binding (anything with get(key) -> { text() } or null). now: for the 90-day check.
export async function pageResponse(bucket, lang, slug, now = Date.now()) {
  const t = TEXT[lang];
  const home = `<a href="${boardPath(lang)}">${esc(t.home)}</a>`;
  // the Board no longer holds an expired Incident: its home, not its row
  const expired = (page) => note(lang, 410, t.expired, page?.cves?.[0] ? [home, link(cveUrl(page.cves[0]), t.cveRecord, t)] : [home]);
  if (!SLUG.test(slug)) return note(lang, 404, t.missing, [home]);
  return failClosed(async () => {
    const doc = await readJson(bucket, `pages/${slug}.json`, lang);
    if (!doc) {
      const page = await groupedIn(bucket, slug);
      return page ? redirect(301, pageUrl(lang, page)) : note(lang, 404, t.missing, [home]);
    }
    if (doc.moved_to) {
      // An absorbed Incident: its address moves to the survivor's page while both are within PAGE_DAYS, and to the
      // survivor's row on the Board while the survivor has no page yet. Past PAGE_DAYS, while the survivor is a kept
      // page, the move stays.
      if (typeof doc.moved_to_id !== 'string' || !doc.moved_to_id) throw new Error(`pages/${slug}.json: no survivor`);
      const target = SLUG.test(doc.moved_to) ? await readJson(bucket, `pages/${doc.moved_to}.json`, lang) : null;
      const alive = target?.first_seen && (withinPageDays(target.first_seen, now) || await kept(bucket, doc.moved_to, target.first_seen, now));
      if (!withinPageDays(doc.moved, now) && !alive) return expired(null);
      if (target?.first_seen && !alive) return expired(target);
      if (!target?.summary || target.moved_to || !onBoard(target)) return redirect(302, `${SITE}${boardPath(lang)}#i=${encodeURIComponent(doc.moved_to_id)}`);
      return redirect(301, pageUrl(lang, doc.moved_to));
    }
    const frozen = !withinPageDays(doc.first_seen, now);
    const ended = frozen && !await kept(bucket, slug, doc.first_seen, now);
    // a CVE whose own page ended (or never showed) may live on inside another Incident: the map first
    const page = (ended || !doc.summary || !onBoard(doc)) && await groupedIn(bucket, slug);
    if (page) return redirect(301, pageUrl(lang, page));
    if (ended) return expired(doc);
    if (!doc.summary || !onBoard(doc)) return note(lang, 404, t.missing, [home]);
    await readVendors(bucket); // the Product names on the page and its product links
    // The Products' counts, one read beside the page document; missing or unreadable, only the link is left out.
    // FIRST's EPSS, a file of its own beside the page, read now; missing or unreadable, left out.
    const [others, links, epss] = await Promise.all([readJson(bucket, 'board/others.json', lang).catch(() => null),
      productPageList(doc, lang).then((pages) => pageLinks(bucket, doc, pages)), readJson(bucket, `epss/${slug}.json`).catch(() => null)]);
    return new Response(pageHtml(doc, lang, slug, others, links.pages, { ...links, frozen, epss }), {
      headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': CACHE, 'content-security-policy': PAGE_CSP },
    });
  }, () => note(lang, 503, t.down, [`<a href="${SITE}${boardPath(lang)}">${esc(t.home)}</a>`]));
}
