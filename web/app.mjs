import { cveLines, cveExploit, cveScore, exploitedCves, scorePair, scoreCve, searchedCve, WORDPRESS, pluginName, aliasesUsed, exploitReason, isLibrary, namedHeadline, knownVendor, vendorLedTitle, vendorName, foldByVendor, uniqueNames, pickerEntries, rankEntries,  starterPacks, listTable, num,mergeIncidents, rowShows, useSearchTexts, LINK_KINDS, OSES, PINNED, RISKS, SORTS, pinReason, briefMarker, cveHead, easyLine, isShellCommand, MANY_DEVICES, onBoard, cvssRating, actionOf, filterBoard, isExploited, lineKeys, rowPlatforms, orderBy, filterFromQuery, filterToQuery, nameLine, productList, publishedAt, publishedDay, dayAge, relativeAge, riskLevel, pendingWhy, severityWord, provisionalLevel, rowTags, shareLink, hasPage, slug, viewFromStorage, firstProduct, mentionGroups, cveUrl, usableFixes, reportUrl, WORDS, tagFilters, foldTags, linkedPlace, productOthers, publicDay, conditionIds, distroTable, foldNewest, localDay, fixTable, fixesLead, FIXES_SHOWN, rowKey, pinOrder, stepDistance, nextPage, sinceStillTrue, productLine, answerCounts, MENTION_ORDER } from './board.mjs';
import { epssFact, epssRiseOf, epssWords, TREND_ICON, kevFacts, patchWord, titleOf, SHARE_ICON, COPY_ICON, CHECK_ICON } from './board.mjs';
import { detailParts, listedMentions, nucleiPages, oneLine, ransomwareKnown, todoBlocks } from './board.mjs';
import { CONDITIONS_OPEN, conditionPending, conditionsNote, cveRows, localTime, officialNotice, officialRefs, plainTag, refsHead, riskChoice, stepRows } from './board.mjs';
import { feedPath, productFeed, statusCounts, LANGS, langPrefix, boardLang, boardPath, withJapanese, giveJapanese, groupKey, listboxStep, restingStop, useVendors } from './board.mjs';


// The store's base URL: web/data/ on this machine, the R2 bucket's own domain everywhere else.
// shortcut: the first address (patchticker.dwamaker.com) keeps its own data domain until it redirects to patchticker.com;
// drop that branch once the redirect is on.
const DATA_URL = ['localhost', '127.0.0.1'].includes(location.hostname) ? '/data/'
  : location.hostname.endsWith('.dwamaker.com') ? 'https://patchticker-data.dwamaker.com/' : 'https://data.patchticker.com/';
const SAVED = 'vr-filter';
const SAVED_LANG = 'vr-lang';
const SAVED_VIEW = 'vr-view';
const SAVED_FOLD = 'vr-fold'; // 'off': the visitor ungrouped vendor folds (묶음 풀기)
// Where the visitor was, kept for this tab only: a reload comes back to the same rows and the same place.
const SAVED_PLACE = 'vr-place';
const reloaded = ['reload', 'back_forward'].includes(performance.getEntriesByType('navigation')[0]?.type);
history.scrollRestoration = 'manual'; // the browser would restore it before the rows arrive, i.e. to the top
// Also read by the inline script in index.html's head, so the remembered theme applies before first paint.
const SAVED_THEME = 'vr-theme';
// Storage can be blocked (private windows): a read then gives `blocked`, a write does nothing and the choice lasts until reload.
function stored(key, blocked = null) {
  try {
    return localStorage.getItem(key);
  } catch {
    return blocked;
  }
}
function store(key, value) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    // blocked
  }
}
// Every UI string, per language: the visitor's toggle, else the browser's language.
// The words the Incident page and the RSS feed show too come from WORDS (web/board.mjs), so they are written once.
// Only CVE IDs, Product names, URLs and source data (the Brief's own line, Mention titles) are shown as they come.
const TEXT = {
  ko: {
    ...WORDS.ko,
    brand: 'Patch Ticker', loading: '불러오는 중…',
    variants: (n) => `비슷한 이름 ${num(n)}건도 함께 보여 줍니다.`,
    loadDetail: (msg) => `자세한 내용: ${msg}`, olderDone: (n) => (n ? `이전 사건을 모두 불러왔습니다 (${num(n)}건 추가).` : '이전 사건은 이미 모두 목록에 있습니다.'),
    loadError: '현황판을 불러오지 못했습니다. 인터넷 연결을 확인하고 다시 시도하세요.', olderFailed: '이전 사건을 불러오지 못했습니다. 인터넷 연결을 확인하고 다시 시도하세요.', retry: '다시 시도', filterBtn: '필터', fp: { title: '필터', published: '게시일', from: '게시일 시작', to: '게시일 끝', cvss: '최소 CVSS 점수', cve: 'CVE 번호', any: '전체', cveYes: 'CVE 번호 있음', cveNo: 'CVE 번호 아직 없음', risk: '위험 단계', flags: '공격·공지 여부', has: { advisory: '공식 공지 있음', repo: '공격 코드 공개됨' }, sort: '정렬', sorts: { new: '최신순', risk: '위험도순', cvss: 'CVSS 높은순' }, close: '닫기', reset: '필터 초기화', apply: '필터 적용', applyN: (n) => `필터 적용 · ${num(n)}건`, zeroChip: '이 조건을 더하면 0건이 됩니다', riskNote: '점수 대기: CVSS 점수가 아직 없는 사건. 실제 공격이 보고된 사건은 점수가 없어도 맨 위 단계에 들어 있습니다.', osNote: '고른 운영체제에서 돌아가는 프로그램이 모두 나옵니다.', zeroNote: '점선 칩은 지금 조건에 더하면 0건이 됩니다.', dropCond: (l) => `‘${l}’ 빼기` }, textSizeGroup: '글자 크기', textGlyph: '가', textDown: '글자 작게', textUp: '글자 크게', textNow: (p) => `글자 크기 ${p}%`, pinMore: (n) => `주요 사건 더 보기 (${num(n)})`, pinLess: '주요 사건 접기', pinShown: (s, n) => `${num(n)}건 중 ${num(s)}건 표시`, qfKev: '공격 발생만', noneForFilters: '고른 조건에 맞는 사건이 지금 현황판에 없습니다.', why: { curator: '보안 뉴스레터 언급', buzz: 'HN 화제' }, reportedBy: (h) => `${h} 보도`, skip: '주요 사건 건너뛰고 최신순으로', skipTop: '현황판으로 건너뛰기', found: (n) => `${num(n)}건이 보입니다.`, sorted: (s) => `${s}으로 정렬했습니다.`,
    status: (updated) => `마지막 업데이트 ${updated}`, counts: (today, week) => ` · 오늘 ${num(today)}건 · 7일 ${num(week)}건`, countAll: (n) => ` · 전체 ${num(n)}건`, shownOf: (shown, all) => ` · ${num(all)}건 중 ${num(shown)}건`,
    products: '사용하는 제품', tokensSet: (n) => `선택 ${num(n)}개`, sgHead: '제품', sgCount: (n) => `최근 30일 ${num(n)}건`, resultCount: (n) => `${num(n)}건`, picked: '고른 제품', fpApplied: '적용한 필터', remove: (name) => `${name} 빼기`,
    repo: 'GitHub 저장소', search: '검색', noticeClose: '알림 닫기', noticeSince: ['Patch Ticker는 2026년 11월 9일부터 수집을 시작했습니다.', '그 전에 공개된 취약점은 목록에 없을 수 있습니다.'], noticeKeep: '패치가 나와도 사건은 지워지지 않고 현황판에 90일, 주요 사건 페이지로는 1년 동안 남습니다.', searchHint: '제품, 키워드, CVE 번호…', searchHintShort: '제품, 키워드…', all: '최신순', sortLabel: '정렬', unfold: '묶음 풀기', refold: '묶어 보기', groupTag: '묶음', patchTag: '함께 공개', prefs: '화면 설정', toTop: '맨 위로', toBottom: '맨 아래로', stepUp: '한 화면 위로', stepDown: '한 화면 아래로', stepGroup: '한 화면씩 이동', newAbove: (n) => `새 사건 ${num(n)}건`, newAdded: (n) => `새 사건 ${num(n)}건이 추가되었습니다.`, toNew: '첫 새 사건으로 이동', foldEnd: (v) => `${v} 묶음 접기`, foldOpened: (v, n, wp) => `${v} 묶음을 펼쳤습니다 (${wp ? '플러그인' : '공지'} ${num(n)}건).`, theme: '어두운 화면',
    pin: '주요 사건', pinOne: '주요 사건', noCve: 'CVE 번호 아직 없음', moreCves: (n) => ` 외 ${num(n)}건`, firstSeen: '게시 시각을 모르는 사건이라 이 현황판이 처음 확인한 시각입니다', firstSeenAt: (t) => `처음 확인 ${t}`, easyWhen: '이럴 때에 해당돼요:', someFlaws: '일부 취약점만', foldClosed: (v) => `${v} 묶음을 접었습니다.`, easySeverity: { attack: '실제 공격에 쓰이고 있어요. 해당한다면 바로 조치하세요.', highest: '매우 심각한 문제예요. 해당한다면 빨리 조치하세요.',
      high: '위험도가 높은 문제예요. 해당하는지 확인하세요.',
      highPoc: '위험도가 높은 문제예요. 공격 방법도 공개돼 있으니 해당하는지 꼭 확인하세요.', noticePoc: '위험도는 높지 않지만 공격 방법이 공개돼 있어요. 해당할 때만 챙기면 돼요.',
      notice: '위험도가 높지는 않은 문제예요. 해당할 때만 확인하세요.', pending: '아직 위험도가 정해지지 않았어요. 해당하는지만 먼저 확인하세요.' },
    easySkip: { product: '이 제품을 쓰지 않으면 신경 쓰지 않아도 돼요.', part: '서버나 앱을 직접 개발하거나 운영하지 않으면 따로 신경 쓰지 않아도 돼요.' },
    easyTodo: '지금 할 일', easyBack: '기본 보기 열기 (CVE 번호·세부 정보·전체 출처)', originalEn: '원문(영어)',
    caution: '설정을 잘못 바꾸면 서비스가 멈추거나 접속이 막힐 수 있어요. 바꾸기 전에 아래 원문 링크를 확인하세요.',
    noneForPicks: (names) => `고른 제품(${names})에 해당하는 사건이 지금 현황판에 없습니다.`, noneForQuery: (q) => `‘${q}’에 맞는 사건이 없습니다.`, noneForBoth: (names, q) => `고른 제품(${names}) 가운데 ‘${q}’에 맞는 사건이 없습니다.`, restore: (label, n) => `${label} · ${num(n)}건 보기`, stale: '업데이트가 멈춰 있습니다. 수집이 끊겨 최근 사건이 빠졌을 수 있습니다.', staleShort: '업데이트 멈춤', scopeWeek: '이 현황판에 최근 7일 동안 올라온 사건에서 찾았습니다.', scopeMonths: '불러온 이전 사건까지 포함해 현황판 전체에서 찾았습니다.', searchOlder: '이전 사건에서도 찾기',
    linkNotFound: '이 링크의 사건을 찾지 못했습니다. 보관 기간 90일이 지났거나 다른 사건과 합쳐졌을 수 있습니다.',
    clearWeek: '최근 7일 동안 게시된 사건이 없습니다', clearMonths: '이전 사건까지 살펴봐도 게시된 사건이 없습니다', clearNote: '고른 제품은 주소에 저장됩니다. 즐겨찾기해 두면 다음에도 바로 확인할 수 있습니다.',
    noIncidents: '아직 게시된 사건이 없습니다.', loadOlder: '이전 사건 불러오기', showMore: (n) => `더 보기 (${num(n)}건 남음)`, moreDone: (n, rest) => `${num(n)}건을 더 불러왔습니다.${rest ? ` ${num(rest)}건 남음` : ''}`, clearSearch: '검색 지우기', clearAll: '필터 모두 지우기',
    original: '원문', lead: { advisory: '공식 공지 읽기', writeup: '분석 글 읽기', cve_record: 'CVE 기록 읽기', discussion: '토론 읽기', curator: '뉴스레터 읽기', notice: '보호나라 공지 읽기', repo: '저장소 보기', other: '원문 읽기' },
    aliasHint: (w, names) => `‘${w}’${ro(w)} 검색해 ${names.join(', ')}도 함께 찾았습니다.`,
    aliasTextHint: (w, names) => `제품 이름이 ${names.join(', ')}인 사건은 없어 본문에서 찾았습니다.`,
    searched: (cve) => `검색한 ${cve}`, notExploited: '공격 보고 없음',
    answer: (who, when, n) => `${who}: ${when ? `${when} ` : ''}${num(n)}건`, answerWeek: '최근 7일', answerHeld: '최근 90일',
    preparing: '요약 준비 중', unavailable: '요약을 만들지 못했습니다. 아래 원문 링크를 확인하세요.',
    mitigation: '대처법', cveLines: (n) => `포함된 CVE ${num(n)}건`, vendorFold: (v, n) => `${v} 보안 공지 ${num(n)}건 묶음`, wpFold: '워드프레스 플러그인', wpFoldTitle: (n) => `워드프레스 플러그인 ${num(n)}건 묶음`, moreProducts: (n) => `외 ${num(n)}개 제품`, cveCount: (n) => `CVE ${num(n)}건`, moreLines: (n) => `${num(n)}건 더 보기`, easyBrief: (p) => `${p ? `${p} ` : ''}새 보안 문제`, easyPrepTag: '쉬운 설명 준비 중', origOnly: '원문만 있음', unfoldDone: '묶음을 풀었습니다.', refoldDone: '다시 묶었습니다.',linkKind: { advisory: '공지', writeup: '분석' }, views: '보기 방식',
    normal: '기본', easy: '쉬운 설명',
    aboutHead: '요약', scoreHead: '점수', cveHead: 'CVE', // the opened row's section and fact labels (Astryx inspector)
    pageView: '단독으로 보기',
    feeds: 'RSS 피드', feedsHead: 'RSS로 받아 보기', feedMain: '주요 피드', feedMainNote: '위험 이상 사건과 CVE 번호 전 속보',
    feedAll: '현황판 전체', feedAllNote: '참고까지 모든 사건', feedMine: '내 제품', feedPick: '제품 고르기',
    feedNone: '위의 ‘사용하는 제품’ 칸에서 제품을 고르면, 그 제품의 사건만 오는 주소가 여기 생깁니다.',
    feedMore: (n) => ` 외 ${num(n)}개`, feedLeft: (n) => `주소 하나에는 제품 30개까지 담깁니다. 나머지 ${num(n)}개는 빠졌습니다.`,
    tagsHead: '제품', tagOnly: (name) => `${name} 사건만 보기`,
    paused: 'AI 요약이 잠시 멈췄습니다. 새 사건은 요약 없이 원문 제목과 링크만 보입니다.',
    versionHelp: (cve) => (cve ? `내 버전은 보통 그 프로그램의 설정이나 ‘정보’ 화면에 나와요. 모르겠으면 AI 챗봇에 ${cve} 번호로 물어보세요.` : '내 버전은 보통 그 프로그램의 설정이나 ‘정보’ 화면에 나와요.'),
    libraryHelp: '앱에 들어 있는 부품이라 직접 확인이 어려워요. 쓰는 프로그램을 업데이트하거나, 서버 관리자·호스팅 업체에 물어보세요.',
    newTabAll: ' (아래 링크는 모두 새 탭에서 열림)', noneEasy: '아직 고친 버전 소식이 없어요. 아래 원문 링크에서 새 소식을 확인하세요.', models: (n) => `해당 모델 보기 (${num(n)}개)`,
    guideBtn: '읽는 법',
    guide: {
      title: '이 현황판 읽는 법', close: '닫기',
      primer: { highest: '실제 공격·9점 이상', high: '7점 이상', notice: '7점 미만', unrated: '점수 대기', ring: 'CVSS 점수 (10점 만점)', more: '읽는 법 자세히', dismiss: '안내 닫기' },
      pin: '최근 7일 사건 가운데 가장 중요한 것을 맨 위에 먼저 보여 줍니다.',
      easy: '무엇이 위험하고 지금 무엇을 하면 되는지 쉬운 말로 보여 줍니다.',
      filterWord: '제품 · 필터',
      filter: '사용하는 제품을 고르거나 필터를 걸면 해당 사건만 남습니다.',
      note: 'AI가 쓴 요약이므로 조치하기 전에 원문 링크를 확인하세요.',
    },
    dayOnly: '원문에 날짜만 있어 시각은 없습니다.',
    olderSince: (day, n) => `${day} 이후 사건까지 불러왔습니다 (${num(n)}건 추가).`, answerSince: (day) => `${day} 이후`, scopeSince: (day) => `이 현황판에 ${day} 이후 올라온 사건에서 찾았습니다.`, clearSince: (day) => `${day} 이후 게시된 사건이 없습니다`,
    feedSlack: 'Slack으로 받기', feedSlackNote: '채널에 아래 명령어를 입력하면 주요 피드가 옵니다 (Slack RSS 앱 필요)',
    roleTagsLabel: '역할별로 제품 고르기', roleTags: { web: '웹 서버', backend: '백엔드', linux: '리눅스', infra: '인프라', cloud: '클라우드', container: '컨테이너', office: '오피스', browser: '브라우저', windows: '윈도우', nas: 'NAS', router: '공유기', firewall: '방화벽', vpn: 'VPN' },
    listCopy: '목록 복사', listCopyHead: (n) => `이 목록 ${num(n)}건`, listCopyMd: 'Markdown 표로 복사', listCopyCsv: 'CSV로 복사', listCopyFailed: '복사하지 못했습니다. 선택된 목록을 직접 복사하세요.', copyBlocked: '복사 실패',
    // EPSS rise: the gutter block's heading and its explanation (the heading's title, the block's description), the
    // 읽는 법 entry
    epssHead: 'EPSS 상승', epssNote: 'EPSS는 FIRST가 매일 내는 ‘앞으로 30일 안에 악용될 확률’ 예측입니다. 공격이 확인됐다는 뜻은 아닙니다.', epssLine: '30일 안에 악용될 확률 예측', epssKey: '악용 예측 확률(EPSS) 상승폭',
  },
  en: {
    ...WORDS.en,
    brand: 'Patch Ticker', loading: 'Loading…',
    variants: (n) => `Also showing ${num(n)} under a similar name.`,
    loadDetail: (msg) => `Details: ${msg}`, olderDone: (n) => (n ? `Earlier Incidents are loaded (${num(n)} more).` : 'There are no earlier Incidents: they are already all in the list.'),
    loadError: 'Could not load the Board. Check your connection and try again.', olderFailed: 'Could not load earlier Incidents. Check your connection and try again.', retry: 'Try again', filterBtn: 'Filters', fp: { title: 'Filters', published: 'Published', from: 'Published from', to: 'Published to', cvss: 'Minimum CVSS', cve: 'CVE ID', any: 'Any', cveYes: 'Has a CVE', cveNo: 'No CVE yet', risk: 'Risk level', flags: 'Attacks and advisories', has: { advisory: 'Official advisory', repo: 'Attack code published' }, sort: 'Sort', sorts: { new: 'Newest', risk: 'Highest risk', cvss: 'Highest CVSS' }, close: 'Close', reset: 'Reset filters', apply: 'Apply filters', applyN: (n) => `Apply filters · ${num(n)}`, zeroChip: 'Adding this leaves nothing', riskNote: 'Score pending: no CVSS score yet. An attacked Incident is at the top level even without one.', osNote: 'Shows everything that runs on the chosen systems.', zeroNote: 'A dashed chip would leave nothing if added.', dropCond: (l) => `Drop “${l}”` }, textSizeGroup: 'Text size', textGlyph: 'A', textDown: 'Smaller text', textUp: 'Larger text', textNow: (p) => `Text size ${p}%`, pinMore: (n) => `More Highlights (${num(n)})`, pinLess: 'Fewer Highlights', pinShown: (s, n) => `${num(s)} of ${num(n)} shown`, qfKev: 'Attacked only', noneForFilters: 'No Incident on the Board matches these filters.', why: { curator: 'In security newsletters', buzz: 'Trending on HN' }, reportedBy: (h) => `reported by ${h}`, skip: 'Skip to newest', skipTop: 'Skip to the Board', found: (n) => `${num(n)} Incident${n === 1 ? '' : 's'} shown.`, sorted: (s) => `Sorted: ${s}.`,
    status: (updated) => `Last updated ${updated}`, counts: (today, week) => ` · today ${num(today)} · 7 days ${num(week)}`, countAll: (n) => ` · all ${num(n)}`, shownOf: (shown, all) => ` · ${num(shown)} of ${num(all)}`,
    products: 'Products you run', tokensSet: (n) => `${num(n)} set`, sgHead: 'Products', sgCount: (n) => `${num(n)} in 30 days`, resultCount: (n) => `${num(n)} ${n === 1 ? 'result' : 'results'}`, picked: 'Picked Products', fpApplied: 'Applied filters', remove: (name) => `Remove ${name}`,
    repo: 'GitHub repository', search: 'Search', noticeClose: 'Dismiss notice', noticeSince: ['Patch Ticker has collected since 9 November 2026.', 'Vulnerabilities published before then may be missing.'], noticeKeep: 'An Incident is not removed when a patch ships; it stays on the Board for 90 days, and the page of a major Incident for a year.', searchHint: 'Product, keyword, CVE ID…', searchHintShort: 'Product or keyword…', all: 'Newest first', sortLabel: 'Sort', unfold: 'Ungroup', refold: 'Group again', groupTag: 'Group', patchTag: 'Disclosed together', prefs: 'Display settings', toTop: 'Back to top', toBottom: 'Go to bottom', stepUp: 'Up one screen', stepDown: 'Down one screen', stepGroup: 'Move one screen', newAbove: (n) => `${num(n)} new`, newAdded: (n) => `${num(n)} new Incident${n === 1 ? '' : 's'} added.`, toNew: 'Go to the first new Incident', foldEnd: (v) => `Fold ${v} back`, foldOpened: (v, n, wp) => `Opened the ${v} group (${num(n)} ${wp ? 'plugin' : 'notice'}${n === 1 ? '' : 's'}).`, theme: 'Dark theme',
    pin: 'Highlights', pinOne: 'Highlight', noCve: 'No CVE yet', moreCves: (n) => ` and ${num(n)} more`, firstSeen: 'No source gave a time, so this is when the Board first saw it', firstSeenAt: (t) => `first seen ${t}`, kevReasonEasy: 'Under attack', easyWhen: 'Affects you if:', someFlaws: 'some of the flaws only', foldClosed: (v) => `Folded the ${v} group.`, easySeverity: { attack: 'Attackers are already using this. If it affects you, act right away.', highest: 'This is a very serious issue. If it affects you, act soon.',
      high: 'This is a high-risk issue. Check if it affects you.',
      highPoc: 'This is a high-risk issue, and attack code is public. Be sure to check if it affects you.', noticePoc: 'This is a lower-risk issue, but attack code is public. You only need to act if it affects you.',
      notice: 'This is a lower-risk issue. You only need to check it if it affects you.', pending: "The risk level isn't known yet. For now, just check if it affects you." },
    easySkip: { product: "If you don't use this product, you can ignore it.", part: "Unless you build or run servers or apps, you don't need to do anything." },
    easyTodo: 'What to do now', easyBack: 'Switch to Normal: CVE IDs, details, all sources', originalEn: 'Source text',
    caution: 'A wrong setting can stop the service or lock you out. Check the source link below first.',
    noneForPicks: (names) => `No Incident on the Board touches the Products you picked (${names}).`, noneForQuery: (q) => `No Incident matches “${q}”.`, noneForBoth: (names, q) => `No Incident from your picked Products (${names}) matches “${q}”.`, restore: (label, n) => `${label} · show ${num(n)}`, stale: 'Updates have stopped. Collection may be down, so recent Incidents may be missing.', staleShort: 'Updates stopped', scopeWeek: 'Searched Incidents added to the Board in the last 7 days.', scopeMonths: 'Searched Incidents added to the Board, loaded earlier Incidents included.', searchOlder: 'Search older Incidents too',
    linkNotFound: "This link's Incident was not found. It may be past the 90 days kept, or merged into another Incident.",
    clearWeek: 'No Incident posted in the last 7 days', clearMonths: 'No Incident posted, loaded earlier Incidents included', clearNote: 'Your picks are saved in the address. Bookmark it to check again next time.',
    noIncidents: 'No Incidents have been posted yet.', loadOlder: 'Load older Incidents', showMore: (n) => `Show more (${num(n)} left)`, moreDone: (n, rest) => `Loaded ${num(n)} more.${rest ? ` ${num(rest)} left` : ''}`, clearSearch: 'Clear search', clearAll: 'Clear all filters',
    original: '', lead: { advisory: 'Read the advisory', writeup: 'Read the write-up', cve_record: 'Read the CVE record', discussion: 'Read the discussion', curator: 'Read the newsletter', notice: 'Read the KISA notice', repo: 'See the repository', other: 'Read the source' },
    aliasHint: (w, names) => `‘${w}’ was also searched as ${names.join(', ')}.`,
    aliasTextHint: (w, names) => `No product is named ${names.join(', ')}, so the text was searched for it.`,
    searched: (cve) => `You searched ${cve}`, notExploited: 'No attacks reported',
    answer: (who, when, n) => `${who}: ${num(n)} Incident${n === 1 ? '' : 's'}${when ? ` ${when}` : ''}`, answerWeek: 'in the last 7 days', answerHeld: 'in the last 90 days',
    preparing: 'Summary in preparation', unavailable: 'No Summary is available. See the source link below.',
    mitigation: 'Mitigation', cveLines: (n) => `${num(n)} CVE${n === 1 ? '' : 's'} included`, vendorFold: (v, n) => `${v}: ${num(n)} security notice${n === 1 ? '' : 's'}, grouped`, wpFold: 'WordPress plugins', wpFoldTitle: (n) => `WordPress plugins: ${num(n)}, grouped`, moreProducts: (n) => `and ${num(n)} more product${n === 1 ? '' : 's'}`, cveCount: (n) => `${num(n)} CVE${n === 1 ? '' : 's'}`, moreLines: (n) => `Show ${num(n)} more`, easyBrief: (p) => `New security issue${p ? ` in ${p}` : ''}`, easyPrepTag: 'Plain summary coming', origOnly: 'Source only', unfoldDone: 'Groups opened up.', refoldDone: 'Grouped again.',linkKind: { advisory: 'advisory', writeup: 'write-up' }, views: 'View',
    normal: 'Normal', easy: 'Easy',
    aboutHead: 'Summary', scoreHead: 'Score', cveHead: 'CVE',
    pageView: 'Open as a page',
    feeds: 'RSS feeds', feedsHead: 'Follow by RSS', feedMain: 'Main feed', feedMainNote: 'Elevated and up, attacked, or no CVE yet',
    feedAll: 'The whole Board', feedAllNote: 'Every Incident, Notice too', feedMine: 'My products', feedPick: 'Pick products',
    feedNone: 'Pick products in “Products you run” above, and an address with only their Incidents appears here.',
    feedMore: (n) => ` and ${num(n)} more`, feedLeft: (n) => `One address holds up to 30 products; the other ${num(n)} ${n === 1 ? 'is' : 'are'} left out.`,
    tagsHead: 'Products', tagOnly: (name) => `Show only ${name} Incidents`,
    paused: 'Summaries are paused for now; new Incidents show only the source title and link.',
    versionHelp: (cve) => (cve ? `Your version is usually shown in the program's settings or About screen. If not, ask an AI chatbot about ${cve}.` : "Your version is usually shown in the program's settings or About screen."),
    libraryHelp: "It is a part built into other apps, so it is hard to check yourself. Update the programs you use, or ask your server admin or hosting company.",
    newTabAll: ' (every link below opens in a new tab)', noneEasy: 'No fixed version has been announced yet. Watch the source link below for news.', models: (n) => `Affected models (${num(n)})`,
    guideBtn: 'How to read',
    guide: {
      title: 'How to read this Board', close: 'Close',
      primer: { highest: 'Attacked or 9+', high: '7+', notice: 'Below 7', unrated: 'Score pending', ring: 'CVSS score (out of 10)', more: 'How to read', dismiss: 'Dismiss this note' },
      pin: 'The most important Incidents of the last seven days, shown first.',
      easy: 'What is dangerous and what to do now, in plain words.',
      filterWord: 'Products · Filters',
      filter: 'Pick the Products you run, or set filters, to keep only their Incidents.',
      note: 'Summaries are written by AI: check the source links before you act.',
    },
    dayOnly: 'The source lists only the date, with no time.',
    olderSince: (day, n) => `Earlier Incidents since ${day} are loaded (${num(n)} more).`, answerSince: (day) => `since ${day}`, scopeSince: (day) => `Searched Incidents added to the Board since ${day}.`, clearSince: (day) => `No Incident posted since ${day}`,
    feedSlack: 'Follow in Slack', feedSlackNote: "Run this in a channel for the main feed (needs Slack's RSS app)",
    roleTagsLabel: 'Pick Products by role', roleTags: { web: 'Web servers', backend: 'Backend', linux: 'Linux', infra: 'Infrastructure', cloud: 'Cloud', container: 'Containers', office: 'Office', browser: 'Browsers', windows: 'Windows', nas: 'NAS', router: 'Routers', firewall: 'Firewalls', vpn: 'VPN' },
    listCopy: 'Copy list', listCopyHead: (n) => `This list: ${num(n)} Incident${n === 1 ? '' : 's'}`, listCopyMd: 'Copy as a Markdown table', listCopyCsv: 'Copy as CSV', listCopyFailed: 'Could not copy. The list is selected: copy it yourself.', copyBlocked: 'Copy failed',
    epssHead: 'EPSS rising', epssNote: "EPSS is FIRST's daily estimate of the chance of exploitation within 30 days. It does not confirm an attack.", epssLine: 'Predicted chance of exploitation in 30 days', epssKey: 'Rise in predicted exploitation chance (EPSS)',
  },  // Japanese: the interface only; Summaries come in English (board.mjs withJapanese), so the guide says so.
  ja: {
    ...WORDS.ja,
    brand: 'Patch Ticker', loading: '読み込み中…',
    variants: (n) => `似た名前の${num(n)}件もあわせて表示しています。`,
    loadDetail: (msg) => `詳細: ${msg}`, olderDone: (n) => (n ? `以前のインシデントをすべて読み込みました（${num(n)}件追加）。` : '以前のインシデントはこれ以上ありません。すでにすべて一覧にあります。'),
    loadError: 'ボードを読み込めませんでした。インターネット接続を確認して、もう一度お試しください。', olderFailed: '以前のインシデントを読み込めませんでした。インターネット接続を確認して、もう一度お試しください。', retry: '再試行', filterBtn: 'フィルター', fp: { title: 'フィルター', published: '公開日', from: '公開日（開始）', to: '公開日（終了）', cvss: '最低 CVSS スコア', cve: 'CVE 番号', any: 'すべて', cveYes: 'CVE 番号あり', cveNo: 'CVE 未採番', risk: '危険度', flags: '攻撃・アドバイザリの有無', has: { advisory: '公式アドバイザリあり', repo: '攻撃コード公開済み' }, sort: '並び順', sorts: { new: '新しい順', risk: '危険度順', cvss: 'CVSS の高い順' }, close: '閉じる', reset: 'フィルターをリセット', apply: 'フィルターを適用', applyN: (n) => `フィルターを適用 · ${num(n)}件`, zeroChip: 'この条件を加えると0件になります', riskNote: 'スコア待ち: CVSS スコアがまだないインシデント。実際の攻撃が報告されたものは、スコアがなくても最上位に入ります。', osNote: '選んだ OS で動くプログラムがすべて表示されます。', zeroNote: '点線のチップは、現在の条件に加えると0件になります。', dropCond: (l) => `「${l}」を外す` }, textSizeGroup: '文字サイズ', textGlyph: 'あ', textDown: '文字を小さく', textUp: '文字を大きく', textNow: (p) => `文字サイズ ${p}%`, pinMore: (n) => `注目のインシデントをもっと見る（${num(n)}）`, pinLess: '注目のインシデントを閉じる', pinShown: (s, n) => `${num(n)}件中${num(s)}件を表示`, qfKev: '攻撃確認済みのみ', noneForFilters: '選んだ条件に合うインシデントは、現在ボードにありません。', why: { curator: 'ニュースレターで言及', buzz: 'HN で話題' }, reportedBy: (h) => `${h} の報告`, skip: '注目のインシデントをスキップして新しい順へ', skipTop: 'ボードへスキップ', found: (n) => `${num(n)}件を表示しています。`, sorted: (s) => `${s}に並べ替えました。`,
    status: (updated) => `最終更新 ${updated}`, counts: (today, week) => ` · 今日 ${num(today)}件 · 7日間 ${num(week)}件`, countAll: (n) => ` · 全${num(n)}件`, shownOf: (shown, all) => ` · ${num(all)}件中${num(shown)}件`,
    products: '使っている製品', tokensSet: (n) => `${num(n)}個選択`, sgHead: '製品', sgCount: (n) => `直近30日 ${num(n)}件`, resultCount: (n) => `${num(n)}件`, picked: '選んだ製品', fpApplied: '適用中のフィルター', remove: (name) => `${name}を外す`,
    repo: 'GitHub リポジトリ', search: '検索', noticeClose: 'お知らせを閉じる', noticeSince: ['Patch Ticker は2026年11月9日から収集しています。', 'それ以前に公開された脆弱性は一覧にない場合があります。'], noticeKeep: 'パッチが出てもインシデントは消えず、ボードに90日間、主なインシデントのページは1年間残ります。', searchHint: '製品、キーワード、CVE 番号…', searchHintShort: '製品、キーワード…', all: '新しい順', sortLabel: '並び順', unfold: 'まとめを解除', refold: 'まとめて表示', groupTag: 'まとめ', patchTag: '同時公開', prefs: '表示設定', toTop: '先頭へ', toBottom: '末尾へ', stepUp: '1画面上へ', stepDown: '1画面下へ', stepGroup: '1画面ずつ移動', newAbove: (n) => `新着 ${num(n)}件`, newAdded: (n) => `新しいインシデントが${num(n)}件追加されました。`, toNew: '最初の新着インシデントへ移動', foldEnd: (v) => `${v} のまとめを閉じる`, foldOpened: (v, n, wp) => `${v} のまとめを開きました（${wp ? 'プラグイン' : 'アドバイザリ'} ${num(n)}件）。`, theme: 'ダークテーマ',
    pin: '注目のインシデント', pinOne: '注目のインシデント', noCve: 'CVE 未採番', moreCves: (n) => ` ほか${num(n)}件`, firstSeen: '公開時刻が不明なため、このボードが最初に確認した時刻です', firstSeenAt: (t) => `初回確認 ${t}`, kevReasonEasy: '実際の攻撃に使われています', easyWhen: '次の場合に当てはまります:', someFlaws: '一部の脆弱性のみ', foldClosed: (v) => `${v} のまとめを閉じました。`, easySeverity: { attack: 'すでに実際の攻撃に使われています。当てはまる場合はすぐに対処してください。', highest: 'とても深刻な問題です。当てはまる場合は早めに対処してください。',
      high: '危険度の高い問題です。当てはまるかどうか確認してください。',
      highPoc: '危険度の高い問題です。攻撃方法も公開されているので、当てはまるかどうか必ず確認してください。', noticePoc: '危険度は高くありませんが、攻撃方法が公開されています。当てはまる場合だけ対応すれば大丈夫です。',
      notice: '危険度はそれほど高くない問題です。当てはまる場合だけ確認してください。', pending: 'まだ危険度が決まっていません。まずは当てはまるかどうかだけ確認してください。' },
    easySkip: { product: 'この製品を使っていなければ、気にしなくて大丈夫です。', part: 'サーバーやアプリを自分で開発・運用していなければ、特に気にしなくて大丈夫です。' },
    easyTodo: '今すべきこと', easyBack: '標準表示へ（CVE 番号・詳細・すべての出典）', originalEn: '原文（英語）',
    caution: '設定を誤るとサービスが止まったり、接続できなくなったりすることがあります。変更する前に下の原文リンクを確認してください。',
    noneForPicks: (names) => `選んだ製品（${names}）に該当するインシデントは、現在ボードにありません。`, noneForQuery: (q) => `「${q}」に一致するインシデントはありません。`, noneForBoth: (names, q) => `選んだ製品（${names}）のうち「${q}」に一致するインシデントはありません。`, restore: (label, n) => `${label} · ${num(n)}件を表示`, stale: '更新が止まっています。収集が止まり、最近のインシデントが抜けている可能性があります。', staleShort: '更新停止中', scopeWeek: '過去7日間にこのボードへ掲載されたインシデントから検索しました。', scopeMonths: '読み込んだ以前のインシデントも含めて検索しました。', searchOlder: '以前のインシデントからも検索',
    linkNotFound: 'このリンクのインシデントが見つかりませんでした。保存期間の90日を過ぎたか、ほかのインシデントに統合された可能性があります。',
    clearWeek: '過去7日間に公開されたインシデントはありません', clearMonths: '以前のインシデントを含めても、公開されたインシデントはありません', clearNote: '選んだ製品は URL に保存されます。ブックマークしておけば次回もすぐ確認できます。',
    noIncidents: 'まだ公開されたインシデントはありません。', loadOlder: '以前のインシデントを読み込む', showMore: (n) => `もっと見る（残り${num(n)}件）`, moreDone: (n, rest) => `${num(n)}件を追加で読み込みました。${rest ? ` 残り${num(rest)}件` : ''}`, clearSearch: '検索をクリア', clearAll: 'フィルターをすべてクリア',
    original: '原文', lead: { advisory: '公式アドバイザリを読む', writeup: '解説記事を読む', cve_record: 'CVE レコードを読む', discussion: 'ディスカッションを読む', curator: 'ニュースレターを読む', notice: 'KISA の告知を読む', repo: 'リポジトリを見る', other: '原文を読む' },
    aliasHint: (w, names) => `「${w}」で ${names.join('、')} もあわせて検索しました。`,
    aliasTextHint: (w, names) => `製品名が ${names.join('、')} のインシデントはないため、本文から探しました。`,
    searched: (cve) => `検索した ${cve}`, notExploited: '攻撃の報告なし',
    answer: (who, when, n) => `${who}: ${when ? `${when} ` : ''}${num(n)}件`, answerWeek: '直近7日', answerHeld: '直近90日',
    preparing: '要約を準備中', unavailable: '要約を作成できませんでした。下の原文リンクを確認してください。',
    mitigation: '対処法', cveLines: (n) => `含まれる CVE ${num(n)}件`, vendorFold: (v, n) => `${v} のセキュリティアドバイザリ ${num(n)}件のまとめ`, wpFold: 'WordPress プラグイン', wpFoldTitle: (n) => `WordPress プラグイン ${num(n)}件のまとめ`, moreProducts: (n) => `ほか${num(n)}製品`, cveCount: (n) => `CVE ${num(n)}件`, moreLines: (n) => `あと${num(n)}件を表示`, easyBrief: (p) => `${p ? `${p} の` : ''}新しいセキュリティ問題`, easyPrepTag: 'やさしい説明を準備中', origOnly: '原文のみ', unfoldDone: 'まとめを解除しました。', refoldDone: '再びまとめて表示しました。', linkKind: { advisory: 'アドバイザリ', writeup: '解説' }, views: '表示方法',
    normal: '標準', easy: 'やさしい説明',
    aboutHead: '要約', scoreHead: 'スコア', cveHead: 'CVE',
    pageView: '個別ページで開く',
    feeds: 'RSS フィード', feedsHead: 'RSS で受け取る', feedMain: 'メインフィード', feedMainNote: '警戒以上、攻撃確認済み、CVE 未採番のインシデント',
    feedAll: 'ボード全体', feedAllNote: '参考を含むすべてのインシデント', feedMine: '自分の製品', feedPick: '製品を選ぶ',
    feedNone: '上の「使っている製品」で製品を選ぶと、その製品のインシデントだけが届く URL がここに表示されます。',
    feedMore: (n) => ` ほか${num(n)}製品`, feedLeft: (n) => `1つの URL に含められるのは30製品までです。残りの${num(n)}製品は含まれていません。`,
    tagsHead: '製品', tagOnly: (name) => `${name} のインシデントだけを表示`,
    paused: 'AI 要約を一時停止しています。新しいインシデントは要約なしで、原文のタイトルとリンクだけが表示されます。',
    versionHelp: (cve) => (cve ? `お使いのバージョンは、たいていそのプログラムの設定や「バージョン情報」画面に表示されます。わからなければ AI チャットボットに ${cve} について聞いてみてください。` : 'お使いのバージョンは、たいていそのプログラムの設定や「バージョン情報」画面に表示されます。'),
    libraryHelp: 'アプリに組み込まれた部品なので、自分で確認するのは難しいです。使っているプログラムを更新するか、サーバー管理者やホスティング会社に問い合わせてください。',
    newTabAll: '（下のリンクはすべて新しいタブで開きます）', noneEasy: '修正バージョンの情報はまだありません。下の原文リンクで最新情報を確認してください。', models: (n) => `該当モデルを表示（${num(n)}）`,
    guideBtn: '見方',
    guide: {
      title: 'このボードの見方', close: '閉じる',
      primer: { highest: '実際の攻撃・9点以上', high: '7点以上', notice: '7点未満', unrated: 'スコア待ち', ring: 'CVSS スコア（10点満点）', more: '見方を詳しく', dismiss: '案内を閉じる' },
      pin: '過去7日間で最も重要なインシデントを、いちばん上に表示します。',
      easy: '何が危険で、今何をすべきかをやさしい言葉で説明します。',
      filterWord: '製品・フィルター',
      filter: '使っている製品を選ぶかフィルターをかけると、該当するインシデントだけが残ります。',
      note: 'AI が英語で書いた要約なので、対応する前に原文リンクを確認してください。',
    },
    dayOnly: '原文に日付しかなく、時刻はありません。',
    olderSince: (day, n) => `${day}以降のインシデントまで読み込みました（${num(n)}件追加）。`, answerSince: (day) => `${day}以降`, scopeSince: (day) => `${day}以降にこのボードへ掲載されたインシデントから検索しました。`, clearSince: (day) => `${day}以降に公開されたインシデントはありません`,
    feedSlack: 'Slack で受け取る', feedSlackNote: 'チャンネルで下のコマンドを実行するとメインフィードが届きます（Slack の RSS アプリが必要）',
    roleTagsLabel: '役割で製品を選ぶ', roleTags: { web: 'Webサーバー', backend: 'バックエンド', linux: 'Linux', infra: 'インフラ', cloud: 'クラウド', container: 'コンテナ', office: 'オフィス', browser: 'ブラウザ', windows: 'Windows', nas: 'NAS', router: 'ルーター', firewall: 'ファイアウォール', vpn: 'VPN' },
    listCopy: '一覧をコピー', listCopyHead: (n) => `この一覧 ${num(n)}件`, listCopyMd: 'Markdown の表でコピー', listCopyCsv: 'CSV でコピー', listCopyFailed: 'コピーできませんでした。選択された一覧を手動でコピーしてください。', copyBlocked: 'コピー失敗',
    epssHead: 'EPSS 上昇', epssNote: 'EPSS は FIRST が毎日出す「今後30日以内に悪用される確率」の予測です。攻撃が確認されたという意味ではありません。', epssLine: '30日以内に悪用される確率の予測', epssKey: '悪用予測確率（EPSS）の上昇幅',
  },
};
let lang = loadLang();
// The Board-wide view (normal or Easy) the visitor chose at the top; remembered. DRAFT: the list is always in the
// Normal voice; 쉬운 설명 is one opened row's own switch (rowViews), held for this visit only.
let defaultView = 'normal';
// The ids of the Incidents shown in 쉬운 설명; a reload in the tab keeps them with the last place (SAVED_PLACE easy), a
// fresh visit does not.
const easyRows = new Set();

function loadView() {
  return viewFromStorage(stored(SAVED_VIEW)); // storage blocked: normal view everywhere
}

function setDefaultView(view) {
  defaultView = view;
  $('view-easy').classList.remove('beckon');
  $('views').classList.remove('beckon');
  if (view === 'easy') store('vr-easy-tried', '1');
  store(SAVED_VIEW, view);
  // Each row on screen changes its words in place: the old text leaves downwards, the new one rises in, and rows whose
  // height changed glide (index.html, .vt-view). Reduced motion: a plain cross-fade.
  document.documentElement.classList.add('vt-view');
  boardTransition(() => {
    render(true);
    if (!$('filters').hidden) filterPanel(); // risk words differ between the views
  }).finally(() => setTimeout(() => document.documentElement.classList.remove('vt-view'), 400));
}

function loadLang() {
  const saved = stored(SAVED_LANG); // storage blocked: the address's language below
  if (Object.hasOwn(TEXT, saved ?? '')) return saved; // `in` would take "constructor" as a language
  return boardLang(location.pathname, navigator.language); // as index.html's head script
}

const darkQuery = matchMedia('(prefers-color-scheme: dark)');
// The theme the page shows: the visitor's remembered choice, else the system's.
const theme = () => document.documentElement.dataset.theme || (darkQuery.matches ? 'dark' : 'light');
// Phones tint the browser's own bar from the theme-color metas, which follow the system: a remembered choice writes the
// page's ground into both, so the bar matches the page.
let paintedFor = ''; // the theme the metas were last painted for: a redraw reads the ground again only after a switch
function paintBar() {
  if (!document.documentElement.dataset.theme || paintedFor === document.documentElement.dataset.theme) return;
  paintedFor = document.documentElement.dataset.theme;
  const ground = getComputedStyle(document.body).backgroundColor;
  for (const m of document.querySelectorAll('meta[name="theme-color"]')) m.content = ground;
}

// Text size: 가− / 가+ step through these root sizes, remembered like the theme (index.html's inline script applies
// it before the first paint).
const TEXT_STEPS = [87.5, 100, 112.5, 125, 150];
const SAVED_TEXT = 'vr-text-pct';
const textPct = () => Math.round((parseFloat(document.documentElement.style.getPropertyValue('--ts')) || 1) * 1000) / 10;
function stepText(direction) {
  const next = TEXT_STEPS[Math.min(TEXT_STEPS.length - 1, Math.max(0, TEXT_STEPS.indexOf(textPct()) + direction))];
  // Only font sizes read --ts, so the text grows and the layout (gaps, columns, buttons) stays as it is.
  if (next === 100) document.documentElement.style.removeProperty('--ts');
  else document.documentElement.style.setProperty('--ts', String(next / 100));
  store(SAVED_TEXT, String(next));
  showTextSize();
  placePill(); // the switch's labels changed width
  // placeholders: the short ones from 125%; only these of pageText follow the text size, and its other reads
  // (paintBar's) forced a second whole-page restyle after placePill's layout
  searchPlaceholder();
  measureStick(); // the frozen row grew or shrank with the text
}
// Astryx Button, Props, isDisabled: "uses aria-disabled instead of native disabled": an end step keeps the focus.
function showTextSize() {
  const pct = textPct();
  $('text-down').setAttribute('aria-disabled', pct === TEXT_STEPS[0]);
  $('text-up').setAttribute('aria-disabled', pct === TEXT_STEPS.at(-1));
  rest(document.querySelector('.sizes'));
}
function setTextIndex(index) {
  if (!TEXT_STEPS[index]) return; // a press on an end step: nothing to say
  stepText(index - TEXT_STEPS.indexOf(textPct()));
  $('announce').textContent = TEXT[lang].textNow(textPct()); // the polite region says the new size
}

function toggleTheme() {
  // Decided inside the cross-fade: a second click before the first fade lands still flips the theme again.
  crossFade(() => {
    const next = theme() === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    store(SAVED_THEME, next);
    pageText();
    pop($('theme').querySelector(next === 'dark' ? '.sun' : '.moon'), 'rotate(-90deg) scale(0.6)', 260);
  });
}

// A request lost as the app closes would hang for good and stop live updates: each has a time limit (status.json is a
// few bytes; the rest are MBs on a slow phone), and one under way while the tab was away is aborted when it comes
// back.
const SLOW_MS = 2 * 60 * 1000;
const underWay = new Set(); // each request's controller, while it lasts
// Documents parsed without the Japanese twins and maybe not yet in the Board's state (a Promise.all still waiting on a
// sibling): setLang gives them the twins with the state. Emptied a task after the last request ends, so never a leak.
const plainDocs = new Set();
let away = document.hidden; // hidden, or the connection dropped: what is under way meanwhile is asked again on return
const getJson = async (name) => {
  // index.html's inline script asked for the first load's files already: take each response once (main drops the rest).
  const early = window.vrEarly?.[DATA_URL + name];
  if (early) delete window.vrEarly[DATA_URL + name];
  const ctl = new AbortController();
  // A timer, not AbortSignal.timeout: older browsers lack it. One due while hidden waits on: the return asks again.
  const ms = name === 'status.json' ? 15_000 : SLOW_MS;
  const expire = () => { if (document.hidden) limit = setTimeout(expire, ms); else ctl.abort(new Error(`${name}: no answer in time`)); };
  let limit = setTimeout(expire, ms);
  underWay.add(ctl);
  try {
    const take = (res) => {
      if (!res.ok) throw new Error(`${name}: HTTP ${res.status}`);
      return res.text().then((text) => {
        if (lang === 'ja') return JSON.parse(text, withJapanese); // a Japanese page reads the English Summary
        const doc = JSON.parse(text); // the reviver costs ~5x the parse: only a Japanese page pays it
        plainDocs.add(doc);
        return doc;
      });
    };
    const here = () => fetch(DATA_URL + name, { cache: 'no-cache', signal: ctl.signal }).then(take);
    // the week, the row views and the month files (MBs) are parsed by a worker (inWorker, below), the rest here
    const read = early ? early.then(take) : typeof Worker === 'function' && SLICED.test(name) ? inWorker(name, ctl.signal, here) : here();
    // An early request carries index.html's signal, not this one: the limit and the abort on return reach it by a race.
    return await (early ? Promise.race([read, new Promise((_, no) => ctl.signal.addEventListener('abort', () => no(new Error(`${name}: no answer`))))]) : read);
  } catch (err) {
    if (ctl.back) return getJson(name); // aborted on return: asked again at once, and this caller gets the fresh answer
    throw err;
  } finally {
    clearTimeout(limit);
    underWay.delete(ctl);
    // a task later: every caller has stored its documents by then, and a .catch(() => getJson(...)) has started its own
    if (!underWay.size) setTimeout(() => underWay.size || plainDocs.clear());
  }
};
// board/recent.json and the month files, parsed here, were one task of 463 to 638 ms on a phone (the first search, a
// row view opened, 이전 사건 불러오기). web/json-worker.js fetches and parses them and hands the Incidents over a few a
// message, each message its own task here, so typing and taps go on between them. It resolves only with the whole
// file, as the plain read does: nothing shows before it is complete. A worker that cannot start (the constructor
// throws, or its script fails before saying anything: the CSP, an old browser) reads here instead. board/rows.json
// (4.6 MB) too, when a refresh asks for it: a Japanese page's reviver made it ~50 ms on a PC, ~200 ms at 4x. The
// first load's comes from index.html's early fetch and is read here.
const SLICED = /^board\/(recent|rows|\d{4}-\d{2}|days\/\d{4}-\d{2}-\d{2}(\.search)?)\.json$/;
function inWorker(name, signal, here) {
  return new Promise((done, fail) => {
    let worker;
    try {
      worker = new Worker('/json-worker.js');
    } catch {
      return done(here());
    }
    const ja = lang === 'ja';
    const rows = [];
    if (!ja) plainDocs.add(rows); // turning Japanese meanwhile gives the twins to what came (setLangHere), and below to the rest
    let heard = false;
    // a browser without AbortSignal.reason gives undefined, which would resolve the read empty: an abort error instead
    const stop = () => end(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'));
    const end = (err, doc) => {
      worker.terminate();
      signal.removeEventListener('abort', stop);
      if (err) fail(err);
      else done(doc);
    };
    signal.addEventListener('abort', stop);
    // a message that cannot be taken in (messageerror) fails as the worker does, not by waiting out the two minutes
    worker.onerror = worker.onmessageerror = (e) => {
      e.preventDefault();
      if (heard) end(new Error(`${name}: ${e.message || 'worker failed'}`));
      else end(null, here());
    };
    worker.onmessage = ({ data }) => {
      heard = true;
      const late = !ja && lang === 'ja'; // the page turned Japanese after the worker was asked
      if (data.error) end(new Error(data.error));
      else if (data.rows) rows.push(...(late ? giveJapanese(data.rows) : data.rows));
      else {
        if (late) giveJapanese(data.doc);
        const doc = data.incidents ? { incidents: rows, ...data.doc } : data.doc;
        if (!ja) plainDocs.add(doc);
        end(null, doc);
      }
    };
    worker.postMessage({ url: new URL(DATA_URL + name, location.href).href, name, ja });
  });
}

const $ = (id) => document.getElementById(id);
let incidents = [];
let products = [];
let seenProducts = []; // board/products.json: every Product of 90 days, so one with no loaded Incident can be picked
let entries = []; // the bar's Products (pickerEntries): one per Product as a person names it, holding every id
let entryOf = new Map(); // id -> its entry
let updated = '';
let weekSince = ''; // the week file's window start, for the status line's 7-day count
let total = null; // every Board Incident the store holds (status.json; absent before the Pipeline sends it)
let paused = false;
let loadError = null; // null while loading or once loaded; the error message if loading failed
// The Board opens on the last week (board/recent.json); older months come in when the visitor asks, one a press.
let olderMonths = []; // the months not loaded yet, newest first
// index.json's {day: count}, the Publisher's day files; null with the old index: the month files and the whole week,
// as before
let dayCounts = null;
let weekRest = null; // the week's days older than board/rows.json's `through` (loadWeekDays), while they come
let olderSince = ''; // the first day of the oldest month loaded; '' while the Board holds the week alone
let loadingOlder = false;
let olderAdded = null; // how many 이전 사건 불러오기 added, said where the button stood
let olderFailed = false; // the last press failed: said by the button until the next
// Rows of 최신순 drawn so far; a long list grows by PAGE on request instead of all at once.
const PAGE = 100;
let shown = PAGE;
let folding = stored(SAVED_FOLD) !== 'off';
// The last place, only on a reload or back/forward (a fresh visit starts at the top with four Highlights).
const place = (() => {
  if (!reloaded) return null;
  try {
    return JSON.parse(sessionStorage.getItem(SAVED_PLACE));
  } catch {
    return null;
  }
})();
// The one row open on the whole Board, by its key (rowKey: a Highlight's list copy keys apart), or null. One at a
// time: opening a row closes the open one, a Highlight and the list alike. A redraw (typing, a filter, the language,
// a refresh) keeps it open where it is drawn; one a filter hides is kept and comes back open with the filter cleared,
// until another row is opened.
let openRow = null;
// Vendor spellings: the vendors.json the Publisher uploads at the data root (the site keeps no copy), read before the
// saved filter's Product ids are. Not read, the Board says it could not load (its retry reloads the page): picks
// would no longer meet their Products.
try { useVendors(await getJson('vendors.json')); } catch (err) { loadError = err.message; }
// The filter lives in the address hash, not the query, so opening a shared link never sends it to a server.
let filter = loadFilter();

// A link's own filter wins whole (a shared "#r=highest" is not mixed with this browser's picks). Otherwise the saved
// picks and panel conditions come back, shown as chips; a search word never does: an old search silently narrowing a
// later visit would hide Incidents by mistake.
function loadFilter() {
  if (location.hash.length > 1) return filterFromQuery(location.hash.slice(1));
  return { ...filterFromQuery(stored(SAVED) || ''), query: '' }; // saved before 11-08 late: may hold q
}

// push: a filter change the visitor made becomes a step in the browser's history, so Back undoes it; typing in search
// only rewrites the current step, or every letter would be a step. The step a push leaves keeps its place in
// history.state ({y, shown}), for popstate to bring back; a step rewritten to another address drops it (its rows are
// no longer the ones that place was in).
function saveFilter(push = false) {
  const encoded = filterToQuery(filter);
  store(SAVED, filterToQuery({ ...filter, query: '' })); // storage blocked: the address still carries the filter
  const next = encoded ? `#${encoded}` : location.pathname + location.search;
  const now = location.hash || location.pathname + location.search;
  try {
    if (push && next !== now) {
      history.replaceState({ y: scrollY, shown }, ''); // the address stays the step's own
      history.pushState(null, '', next);
    } else history.replaceState(next === now ? history.state : null, '', next);
  } catch {
    // too many calls in a short while (some browsers throw): the Board is redrawn all the same, the address lags
  }
}
// Typing redraws at every key, but its address and saved filter are written once the keys pause (update): a browser
// limits replaceState calls in a short while. What comes next (another change, a language's page, leaving) writes the
// typed words first.
let typedSave = 0;
function saveTyped() {
  clearTimeout(typedSave);
  typedSave = setTimeout(flushSave, 400);
}
function flushSave(write = true) {
  if (!typedSave) return;
  clearTimeout(typedSave);
  typedSave = 0;
  if (write) saveFilter();
}
addEventListener('pagehide', flushSave); // typed words not yet in the address: a reload or Back to this page reads them there

// Back / Forward: the filter of that step comes back, with the Board's motion, and the place the step was left at if a
// push left it (saveFilter): its rows drawn as deep as then, the window at once where it stood, no row held. A step with
// no place (a Forward, an entry from another page) keeps the window as before.
addEventListener('popstate', (event) => {
  flushSave(false); // typed words still to write belonged to the step left; this one's address is the filter now
  const at = Number.isFinite(event.state?.y) ? event.state : null;
  filter = filterFromQuery(location.hash.slice(1));
  shown = Math.max(PAGE, Number(at?.shown) || PAGE);
  $('search').value = filter.query;
  store(SAVED, filterToQuery({ ...filter, query: '' }));
  boardTransition(() => {
    render();
    if (!$('filters').hidden) filterPanel();
    if (!at) return;
    letGo();
    scrollTo({ top: at.y, behavior: 'instant' });
  });
});

// board/epss-rises.json's rises in the file's order (the Publisher filters and sorts them): those with an Incident id and a
// CVE id; a file missing or unreadable keeps what was held (none at first). redraw: the Board is drawn already.
let epssRises = [];
function takeRises(doc, redraw) {
  if (!Array.isArray(doc?.rises)) return;
  const was = JSON.stringify(epssRises);
  epssRises = doc.rises.filter((r) => r && typeof r.id === 'string' && typeof r.cve === 'string' && r.cve);
  if (redraw && JSON.stringify(epssRises) !== was) holdPlace(render);
}
let linked = false; // the page was opened by a link to one Incident (#i=)
let through = ''; // the first load's board/rows.json `through`: the oldest day wholly inside it, '' when it holds the week
let searchTyped = false; // the visitor typed in the search field before the data came (its input listener)
async function main() {
  render();
  try {
    // vendors.json did not load (above): no rows whose Products it would name, the load error and its retry instead
    if (loadError) throw new Error(loadError);
    // Only the week is needed to draw the Board. A missing Product list only narrows the picker, a missing month index
    // only hides 이전 사건, and the update time also rides in recent.json: Googlebot once failed status.json alone and
    // the whole Board drew as a load error (Search Console, 11-10).
    const first = Promise.all([getJson('index.json').catch(() => ({ months: [] })),
      // Row views first; rows.json missing (rollout) or failing: the full week, as before.
      getJson('status.json').catch(() => null), getJson('board/rows.json').catch(() => getJson('board/recent.json')),
      getJson('board/products.json').catch(() => ({ products: [] }))]);
    // EPSS rise: asked beside them, never waited for; drawn as it comes (with the rows when it comes first)
    getJson('board/epss-rises.json').then((doc) => takeRises(doc, Boolean(updated)), () => {});
    window.vrEarly = null; // whatever is left was fetched at page start: a refresh minutes later must ask again
    const [index, st, recent, seen] = await first;
    through = typeof recent.through === 'string' ? recent.through : '';
    const state = st || recent.status;
    if (!state) throw new Error('status.json');
    incidents = recent.incidents.filter(onBoard);
    seenProducts = seen.products;
    olderMonths = [...index.months].sort().reverse(); // the store's 90 days, up to four calendar months
    dayCounts = index.days && typeof index.days === 'object' ? index.days : null;
    updated = state.updated;
    weekSince = recent.since;
    // with `days`, 이전 사건 불러오기 reads days, not months: those listed up to the week's first day (its file holds the
    // hours before the week's start), newest first; a day with no Incident is no request
    if (dayCounts) olderMonths = Object.keys(dayCounts).filter((d) => d <= weekSince.slice(0, 10) && dayCounts[d] > 0).sort().reverse();
    total = state.total ?? null;
    paused = state.summaries === 'paused'; // the Pipeline hit its AI budget
    refreshProducts();
    if (!searchTyped) $('search').value = filter.query; // what the visitor typed meanwhile stands
    linked =!place && new URLSearchParams(location.hash.slice(1)).has('i');
    if (!linked) saveFilter();
    if (place) {
      // the months loaded before, down to the oldest
      if (place.older && olderMonths.length) olderAdded = await fetchOlder(place.older === true ? '' : place.older).catch(() => null); // the button stays if it fails
      shown = Math.max(PAGE, Number(place.shown) || PAGE);
      pinAll = Boolean(place.pinAll);
      // one open row; a place saved while several could be open (before 12-13) brings back the first it names
      openRow = (place.open || [])[0] ?? null;
      for (const id of place.easy || []) easyRows.add(id);
      for (const key of place.folds || []) openFolds.add(key);
    }
  } catch (err) {
    loadError = err.message;
  }
  // The one authored moment: as the Board first arrives, each CVSS ring fills to its score (CSS, only when motion is
  // allowed). Later redraws (filters, views) do not replay it.
  document.body.classList.add('arriving');
  render();
  if (!loadError && dayCounts && through) loadWeekDays(through);
  if (place || linked) await weekRest; // the reload's place and a link's row may be in them
  // Astryx Banner, Best Practices: "Announce async outcomes from the transition handler with useAnnounce." (#empty is no live region)
  if (loadError) $('announce').textContent = TEXT[lang].loadError;
  // A restored search, an open row or a #i= link that is a row view (or a search field focused before the data came)
  // needs the full week first: the restore scroll would land on another row while that row shows one loading line.
  const linkedId = linked && new URLSearchParams(location.hash.slice(1)).get('i');
  if (filter.query || document.activeElement === $('search')) await (place || linked ? searchCame() : ensureSearch()).catch(() => {});
  await Promise.all([openRow, linkedId].map(wholeFor)); // their page files, else the week
  if (place && !loadError) scrollTo(0, Number(place.y) || 0);
  if (linked) {
    await openLinked();
    saveFilter(); // the address returns to the filter form; the opened row stays open
  }
  if (!loadError) settleRows();
  // A light sweep across 쉬운 설명 twice as the Board arrives, until the visitor has tried that view once.
  const tried = Boolean(stored('vr-easy-tried', true)); // storage blocked: no sweep, it could never stop
  if (!loadError && defaultView === 'normal' && !tried && getComputedStyle($('views')).visibility !== 'hidden') {
    $('view-easy').classList.add('beckon');
    $('views').classList.add('beckon');
    setTimeout(() => { $('view-easy').classList.remove('beckon'); $('views').classList.remove('beckon'); }, 3800);
  }
  setTimeout(() => document.body.classList.remove('arriving'), 1200);
}

// Live updates. Every 30 seconds while the tab is in view, and whenever it comes back into view, the page reads
// status.json (a few bytes); only a new update time fetches the week again. New Incidents go where the visitor's sort
// puts them: at the top of the page they come in with the Board's motion; further down, the rows on screen stay where
// they were (the scroll is corrected by what was added above) and a notice at the top of the window says how many
// arrived above. Each new row wears a blue edge until it has been on screen four seconds.
const CHECK_MS = 30 * 1000; // live like a ticker: status.json is a few bytes, so check often
const fresh = new Set(); // ids that arrived by a refresh and have not been seen yet
// When the running check began, 0 when none. A backstop to the time limits and the abort on return: a working check
// takes at most status.json, rows.json, then recent.json (three limits), so one older was lost. abs: a clock set back
// does not hold checks off.
let checking = 0;
async function checkForNew() {
  if (Math.abs(Date.now() - checking) < 3 * SLOW_MS || fullWeek || !updated || loadError || document.hidden) return; // the full week on its way: its merge goes first; hidden: checked on return
  const began = checking = Date.now();
  try {
    const st = await getJson('status.json');
    if (st.updated === updated || checking !== began) return; // given up meanwhile: no week for it
    pageDocs.clear(); // a newer publish: the page files kept are of the last one
    // and the week's search texts (an older day's hardly change: kept, so a search on is not drawn again unanswered)
    for (const day of textDays.keys()) if (day >= weekSince.slice(0, 10)) textDays.delete(day);
    // An open row or a search needs details: the full week, so an open row is refreshed whole with no loading flash.
    // Otherwise the row views: mergeIncidents keeps a held full Incident unless its row changed.
    const whole = openRow !== null || Boolean(filter.query);
    const week = whole ? getJson('board/recent.json') : getJson('board/rows.json').catch(() => getJson('board/recent.json')); // rows.json missing (rollout): the week
    const [recent, seen, rises, index] = await Promise.all([week, getJson('board/products.json').catch(() => null), getJson('board/epss-rises.json').catch(() => null),
      dayCounts ? getJson('index.json').catch(() => null) : null]); // a new day's file is listed there
    if (fullWeek || checking !== began) return; // asked for meanwhile, or this check was given up: two merges never cross
    takeRises(rises, false); // drawn by this refresh's own redraw below
    // A file with no row view is the full week (recent.json, or a week short enough to be all whole): the truth for row views.
    const merged = mergeIncidents(incidents, recent.incidents.filter(onBoard), !recent.through && !recent.incidents.some((i) => i.rows), recent.since);
    const atTop = scrollY < 160;
    incidents = merged.incidents;
    if (seen) seenProducts = seen.products;
    const state = recent.status || st; // the merged file's own: status.json may have been read before the app slept
    updated = state.updated;
    weekSince = recent.since;
    if (index?.days && typeof index.days === 'object') dayCounts = index.days;
    total = state.total ?? null;
    paused = state.summaries === 'paused';
    fullFailed = false; // the store answers again: a waiting search or row may ask for the week again
    for (const id of merged.added) fresh.add(id);
    refreshProducts();
    lastCount = null; // the redraw's own "N건이 보입니다" stays quiet: this refresh says what is new instead
    if (atTop) await boardTransition(render);
    else {
      holdPlace(render);
      for (const li of document.querySelectorAll('li.fresh')) {
        const box = li.getBoundingClientRect();
        if (box.bottom > 0 && box.top < innerHeight) li.animate(reducedMotion.matches ? [{ opacity: 0 }, { opacity: 1 }]
          : [{ opacity: 0, translate: '0 -14px' }, { opacity: 1, translate: '0 0' }], { duration: 420, easing: EASE_OUT });
      }
    }
    // only what the visitor's filter shows counts, in the notice and for screen readers
    const visible = shownList.filter((i) => merged.added.includes(i.id)).length;
    if (visible) {
      clearTimeout(announcing);
      $('announce').textContent = TEXT[lang].newAdded(visible);
    }
    if (!atTop) noticeAbove();
    if (dayCounts && recent.through) loadWeekDays(recent.through, true); // the week's older days, as rows.json was
  } catch {
    // offline or the store is busy: the next check tries again; an hour without news shows the stale notice
  } finally {
    if (checking === began) checking = 0;
  }
}
// Coming back in view (visible, restored from the back/forward cache, online) aborts what is under way, all asked
// before the return, as it may never answer; getJson asks each again for whoever waits on it (a running check, the
// full week, older months), so nothing fails or falls back. A check starts if none runs; a second return event finds
// nothing away, so what is asked after the return is left alone.
const leave = () => { away = true; };
function back() {
  if (document.hidden || !navigator.onLine) return; // not back yet: the return in view, or online, does it
  if (away) {
    away = false;
    for (const ctl of underWay) {
      ctl.back = true;
      ctl.abort();
    }
  }
  checkForNew();
}
setInterval(checkForNew, CHECK_MS);
document.addEventListener('visibilitychange', () => (document.hidden ? leave() : back()));
// Coming back from another window (the tab stayed visible, so no visibilitychange) checks too.
addEventListener('focus', checkForNew);
addEventListener('offline', leave);
addEventListener('pageshow', (e) => { if (e.persisted) back(); });
addEventListener('online', back);

// A row or a vendor fold the visitor opens comes up to just under the frozen bar (index.html scroll-padding-top) and
// is held there while redraws change its panel (the full Incident arriving, the view, the text size); closing it goes
// back to where the page was. One at a time: opening another (a row inside a held fold too) holds that one, whose
// close goes back to where the first had brought the page. An item whose header and whole panel already fit in the
// window, under the bar, stays where it is, and so does its close; a panel that grows past the window's edge (a row
// view's full Incident arriving) rises then. A scroll of the visitor's own lets go, and the item then closes where it
// is. Only a click starts a hold (row, foldRows); a filter or tag and a row drawn open by a reload never do. A row
// opened while another is open (openRow) is held as any other while that one closes, folding above or below it: the
// hold reads the row again every frame, so it stays where it was clicked while the other shuts above it, and moves up
// only where the window cannot scroll back as far (the Board's top). The closing one goes nowhere: its own hold, if
// any, is let go. held: { key (a fold's is fold:<its key>), top: its place in the window before the open, at: when
// the glide began, from: its place in the window then, ms: the glide's length, still: fits (held at top, not under
// the bar), back: closing (the glide goes back to top, and the hold ends where it lands) }
let held = null;
// The rise runs with the panel's unfold and the way back with its fold (fold: 300ms and 240ms on FOLD_EASE), so each
// reads as one motion from the tap frame. The place is read again every frame: a redraw or a panel that grows re-aims
// the glide, never restarts it. The glide runs in window places, not scrollY: a Board redraw lays the rows above the
// window out at their content-visibility stand-in height (index.html) for a moment, and the browser's scroll
// anchoring kept that shift, so a fold below the list's tenth item jumped by 100-270px on opening.
let rising = 0; // the glide's frame (holdRow)
let calm = 0; // frames in a row the hold had nothing to correct
function holdRow(frame) {
  cancelAnimationFrame(rising);
  if (!frame) calm = 0; // a click or a redraw: watch the next frames again
  const li = held && document.querySelector(`li[data-vt="${rowName(held.key)}"]`);
  if (!li) {
    if (held?.back) held = null; // a closing row redrawn away: nothing left to go back with
    return;
  }
  // a redrawn row is skipped (index.html content-visibility) until a frame finds it on screen: no height to hold by
  const item = li.closest('#board > li');
  if (item) item.style.contentVisibility = 'visible';
  const box = li.getBoundingClientRect();
  const bar = parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 0;
  // judged on the full height: mid-unfold the panel is short, and its done() asks again
  const body = li.querySelector(':scope > .details, :scope > .fold-body');
  if (held.still && !held.back && !body?.folding && (held.top < bar || held.top + box.height > innerHeight)) {
    Object.assign(held, { still: false, at: performance.now() });
  }
  const place = held.back || held.still ? held.top : bar;
  const p = reducedMotion.matches ? 1 : Math.min(1, (performance.now() - held.at) / held.ms);
  const at = held.from + (place - held.from) * (1 - (1 - p) ** 3); // FOLD_EASE is an ease-out cubic
  const y = scrollY;
  scrollTo({ top: y + box.top - at, behavior: 'instant' });
  calm = Math.abs(scrollY - y) >= 1 ? 0 : calm + 1;
  // On while the panel folds, so a fold's closing redraw (its done()) still finds the hold, and until three frames had
  // nothing to correct: rows a redraw or the glide brought near the window take their real height a frame or two later
  // (on an emulated phone, a frame that found nothing ended the hold just before that shift).
  if (p < 1 || body?.folding || calm < 3) rising = requestAnimationFrame(holdRow);
  else if (held.back) held = null;
}
const letGo = () => { held = null; };
addEventListener('wheel', letGo, { passive: true });
addEventListener('touchmove', letGo, { passive: true });
addEventListener('pointerdown', (e) => { if (e.target === document.documentElement) letGo(); }); // the scrollbar
addEventListener('keydown', (e) => { if (/^(Page(Up|Down)|Home|End|Arrow(Up|Down))$/.test(e.key) || (e.key === ' ' && e.target === document.body)) letGo(); });
document.addEventListener('click', (e) => { if (e.target.closest?.('#jump, .skip, #new-above')) letGo(); });

// A redraw that changes what stands above the window (a refresh, the full week arriving) holds the row at the top of
// the window where it was, and a focused row keeps the focus. The focus goes back before the window is set: it takes
// the redrawn row out of content-visibility (board.css :focus-within), so it stands at its full height when measured.
// Given back after, an opened row past the tenth stood at its 170px stand-in, then grew a frame later, and the
// browser's scroll anchoring, holding the row under it, carried the window to the opened row's foot (a #i= entry at
// 375px landed 2,400px under its title when board/others.json redrew the Board).
function holdPlace(redraw) {
  const anchor = [...document.querySelectorAll('li[data-vt]')].find((li) => li.getBoundingClientRect().bottom > 0);
  const anchorTop = anchor?.getBoundingClientRect().top;
  const focused = document.activeElement?.matches('button.row') && document.activeElement.closest('li[data-vt]')?.dataset.vt;
  redraw();
  // the focused or the anchor row that the new list put among the rows owed for later (render's sliced; firstPart tests
  // the old Board's places): the rest drawn now, before anything is measured, so neither is lost. A row gone from the
  // list keeps the parts.
  const later = new Set(owed.flatMap((x) => (x.fold ? [`fold:${x.fold}`, ...x.incidents.map((i) => i.id)] : [rowKey(x, highlightedNow, false)]))
    .map((key) => rowNames.get(key)).filter(Boolean));
  if (later.has(focused) || later.has(anchor?.dataset.vt)) drawNow();
  if (focused) document.querySelector(`li[data-vt="${focused}"] button.row`)?.focus({ preventScroll: true });
  const again = anchor && document.querySelector(`li[data-vt="${anchor.dataset.vt}"]`);
  if (held) holdRow(); // a row the visitor opened stays where it was brought (render did it; the anchor must not undo it)
  else if (again) scrollBy(0, again.getBoundingClientRect().top - anchorTop);
}

// The Board draws from board/rows.json, whose row views (marked rows) carry no details and no search text. The full
// week (board/recent.json) comes only when something needs it, never in the background: opening a row view, or a
// search. Whether anything is missing is read from the Incidents held (a refresh can bring row views back), never
// kept in a flag; nor is a fetched week kept: one fetch at a time, and every later need reads the week again.
let fullFailed = false; // the last fetch failed: redraws stop asking; a visitor's action or a working refresh clears it
let fullWeek = null;
const partial = () => incidents.some((i) => i.rows);
function ensureFull(force = false) {
  if (!updated || loadError || (!force && !partial())) return Promise.resolve(); // nothing drawn yet, or nothing missing
  fullFailed = false;
  return (fullWeek ||= getJson('board/recent.json').then((recent) => {
    incidents = mergeIncidents(incidents, recent.incidents.filter(onBoard), true, recent.since).incidents;
    refreshProducts();
    // the redraw in a task of its own, so keys typed meanwhile go between, and the week counts as come once it is
    // drawn (a reload's place, a link wait for it); in parts from the Board's head (render): the rows held in view
    // are in the first part. came: this redraw answers a search (searchWaits)
    return new Promise((drawnNow) => setTimeout(() => { fullWeek.came = true; try { holdPlace(() => render(true)); } finally { drawnNow(); } }));
  }, (err) => {
    fullFailed = true;
    showStatus();
    throw err;
  }).finally(() => {
    fullWeek = null;
    checkForNew(); // a check skipped while the week came (a return, say) runs now
  }));
}

// A row view with a Summary opens from its own page file, pages/<slug>.json (the whole Incident and `changed`, which
// the Board does not read), not the whole week. Asked once an Incident, when a pointer enters its row or it takes the
// focus (board listeners below), else at its opening; kept for the visit and dropped when status.json says a newer
// publish (checkForNew). A miss, a failed read or no Summary: the week, as before. id -> the whole Incident, null, or
// the Promise while it comes.
const pageDocs = new Map();
function pageOf(incident) {
  if (!incident.summary) return null; // no Summary, no page
  if (!pageDocs.has(incident.id)) {
    const asked = slug(incident.id).then((s) => getJson(`pages/${s}.json`))
      // a moved page names its survivor and holds no Incident: the week finds the survivor
      .then((doc) => (doc?.id === incident.id && Array.isArray(doc.cves) && doc.brief && onBoard(doc) ? doc : null), () => null)
      .then((doc) => {
        if (pageDocs.get(incident.id) !== asked) return doc; // dropped meanwhile: a newer publish's refresh draws the row
        pageDocs.set(incident.id, doc);
        return doc && wholeCame(doc);
      });
    pageDocs.set(incident.id, asked);
  }
  return pageDocs.get(incident.id);
}
// The whole Incident replaces its row view, as the week's would. Only a row open on it is drawn again (the row's loading
// line), by the week's own redraw: in a task of its own, the window held (holdPlace); a closed one draws nothing now.
function wholeCame(doc) {
  const held = incidents.find((i) => i.id === doc.id);
  if (!held?.rows) return doc; // the week brought it meanwhile, or it left the Board
  incidents = incidents.map((i) => (i === held ? doc : i));
  if (rowShows(doc) !== rowShows(held)) refreshProducts();
  if (openRow?.replace(/^list:/, '') !== doc.id) return doc;
  return new Promise((drawnNow) => setTimeout(() => { try { holdPlace(() => render(true)); } finally { drawnNow(doc); } }));
}
// A row view's whole Incident before a link or a restored open row is drawn (the window is set by its height): its page,
// else the week (main, hashchange, the EPSS list).
function wholeFor(id) {
  const found = id && incidents.find((i) => i.id === id.replace(/^list:/, ''));
  return found?.rows ? Promise.resolve(pageOf(found)).then((doc) => doc || ensureFull()).catch(() => {}) : Promise.resolve();
}
// Asked ahead (pageOf): a pointer entering a row or a row taking the focus. A vendor fold's head names several ids: no row.
for (const root of [$('highlights'), $('board')]) {
  for (const type of ['pointerover', 'focusin']) {
    root.addEventListener(type, (e) => {
      const id = e.target.closest?.('li[data-ids]')?.dataset.ids;
      const found = id && incidents.find((i) => i.id === id);
      if (found?.rows) pageOf(found);
    });
  }
}

// board/rows.json with `through` holds only the newest part of the week: its older days, those index.json lists from
// the week's first day up to the day before `through`, come from board/days/<day>.json right after the first paint, with
// no press, and join the list as a redraw's later parts do, the window held. A day file that fails: the whole week
// (ensureFull), as before. A refresh (checkForNew) reads them again and merges them as it merges rows.json: a row view
// replaces a held whole Incident only when what its row shows changed. The first day's file holds the whole UTC day: what
// was first seen before the week's start is left for 이전 사건 불러오기, so the week holds what it held before.
function loadWeekDays(through, refresh = false) {
  const days = Object.keys(dayCounts).filter((d) => d >= weekSince.slice(0, 10) && d < through);
  if (!days.length || weekRest) return;
  weekRest = Promise.all(days.map((d) => getJson(`board/days/${d}.json`))).then((docs) => {
    const since = Date.parse(weekSince);
    const list = docs.flatMap((doc) => doc.incidents || []).filter((i) => !(Date.parse(i.first_seen) < since));
    if (refresh) incidents = mergeIncidents(incidents, list.filter(onBoard)).incidents;
    else mergeHeld(list);
    refreshProducts();
    return new Promise((drawnNow) => setTimeout(() => { weekRest.came = true; try { holdPlace(() => render(true)); } finally { drawnNow(); } }));
  }, () => {
    weekRest.came = true; // nothing more comes by it: a search waits for the whole week now
    return ensureFull(true);
  }).catch(() => {}).finally(() => { weekRest = null; });
}
// Incidents read beside the held ones (a day or a month file): one held whole is never replaced by a row view.
function mergeHeld(list) {
  const byId = new Map(incidents.map((i) => [i.id, i]));
  for (const i of list.filter(onBoard)) if (!byId.get(i.id) || byId.get(i.id).rows) byId.set(i.id, i);
  incidents = [...byId.values()];
}

// What a search reads: with index.json's `days`, the search-text files of the days whose row views are held
// (board/days/<day>.search.json), asked when the field takes the focus, not the whole week; a search is drawn again
// when they land, and so asks for days that came meanwhile. A missing file, or a row view of a day not listed (its
// texts not read before it left the list): the whole week, as before. Without `days`: the week (ensureFull). day ->
// true once its texts came, false when its file failed (the week then; the focus or a key asks again), or the Promise
// while they come. A refresh drops a day whose texts are still coming (checkForNew): they are the last publish's
// then, so they are not taken when they land, nor is their failure, and the redraw after them asks the day again if
// nothing has.
const textDays = new Map();
function ensureSearch(retry = false) {
  if (!dayCounts) return ensureFull();
  if (retry) for (const [day, got] of textDays) if (got === false) textDays.delete(day);
  const light = [...new Set(incidents.filter((i) => i.rows).map((i) => i.first_seen.slice(0, 10)))];
  if (light.some((day) => !(day in dayCounts) && textDays.get(day) !== true)) return ensureFull();
  const days = light.filter((day) => !textDays.has(day));
  if (!days.length) return Promise.all([...textDays.values()].filter((v) => v instanceof Promise));
  const batch = Promise.all(days.map((day) => getJson(`board/days/${day}.search.json`).then((doc) => {
    if (textDays.get(day) !== batch) return true;
    useSearchTexts(doc?.texts);
    if (filter.query) lastBoard = {}; // answered without them (filtered)
    textDays.set(day, true);
    return true;
  }, () => textDays.get(day) !== batch || (textDays.set(day, false), false)))).then((got) => (!got.every(Boolean) ? ensureFull(true)
    : new Promise((drawnNow) => setTimeout(() => { try { if (filter.query) holdPlace(() => render(true)); } finally { drawnNow(); } }))));
  for (const day of days) textDays.set(day, batch);
  return batch;
}
// Whether a search must wait to be answered: with `days`, while search texts, the week's older days or the whole week are
// on their way (each draws the Board again when it lands, and that redraw is the answer: its promise, kept until it is
// drawn for whoever waits on it, is marked `came` just before); without, while any row view is held, as before.
const searchWaits = () => (dayCounts ? [weekRest, fullWeek].some((week) => week && !week.came) || [...textDays.values()].some((v) => v instanceof Promise) : partial());
// For a reload's place and a link (main): a redraw can ask for more texts (days that came, a refresh's), so the wait goes on
// until no texts, older days or week are on their way. Each is waited for once; a failure ends it.
async function searchCame() {
  await ensureSearch();
  for (let due; (due = [weekRest, fullWeek, ...textDays.values()].filter((v) => v instanceof Promise)).length;) await Promise.all(due);
}
// With `days`: a row view held whose text cannot be read (its day's file failed, or is not listed and was not read
// before, and the week did not bring it whole), so a search that finds nothing is not sure of it: the load error stands instead (emptyState), and the
// focus or a key asks again (ensureSearch).
const textMissing = () => Boolean(dayCounts) && incidents.some((i) => {
  const day = i.first_seen.slice(0, 10);
  return i.rows && textDays.get(day) !== true && (textDays.get(day) === false || !(day in dayCounts));
});

// board/others.json, the Products' counts of the last 30 days, fetched once, the first time a row opens, by getJson's
// time limits; once it comes, a built panel that gains its link is drawn again (row, body.refill), not the whole
// Board: only those panels show the counts. A failure only leaves the link out until the next visit (an empty
// document stands in, so it is not asked again on every opening).
let productCounts = null;
let othersAsked = false;
function ensureOthers() {
  if (othersAsked) return;
  othersAsked = true;
  getJson('board/others.json').then((doc) => {
    productCounts = doc;
    refreshProducts();
    if (document.activeElement === $('search')) suggest(); // the open list gains its counts and their order
    // each once its fold has landed: a panel swapped mid-fold would show its ring under the ring still in flight (carry)
    for (const body of document.querySelectorAll('.details')) {
      const after = () => (body.folding ? requestAnimationFrame(after) : body.refill?.());
      if (body.refill && body.childElementCount) after();
    }
  }, () => { productCounts = {}; });
}

// The notice at the top of the window: how many highlighted rows sit above it. It leaves once they are reached.
function noticeAbove() {
  // Counted by Incident: a pinned one's list copy is not a second new Incident.
  const above = new Set([...document.querySelectorAll('li.fresh')].filter((li) => li.getBoundingClientRect().bottom < 0).map((li) => li.dataset.ids)).size;
  const box = $('new-above');
  box.classList.toggle('off', !above);
  if (above) {
    box.querySelector('span').textContent = TEXT[lang].newAbove(above);
    box.setAttribute('aria-label', `${TEXT[lang].newAbove(above)}, ${TEXT[lang].toNew}`); // what it shows and where it goes
  }
}
$('new-above').addEventListener('click', () => {
  $('new-above').classList.add('off');
  const first = document.querySelector('li.fresh');
  if (!first) return scrollTo({ top: 0, behavior: reducedMotion.matches ? 'auto' : 'smooth' });
  first.scrollIntoView({ block: 'center', behavior: reducedMotion.matches ? 'auto' : 'smooth' });
  first.querySelector('button.row')?.focus({ preventScroll: true });
});
addEventListener('scroll', () => { if (!$('new-above').classList.contains('off')) noticeAbove(); }, { passive: true });

// A highlighted row loses its edge four seconds after it is mostly on screen (it fades out in CSS); rows drawn again
// before that keep it, because the id stays in `fresh` until then.
const freshSeen = new IntersectionObserver((entries) => {
  for (const entry of entries) {
    if (!entry.isIntersecting) continue;
    const li = entry.target;
    freshSeen.unobserve(li);
    setTimeout(() => clearFresh(li), 4000);
  }
}, { threshold: 0.5 });
// The edge goes when the row has been seen: four seconds on screen, or at once when the pointer or the keyboard
// reaches it. It leaves with its own short fade (index.html, .fresh-out) rather than just vanishing.
function clearFresh(li) {
  if (!li.classList.contains('fresh')) return;
  for (const id of li.dataset.ids.split(' ')) fresh.delete(id);
  li.classList.replace('fresh', 'fresh-out');
  li.addEventListener('animationend', () => li.classList.remove('fresh-out'), { once: true });
  setTimeout(() => li.classList.remove('fresh-out'), 700); // reduced motion or no animation: still let go
  if (!$('new-above').classList.contains('off')) noticeAbove();
}
function watchFresh() {
  freshSeen.disconnect();
  for (const li of document.querySelectorAll('li.fresh')) {
    freshSeen.observe(li);
    li.addEventListener('pointerenter', () => clearFresh(li), { once: true });
    li.addEventListener('focusin', () => clearFresh(li), { once: true });
  }
}

// #i=<id>: a link to one Incident. The Board opens with that row open, in view, focused and edged in blue (the
// same edge a new arrival wears); a member of a vendor fold is shown ungrouped; an older one loads the 90 days.
// id: the Incident to open, the address's by default (an EPSS 상승 entry gives its own, epssBlock).
async function openLinked(id = new URLSearchParams(location.hash.slice(1)).get('i')) {
  if (!id || loadError) return false;
  await weekRest; // the week's older days, still coming
  let found = incidents.find((i) => i.id === id);
  try { // month by month until it is found: the id does not say its month
    while (!found && olderMonths.length) {
      await fetchOlder();
      found = incidents.find((i) => i.id === id);
    }
  } catch {} // a month that fails: said as not found, its button stays
  if (!found) {
    $('pick-hint').textContent = TEXT[lang].linkNotFound;
    return false;
  }
  letGo(); // the link's row is brought into view here, not a held one
  // Past the first page: draw up to its page. A pinned Highlight is reached on top (its list copy waits at its own
  // place): no page of the list is drawn for it.
  const lists = boardLists();
  const onTop = [...lists.pinned].some((i) => i.id === id);
  // The link's row takes the one open place. A Highlight behind 주요 사건 더 보기 is reached in the list, where its copy
  // keys apart (rowKey): that copy.
  openRow = !onTop && [...highlightedNow].some((i) => i.id === id) ? `list:${id}` : id;
  shown = Math.max(shown, onTop ? 0 : linkedPlace(lists.items, id, PAGE)?.shown || 0);
  render();
  let li = [...document.querySelectorAll('li[data-ids]')].find((x) => x.dataset.ids === id);
  if (!li) { // inside a closed vendor fold: open that fold only
    const host = [...document.querySelectorAll('li.vendor-fold')].find((x) => x.dataset.ids.split(' ').includes(id));
    const key = host?.querySelector('button.row[data-fold]')?.dataset.fold;
    if (key) openFolds.add(key);
    render();
    li = [...document.querySelectorAll('li[data-ids]')].find((x) => x.dataset.ids === id);
  }
  if (!li) return false;
  // focused first: the focus takes a row past the tenth out of content-visibility (board.css :focus-within), so it is
  // laid out whole before the window is set by it
  li.querySelector('button.row')?.focus({ preventScroll: true });
  li.scrollIntoView({ block: 'start' });
  // The edge goes on after the focus, so the focus itself does not count as having seen it; it leaves after four
  // seconds on screen or when the pointer reaches it.
  fresh.add(id);
  li.classList.add('fresh');
  freshSeen.observe(li);
  li.addEventListener('pointerenter', () => clearFresh(li), { once: true });
  return true;
}

// After a copy: the button says 복사됨 with a check drawn in; each caller settles it back.
function stampCopied(button) {
  const ok = el('span', 'ok');
  ok.setAttribute('aria-hidden', 'true');
  ok.innerHTML = CHECK_ICON;
  const label = el('span', '', TEXT[lang].copied);
  button.replaceChildren(ok, label);
  draw(ok.querySelector('path'), 280);
  pop(label, 'translateX(-4px)', 200);
  $('announce').textContent = TEXT[lang].copied;
}

// 공유 and a command's 복사 keep their width when stamped: the word and the 복사됨 stamp both in the button, one grid cell,
// the hidden one holding the room (board.css .faces), the stamp shown in the word's place for two seconds. The
// Incident page's buttons are drawn the same (edge/page.mjs).
function faces(button, icon, word) {
  const idle = el('span');
  idle.innerHTML = icon;
  idle.append(el('span', '', word));
  const ok = el('span', 'ok');
  ok.setAttribute('aria-hidden', 'true');
  ok.innerHTML = CHECK_ICON;
  const stamp = el('span');
  stamp.append(ok, el('span', '', TEXT[lang].copied));
  button.classList.add('faces');
  button.append(idle, stamp);
}
function stampFace(button, settled = () => {}) {
  const stamp = button.lastElementChild;
  stamp.firstElementChild.hidden = false; // a failure's stamp still up (stampFailed) gives way
  stamp.lastElementChild.textContent = TEXT[lang].copied;
  button.classList.add('stamped');
  draw(stamp.querySelector('path'), 280);
  pop(stamp.lastElementChild, 'translateX(-4px)', 200);
  $('announce').textContent = TEXT[lang].copied;
  clearTimeout(button.settle);
  button.settle = setTimeout(() => { button.classList.remove('stamped'); settled(); }, 2000);
}
// The clipboard blocked (the text is selected, or shown in a field, to copy by hand): where 복사됨 would stand, the failure
// in words for two seconds, with no check and no green.
function stampFailed(button) {
  const [ok, word] = button.lastElementChild.children;
  ok.hidden = true;
  word.textContent = TEXT[lang].copyBlocked;
  button.classList.add('stamped');
  $('announce').textContent = TEXT[lang].copyBlocked;
  clearTimeout(button.settle);
  button.settle = setTimeout(() => { button.classList.remove('stamped'); ok.hidden = false; word.textContent = TEXT[lang].copied; }, 2000);
}
// The same for a menu's copy button, whose words are its stamp (stampCopied); `back`: its own words again.
function copyFailedIn(button, back) {
  button.textContent = TEXT[lang].copyBlocked;
  $('announce').textContent = TEXT[lang].copyBlocked;
  clearTimeout(button.settle);
  button.settle = setTimeout(() => { button.textContent = back; }, 2000);
}

// 공유: copies the Incident's link and stamps 복사됨; with the clipboard blocked the address shows selected in a field.
// Under a finger, where the device has a share sheet, the sheet instead, given the link and the title: a sheet the
// reader closes does nothing; any other failure copies. The Incident page's button does the same (edge/page.mjs).
function shareLine(incident) {
  const p = el('p', 'share');
  const button = Object.assign(el('button', 'btn'), { type: 'button' });
  button.setAttribute('aria-label', TEXT[lang].shareLabel); // what is shared, the visible word in it
  faces(button, SHARE_ICON, TEXT[lang].share);
  let pageSlug; // ready long before a click; until then the Board link
  slug(incident.id).then((s) => { pageSlug = s; }, () => {});
  const copy = async (url) => {
    try {
      await navigator.clipboard.writeText(url);
      stampFace(button);
    } catch {
      // clipboard blocked: the address in a selected field under the button, to copy by hand
      const field = p.querySelector('input') || Object.assign(document.createElement('input'), { readOnly: true, className: 'share-url', name: 'share-url', autocomplete: 'off' });
      field.value = url;
      field.setAttribute('aria-label', TEXT[lang].shareLabel);
      p.append(field);
      field.select();
      stampFailed(button);
    }
  };
  button.addEventListener('click', () => {
    const url = shareLink(incident, pageSlug, lang, `${location.origin}${location.pathname}`);
    const data = { url, title: titleOf(incident, lang) };
    // asked in the click itself, nothing awaited before it: a sheet needs the click's permission (Safari drops it across an await)
    if (matchMedia('(pointer: coarse)').matches && navigator.share && (!navigator.canShare || navigator.canShare(data))) {
      navigator.share(data).catch((err) => { if (err?.name !== 'AbortError') copy(url); }); // a sheet shared: nothing to say
      return;
    }
    copy(url);
  });
  p.append(...(hasPage(incident) ? [pageLink(incident)] : []), button, reportLink(incident));
  return p;
}

// 단독으로 보기: the Incident's own page, in the visitor's language. Its address waits for the slug (a hash for a story
// without a CVE); until then the link has no href and goes nowhere.
function pageLink(incident) {
  const a = el('a', 'btn');
  slug(incident.id).then((s) => { a.href = `${langPrefix(lang)}/i/${s}`; }, () => {});
  a.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M9 2.5h4.5V7M13.5 2.5 7.5 8.5M12 9.5v3a1 1 0 0 1-1 1H3.5a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1h3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  a.append(el('span', '', TEXT[lang].pageView));
  return a;
}

// 틀린 내용 알리기 (reportUrl). Opening it needs a GitHub account; nothing is sent until the visitor submits the form there.
function reportLink(incident) {
  const t = TEXT[lang];
  const page = `${location.origin}${location.pathname}#i=${encodeURIComponent(incident.id)}`;
  const a = Object.assign(el('a', 'btn'), { href: reportUrl(incident, lang, page, incident.id), target: '_blank', rel: 'noopener noreferrer' });
  slug(incident.id).then((s) => { a.href = reportUrl(incident, lang, page, s); }, () => {}); // no crypto.subtle (plain http): the id stays
  a.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2.5 14 13H2Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M8 6.5v3M8 11.2v.1" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>';
  a.append(el('span', '', t.report));
  a.append(el('span', 'sr-only', t.newTab)); // Astryx Link, Props, newTabLabel: "SR text announcing an external link opens in a new tab"
  return a;
}

addEventListener('pagehide', () => {
  try {
    sessionStorage.setItem(SAVED_PLACE, JSON.stringify({ y: scrollY, shown, pinAll, older: dayCounts ? olderSince : olderSince.slice(0, 7),
      open: openRow ? [openRow] : [], easy: [...easyRows], folds: [...openFolds] }));
  } catch {
    // storage blocked: a reload starts at the top
  }
});

// Something the visitor just opened eases in from where it was opened: a short drop for panels, a rise for the
// phone's bottom sheet; with reduced motion only the fade remains, so the change is still seen.
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
// The Board's two curves (index.html --ease-out / --ease-exit; WAAPI easing cannot read a CSS variable).
const EASE_OUT = 'cubic-bezier(0.16, 1, 0.3, 1)';
const EASE_EXIT = 'cubic-bezier(0.4, 0, 1, 1)';
function reveal(node, from = '0 -6px', duration = 200) {
  const start = reducedMotion.matches ? { opacity: 0 } : { opacity: 0, translate: from };
  // Astryx Motion, Respecting User Preferences: under reduced motion "opacity only, in 200 ms or less"
  node.animate([start, { opacity: 1, translate: '0 0' }], { duration: reducedMotion.matches ? Math.min(duration, 200) : duration, easing: EASE_OUT });
}

// Small confirmations: a check that draws itself, a badge or icon that pops in. Reduced motion keeps the end state
// (and a fade for pop), never the movement.
function draw(path, duration = 320, delay = 0) {
  if (reducedMotion.matches) return;
  path.setAttribute('pathLength', '1');
  path.style.strokeDasharray = '1';
  path.animate([{ strokeDashoffset: 1 }, { strokeDashoffset: 0 }], { duration, delay, easing: EASE_OUT, fill: 'backwards' });
}
function pop(node, from = 'scale(0.6)', duration = 220) {
  const start = reducedMotion.matches ? { opacity: 0 } : { opacity: 0, transform: from };
  node.animate([start, { opacity: 1, transform: 'none' }], { duration, easing: EASE_OUT });
}
// Opening and closing a panel moves its height, so the rows below glide instead of jumping: open in 300ms, close in
// 240ms. A click mid-way turns it round at once. Reduced motion: no movement, the panel just appears. Both ways on
// one gentle ease-out: EASE_OUT was three quarters open in 50ms, so a phone-tall panel just appeared; an ease-in
// close barely moved for 80ms and then shut in three frames.
const FOLD_EASE = 'cubic-bezier(0.33, 1, 0.68, 1)';
// A row's details and the reading guide: fold with motion; under reduced motion they fade and nothing moves. fold
// stays as it is for the rest. Astryx Motion, Respecting User Preferences: "opacity only, in 200 ms or less". shift:
// how much the header above grew (closing) or shrank (opening) in the same frame, which the fold starts from so the
// rows below never step (an opened row's tags leave the header's own line on narrow screens: carry).
function foldOrFade(node, opening, done = () => {}, shift = 0) {
  if (!reducedMotion.matches) return fold(node, opening, done, shift);
  node.folding?.cancel();
  const run = node.animate([{ opacity: opening ? 0 : 1 }, { opacity: opening ? 1 : 0 }], { duration: 200, easing: EASE_OUT, fill: 'forwards' });
  node.folding = run;
  run.onfinish = () => {
    node.folding = null;
    done();
    run.cancel(); // the held end frame lets go only after done() has hidden a closed row
  };
}
function fold(node, opening, done = () => {}, shift = 0) {
  node.folding?.cancel();
  if (reducedMotion.matches) return done();
  const cs = getComputedStyle(node);
  const full = { height: `${node.scrollHeight}px`, paddingTop: cs.paddingTop, paddingBottom: cs.paddingBottom, opacity: 1 };
  if (!opening) full.height = `${Math.max(0, node.offsetHeight - shift)}px`;
  const shut = { height: `${opening ? shift : 0}px`, paddingTop: '0px', paddingBottom: '0px', opacity: 0 };
  node.style.overflow = 'hidden';
  node.folding = node.animate(opening ? [shut, full] : [full, shut],
    { duration: opening ? 300 : 240, easing: FOLD_EASE });
  node.folding.onfinish = () => {
    node.style.overflow = '';
    node.folding = null;
    done();
  };
}

// Board redraws the visitor asked for (filters, sort, 주요 사건 더 보기, the view; 더 보기 only when it draws the
// whole Board, not when it adds rows) keep each row's identity: a row
// that stays glides to its new place, a new one fades in, a gone one fades out (View Transitions; each row is named in
// row()). Reduced motion: nothing moves, the change only cross-fades. Typing in search uses it too, quicker.
const rowNames = new Map();
const rowName = (id) => rowNames.get(id) || rowNames.set(id, `row-${rowNames.size + 1}`).get(id);
// Only rows on or near the screen are named: every named row is captured, and off-screen ones cost memory for nothing.
function nameRows() {
  // every box read before any name is written: a read after a write would restyle the page once per row (789 at the end)
  const rows = [...document.querySelectorAll('li[data-vt]')];
  const near = rows.map((li) => { const box = li.getBoundingClientRect(); return box.bottom > -200 && box.top < innerHeight + 200; });
  rows.forEach((li, n) => { li.style.viewTransitionName = near[n] ? li.dataset.vt : ''; });
}
// Resolves once the new Board is drawn (a caller that reads the drawn rows waits for it).
let boardRuns = 0;
function boardTransition(change) {
  // Under the phone sheet or the floating panel (still fading out included) the Board redraws at once: the
  // transition's named rows are drawn above the whole page, so they showed through the sheet.
  if (!document.startViewTransition || panelOver()) return Promise.resolve(change());
  document.documentElement.classList.toggle('vt-still', reducedMotion.matches);
  // the frozen search bar and the jump group get names of their own while it runs (index.html, .vt-board), so the moving
  // rows pass under them; counted, so a transition that cuts in keeps them named until the last one ends
  boardRuns++;
  document.documentElement.classList.add('vt-board');
  nameRows();
  const transition = document.startViewTransition(() => {
    change();
    nameRows();
  });
  transition.ready.catch(() => {}); // a newer redraw skipped this one: nothing is wrong
  transition.finished.finally(() => {
    for (const li of document.querySelectorAll('li[data-vt]')) li.style.viewTransitionName = '';
    if (--boardRuns === 0) document.documentElement.classList.remove('vt-board', 'vt-search');
  });
  return transition.updateCallbackDone.catch(() => {});
}

// Theme and language change the whole page at once: cross-fade it (View Transitions, where the browser has them).
function crossFade(change) {
  if (reducedMotion.matches || !document.startViewTransition) return change();
  document.startViewTransition(change);
}

// Source URLs are untrusted too: only http(s) ever becomes a link target.
// note: false where one line above already said it for a whole list (a group's CVE lines carry dozens of links).
function anchor(url, text, note = true) {
  const a = document.createElement('a');
  a.href = /^https?:\/\//i.test(url) ? url : '#';
  // Every source opens in a new tab so the Board, its filters and to-do ticks stay where they were.
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  a.textContent = text;
  if (note) a.append(el('span', 'sr-only', TEXT[lang].newTab)); // screen readers are told before the tab changes
  return a;
}

const host = (url) => URL.canParse(url) ? new URL(url).host.replace(/^www\./, '') : url;

// The picker's label: the vendor in brackets only when the name does not already say it; "Windows (OS)".
// The picker in the page's language, rebuilt when the data or the language changes.
function refreshProducts() {
  products = productList(incidents, Date.now(), lang, seenProducts);
  entries = pickerEntries(products, productCounts?.counts);
  entryOf = new Map(entries.flatMap((e) => e.ids.map((id) => [id, e])));
  const names = new Map();
  for (const e of entries) names.set(e.name, (names.get(e.name) || 0) + 1);
  for (const e of entries) e.twin = names.get(e.name) > 1;
}

// The vendor in brackets only to tell apart two Products of the same name.
const label = (e) => (e.os ? `${e.name} (OS)` : e.twin && !e.key.startsWith('name|') ? `${e.name} (${e.key.split('|')[0]})` : e.name);

// A fixed text written only when it changes: every redraw writes them all again, and an unchanged write still replaces the
// node (the page's whole chrome changed on each redraw). null and undefined leave it empty, as textContent's own setter does.
function setText(node, text) {
  if (node.textContent !== (text ?? '')) node.textContent = text ?? '';
}
// The page's own text: index.html marks each element with the TEXT key it shows. measured: false from render(), which
// measures the field's hint and the switch's pill at its end, after the Board is written: read here, before, they made the
// browser lay out the old Board once more on every redraw.
function pageText(measured = true) {
  const t = TEXT[lang];
  if (document.documentElement.lang !== lang) document.documentElement.lang = lang;
  showTextSize();
  paintBar(); // at the start and after each theme switch
  document.title = filter.query ? `${filter.query} · Patch Ticker` : t.title; // a search names the tab; filters alone do not
  for (const node of document.querySelectorAll('[data-t]')) {
    setText(node, t[node.dataset.t]);
    if (node.hidden !== !node.textContent) node.hidden = !node.textContent; // the Korean NVD line has no English twin
  }
  if (measured || !$('search').placeholder) searchPlaceholder(); // the first render: the bar is laid out by its hint
  for (const node of document.querySelectorAll('[data-t-aria]')) node.setAttribute('aria-label', t[node.dataset.tAria]);
  // Astryx Link, Props, newTabLabel: "SR text announcing an external link opens in a new tab" (the footer's link: its span)
  $('repo').setAttribute('aria-label', t.repo + t.newTab);
  $('support').querySelector('[data-t="newTab"]').lang = lang; // the link itself is lang="en"
  // Icons alone are ambiguous: each icon button also says its name on hover. Astryx IconButton, Best Practices:
  // "Don't: Skip tooltip: label only reaches screen readers; sighted users need hover hint."
  for (const node of document.querySelectorAll('#jump button, #theme, #repo, #feeds-btn, #prefs-btn, #search-clear')) node.dataset.tip = node.getAttribute('aria-label');
  $('filter-btn').dataset.tip = t.filterBtn; // named by its word, hidden below 1024px
  // The language menu's button names the page's language (full on wide screens, a short code on phones: the header must
  // fit 375px); screen readers hear what it opens. Each entry is in its own language and marks the current one.
  $('lang').setAttribute('aria-label', `${t.langMenu}: ${t.langName}`);
  for (const item of document.querySelectorAll('#langs [data-lang]')) item.setAttribute('aria-current', item.dataset.lang === lang);
  for (const view of ['normal', 'easy']) $(`view-${view}`).setAttribute('aria-pressed', defaultView === view);
  if (measured) placePill();
  // Astryx ToggleButton, Best Practices: "Don't use ToggleButton for persistent settings; use Switch instead."
  $('theme').setAttribute('aria-checked', theme() === 'dark');
}

// The fields' hints: short ones on phones and from 125% text; where even that does not fit beside 필터 and 정렬, the
// search field says only "검색". Measured, since language and text size decide it.
const measure = document.createElement('canvas').getContext('2d');
function searchPlaceholder() {
  const t = TEXT[lang];
  const narrow = phoneSheet();
  for (const node of document.querySelectorAll('[data-t-placeholder]')) {
    const key = node.dataset.tPlaceholder;
    node.placeholder = ((narrow || textPct() >= 125) && t[`${key}Short`]) || t[key];
    if (node.id !== 'search') continue;
    measure.font = getComputedStyle(node).font;
    const fits = (text) => measure.measureText(text).width <= node.clientWidth;
    if (!fits(node.placeholder)) node.placeholder = fits(t[`${key}Short`]) ? t[`${key}Short`] : t.search;
  }
}
addEventListener('resize', searchPlaceholder);

// The 기본|쉬운 설명 switch: one dark pill under the pressed side that slides across when the view changes.
function placePill() {
  const views = $('views');
  const on = $(`view-${defaultView}`);
  views.style.setProperty('--pill-x', `${on.offsetLeft}px`);
  views.style.setProperty('--pill-w', `${on.offsetWidth}px`);
  if (!views.classList.contains('slid')) {
    views.classList.add('slid');
    requestAnimationFrame(() => requestAnimationFrame(() => views.classList.add('ready'))); // no slide on first paint
  }
}

// The Pipeline runs every 10 minutes; an hour without an update (six missed runs) is said out loud, not left to the
// small status line. Checked every minute too, so a tab left open goes stale where the visitor can see it.
const STALE_MS = 60 * 60 * 1000;
const WARN = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2.2 14.5 13.5h-13Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 6.5v3.3M8 11.6v.1" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';
const isStale = () => Boolean(updated) && !loadError && Date.now() - Date.parse(updated) > STALE_MS;
// Astryx Banner anatomy: the first sentence is the title, the rest the description in Secondary Ink.
function bannerText(text) {
  const [, title, desc] = /^(.+?(?:\.(?=\s)|。))\s*(.*)$/s.exec(text) || [, text, '']; // a dot inside a word (1.2) ends no sentence
  const box = el('span', 'b-text');
  box.append(el('b', '', title), el('span', 'b-desc', desc));
  return box;
}
function staleNote() {
  const note = $('stale');
  const stale = isStale();
  const text = stale ? TEXT[lang].stale : ''; // the age is in the status line just above
  if (note.dataset.text === text) return; // unchanged: screen readers hear it once (role=status)
  note.dataset.text = text;
  note.hidden = !stale;
  note.innerHTML = stale ? WARN : '';
  if (stale) note.append(bannerText(text));
}
let shownList = [];
// The status line; on phones a stale Board says so on this line in two words, while the notice itself stays for
// screen readers (index.html hides it visually there).
function showStatus() {
  const short = [];
  if (isStale()) {
    short.push(el('span', 'stale-short'));
    short[0].append(...statusItems(` · ${TEXT[lang].staleShort}`));
    short[0].setAttribute('aria-hidden', 'true');
  }
  $('status').replaceChildren(...statusLine(shownList), ...short);
  staleNote();
}
setInterval(showStatus, 60_000);

// The line's text cut at its " · " into boxes (board.css #status .st): each separator stands in its own item's box, before
// it, where the line clips it when that item starts a line, so a wrapped line neither ends nor starts with a bare "·".
// The text stays "A ·\u00a0B" for screen readers.
function statusItems(text) {
  return text.split(' · ').flatMap((part, n) => {
    if (!n) return part ? [el('span', 'st', part)] : [];
    const item = el('span', 'st');
    item.append(el('span', 'st-dot', '·\u00a0'), part);
    return [' ', item];
  });
}
// Parts for #status: the "all" count is its own span, hidden visually on phones (index.html).
function statusLine(list) {
  const t = TEXT[lang];
  if (loadError) return []; // the message and its retry button sit in the empty-state block
  if (!updated) return [t.loading];
  const waiting = filter.query && !applied() ? ` · ${fullFailed ? t.loadError : t.loading}` : ''; // the search waits for the full week
  const tail = (paused ? ` · ${t.paused}` : '') + waiting;
  // the word tables are handed numbers and write them
  if (list.length !== incidents.length) return statusItems(t.status(ago(updated)) + t.shownOf(list.length, incidents.length) + tail);
  const { today, week } = statusCounts(incidents, weekSince);
  const all = total == null ? [] : [el('span', 'status-all')];
  all[0]?.append(...statusItems(t.countAll(total)));
  return [...statusItems(t.status(ago(updated)) + t.counts(today, week)), ...all, ...statusItems(tail)];
}

// 이 현황판 읽는 법 opens only on request. A first visit gets one line instead (the three risk signs and the ring, with 읽는 법
// 자세히), so the first screen still shows Incidents. Showing that line once marks the guide as seen; the line never
// comes back.
const SAVED_GUIDE = 'vr-guide';
let guideOpen = false;
// Storage blocked: closed, since it could never be dismissed for good, so the 읽는 법 button carries it alone.
let primerOpen = !stored(SAVED_GUIDE, true);

// 읽는 법 opens and closes with the rows' fold; reduced motion: the 200ms fade. Its top margin moves with it, so nothing
// below jumps when the fold ends. A press mid-close turns it round.
function guideEdges(box, opening) {
  if (reducedMotion.matches) return;
  box.edging?.cancel(); // a reopen mid-close reads the resting margin, not the one in flight
  const cs = getComputedStyle(box);
  // A border never draws thinner than 1px, so the margin also takes back the two border lines.
  const full = { marginTop: cs.marginTop };
  const none = { marginTop: `-${parseFloat(cs.borderTopWidth) + parseFloat(cs.borderBottomWidth)}px` };
  box.edging = box.animate(opening ? [none, full] : [full, none], { duration: opening ? 300 : 240, easing: FOLD_EASE });
}
function openGuide(focusClose = false) {
  const box = $('guide');
  if (box.dataset.leaving) delete box.dataset.leaving; // closing: turn round where it stands
  else setGuide(true);
  $('guide-btn').setAttribute('aria-expanded', 'true');
  guideEdges(box, true);
  foldOrFade(box, true);
  if (focusClose) box.querySelector('.g-head .btn')?.focus({ preventScroll: true });
}
function closeGuide() {
  const box = $('guide');
  box.dataset.leaving = '1';
  $('guide-btn').setAttribute('aria-expanded', 'false');
  $('guide-btn').focus({ preventScroll: true }); // 닫기 sits inside the box that folds away
  guideEdges(box, false);
  foldOrFade(box, false, () => {
    delete box.dataset.leaving;
    setGuide(false);
    $('guide-btn').scrollIntoView({ block: 'nearest' }); // closed from deep inside: 읽는 법, now holding the focus, comes back into view
  });
}
function setGuide(open) {
  guideOpen = open;
  primerOpen = false; // either way the visitor has met the guide
  if (!open) store(SAVED_GUIDE, 'seen');
  // only what reads guideOpen and primerOpen (the guide, the first-visit line, the 읽는 법 button), and what follows the
  // page's height; the Board itself does not change (it was drawn whole again here, 300 ms on a slowed phone)
  guide();
  placeJump();
  holdRow();
}

// Each mark is drawn with the row's own parts (risk dot and word in the current view, CVSS ring, line badge),
// so the legend can never drift from what the rows show.
function guide() {
  const t = TEXT[lang];
  const g = t.guide;
  const box = $('guide');
  primer();
  $('guide-btn').setAttribute('aria-expanded', guideOpen && !box.dataset.leaving);
  setHidden(box, !guideOpen);
  if (!guideOpen) return box.childElementCount && box.replaceChildren();
  const close = Object.assign(el('button', 'btn', g.close), { type: 'button' });
  close.addEventListener('click', closeGuide);
  const head = el('div', 'g-head');
  head.append(Object.assign(el('h2', '', g.title), { id: 'guide-title' }), close);
  const list = el('dl', 'legend');
  let next = 'g-item';
  const item = (text, ...sample) => {
    const row = el('div', next);
    const dt = el('dt', '');
    dt.append(...sample);
    row.append(dt, el('dd', '', text));
    list.append(row);
    next = 'g-item';
  };
  const rule = () => { next = 'g-item group'; }; // the next item starts a new group under a hairline
  // Only what a first visit needs to read a row. The marks reuse the first-visit line's words: that line is gone once
  // seen and never shows beside the guide, so the guide still carries them.
  const p = g.primer;
  // No 공격 발생 under the top sign: "Urgent Attacked" overflows the phone's sample column; the words say it.
  for (const [level, cvss] of [['highest', 9.8], ['high', 7.5], ['notice', 4.3]]) item(p[level], riskCell({ cvss }));
  const pending = riskCell({}); // the dashed sign and ring, as an unscored row draws them; the words once
  pending.querySelector('.why')?.remove();
  item(p.unrated, pending, scoreCell({}));
  item(p.ring, scoreCell({ cvss: 9.8 }));
  item(t.epssKey, epssBadge(SAMPLE_RISE)); // EPSS rise: the badge as the rows draw it
  rule();
  item(g.pin, el('span', 'g-pin', t.pin));
  const views = el('span', 'g-views');
  views.append(el('span', '', t.normal), el('span', 'on', t.easy));
  item(g.easy, views);
  item(g.filter, el('span', 'g-word', g.filterWord));
  box.replaceChildren(head, list, el('p', 'g-note', g.note));
}

// On a phone the keys run sideways in their own strip (board.css .p-keys), with no control in it: while it scrolls, it is
// a named stop a keyboard can reach and move with the arrows; otherwise a plain list.
const keysScroll = new ResizeObserver((entries) => {
  for (const { target: keys } of entries) {
    if (keys.scrollWidth > keys.clientWidth + 1) {
      keys.tabIndex = 0;
      keys.setAttribute('role', 'group'); // a dl takes a name only with a role
      keys.setAttribute('aria-label', TEXT[lang].guide.title);
    } else for (const name of ['tabindex', 'role', 'aria-label']) keys.removeAttribute(name);
  }
});
// The first-visit line: the row's own risk signs and ring, each with a few words, then 읽는 법 자세히 and a close button.
function primer() {
  const box = $('primer');
  setHidden(box, !primerOpen || guideOpen);
  if (box.hidden) return box.childElementCount && (keysScroll.disconnect(), box.replaceChildren());
  keysScroll.disconnect(); // the strip is drawn anew
  const p = TEXT[lang].guide.primer;
  const keys = el('dl', 'p-keys');
  const key = (sample, text) => {
    const pair = el('div', 'p-key');
    const dt = el('dt', '');
    dt.append(sample);
    pair.append(dt, el('dd', '', text));
    keys.append(pair);
  };
  for (const [level, cvss] of [['highest', 9.8], ['high', 7.5], ['notice', 4.3]]) key(riskCell({ cvss }), p[level]);
  // No score yet: the dashed sign and the dashed ring together, the words once beside them.
  const pending = el('span', 'p-pair');
  pending.append(riskCell({}), scoreCell({}));
  pending.querySelector('.why')?.remove();
  key(pending, p.unrated);
  key(scoreCell({ cvss: 9.8 }), p.ring);
  key(epssBadge(SAMPLE_RISE), TEXT[lang].epssKey); // EPSS rise: the badge as the rows draw it (index.html has its first paint)
  const more = Object.assign(el('button', 'btn p-more', p.more), { type: 'button' }); // phones: the 읽는 법 button just above does it
  more.addEventListener('click', () => openGuide(true));
  const close = Object.assign(el('button', 'btn p-close'), { type: 'button' });
  close.setAttribute('aria-label', p.dismiss);
  close.dataset.tip = p.dismiss; // Astryx IconButton, Best Practices: "Don't: Skip tooltip: label only reaches screen readers; sighted users need hover hint."
  close.append(el('span', 'x'));
  close.addEventListener('click', () => fold($('primer'), false, () => { setGuide(false); $('guide-btn').focus({ preventScroll: true }); }));
  box.replaceChildren(keys, more, close);
  keysScroll.observe(keys);
  // Shown once: the next visit has only 읽는 법, as after closing it. Marked once the Board is drawn.
  if (updated) store(SAVED_GUIDE, 'seen');
}

// The next older month of the 90 days the store keeps (index.json's months), merged into what is on screen: one a
// press, or down to the month `until` (a reload, a date filter; '' for all). A month that adds nothing older (the one
// the week starts in can) does not end a press while older ones remain. With index.json's `days`, day files in their
// place (olderMonths then holds days): a press reads the newest days not read, until about 500 Incidents by the
// index's counts or 30 days, whichever first, and at least one, at most 30 requests; `until` (a day, or a month saved
// before) down to it, 30 at a time.
async function fetchOlder(until) {
  const press = until === undefined;
  until ??= olderMonths[0];
  const start = incidents.length;
  let loaded = 0; // `until` already loaded asks nothing (필터 적용 again under the same start date)
  try {
    while (olderMonths.length && (dayCounts && press ? loaded < 30 && (!loaded || incidents.length === start)
      : olderMonths[0] >= until || (loaded && incidents.length === start))) {
      const batch = dayCounts ? pressDays(press ? null : until, press ? 30 - loaded : 30) : olderMonths.slice(0, 1);
      loaded += batch.length;
      // a month file holds the whole Incident: it replaces a row view of the week; a day file's are as held
      mergeHeld((await Promise.all(batch.map((k) => getJson(dayCounts ? `board/days/${k}.json` : `board/${k}.json`)))).flatMap((doc) => doc.incidents || []));
      olderMonths = olderMonths.slice(batch.length);
      olderSince = dayCounts ? batch.at(-1) : `${batch[0]}-01`;
    }
  } finally {
    refreshProducts();
  }
  return incidents.length - start;
}
// One press's days, or those down to `until`, newest first, at most `room`.
function pressDays(until, room) {
  const batch = [];
  let count = 0;
  for (const day of olderMonths) {
    if (batch.length >= room || (until ? day < until : batch.length && count >= 500)) break;
    batch.push(day);
    count += dayCounts[day];
  }
  return batch;
}

// What a press brought, under the list and to screen readers: down to which day while older months remain.
function olderLine(t, n) { return olderMonths.length ? t.olderSince(olderSince, n) : t.olderDone(n); }
// How far back the Board looks: the week, down to a loaded month's first day, or all 90 days.
function reach(week, since, held) { return !olderMonths.length ? held : olderSince ? since(olderSince) : week; }

async function loadOlder(until) {
  if (loadingOlder) return; // the loading button stays focusable, so a second press arrives here
  loadingOlder = true;
  olderFailed = false; // a new try: the last failure's line goes
  // A press changes only what olderButtons draws (the only reader of loadingOlder and olderFailed): set in place, so
  // the pressed button shows its spinner at once and keeps the focus. A start date (필터 적용) asks with `until` and
  // redraws as before.
  if (until === undefined) {
    for (const b of document.querySelectorAll('#more [data-older], #empty [data-older]')) {
      if (!b.matches('button')) b.remove(); // the last failure's line
      else for (const a of ['aria-disabled', 'aria-busy']) b.setAttribute(a, 'true');
    }
  } else render();
  // render() replaced the pressed button: its loading twin takes the focus, so it never falls to <body>
  if (document.activeElement === document.body) document.querySelector('#more [aria-busy="true"], #empty [aria-busy="true"]')?.focus({ preventScroll: true });
  try {
    const added = await fetchOlder(until);
    clearTimeout(announcing); // a pending count from the last search must not talk over this
    $('announce').textContent = olderLine(TEXT[lang], added); // the same sentence the screen shows
    olderAdded = added;
  } catch {
    // the button comes back for another try, and the Board stays live: loadError would stop its checks for good
    clearTimeout(announcing);
    $('announce').textContent = TEXT[lang].olderFailed;
    olderFailed = true; // said by the button too (olderButtons)
  }
  loadingOlder = false;
  render();
  // The button that had focus is gone: the next control in the same place takes it, and the page does not move; while
  // older months remain, that is its own new copy, last in #more, so the next press is one key away.
  if (document.activeElement === document.body) ((olderMonths.length && $('more').querySelector('button:last-of-type')) || $('more').querySelector('button') ||$('empty').querySelector('button') || $('more').querySelector('.older-done'))?.focus({ preventScroll: true });
}

// 이전 사건 불러오기 / 이전 사건에서도 찾기. Astryx Button, Props, isLoading: "blocks re-activation but stays focusable
// (aria-disabled, not native disabled); announces via live region" (loadOlder() says the outcome in #announce). Loading,
// it keeps its label beside the spinner (board.css .btn[aria-busy]); a failed load's sentence stands before it, in the
// line a done load writes (.older-done), until the next press.
function olderButtons(label) {
  const button = Object.assign(el('button', 'btn', label), { type: 'button' });
  button.dataset.older = ''; // loadOlder marks it busy in place
  if (loadingOlder) {
    button.setAttribute('aria-disabled', 'true');
    button.setAttribute('aria-busy', 'true');
  }
  button.addEventListener('click', () => loadOlder());
  if (!olderFailed) return [button];
  const failed = el('span', 'older-done', TEXT[lang].olderFailed);
  failed.dataset.older = ''; // a new press takes it away (loadOlder)
  return [failed, button];
}

// Under the list: more rows of what is loaded, then older months.
function moreButtons(rest) {
  const t = TEXT[lang];
  const buttons = [];
  if (rest > 0) {
    const more = Object.assign(el('button', 'btn', t.showMore(rest)), { type: 'button' });
    more.addEventListener('click', () => {
      const done = () => {
        $('more').querySelector('button')?.focus({ preventScroll: true }); // replaced; keep the place
        clearTimeout(announcing); // a pending count from the last search must not talk over this
        $('announce').textContent = t.moreDone(Math.min(PAGE, rest), Math.max(0, rest - PAGE)); // the last page can be short
      };
      // Rows only added under the drawn ones: nothing drawn moves, so no transition. The whole Board drawn again (it
      // changed since): the transition.
      const page = nextPage(drawn, { result: filtered(), folding, pinAll }, PAGE);
      if (page) {
        addPage(page);
        done();
      } else boardTransition(() => { shown += PAGE; render(true); done(); });
    });
    buttons.push(more);
  }
  if (olderAdded !== null) buttons.push(Object.assign(el('p', 'older-done', olderLine(t, olderAdded)), { tabIndex: -1 })); // takes the focus when the button is gone
  if (olderMonths.length) {
    const label = activeFilters() ? t.searchOlder : t.loadOlder; // with a search or filter on, it is a search
    buttons.push(...olderButtons(label));
  }
  return buttons;
}

// The last filterBoard answer: a view, language or open-row redraw asks the same question again. incidents is always
// replaced, never edited, and the minute covers the time-based parts (ages, the seven-day Highlights).
let lastBoard = {};
// The search in force: none while a row view is held (it has no text to search), so the list, its counts and what is said
// about them stay as they are until the full week is there.
const applied = (f = filter) => (searchWaits() ? '' : f.query);
const board = (f, now = Date.now()) => filterBoard(incidents, f.picks, applied(f), now, f);
const boardCount = (f) => filterBoard(incidents, f.picks, applied(f), Date.now(), f, true); // board(f).list.length, unordered
function filtered() {
  const now = Date.now();
  const key = JSON.stringify([filter, applied(), Math.floor(now / 60000)]); // applied: while a search waits, the list is not its answer
  if (lastBoard.incidents !== incidents || lastBoard.key !== key) {
    lastBoard = { incidents, key, result: board(filter, now) };
  }
  return lastBoard.result;
}

let highlightedNow = new Set(); // every Highlight, pinned or behind 주요 사건 더 보기: edged in the list
// What render() draws, in its order: the pinned Highlights, then the list items (rows and vendor folds); openLinked counts
// a linked row's place in the same items, so the two never disagree.
function boardLists() {
  const { highlights: chosen, list, variants, inText, now } = filtered();
  // A product or search filter is a question: no pinned block repeating the list's own rows above it, one sentence
  // answering instead (answerLine). The list still edges its Highlights (highlightedNow). A search counts from the
  // moment it is typed or restored, so no block shows while it waits for the full week (applied).
  const answering = Boolean(filter.picks.length || filter.query);
  // The four shown first are the Highlights ranked 1 to 4, whatever the visitor's sort (pinOrder); 주요 사건 더 보기 appends
  // the rest below them in the same order.
  const { pins, rest: extra } = answering ? { pins: [], rest: [] } : pinOrder(chosen, now);
  const highlights = [...pins, ...(pinAll ? extra : [])];
  const pinned = new Set(highlights);
  // The list is the whole Board in the visitor's order, Highlights included at their own place (edged in their Risk
  // colour, row); a pinned one is drawn twice, each copy keyed apart (rowKey).
  const rest = list;
  highlightedNow = new Set(chosen);
  // A search or a picked Product shows every row as it is; otherwise one vendor's bulk push folds (board.mjs,
  // foldByVendor). A Highlight never folds: it stands at its own place, banded, and its fold counts the rest.
  const folded = filter.picks.length || applied() ? rest : foldByVendor(rest, undefined, undefined, (i) => highlightedNow.has(i));
  return { list, variants, inText, extra, highlights, pinned, rest, folded, items: folding ? folded : rest, answering };
}

// The filtered Board's answer, one sentence over its list: "Gitea: 최근 7일 2건 · 위험 2 · 공격 보고 없음". The period is the
// one searched (the week, or the 90 days once the older months are in); a date condition, shown as a chip, replaces it.
function answerLine(list) {
  const t = TEXT[lang];
  const c = answerCounts(list);
  const n = num; // the counts this line writes itself; the tables are handed numbers
  const names = pickNames();
  // Two names, then a count: a saved filter of many Products keeps the sentence to a line or two (the chips list them all).
  const shown = names.length > 3 ? [names.slice(0, 2).join(', '), t.moreProducts(names.length - 2)].join(' ') : names.join(', ');
  const who = [shown, ...(applied() ? [`‘${applied()}’`] : [])].filter(Boolean).join(', ');
  const when = filter.from || filter.to ? '' : reach(t.answerWeek, t.answerSince, t.answerHeld);
  const easy = defaultView === 'easy';
  const levels = ['highest', 'high', 'notice'].filter((l) => c[l]).map((l) => `${t.levels[l]} ${n(c[l])}`);
  const attacked = c.exploited ? `${(easy && t.kevReasonEasy) || t.kevReason} ${n(c.exploited)}` : t.notExploited;
  return [t.answer(who, when, c.total), ...levels, attacked].join(' · ');
}

// EPSS rise: the rise as its amount, the site's neutral outlined tag (.fix-tag, as 수정 버전 있음) with the trending mark
// and +N%p; its title and a visually hidden text say both values. No status colour. rise: epssRiseOf.
function epssBadge(rise) {
  if (!rise) return null;
  const said = epssWords(rise, lang);
  const badge = Object.assign(el('span', 'fix-tag epss-badge'), { title: said.title, innerHTML: TREND_ICON });
  badge.append(el('span', '', said.amount), el('span', 'sr-only', ` ${said.said}`));
  return badge;
}
// A rise of board/epss-rises.json for one Incident: none when the Incident, if loaded, is attacked (the client checks too)
const listRise = (r, incident) => (incident && isExploited(incident) ? null : epssRiseOf(r));
const SAMPLE_RISE = epssRiseOf({ was: '0.31', now: '0.61' }); // 읽는 법's sample, as index.html's first paint draws it
// EPSS 상승 in the right gutter (board.css: from the width where it has room): at most five of the file's rises in its
// order, each its CVE ID over the badge, from the file itself. An entry opens its Incident as a #i= link does
// (openLinked) but not through the address: popstate and hashchange read the filter back from it, which dropped the
// visitor's and the saved one; the href stays for a new tab. Drawn once the Board is loaded and no filter of any kind
// is on (search, a picked Product, a panel condition: activeFilters), whatever the number of Highlights; under a
// filter an entry's row could be hidden, and its click would open nothing. None with no rise to show.
const EPSS_SHOWN = 5;
function epssBlock() {
  const t = TEXT[lang];
  const items = !updated || activeFilters() > 0 ? [] : epssRises.map((r) => ({ r, badge: epssBadge(listRise(r, incidents.find((x) => x.id === r.id))) })).filter((x) => x.badge).slice(0, EPSS_SHOWN);
  setHidden($('epss-rises'), !items.length);
  if (!items.length) return $('epss-list').replaceChildren();
  setText($('epss-head'), t.epssHead);
  $('epss-head').title = t.epssNote;
  setText($('epss-line'), t.epssLine); // the one very short line under the heading
  setText($('epss-note'), t.epssNote); // not shown: the block's accessible description
  $('epss-list').replaceChildren(...items.map(({ r, badge }) => {
    const a = Object.assign(el('a', 'epss-item'), { href: `#i=${encodeURIComponent(r.id)}` });
    a.append(Object.assign(el('span', 'cve epss-cve', r.cve), { translate: false }), badge);
    a.addEventListener('click', async (event) => {
      if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return; // a new tab or window: the link
      event.preventDefault();
      await wholeFor(r.id); // as hashchange does
      await openLinked(r.id);
    });
    const li = el('li');
    li.append(a);
    return li;
  }));
}

// sliced: a redraw the visitor asked for from where the Board's head is in view (a filter, a search, a sort, the
// view, 묶음 풀기, 더 보기 drawing it whole). Its first rows are drawn now and the rest in later tasks (drawLater), so the
// answer comes within a phone's frame budget. Every other redraw is whole.
function render(sliced = false) {
  pageText(false);
  feedRows();
  if (filter.query && !fullFailed) ensureSearch().catch(() => {}); // typed, restored, from a link or Back; after a failure the visitor asks
  const { list, variants, inText, extra, highlights, pinned, rest, folded, items, answering } = boardLists();
  shownList = list;
  // The frozen row first (the bar's tokens and end lane, the hints under it, its height): its reads (setLane,
  // tokenOverflow, measureStick) then find only the bar changed, not the new Board, which they laid out whole two or
  // three times over on every redraw. The 필터 badge and 정렬's label are the bar's too: written before those reads, so a
  // bar whose tools wrap (a phone, larger text) gives --stick its true height now.
  const count = panelCount();
  if (count) {
    $('filter-count').leaving?.cancel(); // back before it was gone
    $('filter-count').textContent = String(count);
    $('filter-count').hidden = false;
  } else countLeave($('filter-count'));
  if (count && count !== shownCount) pop($('filter-count'));
  shownCount = count;
  $('filter-btn').setAttribute('aria-expanded', !$('filters').hidden);
  const sorts = TEXT[lang].fp.sorts;
  setText($('sort-now'), sorts[filter.sort]);
  $('sort').setAttribute('aria-label', `${TEXT[lang].sortLabel}: ${sorts[filter.sort]}`);
  $('sorts').setAttribute('aria-label', TEXT[lang].sortLabel);
  // the menu's options, drawn again only for another language or order
  if ($('sorts').dataset.drawn !== `${lang} ${filter.sort}`) $('sorts').replaceChildren(...SORTS.map((key) => {
    const option = Object.assign(el('div', 'mi', sorts[key]), { tabIndex: -1 });
    option.dataset.sort = key;
    option.setAttribute('role', 'option');
    option.setAttribute('aria-selected', String(key === filter.sort));
    return option;
  }));
  $('sorts').dataset.drawn = `${lang} ${filter.sort}`;
  // A Korean word searched as English names too says so under the field, so a hit on "macOS" for 맥 is not a puzzle.
  const hint = aliasesUsed(applied()).map(({ word, names }) => TEXT[lang][inText ? 'aliasTextHint' : 'aliasHint'](word, names)).join(' ');
  if ($('alias-hint').textContent !== hint) $('alias-hint').textContent = hint; // unchanged: not said again (role=status)
  barEnd(list);
  // A picked Product also shows Incidents filed under a variant of its name; say how many.
  $('picks').replaceChildren(...(variants && list.length ? [el('p', 'pick-note', TEXT[lang].variants(variants))] : []));
  // where the Board's head stands in the window (firstPart), read with the bar's reads, before anything else is
  // written
  const reaches = sliced && updated && $('board-start').getBoundingClientRect().bottom + (FIRST_ITEMS * standIn()) / 2 >= innerHeight + 100;
  measureStick();
  showStatus();
  guide();
  setHidden($('skip'), !highlights.length);
  announce(list.length, filterToQuery({ ...filter, query: applied(), sort: 'new' })); // a new sort says 정렬 itself
  // Highlights are pinned on top like a board's notices; every other Incident follows, newest first.
  rowCount = 0;
  // CVE text is untrusted input, so it only ever goes in through textContent.
  $('highlights').replaceChildren(...highlights.map((i) => row(i, true)));
  setHidden($('pinned'), !highlights.length);
  $('pinned-head').replaceChildren(`${TEXT[lang].pin} `, ...pinCount(highlights.length, highlights.length + (pinAll ? 0 : extra.length)));
  setHidden($('pinned-head'), !highlights.length);
  $('pin-more').replaceChildren(...(extra.length ? [pinToggle(extra.length)] : []));
  epssBlock();
  // 묶음 풀기 / 묶어 보기: only where a fold exists to undo or to bring back.
  setHidden($('fold-toggle'), folded === rest || !folded.some((i) => i.fold));
  setText($('fold-toggle'), folding ? TEXT[lang].unfold : TEXT[lang].refold);
  // 목록 복사: over a list that answers the filter, not a search still waiting for the full week
  setHidden($('copy-list-btn'), !canPop || !list.length || Boolean(filter.query && !applied()));
  setText($('copy-list-btn'), TEXT[lang].listCopy);
  for (const b of $('copy-list').querySelectorAll('[data-format]')) setText(b, TEXT[lang][b.dataset.format === 'md' ? 'listCopyMd' : 'listCopyCsv']);
  const drawnItems = items.slice(0, shown);
  const cut = sliced ? firstPart(drawnItems, highlights, reaches) : drawnItems.length;
  $('board').replaceChildren(...drawnItems.slice(0, cut).flatMap(itemRows));
  drawLater(drawnItems.slice(cut));
  // Nothing found: the empty state below carries 이전 사건에서도 찾기 itself, so the buttons under the list stay away.
  $('more').replaceChildren(...(loadError || !updated || !list.length ? [] : moreButtons(items.length - shown)));
  // Not a live region: #announce already says the count; with nothing found the empty state answers instead. While the
  // data loads it stands empty, keeping its line (index.html), so the rows do not move when the answer arrives.
  setHidden($('answer'), !answering || (updated && !list.length) || Boolean(loadError));
  const waiting = filter.query && !applied(); // the list is not the search's yet
  setText($('answer'), $('answer').hidden || !updated || waiting ? '' : answerLine(list));
  // the answer is here: an open panel's counts were worked out before it (countDraft keeps its unapplied choices)
  if (waited && applied() && !$('filters').hidden) countDraft();
  waited = waiting;
  setHidden($('all-head'), !list.length);
  setText($('all-head'), TEXT[lang].fp.sorts[filter.sort]); // the list's heading says its order
  drawn ={ result: lastBoard.result, folding, pinAll, items, shown };
  // While the data loads, the Board stands in its own shape (four Highlight frames, then list rows) under a scan line,
  // so the page does not blink from blank to full; nothing moves under it when the rows arrive.
  if (!updated && !loadError) {
    $('pinned').hidden = false;
    $('pinned-head').hidden = false;
    $('pinned-head').replaceChildren(el('i', 'sk sk-head'));
    $('highlights').replaceChildren(...Array.from({ length: PINNED }, () => placeholder(true)));
    $('board').replaceChildren(...Array.from({ length: 6 }, () => placeholder(false)));
    $('pin-more').replaceChildren(el('i', 'sk sk-btn')); // where 주요 사건 더 보기 will stand
    $('all-head').hidden = false;
    $('all-head').replaceChildren(el('i', 'sk sk-head'));
    document.body.classList.add('loading');
  } else document.body.classList.remove('loading');
  // Before the data arrives, say nothing; if it never arrives, say so and offer a retry, not "no Incidents".
  const quiet = list.length > 0 || (!updated && !loadError);
  setHidden($('empty'), quiet);
  $('empty').replaceChildren(...(quiet ? [] : loadError ? errorState() : emptyState()));
  const check = $('empty').querySelector('.allclear .mark path');
  if (check && !hadAllClear) draw(check, 420, 120);
  hadAllClear = Boolean(check);
  watchFresh();
  // What reads the new Board's layout (the jump buttons, the page's height) and pageText's reads run in the next frame's
  // own pass, before it paints, so they land with the new rows and cost no pass of their own.
  afterDraw();
  holdRow();
  remark();
}
let waited = false; // the last redraw's search waited for its texts (render)
let drawFrame = 0;
function afterDraw() {
  cancelAnimationFrame(drawFrame);
  drawFrame = requestAnimationFrame(() => {
    placeJump();
    searchPlaceholder();
    placePill();
  });
}
// A hidden state written only when it changes: every write, even of the same value, restyles what reads [hidden] (the
// :has() rules over #primer, #pinned-head, #all-head and the EPSS block reach up to <body> and <main>).
function setHidden(node, hidden) {
  if (node.hidden !== hidden) node.hidden = hidden;
}
// The applied search's words painted where the list writes them, as a browser's find does: the CSS Custom Highlight
// API, so no node changes and nothing to undo; a browser without it paints nothing. A word that also searched other
// names ("윈도우" finds Windows, SEARCH_ALIASES) paints those names too. Painted again after every change under the
// lists (a row opened, a fold, a redraw).
const canMark = typeof Highlight === 'function' && Boolean(globalThis.CSS?.highlights);
let marking = 0;
function markSearch() {
  const words = [...new Set([...applied().toLowerCase().split(/\s+/).filter(Boolean), ...aliasesUsed(applied()).flatMap((a) => a.names.map((n) => n.toLowerCase()))])];
  const ranges = [];
  for (const root of words.length ? [$('highlights'), $('board')] : []) {
    const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let node = walk.nextNode(); node; node = walk.nextNode()) {
      const text = node.data.toLowerCase();
      if (text.length !== node.data.length) continue; // a letter whose lower case is longer: its places would be off
      for (const w of words) {
        for (let at = text.indexOf(w); at !== -1; at = text.indexOf(w, at + w.length)) {
          const range = new Range();
          range.setStart(node, at);
          range.setEnd(node, at + w.length);
          ranges.push(range);
        }
      }
    }
  }
  if (ranges.length) CSS.highlights.set('search', ranges.reduce((all, r) => all.add(r), new Highlight()));
  else if (CSS.highlights.has('search')) CSS.highlights.delete('search'); // every redraw and every part asked again
}
function remark() {
  if (!canMark) return;
  cancelAnimationFrame(marking);
  marking = requestAnimationFrame(markSearch);
}
if (canMark) for (const id of ['highlights', 'board']) new MutationObserver(remark).observe($(id), { childList: true, subtree: true, characterData: true });
let shownCount = 0;
// A list item as rows (a vendor fold is several).
const itemRows = (i) => (i.fold ? foldRows(i) : [row(i, false)]);
// What render() last drew of the list (nextPage): 더 보기 adds to it while it still stands.
let drawn = {};
function addPage(page) {
  shown += PAGE;
  drawNow(); // the rows still owed by the last redraw go first, in their order
  const cut = Math.min(page.length, FIRST_ITEMS);
  const added = page.slice(0, cut).flatMap(itemRows);
  $('board').append(...added);
  drawLater(page.slice(cut));
  // the added rows that reach the screen fade in on their own (reduced motion: they are just there): the first part's
  // rows all fade, those below the window unseen, so nothing is measured here
  if (!reducedMotion.matches) for (const li of added) li.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 180, easing: EASE_OUT });
  drawn.shown = shown;
  $('more').replaceChildren(...moreButtons(drawn.items.length - shown));
  watchFresh();
  afterDraw();
}

// Drawing in parts (render's sliced): the list items past FIRST_ITEMS are built in later tasks of about 8 ms each, in
// order, the room they will take held under the list meanwhile (their content-visibility stand-in height, board.css), so
// the scrollbar and 맨 위로 / 맨 아래로 read the whole page. A newer redraw drops what an older one still owed.
const FIRST_ITEMS = 24; // more than a window of rows at every width (84px rows, 170px on phones), with a margin
let owed = []; // list items drawn later, in order
let owing = 0; // the redraw they belong to
// How many of the items are drawn at once: all of them when the first part might not reach the window's foot (reaches:
// render counts each item at half its stand-in height from the Board's head, whose bottom the list never starts above,
// whatever the Highlights do, and wants 100px past the foot), so a reader down the list sees no gap; or when the open,
// held or focused row would come later (it is measured and kept in place now). Nothing here reads the layout.
function firstPart(items, highlights, reaches) {
  if (!reaches || items.length <= FIRST_ITEMS) return items.length;
  const keys = new Set(items.slice(FIRST_ITEMS).flatMap((x) => (x.fold ? [`fold:${x.fold}`, ...x.incidents.map((i) => i.id)] : [rowKey(x, highlightedNow, false)])));
  const onTop = (key) => highlights.some((i) => rowKey(i, highlightedNow, true) === key);
  const later = (key) => key != null && keys.has(key) && !onTop(key);
  // a focused row down the list (holdPlace gives the focus back to it after the redraw): whole
  const focused = document.activeElement?.closest?.('#board > li');
  const deep = focused && [...$('board').children].indexOf(focused) >= FIRST_ITEMS;
  return deep || later(openRow) || later(held?.key) ? items.length : FIRST_ITEMS;
}
const standIn = () => (matchMedia('(max-width: 767px)').matches ? 170 : 84); // board.css #board > li:nth-child(n+11)
function reserveOwed() { $('board').style.paddingBottom = owed.length ? `${owed.length * standIn()}px` : ''; }
function drawLater(items) {
  const run = ++owing;
  owed = items;
  reserveOwed();
  if (!owed.length) return;
  const step = () => {
    if (run !== owing) return;
    const until = performance.now() + 8;
    const rows = [];
    while (owed.length && performance.now() < until) rows.push(...itemRows(owed.shift()));
    $('board').append(...rows);
    reserveOwed();
    if (owed.length) return setTimeout(step);
    watchFresh();
    afterDraw(); // the page's full height in the next frame's own pass
  };
  setTimeout(step);
}
// The owed rows at once (더 보기 adds under them).
function drawNow() {
  if (!owed.length) return;
  owing++;
  $('board').append(...owed.flatMap(itemRows));
  owed = [];
  reserveOwed();
  watchFresh();
  afterDraw(); // the page's full height, as the last later part would have
}

// A row-shaped stand-in: the same grid cells as row(), filled with bars, a pill and a ring track. Hidden from
// screen readers (the status line says 불러오는 중).
function placeholder(pinned) {
  const li = el('li', pinned ? 'alert skel' : 'skel');
  li.setAttribute('aria-hidden', 'true');
  const r = el('div', 'row');
  const cell = (cls, ...bars) => {
    const c = el('span', cls);
    c.append(...bars.map((b) => el('i', `sk ${b}`)));
    return c;
  };
  const [risk, title, score, tags, date] = [cell('c-risk', 'sk-pill'), cell('c-title', 'sk-name', 'sk-sub'), cell('c-score', 'sk-ring'),
    cell('c-tags', 'sk-tag', 'sk-tag'), cell('c-date', 'sk-date', 'sk-time')];
  if (pinned) { // a Highlight's header strip, as row() draws it
    const strip = el('span', 'strip');
    strip.append(risk, date);
    r.append(strip, title, score, tags);
  } else r.append(risk, title, score, tags, date);
  li.append(r);
  return li;
}

// The rows settle in where the scan stood: those on screen rise 8px and fade in, top to bottom (28ms apart, at most
// twelve, so the last starts by 310ms). Reduced motion: a plain fade, all at once.
function settleRows() {
  const rows = [...document.querySelectorAll('#highlights > li, #board > li')]
    .filter((li) => { const b = li.getBoundingClientRect(); return b.bottom > 0 && b.top < innerHeight; }).slice(0, 12);
  rows.forEach((li, n) => li.animate(reducedMotion.matches ? [{ opacity: 0 }, { opacity: 1 }]
    : [{ opacity: 0, translate: '0 8px' }, { opacity: 1, translate: '0 0' }],
  { duration: reducedMotion.matches ? 200 : 360, delay: reducedMotion.matches ? 0 : n * 28, easing: EASE_OUT, fill: 'backwards' }));
}

// The Easy view: "does this touch me?" first, as most readers are not touched, then 지금 할 일 with the plain answer, its
// help line and the affected models when there are too many to list inline.
function easyPanel(incident) {
  const s = incident.summary;
  const t = TEXT[lang];
  const library = isLibrary(incident);
  const parts = [];
  // The Summary's conditions, in its own words, at body weight so the action stays the one heavy line. The
  // everyday-words version when the Summary has one, else the conditions as written. No CVE id here; a condition of
  // some CVEs only says so in words after its text.
  const when = (s[lang].easy_conditions?.length ? s[lang].easy_conditions : s[lang].conditions || []).filter((c) => typeof c === 'string' && c)
    .map((c) => { const { ids, text } = conditionIds(c, incident.cves); return ids.length ? `${text} (${t.someFlaws})` : c; });
  // Under a heading, as the Normal view's 해당 조건, one condition as a line, several as a list; then, closing the box,
  // the line that says a reader it does not touch may stop here. With no conditions the skip line stands alone where
  // their box would, before 지금 할 일: using the product is then the only test, so the line matters most.
  if (when.length) parts.push(secHead(t.easyWhen.replace(/[:：]\s*$/, '')));
  if (when.length === 1) parts.push(para('conditions', when[0]));
  if (when.length > 1) parts.push(...foldedConditions(when.map((c) => el('li', '', c))));
  parts.push(para('easy-skip', library ? t.easySkip.part : t.easySkip.product));
  // The chatbot hint names the CVE the visitor searched for when it is not the Lead, else the Lead.
  const cve = searchedCve(filter.query, incident, lang)?.cve || incident.cves?.[0];
  parts.push(secHead(t.easyTodo), ...easyAnswer(s, cve, firstProduct(incident, lang), library, `easy:${incident.id}`, incident.patch_status === 'partial'));
  if ((s.devices || []).length > MANY_DEVICES) parts.push(modelList(s.devices, fixLines(s)));
  return parts;
}

let hadAllClear = false;

// Nothing to show: say so plainly. With products picked this is the good news, "not affected".
function errorState() {
  const t = TEXT[lang];
  const retry = Object.assign(el('button', 'btn', t.retry), { type: 'button' });
  retry.addEventListener('click', () => location.reload());
  // Astryx EmptyState, Best Practices: "Don't: Use an EmptyState for error messages that require immediate action; use
  // a Banner instead": the warning banner, the cause under its description, 다시 시도 at its end.
  const banner = errorBanner();
  banner.querySelector('.b-text').append(el('span', 'b-desc load-detail', t.loadDetail(loadError)));
  banner.append(retry);
  return [banner];
}
// The warning banner for data that did not arrive: the Board's load error, and an opened row whose details failed.
function errorBanner() {
  const banner = el('div', 'load-err');
  banner.innerHTML = WARN;
  banner.append(bannerText(TEXT[lang].loadError));
  return banner;
}

// Screen readers hear the count once the visitor stops changing the filter, not on every redraw. A new filter says
// its count even when it is the same number. key: the filter.
let lastCount = null;
let lastKey = null;
let announcing;
function announce(count, key) {
  if (!updated || (count === lastCount && key === lastKey)) return;
  const first = lastCount === null;
  lastCount = count;
  lastKey = key;
  clearTimeout(announcing);
  if (first) return;
  // Nothing found: the empty state's own sentence, not its buttons.
  announcing = setTimeout(() => {
    $('announce').textContent = count ? TEXT[lang].found(count) : $('empty').querySelector('.load-err b, p, strong')?.textContent || '';
  }, 700);
}

function emptyState() {
  const t = TEXT[lang];
  const names = pickNames().join(', ');
  // Only Products picked: name them ("not affected"); any quick filter in play: speak of conditions instead.
  const quick = panelCount() > 0;
  const query = applied(); // a search still waiting for the full week has found nothing yet
  // Picks and a search together: the search is named first, so "nothing for OpenSSH" never hides an OpenSSH row the
  // search left out.
  const message = filter.picks.length && query && !quick ? t.noneForBoth(names, query)
    : filter.picks.length && !quick ? t.noneForPicks(names) : query && !quick ? t.noneForQuery(query)
    : quick ? t.noneForFilters : t.noIncidents;
  const buttons = el('p', 'actions');
  // Say how far back this looked: "nothing" in one week is not "nothing" in 90 days.
  const scope = para('scope', reach(t.scopeWeek, t.scopeSince, t.scopeMonths));
  if (olderMonths.length) {
    buttons.append(...olderButtons(t.searchOlder));
  }
  if (query) buttons.append(clearButton(t.clearSearch, { query: '' }, true));
  // Filters left nothing: each condition can go on its own, the ones that bring the most back first (at most three).
  if (quick) {
    const count = (change) => boardCount({ ...filter, ...change });
    const drops = conditionList().map(([label, change]) => [label, change, count(change)]).filter(([, , n]) => n > 0)
      .sort((a, b) => b[2] - a[2]).slice(0, 3);
    for (const [label, change] of drops) buttons.append(clearButton(t.fp.dropCond(label), change, true));
  }
  // 모두 지우기 only when something besides the search is set; with a search alone it would repeat 검색 지우기.
  if (activeFilters() - (query ? 1 : 0) > 0) buttons.append(clearButton(t.clearAll, NO_FILTER, true));
  const actions = buttons.childElementCount ? [buttons] : [];
  if (query && textMissing()) return [errorBanner(), ...actions];
  // Only Products picked and none on the Board: the visitor's good news, said as a sign, never as "safe".
  if (filter.picks.length && !quick && !query) return [allClear(), ...actions];
  // Astryx EmptyState, Best Practices: "Do: Use an illustration or icon that reinforces the context": the search glyph,
  // or the filter funnel when quick filters emptied the Board.
  const icon = el('span', 'e-icon');
  icon.setAttribute('aria-hidden', 'true');
  icon.innerHTML = quick && !query ? EMPTY_FILTER : EMPTY_SEARCH;
  // A search that found nothing says what the Board holds, whether or not the notice under the header was closed;
  // past the store's 90 days only the retention sentence stays. Each sentence its own box, as in index.html
  // #collect-note: lines break between sentences.
  const lines = sinceStillTrue(document.documentElement.dataset.collectedSince, Date.now()) ? [...t.noticeSince, t.noticeKeep] : [t.noticeKeep];
  const facts = Object.assign(el('p', 'scope'), { lang });
  lines.forEach((line, n) => { const box = el('span', 'sentence'); box.append(...keepIds(line)); facts.append(...(n ? [' ', box] : [box])); });
  const text = el('div', 'e-text');
  text.append(para('', message), scope, ...(query ? [facts] : []));
  return [icon, text, ...actions];
}
const EMPTY_SEARCH = '<svg viewBox="0 0 24 24"><circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="m15.5 15.5 5 5M8 8l5 5m0-5-5 5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>';
const EMPTY_FILTER = '<svg viewBox="0 0 24 24"><path d="M3.5 4.5h17l-6.5 8v5.5l-4 2v-7.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></svg>';

function allClear() {
  const t = TEXT[lang];
  const sign = el('div', 'allclear');
  const mark = el('span', 'mark');
  mark.setAttribute('aria-hidden', 'true');
  mark.innerHTML = '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10.5" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="m7.5 12.3 3 3 6-6.3" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  const tags = el('span', 'c-tags');
  tags.append(...pickedEntries().map((e) => lineBadge(e.name, e.ids[0])), ...osPicks().map((id) => lineBadge(osName(id), id)));
  const lines = el('span', 'lines');
  lines.append(tags, el('strong', '', reach(t.clearWeek, t.clearSince, t.clearMonths)), el('span', 'note', t.clearNote));
  sign.append(mark, lines);
  return sign;
}

// In the empty state the button says how many Incidents it brings back, so the visitor sees which narrowing hid them.
function clearButton(text, change, counted = false) {
  const next = { ...filter, ...change };
  const n = counted ? boardCount(next) : 0;
  const button = Object.assign(el('button', 'btn', n ? TEXT[lang].restore(text, n) : text), { type: 'button' });
  button.addEventListener('click', () => {
    if ('query' in change) $('search').value = change.query;
    const drawn = update(change);
    // The field only when that field is what changed (a phone would raise its keyboard over the rows otherwise); else
    // the first row that came back, or the top of the Board.
    if ('query' in change && Object.keys(change).length === 1) return $('search').focus({ preventScroll: true });
    drawn.then(() => ($('highlights').querySelector('button.row') || $('board').querySelector('button.row') || $('board-start')).focus({ preventScroll: true }));
  });
  return button;
}

// The bar (index.html #bar). Picked Products are tokens before the typed text, one per entry however many of its ids
// are picked; the typed text is the keyword search and suggests Products. OS picks stay the filter panel's (they show
// among its conditions under the bar).
const productPicks = () => filter.picks.filter((p) => !p.startsWith('os:'));
function pickedEntries() {
  const seen = new Map();
  for (const id of productPicks()) {
    const e = entryOf.get(id) || { key: id, name: products.find((p) => p.id === id)?.name || id, ids: [id] };
    if (!seen.has(e.key)) seen.set(e.key, e);
  }
  return [...seen.values()];
}
// What the picks are called in a sentence: one name per token, then the OS picks.
const osName = (id) => OSES.find((o) => `os:${o.toLowerCase()}` === id) || id.slice(3);
const pickNames = () => [...pickedEntries().map((e) => e.name), ...osPicks().map(osName)];
function unpick(e) {
  update({ picks: filter.picks.filter((p) => !e.ids.includes(p)) });
  $('search').focus({ preventScroll: true }); // the token is gone; keep keyboard users in the bar
}
// Every token in the bar, in order: picked Products, then the filter panel's conditions (Astryx PowerSearch: each
// filter is a token). [text nodes, name, remove]
function barTokens() {
  const products = pickedEntries().map((e) => [[label(e)], label(e), () => unpick(e), `p:${e.ids.join()}`]);
  const conditions = conditionList().map(([value, change, field, key]) => [field ? [el('span', 'f', `${field} `), el('b', '', value)] : [value],
    field ? `${field} ${value}` : value, () => { update(change); $('search').focus({ preventScroll: true }); }, key]);
  return [...products, ...conditions];
}
function token([text, name, remove, key]) {
  const item = el('span', 'tok'); // board.css's unfocused-bar rules name it by this class (#tokens > .tok)
  item.dataset.key = key;
  item.setAttribute('role', 'listitem');
  const button = Object.assign(el('button', 'token'), { type: 'button' });
  const words = el('span', 't');
  words.append(...text);
  button.append(words, el('span', 'x'));
  button.setAttribute('aria-label', TEXT[lang].remove(name));
  button.addEventListener('click', remove);
  item.append(button);
  return item;
}
// The end lane: how many the Board shows while anything narrows it (PowerSearch resultCount), and the field's clear for
// the typed search (PowerSearch hasClear); every row of tokens stops short of it.
function barEnd(list) {
  const t = TEXT[lang];
  const tokens = barTokens();
  const box = $('tokens');
  // A token that was not there pops in, one that went shrinks out; a redraw that keeps them (typing, a refresh, the
  // first draw, a new language) moves nothing. Keys do not depend on the language.
  const before = tokensLang === lang ? [...box.children].filter((n) => !n.classList.contains('leaving')) : null;
  tokensLang = lang;
  // on a phone the bar that loses its last token unwraps its row in this frame (board.css): no copy shrinks out in
  // the narrowed bar, where it took a second line, and the tags take the tools' line at once
  const unwraps = onPhone() && !tokens.length && $('bar').classList.contains('has-tokens');
  box.replaceChildren(...tokens.map(token));
  if (before) {
    const was = new Set(before.map((n) => n.dataset.key));
    const now = new Set(tokens.map((t) => t[3]));
    for (const item of box.children) if (!was.has(item.dataset.key)) pop(item.firstChild, 'scale(0.8)', 180);
    before.forEach((old, n) => { if (!now.has(old.dataset.key) && !unwraps) tokenLeave(old, box.children[n] || null); });
  }
  $('bar').classList.toggle('has-tokens', tokens.length > 0);
  const narrowed = barNarrowed();
  $('result-count').hidden = !narrowed || !updated || Boolean(loadError) || (filter.query && (!applied() || (!list.length && textMissing())));
  $('result-count').textContent = $('result-count').hidden ? '' : t.resultCount(list.length);
  $('search-clear').hidden = !$('search').value; // the search's own clear, for the typed text
  setLane();
  tokenOverflow();
  const atOnce = tagsAtOnce;
  tagsAtOnce ||= unwraps;
  try {
    roleTags(); // a pick taken back by Backspace or Back, or added by Forward, opens or closes them
  } finally { tagsAtOnce = atOnce; }
}
// The field's text narrows as typed, not as the query the Board holds until its redraw a beat later
const barNarrowed = () => Boolean($('search').value.trim()) || activeFilters() > (filter.query ? 1 : 0);
let tokensLang = null; // the language the bar's tokens were last drawn in; null before the first draw
// A removed token stays a moment as an inert copy where it was, shrinking out; reduced motion: it only fades.
function tokenLeave(item, next) {
  item.classList.add('leaving');
  item.inert = true;
  item.setAttribute('aria-hidden', 'true');
  item.removeAttribute('role');
  $('tokens').insertBefore(item, next);
  const gap = getComputedStyle($('bar')).columnGap;
  const out = reducedMotion.matches ? [{ opacity: 1 }, { opacity: 0 }]
    : [{ opacity: 1, scale: '1', width: `${item.offsetWidth}px`, marginInlineEnd: '0px' }, { opacity: 0, scale: '0.8', width: '0px', marginInlineEnd: `-${gap}` }];
  item.animate(out, { duration: 160, easing: EASE_EXIT }).finished.finally(() => item.remove());
}
// The 필터 badge, its last condition gone by any way (the panel's 필터 초기화, the bar's clear, a token, 모두 지우기, Back): it
// keeps its number while it fades and shrinks out, then hides. Driven here as tokenLeave is, not by a CSS transition
// on [hidden]: the redraw runs inside the Board's View Transition, where that transition did not show. Reduced
// motion: it only fades.
function countLeave(badge) {
  if (badge.hidden || badge.leaving) return;
  const out = reducedMotion.matches ? [{ opacity: 1 }, { opacity: 0 }] : [{ opacity: 1, scale: '1' }, { opacity: 0, scale: '0.6' }];
  const run = badge.leaving = badge.animate(out, { duration: 140, easing: EASE_EXIT, fill: 'forwards' });
  run.finished.then(() => { badge.hidden = true; run.cancel(); }, () => {}).finally(() => { if (badge.leaving === run) badge.leaving = null; });
}
// Unfocused, the bar keeps its tokens on one row (Astryx Tokenizer tokenOverflowBehavior "unfocusedInline", index.html
// .sbar:not(:focus-within)) and says how many it cannot show; focused, every token wraps into view.
function tokenOverflow() {
  const bar = $('bar');
  const edge = bar.getBoundingClientRect().right - parseFloat(getComputedStyle(bar).paddingRight) + 0.5;
  const tokens = [...bar.querySelectorAll('#tokens > :not(.leaving) > .token')];
  const hidden = tokens.filter((t) => !t.offsetWidth || t.getBoundingClientRect().right > edge).length;
  const all = hidden > 0 && hidden === tokens.length; // a phone's closed bar shows none: say what is set, as a token
  $('token-more').hidden = !hidden;
  $('token-more').classList.toggle('all', all);
  $('token-more').textContent = !hidden ? '' : all ? TEXT[lang].tokensSet(hidden) : `+${hidden}`;
}
new ResizeObserver(tokenOverflow).observe($('bar'));
// Every row of tokens stops short of the end lane (index.html .bar, --lane), whatever it holds at the moment: a
// render can run while the bar is not laid out, so its width is watched, not read once. Set in the next frame: --lane
// resizes #bar, which tokenOverflow's observer watches one level up, and set in this callback it was a ResizeObserver
// loop. A frame late, the phones' narrowed bar wrapped.
function setLane() { $('bar').style.setProperty('--lane', `${Math.ceil($('bar').querySelector('.bar-end').offsetWidth)}px`); }
new ResizeObserver(() => requestAnimationFrame(setLane)).observe($('bar').querySelector('.bar-end'));
// Suggestions: ranked Products for the typed text, at most ten (PowerSearch maxSearchResults), ones already picked left out.
let suggested = [];
let active = -1; // the suggestion the arrows moved to
function suggest() {
  const t = TEXT[lang];
  const input = $('search');
  const picked = new Set(productPicks());
  const focused = document.activeElement === input;
  roleTags();
  suggested = !focused ? [] : rankEntries(entries.filter((e) => !e.ids.every((id) => picked.has(id))), input.value, label);
  active = -1;
  const box = $('suggest');
  box.hidden = !suggested.length;
  input.setAttribute('aria-expanded', String(!box.hidden));
  input.removeAttribute('aria-activedescendant');
  if (box.hidden) return box.replaceChildren();
  const head = el('p', 'menu-head', t.sgHead);
  head.setAttribute('aria-hidden', 'true');
  box.replaceChildren(head, ...suggested.map((e, n) => {
    const option = Object.assign(el('div', 'mi sg-item'), { id: `sg-${n}` });
    option.setAttribute('role', 'option');
    option.setAttribute('aria-selected', 'false');
    option.append(el('span', 't', label(e)), ...(e.n ? [el('span', 'd', t.sgCount(e.n))] : []));
    for (const type of ['pointerdown', 'mousedown']) option.addEventListener(type, (event) => event.preventDefault()); // the input keeps the focus
    option.addEventListener('click', () => pickEntry(e));
    return option;
  }));
}
function closeSuggest() {
  suggested = [];
  active = -1;
  $('suggest').hidden = true;
  $('suggest').replaceChildren();
  $('search').setAttribute('aria-expanded', 'false');
  $('search').removeAttribute('aria-activedescendant');
}
function moveActive(step) {
  if (!suggested.length) return;
  active = active < 0 ? (step > 0 ? 0 : suggested.length - 1) : (active + step + suggested.length) % suggested.length;
  $('suggest').querySelectorAll('.sg-item').forEach((o, n) => o.setAttribute('aria-selected', String(n === active)));
  const option = $(`sg-${active}`);
  $('search').setAttribute('aria-activedescendant', option.id);
  option.scrollIntoView({ block: 'nearest' });
}
function pickEntry(e) {
  cancelAnimationFrame(typing);
  $('search').value = '';
  update({ picks: [...new Set([...filter.picks, ...e.ids])], query: '' });
  suggest();
}
// Role tags: the focused empty field of a visitor with no Product picked shows single-word tags right under the bar,
// in the page's flow (the Board below moves down while they show); a tag picks its Products as a suggestion does. A
// toolbar of real buttons: Tab or ArrowDown from the field enters it, Left/Right/Home/End move, ArrowUp goes back to
// the field and Escape puts them away there. Typed text or a pick puts them away too. The row opens 0fr to 1fr in 180
// ms, clipped, and the tags come out from behind the bar's lower edge all together (they had come 12 ms apart: at 16
// the last rested a beat after the row); they leave together in 140 ms; a picked tag puts them away at once; nothing
// moves under reduced motion.
const TAG_SPRING = 'cubic-bezier(0.22, 1.18, 0.36, 1)'; // about 2.5px past rest, then back
let tagsShut = false; // Escape put them away until the field is typed in or left
let tagsAtOnce = false; // a tag was picked, or on a phone the row unwrapped: no motion, in or out
const tagRow = () => $('role-tags').firstElementChild;
const onPhone = () => matchMedia('(max-width: 599px)').matches; // the phones' search row (board.css)
function roleTags() {
  const input = $('search');
  const box = $('role-tags');
  const row = tagRow();
  // any typed text, a space too, as the phones' row wraps on it (board.css, :placeholder-shown). On a phone a Product
  // token taken back by its x stays drawn until the Board's redraw a frame later, which calls again: the tags wait
  // for it, so they do not open over the row it still wraps
  const on = !tagsShut && !input.value && !productPicks().length
    && !(onPhone() && $('tokens').querySelector(':scope > [data-key^="p:"]:not(.leaving)'))
    && (document.activeElement === input || box.contains(document.activeElement));
  if (on === (!box.hidden && !box.dataset.leaving)) return;
  box.getAnimations({ subtree: true }).forEach((a) => a.cancel()); // a turn mid-motion starts from where it ends
  const rest = () => { box.classList.remove('moving'); delete box.dataset.leaving; };
  if (!on) {
    const gone = () => { rest(); box.hidden = true; row.replaceChildren(); };
    // on a phone typed text wraps the row in the same frame (board.css): the tags go at once, so the tools' line
    // takes theirs and the Board stays where it is; wider, the exit stays
    const typedOnPhone = Boolean(input.value) && onPhone();
    if (box.hidden || tagsAtOnce || reducedMotion.matches || typedOnPhone) return gone();
    box.dataset.leaving = '1';
    box.classList.add('moving');
    const exit = { duration: 140, easing: EASE_EXIT, fill: 'forwards' };
    for (const tag of row.children) tag.animate([{ opacity: 1, transform: 'none' }, { opacity: 0, transform: 'translateY(-12px) scale(0.95)' }], exit);
    box.animate([{ gridTemplateRows: '1fr', marginTop: '0.5rem' }, { gridTemplateRows: '0fr', marginTop: '0px' }], exit).finished.then(gone, () => {});
    return;
  }
  rest();
  const tags = starterPacks(entryOf).map((p, n) => {
    const tag = Object.assign(el('button', 'token role-tag', TEXT[lang].roleTags[p.key]), { type: 'button', tabIndex: n ? -1 : 0 });
    tag.addEventListener('click', () => {
      input.focus({ preventScroll: true }); // the tag is gone after the pick: keep keyboard users in the bar
      tagsAtOnce = true;
      try { pickEntry(p); } finally { tagsAtOnce = false; }
    });
    return tag;
  });
  if (!tags.length) return; // before products.json: nothing to offer yet
  row.replaceChildren(...tags);
  box.hidden = false;
  row.scrollLeft = 0; // the phone's line opens at its first tag, not where the last visit left it
  if (reducedMotion.matches || tagsAtOnce) return;
  box.classList.add('moving');
  // the gap under the bar (the row's own margin, board.css) opens with it, so nothing below jumps
  box.animate([{ gridTemplateRows: '0fr', marginTop: '0px' }, { gridTemplateRows: '1fr', marginTop: '0.5rem' }], { duration: 180, easing: EASE_OUT })
    .finished.then(() => box.classList.remove('moving'), () => {});
  for (const tag of tags) {
    tag.animate([{ transform: 'translateY(-16px) scale(0.92)' }, { transform: 'none' }], { duration: 220, easing: TAG_SPRING });
    tag.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 140, easing: EASE_OUT });
  }
}
// a mouse press on the row, a tag or the gaps between them, leaves the focus where it is, so the row stays open; a
// finger's is left alone, so the phone's one line still scrolls sideways
$('role-tags').addEventListener('mousedown', (event) => event.preventDefault());
$('role-tags').addEventListener('focusin', (event) => { for (const tag of tagRow().children) tag.tabIndex = tag === event.target ? 0 : -1; });
$('role-tags').addEventListener('keydown', (event) => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return; // Alt+arrows: the browser's Back/Forward
  if (event.key === 'Escape' || event.key === 'ArrowUp') {
    event.preventDefault();
    tagsShut = event.key === 'Escape';
    $('search').focus();
    return roleTags();
  }
  const tags = [...tagRow().children];
  const to = groupKey(event.key, tags.indexOf(event.target), tags.length, { wrap: true });
  if (to < 0) return;
  event.preventDefault();
  tags[to].focus({ preventScroll: true });
  tags[to].scrollIntoView({ block: 'nearest', inline: 'nearest' }); // the phone's one line scrolls to it
});
// Leaving the field and the tags (to anywhere else) puts them away, and the next visit opens them again. A press
// elsewhere closes them only once the pointer is up, so the Board does not move up under the press and take it.
let pressing = false;
addEventListener('pointerdown', () => { pressing = true; }, true);
for (const type of ['pointerup', 'pointercancel']) addEventListener(type, () => { pressing = false; }, true);
function afterPress(then) {
  if (!pressing) return then();
  const go = () => { removeEventListener('pointerup', go, true); removeEventListener('pointercancel', go, true); setTimeout(then); };
  addEventListener('pointerup', go, true);
  addEventListener('pointercancel', go, true);
}
for (const part of ['bar', 'role-tags']) $(part).addEventListener('focusout', (event) => {
  if (event.relatedTarget === $('search') || $('role-tags').contains(event.relatedTarget)) return;
  tagsShut = false;
  afterPress(roleTags);
});

const PANEL_EMPTY = { risk: [], kev: false, from: '', to: '', cvssMin: 0, cve: '', has: [] }; // sort is not a filter: it has its own control
const NO_FILTER = { picks: [], query: '', ...PANEL_EMPTY };
const osPicks = () => filter.picks.filter((p) => p.startsWith('os:'));
// What the 필터 button's badge counts: everything set inside the panel.
const panelCount = () => filter.risk.length + (filter.kev ? 1 : 0) + osPicks().length + (filter.from || filter.to ? 1 : 0)
  + (filter.cvssMin ? 1 : 0) + (filter.cve ? 1 : 0) + filter.has.length;
const activeFilters = () => filter.picks.length - osPicks().length + panelCount() + (filter.query ? 1 : 0);

// The 주요 사건 header's count: "4/20" while 주요 사건 더 보기 holds some back (spoken as a sentence), else the one number.
function pinCount(shown, total) {
  if (total <= shown) return [el('span', 'n', String(shown))];
  const n = el('span', 'n', `${shown}/${total}`);
  n.setAttribute('aria-hidden', 'true');
  return [n, el('span', 'sr-only', TEXT[lang].pinShown(shown, total))];
}

// 주요 사건 더 보기: pin every chosen Highlight (pickHighlights: twenty at most), or back to four.
let pinAll = false;
// Where 더 보기 stood in the window when pressed: 접기 puts the new 더 보기 back there, by the button and not an old scrollY.
// Reaching 접기 takes a scroll, so no scroll cancels it; a reload has none.
let pinFrom = null;
function pinToggle(rest) {
  const t = TEXT[lang];
  const button = Object.assign(el('button', 'btn', pinAll ? t.pinLess : t.pinMore(rest)), { type: 'button' });
  button.setAttribute('aria-expanded', pinAll);
  button.addEventListener('click', () => {
    const from = pinAll ? pinFrom : button.getBoundingClientRect().top;
    boardTransition(() => {
      pinAll = !pinAll;
      pinFrom = pinAll ? from : null;
      render();
      const again = $('pin-more').querySelector('button'); // render() built a new one: keep keyboard users on it
      const added = pinAll && $('highlights').children[PINNED]?.querySelector('button.row');
      (added || again)?.focus({ preventScroll: true });
      if (!pinAll && from !== null && again) scrollBy(0, again.getBoundingClientRect().top - from);
      else (added || again)?.scrollIntoView({ block: 'nearest' });
    });
  });
  return button;
}

// The advanced filter panel under the 필터 button: built from the current filter each time it opens, applied
// as a whole with 필터 적용 (nothing changes while the visitor is still choosing).
function filterPanel(opening = false) {
  const t = TEXT[lang];
  const f = t.fp;
  const field = (label, control, wide = false) => {
    const wrap = el('label', wide ? 'fp-field wide' : 'fp-field');
    wrap.append(el('span', 'fp-label', label), control);
    return wrap;
  };
  const input = (type, name, value) => Object.assign(document.createElement('input'), { type, name, value });
  const checks = (legend, name, items, isOn) => {
    const set = el('fieldset', 'fp-field wide fp-checks');
    set.append(el('legend', 'fp-label', legend));
    for (const [value, text, extra] of items) {
      const box = Object.assign(input('checkbox', name, value), { checked: isOn(value) });
      const chip = el('label', `fp-chip ${extra || ''}`);
      chip.append(box, el('span', '', text));
      set.append(chip);
    }
    return set;
  };
  // A choice of three or four (최소 CVSS, CVE 번호) is a segmented control, every option in sight, not a select (Astryx
  // Selector, Best Practices: "Don't: Use when there are only two options; use a SegmentedControl or radio buttons";
  // SegmentedControl: "Use for switching between 2-5 mutually exclusive views or modes where all options should be visible").
  const segments = (legend, name, items, value) => {
    const set = el('fieldset', 'fp-field fp-seg');
    const track = el('div', 'fp-seg-track');
    for (const [v, text] of items) {
      const box = Object.assign(input('radio', name, v), { checked: String(v) === String(value) });
      const option = el('label', '');
      option.append(box, el('span', '', text));
      track.append(option);
    }
    set.append(el('legend', 'fp-label', legend), track);
    return set;
  };
  const words = t.levels;
  const form = $('filters');
  const grid = el('div', 'fp-grid');
  // The conditions most visitors use come first (risk, exploited, OS); dates, which few set, come last, so a phone sheet
  // opens on what matters instead of two date pickers.
  // The two dates are one range: side by side, never one left alone on its own grid row.
  const dates = el('div', 'fp-dates');
  dates.append(field(f.from, input('date', 'from', filter.from)), field(f.to, input('date', 'to', filter.to)));
  grid.append(
    // Astryx Field, Best Practices: "Do: Wire inputID/descriptionID to htmlFor and aria-describedby on the inner control." (each note describes its group)
    (() => { const set = checks(f.risk, 'risk', RISKS.map((r) => [r, words[r], `risk-${r}`]), (r) => filter.risk.includes(r)); set.setAttribute('aria-describedby', 'fp-risk-note'); return set; })(),
    checks(f.flags, 'flag', [['kev', t.qfKev], ...LINK_KINDS.map((k) => [k, f.has[k]])], (v) => (v === 'kev' ? filter.kev : filter.has.includes(v))),
    (() => { const set = checks('OS', 'os', OSES.map((os) => [`os:${os.toLowerCase()}`, os]), (v) => filter.picks.includes(v)); set.setAttribute('aria-describedby', 'fp-os-note'); return set; })(),
    segments(f.cvss, 'cvssMin', [[0, f.any], [4, '4.0+'], [7, '7.0+'], [9, '9.0+']], filter.cvssMin),
    segments(f.cve, 'cve', [['', f.any], ['yes', f.cveYes], ['no', f.cveNo]], filter.cve),
    dates,
  );
  const actions = el('div', 'fp-actions');
  const reset = Object.assign(el('button', 'btn', f.reset), { type: 'button' });
  // The panel is drawn again under the pressed button: 필터 초기화 in the new one takes the focus, never <body>. It is
  // redrawn inside the Board transition (update), not before it, so the chosen chips cross-fade to clear.
  const refocus = () => $('filters').querySelector('.fp-actions .btn')?.focus({ preventScroll: true });
  // Under a sheet the Board redraws without a transition (boardTransition), so the cleared choices fade in themselves.
  reset.addEventListener('click', () => {
    const over = panelOver();
    update(PANEL_EMPTY_WITH_OS()).then(() => {
      refocus();
      if (over) $('filters').querySelector('.fp-grid')?.animate([{ opacity: 0.4 }, { opacity: 1 }], { duration: 160, easing: EASE_OUT });
    });
  });
  const apply = Object.assign(el('button', 'btn primary', f.apply), { type: 'submit' });
  actions.append(reset, apply);
  // The groups' notes sit in the footer, left of the buttons; each group still points to its own note. The
  // dashed-chip note shows only while a dashed chip does (countDraft), and each dashed chip points to it.
  const notes = el('div', 'fp-notes');
  notes.append(...[['fp-risk-note', f.riskNote], ['fp-os-note', f.osNote], ['fp-zero-note', f.zeroNote]]
    .map(([id, text]) => Object.assign(el('p', id === 'fp-zero-note' ? 'fp-note fp-zero-note' : 'fp-note', text), { id })));
  const foot = el('div', 'fp-foot');
  foot.append(notes, actions);
  // A visible way out, as the reading guide has: the phone sheet covers the Board and Escape is not on a phone keyboard.
  // Astryx Dialog's header: the title and an icon-only ghost close, named and with its hover hint.
  const close = Object.assign(el('button', 'btn fp-close'), { type: 'button' });
  close.setAttribute('aria-label', f.close);
  close.dataset.tip = f.close;
  close.append(el('span', 'x'));
  close.addEventListener('click', () => closePanel());
  const head = el('div', 'g-head fp-head');
  head.append(Object.assign(el('h3', 'fp-title', f.title), { id: 'fp-title' }), close);
  form.replaceChildren(head, grid, foot);
  for (const track of form.querySelectorAll('.fp-seg-track')) new ResizeObserver(placeSegs).observe(track); // text size, width
  countDraft(opening);
}
// 최소 CVSS and CVE 번호: one pill under the chosen option that slides across, as the 기본|쉬운 설명 switch's does (placePill).
function placeSegs() {
  for (const track of $('filters').querySelectorAll('.fp-seg-track')) {
    const on = track.querySelector('input:checked')?.parentElement;
    if (!on) continue;
    track.style.setProperty('--pill-x', `${on.offsetLeft}px`);
    track.style.setProperty('--pill-w', `${on.offsetWidth}px`);
    if (!track.classList.contains('slid')) {
      track.classList.add('slid');
      requestAnimationFrame(() => requestAnimationFrame(() => track.classList.add('ready'))); // no slide as the panel opens
    }
  }
}

// Reset clears the panel only; Products picked at the top and the search stay.
const PANEL_EMPTY_WITH_OS = () => ({ ...PANEL_EMPTY, picks: filter.picks.filter((p) => !p.startsWith('os:')) });

// What the panel's choices would set, read from the form (the panel applies as a whole).
function panelDraft() {
  const data = new FormData($('filters'));
  const flags = data.getAll('flag');
  return {
    from: data.get('from') || '', to: data.get('to') || '', cvssMin: Number(data.get('cvssMin')) || 0, cve: data.get('cve') || '',
    risk: data.getAll('risk'), kev: flags.includes('kev'), has: flags.filter((v) => v !== 'kev'),
    picks: [...filter.picks.filter((p) => !p.startsWith('os:')), ...data.getAll('os')],
  };
}
// 필터 적용 · N건: how many Incidents the choices would leave, counted as they change, so an empty combination shows
// before the Board is lost to it. opening: the panel opening; its dashed chips are worked out a task later, while the
// sheet or the panel is still rising or growing from nothing (300 / 260 ms), so the first frame comes sooner and
// nothing shows them arrive.
function countDraft(opening = false) {
  const count = (draft) => boardCount({ ...filter, ...draft });
  const n = count(panelDraft());
  const apply = $('filters').querySelector('button[type=submit]');
  if (apply) {
    // the number swaps in quickly when a choice changes it, never as the panel opens (a new button has no data-n yet)
    const was = apply.dataset.n;
    apply.dataset.n = n;
    const words = el('span', '', TEXT[lang].fp.applyN(n));
    apply.replaceChildren(words);
    if (was !== undefined && was !== String(n)) {
      words.animate([reducedMotion.matches ? { opacity: 0 } : { opacity: 0, translate: '0 0.375em' }, { opacity: 1, translate: '0 0' }],
        { duration: 160, easing: EASE_OUT });
    }
    apply.classList.toggle('primary', n > 0); // nothing to show: no longer the obvious next step
  }
  if (opening) {
    $('filters').classList.remove('has-zero'); // the last open's note: not shown over the new chips before they are worked out
    setTimeout(() => zeroChips(true));
  } else zeroChips();
}
// A chip that would leave nothing if added (악용 발생만 with 위험, say) is marked before it is chosen.
// opening: worked out a task after the panel showed, so its chips take the caution tone as it is, not by their 120 ms
// tint (board.css .fp-chip span), which would fade it in while the sheet rises.
function zeroChips(opening = false) {
  const count = (draft) => boardCount({ ...filter, ...draft });
  for (const box of $('filters').querySelectorAll('.fp-chip input')) {
    let zero = false; // a chosen chip is not "would leave nothing if added"
    if (!box.checked) {
      box.checked = true;
      zero = count(panelDraft()) === 0;
      box.checked = false;
    }
    if (opening && zero) box.nextElementSibling.style.transition = 'none';
    box.closest('.fp-chip').classList.toggle('zero', zero);
    box.closest('.fp-chip').title = zero ? TEXT[lang].fp.zeroChip : '';
    if (zero) box.setAttribute('aria-describedby', 'fp-zero-note');
    else box.removeAttribute('aria-describedby');
  }
  // the dashed style says what it means while any chip wears it
  $('filters').classList.toggle('has-zero', Boolean($('filters').querySelector('.fp-chip.zero')));
  // the tone styled with no transition (a style read), then the chips' tint back for the visitor's own choices
  for (const span of opening ? $('filters').querySelectorAll('.fp-chip span[style]') : []) {
    void getComputedStyle(span).color;
    span.style.transition = '';
  }
}
$('filters').addEventListener('change', () => { countDraft(); placeSegs(); });

function applyPanel(event) {
  event.preventDefault();
  const fromCopy = panelFrom?.stuck;
  // the results are the answer; the applied conditions stay visible as chips. The panel shuts inside the Board
  // transition, so its old picture fades out while the rows glide up once (no fade of its own, which would keep it in
  // the page a moment and drop the rows again after the transition).
  // Over the Board (sheet, floating) it fades out on its own while the Board redraws at once under it (boardTransition).
  const draft = panelDraft();
  const drawn = panelOver() ? (closePanel(true), update(draft)) : update(draft, true, () => closePanel(true));
  if (fromCopy) drawn.then(toBoardHead); // opened mid-list: the new results start under the frozen row
  // A start date before the loaded week needs the older months, down to its own.
  const week = new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 10);
  const down = dayCounts ? filter.from : filter.from.slice(0, 7); // the day files, else the months
  if (filter.from && filter.from < week && olderMonths[0] >= down) loadOlder(down);
}

// draw: false only takes the filter (searchTransition, while the week is coming).
function update(change, animate = true, first = () => {}, draw = true) {
  letGo(); // a new filter is a new Board: no row is held (holdRow)
  // The search is its words, trimmed for the address, the saved filter and the filtering ("   " is no search); the
  // field keeps the text as typed.
  if ('query' in change) change = { ...change, query: change.query.trim() };
  // A search word rewrites its own step; starting a search (from none) is a new step, so Back first clears the search.
  const onlyQuery = Object.keys(change).length === 1 && 'query' in change;
  const push = !onlyQuery || (!filter.query && Boolean(change.query));
  const typed = onlyQuery && !push;
  if (!typed) flushSave(); // the typed words the step this change leaves holds
  filter = { ...filter, ...change };
  if (typed) saveTyped();
  else saveFilter(push); // before shown is reset: the step it leaves keeps how deep its rows were drawn
  shown = PAGE;
  if (!draw) return Promise.resolve();
  const redraw = () => {
    first();
    render(true);
    if (!$('filters').hidden) filterPanel(); // an open panel always shows the filter in force, never a stale draft
  };
  if (animate) return boardTransition(redraw); // resolves once the new Board is drawn
  redraw();
  return Promise.resolve();
}

// While the phone sheet covers the Board, everything else is inert (no taps, no reading) until it closes; on a phone the
// page behind is held still too (board.css .sheet-open), its place kept.
function sheetInert(on) {
  for (const node of document.querySelectorAll('#skip-top, #new-above, header.top, footer, #jump, main > *:not(#filters):not(#announce)')) node.inert = on;
  document.documentElement.classList.toggle('sheet-open', on);
}

// The panel remembers who opened it and where the page stood. Closed without 필터 적용, both come back.
let panelFrom = null;
let stuckOn = false; // placeJump: the reader is mid-list, the Board's head gone under the frozen row
const phoneSheet = () => matchMedia('(max-width: 599px)').matches;
// the panel is over the Board (a phone's sheet, or floating mid-list) and still drawn, fading out included
const panelOver = () => (phoneSheet() || $('filters').classList.contains('floating')) && getComputedStyle($('filters')).display !== 'none';
function openPanel(opener) {
  const form = $('filters');
  panelFrom = { opener, y: scrollY, stuck: stuckOn };
  // A phone's bottom sheet, or (wider) the panel opened from the frozen row mid-list floating under it: a modal dialog
  // over the page, which stays where it was. At the top of the page on wider screens it opens inline under the fields.
  // Floating is set before it shows, or the inline panel would push the page (scroll anchoring) for a frame.
  const floating = stuckOn && !phoneSheet();
  form.classList.toggle('floating', floating);
  form.hidden = false;
  filterPanel(true);
  // what render() said of an open panel; the Board itself does not change as the panel opens (it was drawn whole here).
  // The frozen row's height and the jump buttons from the next frame's own pass (they were two forced passes here).
  $('filter-btn').setAttribute('aria-expanded', 'true');
  requestAnimationFrame(() => { measureStick(); placeJump(); });
  holdRow();
  if (phoneSheet() || floating) {
    form.setAttribute('role', 'dialog');
    form.setAttribute('aria-modal', 'true');
    form.setAttribute('aria-labelledby', 'fp-title');
    sheetInert(true);
    reveal(form, floating ? '0 -6px' : '0 100%', floating ? 200 : 300);
  } else {
    for (const name of ['role', 'aria-modal', 'aria-labelledby']) form.removeAttribute(name);
    slidePanel(form, true);
  }
  // inline too: else the next Tab went to 정렬, past the panel just opened
  form.querySelector('.fp-head .btn').focus({ preventScroll: true });
}

// The inline panel grows open and shrinks shut, so the Board below slides down and back up instead of jumping. Height
// is animated on purpose: the push is the point, and it runs once per open or close. Reduced motion keeps a fade,
// never the slide.
function slidePanel(form, opening) {
  form.getAnimations().forEach((a) => a.cancel());
  if (reducedMotion.matches) {
    form.animate([{ opacity: opening ? 0 : 1 }, { opacity: opening ? 1 : 0 }], { duration: 160 });
    return;
  }
  const cs = getComputedStyle(form);
  const full = { height: `${form.offsetHeight}px`, paddingTop: cs.paddingTop, paddingBottom: cs.paddingBottom, marginBottom: cs.marginBottom, borderTopWidth: cs.borderTopWidth, borderBottomWidth: cs.borderBottomWidth, opacity: 1 };
  const none = { height: '0px', paddingTop: '0px', paddingBottom: '0px', marginBottom: '0px', borderTopWidth: '0px', borderBottomWidth: '0px', opacity: 0 };
  form.style.overflow = 'clip';
  const run = form.animate(opening ? [none, full] : [full, none], opening
    ? { duration: 260, easing: EASE_OUT }
    : { duration: 160, easing: EASE_EXIT, fill: 'forwards' }); // the CSS keeps it drawn 160ms (index.html .filters[hidden])
  run.finished.then(() => { form.style.overflow = ''; run.cancel(); }, () => { form.style.overflow = ''; });
}

function closePanel(applied = false) {
  const from = panelFrom;
  panelFrom = null;
  sheetInert(false);
  // applied inline: the Board transition carries it out (applyPanel); a sheet or floating panel fades out on its own
  const inline = !phoneSheet() && !$('filters').classList.contains('floating');
  $('filters').classList.toggle('shut', applied && inline);
  if (inline && !applied) slidePanel($('filters'), false);
  $('filters').hidden = true; // else it fades out (index.html .filters[hidden]); floating stays until the next open sets it
  $('filter-btn').setAttribute('aria-expanded', 'false');
  if (!applied && from && scrollY !== from.y) scrollTo(0, from.y);
  $('filter-btn').focus({ preventScroll: true });
}

// The phone sheet's head is its handle (Astryx BottomSheet: "drag region at the top of the panel"): dragged down it follows
// the finger, and let go past 80px it closes; short of that it springs back.
{
  const form = $('filters');
  let drag = null;
  form.addEventListener('pointerdown', (event) => {
    if (!phoneSheet() || form.hidden || !event.target.closest('.fp-head') || event.target.closest('button')) return;
    drag = { y: event.clientY, id: event.pointerId };
    form.setPointerCapture(event.pointerId);
  });
  form.addEventListener('pointermove', (event) => {
    if (drag?.id === event.pointerId) form.style.translate = `0 ${Math.max(0, event.clientY - drag.y)}px`;
  });
  const drop = (event) => {
    if (drag?.id !== event.pointerId) return;
    const far = event.type === 'pointerup' && event.clientY - drag.y > 80;
    drag = null;
    form.style.translate = '';
    if (far) closePanel();
  };
  form.addEventListener('pointerup', drop);
  form.addEventListener('pointercancel', drop);
}

// Icon-only buttons name themselves in a small inverted bubble (Astryx Tooltip: "Add a tooltip to icon-only buttons";
// useTooltip.tsx: Primary Ink ground, the surface's colour on it, 4px by 8px in, delay 200, placement above, flipping
// below where there is no room): after 200ms under a hovering pointer, at once on a keyboard focus, never on touch.
// The name is the button's aria-label already, so the bubble is hidden from readers. A button showing its word has none.
{
  const tip = Object.assign(document.createElement('div'), { className: 'tip', hidden: true }); // el() is defined further down
  tip.setAttribute('aria-hidden', 'true');
  document.body.append(tip);
  let timer = 0;
  const hide = () => { clearTimeout(timer); tip.hidden = true; };
  const show = (node) => {
    if (node.querySelector(':scope > span:not(.x, .count)')?.offsetWidth > 1) return; // its word is on screen
    tip.textContent = node.dataset.tip;
    tip.hidden = false;
    const r = node.getBoundingClientRect();
    const above = r.top - tip.offsetHeight - 6 >= 0;
    const x = Math.min(innerWidth - tip.offsetWidth - 8, Math.max(8, r.left + r.width / 2 - tip.offsetWidth / 2));
    tip.style.translate = `${Math.round(x)}px ${Math.round(above ? r.top - tip.offsetHeight - 6 : r.bottom + 6)}px`;
  };
  document.addEventListener('pointerover', (event) => {
    const node = event.target.closest?.('[data-tip]');
    if (!node || event.pointerType === 'touch' || node.contains(event.relatedTarget)) return;
    hide();
    timer = setTimeout(() => show(node), 200);
  });
  document.addEventListener('pointerout', (event) => {
    const node = event.target.closest?.('[data-tip]');
    if (node && !node.contains(event.relatedTarget)) hide();
  });
  document.addEventListener('focusin', (event) => {
    hide();
    const node = event.target;
    if (!node.matches?.('[data-tip]:focus-visible')) return;
    // A panel still sliding open would leave the bubble where the button was: it shows once the panel has landed, if
    // the button still has the focus.
    const moving = node.closest('#filters')?.getAnimations() ?? [];
    if (!moving.length) return show(node);
    Promise.all(moving.map((a) => a.finished)).then(() => node.matches(':focus-visible') && show(node), () => {});
  });
  document.addEventListener('focusout', hide);
  document.addEventListener('pointerdown', hide);
  // Every Escape, a used one too (the layers' handlers skip those): the bubble is a hover hint, aria-hidden, no layer of
  // its own, and hiding it closes nothing (WCAG 1.4.13: dismissible without moving the pointer or the focus)
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') hide(); });
  addEventListener('scroll', hide, { passive: true });
}

// The Board's head (the bar with 주요 사건) just under the frozen row: where a new order or filter starts reading.
const toBoardHead = () => $('board-start').scrollIntoView({ block: 'start', behavior: glide() });

// Each applied panel condition as a removable chip under the fields, so what is filtered stays in sight.
// Each applied panel condition as [label, the change that removes it].
function conditionList() {
  const t = TEXT[lang];
  const f = t.fp;
  const words = t.levels;
  // [value, change, field, key]: a token reads "field value" (Astryx PowerSearch token, the value bold); a value that
  // names itself ("공격 발생만") has no field. The key names the condition alone (a change carries its siblings), so
  // the bar's tokens pop in and shrink out one by one (barEnd).
  return [
    ...filter.risk.map((r) => [words[r], { risk: filter.risk.filter((x) => x !== r) }, f.risk, `risk:${r}`]),
    ...(filter.kev ? [[t.qfKev, { kev: false }, undefined, 'kev']] : []),
    ...filter.has.map((h) => [f.has[h], { has: filter.has.filter((x) => x !== h) }, undefined, `has:${h}`]),
    ...osPicks().map((p) => [osName(p), { picks: filter.picks.filter((x) => x !== p) }, 'OS', p]),
    ...(filter.from || filter.to ? [[`${filter.from || '…'} ~ ${filter.to || '…'}`, { from: '', to: '' }, f.published, `date:${filter.from}~${filter.to}`]] : []),
    ...(filter.cvssMin ? [[`${filter.cvssMin}.0+`, { cvssMin: 0 }, 'CVSS', `cvss:${filter.cvssMin}`]] : []),
    ...(filter.cve ? [[filter.cve === 'yes' ? f.cveYes : f.cveNo, { cve: '' }, undefined, `cve:${filter.cve}`]] : []),
  ];
}

// The language menu: a popover like the RSS menu below; where the browser has no popovers the button steps to the
// next language instead.
const langsOpen = () => canPop && $('langs').matches(':popover-open');
const setLang = (next) => {
  // Korean and English are two addresses (/ and /en/): the choice is stored first, so the other page keeps it
  const path = location.pathname, home = boardPath(next);
  if ((path === '/' || path === '/en/') && path !== home) {
    flushSave(); // the other page takes this address's filter, typed words included
    store(SAVED_LANG, next);
    location.assign(home + location.search + location.hash);
    return;
  }
  setLangHere(next);
};
const setLangHere = (next) => crossFade(() => {
  // Turning Japanese: what was parsed in Korean or English gains the twins once (products is redrawn below)
  if (next === 'ja' && lang !== 'ja') for (const doc of [incidents, seenProducts, productCounts, ...plainDocs]) giveJapanese(doc);
  lang = next;
  store(SAVED_LANG, lang);
  clearTimeout(announcing);
  $('announce').textContent = ''; // nothing said in the old language stays
  refreshProducts();
  render();
  if (!$('filters').hidden) filterPanel(); // an open panel speaks the new language (an unapplied choice there resets)
});
// 한국어 and English are links to their addresses (/ and /en/), 日本語, which has none, a button. A plain click goes as
// setLang does (the choice stored first, the address's query and hash kept, or the language switched in place); a
// click with a modifier key (a new tab or window) is the link's, the choice stored for it first. A middle click or
// the context menu's new tab stores nothing: with the other choice saved, that tab goes back (the head script).
$('langs').addEventListener('click', (event) => {
  const item = event.target.closest('[data-lang]');
  if (!item) return;
  if (item.tagName === 'A' && (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)) return store(SAVED_LANG, item.dataset.lang);
  event.preventDefault();
  $('langs').hidePopover();
  if (item.dataset.lang !== lang) setLang(item.dataset.lang);
});
// Space picks an entry, as it did when the three were buttons (a link answers Enter only)
$('langs').addEventListener('keydown', (event) => {
  if (event.key !== ' ' || !event.target.matches('a[data-lang]')) return;
  event.preventDefault();
  event.target.click();
});
$('view-normal').addEventListener('click', () => setDefaultView('normal'));
$('view-easy').addEventListener('click', () => setDefaultView('easy'));
$('theme').addEventListener('click', toggleTheme);
// Escape closes what is open, the latest layer first: the filter panel, then the reading guide, then the row the focus is in.
// One layer a press: an Escape a nearer handler already used (the search's suggestions, the role tags) closes nothing more.
document.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape' || event.defaultPrevented || sortsOpen()) return; // an open 정렬 menu takes the Escape alone
  if (!$('filters').hidden) return closePanel();
  if (guideOpen && !$('guide').dataset.leaving) return closeGuide();
  let item = document.activeElement;
  while (item && !(item.tagName === 'LI' && item.querySelector(':scope > h3.row-h'))) item = item.parentElement;
  const row = item?.querySelector(':scope > h3.row-h > button.row');
  if (row?.getAttribute('aria-expanded') === 'true') {
    row.click();
    row.focus();
  }
});
// The phone sheet is a dialog: Tab stays inside it while it covers the Board.
document.addEventListener('keydown', (event) => {
  const form = $('filters');
  if (event.key !== 'Tab' || form.getAttribute('aria-modal') !== 'true' || form.hidden) return;
  const stops = [...form.querySelectorAll('button, input, select')].filter((x) => !x.disabled && x.offsetParent);
  const [first, last] = [stops[0], stops.at(-1)];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
});
document.addEventListener('keydown', (event) => {
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key) || !event.target.classList?.contains('row')) return;
  let rows = [...document.querySelectorAll('button.row')];
  // past the last row drawn, the rows a redraw still owes (drawLater) are drawn first, so the move reaches the list's end
  if (event.key === 'End' || (event.key === 'ArrowDown' && rows.at(-1) === event.target)) {
    drawNow();
    rows = [...document.querySelectorAll('button.row')];
  }
  const at = rows.indexOf(event.target);
  const next = rows[{ ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: rows.length - 1 }[event.key]];
  if (next) {
    event.preventDefault();
    next.focus();
  }
});
// The sheet (and the floating panel) dims the Board behind it (CSS); a tap on the dimmed Board closes it, as a sheet does.
document.addEventListener('pointerdown', (event) => {
  const form = $('filters');
  if (form.hidden || form.getAttribute('aria-modal') !== 'true') return;
  if (!form.contains(event.target)) closePanel();
});
$('filters').addEventListener('submit', applyPanel);
// '/' jumps to the search box, as on many sites; not while typing somewhere.
document.addEventListener('keydown', (event) => {
  if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.target.closest?.('input, textarea, select, [contenteditable]')) return;
  event.preventDefault();
  $('search').focus();
});
// 정렬 changed mid-list (the frozen row): a new order is read from its start, so the Board's head comes up under the
// frozen row.
function pickSort(sort) {
  if (canPop) $('sorts').hidePopover();
  if (sort === filter.sort) return;
  const mid = stuckOn;
  sortBy(sort).then(() => mid && toBoardHead());
}
function sortBy(sort) {
  const drawn = update({ sort });
  // The count does not change with the order, so say the order itself (the count line stays quiet).
  $('announce').textContent = TEXT[lang].sorted(TEXT[lang].fp.sorts[sort]);
  return drawn;
}
$('fold-toggle').addEventListener('click', () => boardTransition(() => {
  folding = !folding;
  store(SAVED_FOLD, folding ? null : 'off');
  render(true);
  $('fold-toggle').focus({ preventScroll: true });
  clearTimeout(announcing);
  $('announce').textContent = folding ? TEXT[lang].refoldDone : TEXT[lang].unfoldDone;
}));
// 필터 opens the panel where the reader is: a sheet on a phone, inline at the top, floating under the frozen row mid-list.
$('filter-btn').addEventListener('click', () => ($('filters').hidden ? openPanel($('filter-btn')) : closePanel()));
function setPrefs(open) {
  const box = $('prefs');
  $('prefs-btn').setAttribute('aria-expanded', open);
  box.closing?.cancel();
  if (open) {
    box.classList.add('open');
    return reveal(box, '0 -4px', 160);
  }
  if (!box.classList.contains('open')) return;
  if (reducedMotion.matches) return box.classList.remove('open');
  box.closing = box.animate([{ opacity: 1 }, { opacity: 0, translate: '0 -4px' }], { duration: 120, easing: EASE_EXIT });
  box.closing.onfinish = () => { box.closing = null; box.classList.remove('open'); };
}
$('prefs-btn').addEventListener('click', () => setPrefs(!$('prefs').classList.contains('open')));
document.addEventListener('pointerdown', (event) => {
  if ($('prefs').classList.contains('open') && !$('prefs').contains(event.target) && !$('prefs-btn').contains(event.target)
    && !$('feeds').contains(event.target) && !$('langs').contains(event.target)) setPrefs(false); // a menu opened from the panel keeps it
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && !event.defaultPrevented && $('prefs').classList.contains('open') && !feedsOpen() && !langsOpen() && !sortsOpen()) { // Escape closes an open menu alone
    setPrefs(false);
    $('prefs-btn').focus();
  }
});

// The RSS menu: the brand row's button, or on phones the settings panel's, opens one popover. The browser opens and
// closes it (commandfor), closes it on Escape or a click elsewhere and returns focus to the button. Each entry links
// its feed in the page's language with its address to copy; 내 제품 follows the picks.
const feedButtons = ['feeds-btn', 'feeds-btn-phone'].map($);
const canPop = Object.hasOwn(HTMLElement.prototype, 'popover'); // without it index.html does not draw the buttons
const feedsOpen = () => canPop && $('feeds').matches(':popover-open');
function feedRows() {
  const t = TEXT[lang];
  const set = (id, path) => {
    $(id).href = path;
    $(`${id}-url`).textContent = $(id).href;
  };
  set('feed-main', feedPath(lang));
  set('feed-all', feedPath(lang, 'all'));
  $('feed-slack-url').textContent = `/feed subscribe ${$('feed-main').href}`; // Slack's RSS app, the main feed
  // Products only (OS picks are the panel's, and the feeds have no OS documents); before products.json arrives a pick
  // is asked by its id's tail, which the check index also knows ("openbsd:openssh" is "openssh").
  const names = filter.picks.filter((p) => !p.startsWith('os:'))
    .map((id) => products.find((p) => p.id === id)?.name || id.slice(id.indexOf(':') + 1).replace(/_/g, ' '));
  const feed = productFeed(names, lang);
  $('feed-mine').hidden = !feed;
  $('feed-none').hidden = Boolean(feed);
  if (!feed) return;
  set('feed-products', feed.href);
  $('feed-names').textContent = feed.names.slice(0, 3).join(', ') + (feed.names.length > 3 ? t.feedMore(feed.names.length - 3) : '');
  $('feed-left').hidden = !feed.left;
  $('feed-left').textContent = feed.left ? t.feedLeft(feed.left) : '';
}
// A header menu's popover (the RSS menu, the language menu) and the buttons that open it. Given its entries (`items`,
// read at key time: the RSS menu hides some), it is keyed as 정렬's list is: open, the focus starts on the current
// entry or the first, and the arrows, Home and End move it; Enter, Tab and Escape stay the browser's.
function popMenu(menu, buttons, items) {
  const isOpen = () => menu.matches(':popover-open');
  // Invoker commands are newer than popovers: without them the buttons toggle the menu here.
  if (!('commandForElement' in HTMLButtonElement.prototype)) {
    for (const button of buttons) {
      button.addEventListener('click', (event) => {
        event.preventDefault();
        if (isOpen()) menu.hidePopover();
        else menu.showPopover({ source: button });
      });
    }
  }
  menu.addEventListener('toggle', (event) => {
    const opening = event.newState === 'open';
    for (const button of buttons) button.setAttribute('aria-expanded', opening);
    // Without anchor positioning: under the visible button, kept inside the screen, above it when there is no room below.
    if (!opening || CSS.supports('position-area: block-end')) return;
    const box = buttons.find((b) => b.getClientRects().length).getBoundingClientRect();
    const left = Math.max(8, Math.min(box.left, innerWidth - menu.offsetWidth - 8));
    const below = box.bottom + 4 + menu.offsetHeight <= innerHeight || box.top - 4 - menu.offsetHeight < 0;
    menu.style.left = `${left}px`;
    menu.style.top = `${below ? box.bottom + 4 : box.top - 4 - menu.offsetHeight}px`;
  });
  // Tab past the last entry leaves the menu: it closes, so focus never stays behind it.
  document.addEventListener('focusin', (event) => {
    if (isOpen() && !menu.contains(event.target) && !buttons.includes(event.target)) menu.hidePopover();
  });
  if (!items) return;
  menu.addEventListener('toggle', (event) => {
    if (event.newState === 'open') (items().find((i) => i.getAttribute('aria-current') === 'true') || items()[0])?.focus();
  });
  menu.addEventListener('keydown', (event) => {
    const list = items();
    const next = listboxStep(event.key, list.indexOf(document.activeElement), list); // no typed text: only the length is read
    if (next < 0) return;
    event.preventDefault();
    list[next].focus();
  });
}
if (canPop) popMenu($('langs'), [$('lang')], () => [...$('langs').querySelectorAll('[data-lang]')]);
else $('lang').addEventListener('click', () => setLang(LANGS[(LANGS.indexOf(lang) + 1) % LANGS.length]));
// 정렬: a button opening a listbox menu like the language menu's, keyed as a listbox; without popovers the button steps
// to the next order, as 언어 does.
const sortsOpen = () => canPop && $('sorts').matches(':popover-open');
const sortOptions = () => [...$('sorts').querySelectorAll('[role="option"]')];
if (canPop) {
  const menu = $('sorts');
  popMenu(menu, [$('sort')]);
  menu.addEventListener('click', (event) => {
    const option = event.target.closest('[data-sort]');
    if (option) pickSort(option.dataset.sort);
  });
  // Open, the focus starts on the current order (APG listbox); closing returns it to the button (the browser's popover).
  menu.addEventListener('toggle', (event) => {
    if (event.newState === 'open') sortOptions().find((o) => o.getAttribute('aria-selected') === 'true')?.focus();
  });
  let typed = '';
  let typedAt = 0;
  menu.addEventListener('keydown', (event) => {
    const options = sortOptions();
    const at = options.indexOf(document.activeElement);
    if ((event.key === 'Enter' || event.key === ' ') && at >= 0) {
      event.preventDefault();
      return pickSort(options[at].dataset.sort);
    }
    // shortcut: type-ahead reads event.key, so Korean typed through an IME ("Process") finds nothing; arrows still work.
    const printed = event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey;
    if (printed) {
      typed = (event.timeStamp - typedAt < 600 ? typed : '') + event.key;
      typedAt = event.timeStamp;
    }
    const next = listboxStep(event.key, at, options.map((o) => o.textContent), printed ? typed : '');
    if (next < 0) return;
    event.preventDefault();
    options[next].focus();
  });
  // The closed button opens the list on an arrow key, as a select does.
  $('sort').addEventListener('keydown', (event) => {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    event.preventDefault();
    if (!sortsOpen()) menu.showPopover({ source: $('sort') });
  });
} else $('sort').addEventListener('click', () => pickSort(SORTS[(SORTS.indexOf(filter.sort) + 1) % SORTS.length]));
// The frosted menus are an experiment: ?menu=solid draws them solid to compare (index.html .menu-solid).
if (new URLSearchParams(location.search).get('menu') === 'solid') document.documentElement.classList.add('menu-solid');
if (canPop) {
  const menu = $('feeds');
  popMenu(menu, feedButtons, () => [...menu.querySelectorAll('a, button')].filter((x) => x.getClientRects().length));
  menu.addEventListener('click', async (event) => {
    const button = event.target.closest('button[data-copy]');
    if (!button) return;
    try {
      await navigator.clipboard.writeText($(`${button.dataset.copy}-url`).textContent); // what it shows: an address, or the Slack command
      stampCopied(button);
      clearTimeout(button.settle);
      button.settle = setTimeout(() => { button.textContent = TEXT[lang].copy; }, 2000);
    } catch {
      getSelection().selectAllChildren($(`${button.dataset.copy}-url`)); // clipboard blocked: the address selected, to copy by hand
      copyFailedIn(button, TEXT[lang].copy);
    }
  });
  // No product picked: 제품 고르기 closes the menu and puts the visitor in the picker.
  $('feed-pick').addEventListener('click', () => {
    menu.hidePopover();
    setPrefs(false);
    $('search').focus();
  });
}
// 목록 복사: the list as filtered, in the order shown, every row of it (not only those drawn before 더 보기), a vendor
// fold's members at its place, as a Markdown table or a CSV (listTable). The rows are read at the click, so a refresh
// under the open menu is copied as drawn. Each row links its Incident page (shareLink), whose slug is worked out as
// the menu opens so the click writes at once (Safari); until then the #i= link.
const listSlugs = new Map();
const copyRows = () => (drawn.items || []).flatMap((i) => (i.fold ? i.incidents : [i]));
if (canPop) {
  const menu = $('copy-list');
  popMenu(menu, [$('copy-list-btn')], () => [...menu.querySelectorAll('[data-format]')]);
  menu.addEventListener('toggle', (event) => {
    if (event.newState !== 'open') return;
    $('copy-list-head').textContent = TEXT[lang].listCopyHead(copyRows().length);
    for (const i of copyRows()) if (!listSlugs.has(i.id)) slug(i.id).then((s) => listSlugs.set(i.id, s), () => {});
  });
  menu.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-format]');
    if (!button) return;
    const board = `${location.origin}${location.pathname}`;
    const text = listTable(drawn.items || [], button.dataset.format, lang, (i) => shareLink(i, listSlugs.get(i.id), lang, board));
    try {
      await navigator.clipboard.writeText(text);
      stampCopied(button);
      clearTimeout(button.settle);
      button.settle = setTimeout(() => { button.textContent = TEXT[lang][button.dataset.format === 'md' ? 'listCopyMd' : 'listCopyCsv']; }, 2000);
    } catch {
      // clipboard blocked: the text in a selected field in the menu, to copy by hand
      const field = menu.querySelector('textarea') || menu.appendChild(Object.assign(document.createElement('textarea'), { readOnly: true, className: 'share-url', name: 'list-copy', autocomplete: 'off' }));
      field.value = text;
      field.setAttribute('aria-label', TEXT[lang].listCopy);
      field.select();
      copyFailedIn(button, TEXT[lang][button.dataset.format === 'md' ? 'listCopyMd' : 'listCopyCsv']);
      $('announce').textContent = TEXT[lang].listCopyFailed; // the whole sentence for screen readers
    }
  });
}

// The search row stays at the top while the Board scrolls (like frozen panes); its height is kept in --stick so
// rows scrolled into view, the new-Incidents pill and the jump buttons clear it.
const stickyPart = () => (matchMedia('(max-width: 767px)').matches ? document.querySelector('.search-row') : $('filter'));
// Written on each element that reads it (board.css: the root's scroll-padding, the floating filter panel, the
// new-Incidents pill), as board.css registers it not inherited: on the root alone and inherited, a new height
// restyled every element of the page.
function measureStick() {
  const stick = `${stickyPart().offsetHeight}px`;
  // Unchanged: not written again.
  if (document.documentElement.style.getPropertyValue('--stick') === stick) return;
  for (const node of [document.documentElement, $('filters'), $('new-above')]) node.style.setProperty('--stick', stick);
}
addEventListener('resize', measureStick);
// 맨 위로 / 맨 아래로 at the bottom right: each shows only when there is somewhere to go.
let jumpQueued = false;
// moved: called for a scroll. A redraw (the first rows, typing, a refresh, 더 보기) is no move, so it keeps the phone's
// column at rest: woken by render, it stood 2 s over the first screen's ring, time and chevron.
function placeJump(moved) {
  jumpQueued = false;
  const room = innerHeight * 0.6;
  $('jump-up').classList.toggle('off', scrollY < room);
  $('jump-down').classList.toggle('off', scrollY + innerHeight > document.documentElement.scrollHeight - room);
  document.body.classList.toggle('scrolled', scrollY > 40);
  // the Board's head has passed under the frozen row: 필터 opens a floating panel, a new order scrolls back to the head
  stuckOn = $('board-start').getBoundingClientRect().bottom < stickyPart().getBoundingClientRect().bottom;
  // 맨 위로 wears how far down the page is, as a ring that fills clockwise
  const room2 = document.documentElement.scrollHeight - innerHeight;
  $('jump-up').style.setProperty('--read', room2 > 0 ? Math.min(scrollY / room2, 1).toFixed(3) : 0);
  // phones: the jump buttons rest out of the way 2 s after the page stops moving
  // 한 화면 위로 / 아래로: the pill shows while the page scrolls at all; a step with nowhere to go is disabled
  const max = document.documentElement.scrollHeight - innerHeight;
  $('step').hidden = max < 2;
  // Astryx IconButton, Props, isDisabled: "uses aria-disabled instead of native disabled": an end step keeps the focus
  $('step-up').setAttribute('aria-disabled', scrollY <= 1);
  $('step-down').setAttribute('aria-disabled', scrollY >= max - 1);
  rest($('step'));
  if (moved !== true) return;
  document.body.classList.remove('jump-idle');
  clearTimeout(jumpIdle);
  // after a step press the group stays STEP_HOLD, not 2 s, so the next press finds it under the finger
  jumpIdle = setTimeout(() => document.body.classList.add('jump-idle'), Date.now() - stepPressed < STEP_HOLD ? STEP_HOLD : 2000);
}
// 한 화면 위로 / 아래로 move one screen below the frozen search row (stepDistance), smooth unless motion is reduced; Page
// Up/Down, Space, Home and End stay the browser's own.
let stepPressed = 0;
const STEP_HOLD = 5000; // Five seconds
const frozenHeight = () => { const r = stickyPart().getBoundingClientRect(); return r.top <= 1 && r.bottom > 0 ? r.bottom : 0; };
for (const [id, sign] of [['step-up', -1], ['step-down', 1]]) {
  $(id).addEventListener('click', () => {
    if ($(id).getAttribute('aria-disabled') === 'true') return; // nowhere to go
    stepPressed = Date.now();
    scrollBy({ top: sign * stepDistance(innerHeight, frozenHeight()), behavior: reducedMotion.matches ? 'auto' : 'smooth' });
  });
}
let jumpIdle;
// 맨 위로 / 맨 아래로: the arrow leaves the way the page will go and comes back from the other side.
function launch(button, up) {
  if (reducedMotion.matches) return;
  const out = up ? -10 : 10;
  button.querySelector('svg').animate([
    { transform: 'none', opacity: 1 },
    { transform: `translateY(${out}px)`, opacity: 0, offset: 0.4 },
    { transform: `translateY(${-out}px)`, opacity: 0, offset: 0.41 },
    { transform: 'none', opacity: 1 },
  ], { duration: 440, easing: EASE_OUT });
}
addEventListener('scroll', () => {
  if (!jumpQueued) {
    jumpQueued = true;
    requestAnimationFrame(() => placeJump(true));
  }
}, { passive: true });
const glide = () => (reducedMotion.matches ? 'auto' : 'smooth');
$('jump-up').addEventListener('click', () => scrollTo({ top: 0, behavior: glide() }));
// The logo goes back to the main Board: panel conditions and search cleared, picked Products kept, since they are the
// visitor's own setting. A modified click still opens the address in a new tab.
$('home').addEventListener('click', (e) => {
  if (e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  $('search').value = '';
  update({ query: '', ...PANEL_EMPTY });
  scrollTo({ top: 0, behavior: glide() });
});
$('jump-up').addEventListener('click', (event) => launch(event.currentTarget, true));
$('jump-down').addEventListener('click', (event) => launch(event.currentTarget, false));
$('jump-down').addEventListener('click', () => scrollTo({ top: document.documentElement.scrollHeight, behavior: glide() }));

$('guide-btn').addEventListener('click', () => (guideOpen && !$('guide').dataset.leaving ? closeGuide() : openGuide()));
// While the focus is outside a group, its Tab stop rests on a member that can act (restingStop); inside, it follows the focus.
function rest(group) {
  if (group.contains(document.activeElement)) return;
  const members = [...group.querySelectorAll('button')];
  const stop = restingStop(members.map((b) => b.getAttribute('aria-disabled') === 'true'));
  members.forEach((b, n) => { b.tabIndex = n === stop ? 0 : -1; });
}
// Two-button groups take one Tab stop and move by arrows (groupKey, Astryx ButtonGroup): 가−/가+ left and right, with
// Home/End; 한 화면 위로/아래로 up and down only, since Home and End stay the browser's.
function rove(group, keys) {
  const members = [...group.querySelectorAll('button')];
  rest(group);
  group.addEventListener('focusin', (event) => { for (const b of members) b.tabIndex = b === event.target ? 0 : -1; });
  group.addEventListener('focusout', (event) => { if (!group.contains(event.relatedTarget)) setTimeout(() => rest(group)); }); // left on a dimmed end
  group.addEventListener('keydown', (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return; // Alt+arrows: the browser's Back/Forward
    const to = groupKey(event.key, members.indexOf(event.target), members.length, keys);
    if (to < 0) return;
    event.preventDefault();
    members[to].focus();
  });
}
rove(document.querySelector('.sizes'), {});
rove($('step'), { prev: ['ArrowUp'], next: ['ArrowDown'], ends: false });
// 기본|쉬운 설명 answers the arrows as a two-way switch: either arrow picks the other view and takes the focus. Astryx
// SegmentedControl (description): "the selection slides to the new segment, whether a tap, an arrow key or a new value moved it".
$('views').addEventListener('keydown', (event) => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return; // Alt+arrows: the browser's Back/Forward
  const views = ['normal', 'easy'];
  const to = groupKey(event.key, views.indexOf(event.target.id.slice(5)), 2, { ends: false, wrap: true });
  if (to < 0) return;
  event.preventDefault();
  if (views[to] !== defaultView) setDefaultView(views[to]);
  $(`view-${views[to]}`).focus();
});
$('text-down').addEventListener('click', () => setTextIndex(TEXT_STEPS.indexOf(textPct()) - 1));
$('text-up').addEventListener('click', () => setTextIndex(TEXT_STEPS.indexOf(textPct()) + 1));
// The filter lives in the hash, so the skip link moves focus itself instead of rewriting the address.
$('skip-top').addEventListener('click', (event) => {
  event.preventDefault();
  $('board-start').focus();
});
$('skip').addEventListener('click', (event) => {
  event.preventDefault();
  $('all-head').focus();
});
darkQuery.addEventListener('change', pageText);
// Typing redraws the Board on the next frame (it waited 150 ms after each key). Keys that come before that frame, or
// while a slow phone is still drawing, only replace the pending redraw: one redraw per frame at most, with the
// field's text as it then stands, so redraws never queue behind the typing.
let typing;
$('search').addEventListener('focus', () => {
  ensureSearch(true).catch(() => {}); // under way before the first letter
  ensureOthers(); // the Incident counts rank the suggestions
  suggest();
});
$('search').addEventListener('blur', closeSuggest);
// The field's clear (Astryx PowerSearch hasClear): shown while the field holds text, it empties the search only and
// gives the field the focus back; picks and the panel's conditions stay, and so does the saved filter. They go by
// their tokens, 필터 초기화 or 모두 지우기.
$('search-clear').addEventListener('click', () => {
  $('search').value = '';
  // the end lane empties with the field, not in the redraw's View Transition a frame later
  $('search-clear').hidden = true;
  if (!barNarrowed()) $('result-count').hidden = true;
  requestAnimationFrame(setLane); // in the frame that shows the click (as the input handler)
  cancelAnimationFrame(typing);
  document.documentElement.classList.add('vt-search');
  tagsAtOnce = onPhone(); // the phones' row unwraps in this turn: the tags take the tools' line at once
  try {
    update({ query: '' });
    $('search').focus();
  } finally { tagsAtOnce = false; }
  // the focus may not have moved (a tap that kept it), and the redraw's own call comes a frame later: in the next frame's
  // own pass (its getAnimations forced style in the click's task), before the transition takes its old picture
  requestAnimationFrame(() => {
    tagsAtOnce = onPhone();
    try { roleTags(); } finally { tagsAtOnce = false; }
  });
});
$('search').addEventListener('input', (event) => {
  searchTyped = true;
  ensureSearch(true).catch(() => {}); // typing asks again after a failure
  tagsShut = false; // emptied again, the field offers the role tags again
  tagsAtOnce = !event.target.value && onPhone(); // as the clear-all button
  try { suggest(); } finally { tagsAtOnce = false; }
  const narrowed = barNarrowed();
  $('search-clear').hidden = !event.target.value;
  if (!narrowed) $('result-count').hidden = true; // the end lane empties with the field, so the bar does not wrap on it
  requestAnimationFrame(setLane); // in the frame that shows the key, from that frame's own layout, not forced here
  cancelAnimationFrame(typing);
  typing = requestAnimationFrame(() => searchTransition($('search').value));
});
// Typing redraws the Board with the same row-keeping transition, only quicker (index.html, .vt-search). A keystroke
// during one cuts it to its end: a new View Transition skips the running one, so nothing queues. boardTransition
// takes the class off when the last transition ends.
function searchTransition(query) {
  // While the week is still coming (ensureFull) the list cannot answer the words yet (applied): a search that was already
  // on only takes the new words and the tab's name; the week's arrival draws the Board with them, so a slow phone does
  // not draw the same rows again for every key in the meantime. Starting or ending a search still redraws (the 주요 사건
  // block gives way to the answer line).
  if (searchWaits() && !fullFailed && filter.query && query.trim()) {
    update({ query }, false, () => {}, false);
    document.title = `${filter.query} · Patch Ticker`; // as pageText
    return;
  }
  document.documentElement.classList.add('vt-search');
  update({ query });
}
// The keys of Astryx Typeahead: arrows move through the suggestions, Enter picks the one moved to (with none, the typed
// words stay the search), Escape closes the list, Backspace in an empty field takes the last token back. Never while
// an input method is still composing (Korean): its Enter and Backspace belong to the syllable.
$('search').addEventListener('keydown', (event) => {
  if (event.isComposing || event.keyCode === 229) return;
  const input = event.target;
  if (event.key === 'ArrowDown' && !suggested.length && !$('role-tags').hidden) {
    event.preventDefault(); // into the role tags, at the one that holds their Tab stop
    $('role-tags').querySelector('[tabindex="0"]')?.focus();
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    if (!suggested.length) return;
    event.preventDefault();
    moveActive(event.key === 'ArrowDown' ? 1 : -1);
  } else if (event.key === 'Enter' && active >= 0) {
    event.preventDefault();
    pickEntry(suggested[active]);
  } else if (event.key === 'Escape' && suggested.length) {
    event.preventDefault();
    closeSuggest();
  } else if (event.key === 'Escape' && !$('role-tags').hidden) {
    event.preventDefault();
    tagsShut = true;
    roleTags();
  } else if (event.key === 'Backspace' && !input.value && input.selectionStart === 0) {
    barTokens().at(-1)?.[2]();
  }
});
$('bar').addEventListener('click', (event) => { if (!event.target.closest('button, .sg-item')) $('search').focus(); }); // the bar's ground, its count or '+N'
window.addEventListener('resize', placePill);
document.fonts?.ready.then(placePill);
window.addEventListener('hashchange', async () => {
  flushSave(false); // the new address is the filter now: a late write would take an #i= away before it is opened
  filter = loadFilter();
  $('search').value = filter.query;
  render();
  // an #i= link followed on a Board already open opens its row, as one opened with the page does (the load handles a hash
  // that changes before the data is in)
  const id = new URLSearchParams(location.hash.slice(1)).get('i');
  if (!id || !incidents.length) return;
  await wholeFor(id);
  await openLinked();
  saveFilter(); // the address returns to the filter form; the opened row stays open
});

const el = (tag, className = '', textContent = '') => Object.assign(document.createElement(tag), { className, textContent });
// A CVE ID is never cut at its hyphens.
const keepIds = (text) => String(text).split(/(CVE-\d{4}-\d{4,})/).map((part, n) => (n % 2 ? Object.assign(el('span', 'nw', part), { translate: false }) : part));
// A fixed version in its words ("8.3.0 이상"): a browser's page translation turns the words and leaves the version alone.
function versionIn(tag, className, version) {
  const [before, ...after] = TEXT[lang].orNewer(version).split(version);
  const box = el(tag, className);
  box.append(before, Object.assign(el('span', '', version), { translate: false }), after.join(version));
  return box;
}
// The page follows `lang`; source text in another language carries its own lang for screen readers.
const para = (className, text, language = lang) => {
  const p = Object.assign(el('p', className), { lang: language });
  p.append(...keepIds(text));
  return p;
};
// 으로 after a final consonant, 로 after a vowel or ㄹ ("맥으로", "윈도우로", "오픈ssh로").
function ro(word) {
  const code = word.charCodeAt(word.length - 1) - 0xac00;
  return code < 0 || code > 11171 || code % 28 === 0 || code % 28 === 8 ? '로' : '으로';
}

// An opened row's section heading (대처법, 요약, 해당 조건), as the Astryx inspector heads each group (pages/incident-console
// page.tsx: Heading over its content); h4, since the row's own button sits in an h3.
const secHead = (text) => el('h4', 'sec-head', text);

// The facts of an opened row (CVE, score, public date) as label-value pairs, after Astryx MetadataList (label column in
// Secondary Ink, value in Ink). rows: [label, [nodes or strings]].
function factList(rows) {
  const dl = el('dl', 'facts');
  for (const [label, value] of rows) {
    const dd = el('dd');
    dd.append(...value);
    dl.append(el('dt', '', label), dd);
  }
  return dl;
}

// FIRST's EPSS lives in a file of its own, epss/<slug>.json, never in the Incident. Asked once an Incident, the first
// time its row opens (a miss is kept too, so a redraw never asks again); the value joins the facts in place after 점수,
// with no redraw. A failed read draws nothing, no banner.
const epssDocs = new Map(); // id -> the file, null (none or unreadable), or the Promise while it comes
// A CVE ID or a day in these facts never breaks at its hyphens (seen at a phone's width), as the attack line's.
const keepWhole = (text) => String(text).split(/(CVE-\d{4}-\d{4,}|\d{4}-\d{2}-\d{2})/).map((part, n) => (n % 2 ? el('span', 'nw', part) : part));
function epssOf(incident) {
  if (!epssDocs.has(incident.id)) {
    epssDocs.set(incident.id, slug(incident.id).then((s) => getJson(`epss/${s}.json`)).catch(() => null)
      .then((doc) => { epssDocs.set(incident.id, doc); return doc; }));
  }
  return epssDocs.get(incident.id);
}
// riseOnly: a row with a Summary, whose facts are its page's, takes the fact only with a rise (today's score is 세부 정보's).
function withEpss(incident, dl, riseOnly = false) {
  if (!incident.cves.length) return;
  const add = (doc) => {
    const fact = doc && epssFact(incident, doc);
    if (!fact || (riseOnly && !fact[2])) return;
    const dds = [...dl.querySelectorAll(':scope > dd')];
    const after = dds[[...dl.querySelectorAll(':scope > dt')].findIndex((dt) => dt.textContent === TEXT[lang].scoreHead)] || dds[0];
    const value = el('dd');
    // With a rise the value is the badge alone; else today's score alone
    value.append(...(fact[2] ? [epssBadge(fact[2])] : keepWhole(fact[1])));
    const pair = [el('dt', '', fact[0]), value];
    if (after) after.after(...pair);
    else dl.prepend(...pair);
  };
  const known = epssOf(incident);
  if (known instanceof Promise) known.then(add);
  else add(known);
}

// Any other entry is its text as written.
const idMarks = (ids) => ids.flatMap((id, n) => [...(n ? [', '] : []), Object.assign(el('span', 'cve-src', id), { translate: false })]);
function condition(entry, cves) {
  const { ids, text } = conditionIds(entry, cves);
  return ids.length ? [...idMarks(ids), ' ', text] : [entry];
}

// The Distribution table under the Mitigation, folded like a group's other long lists: release
// (linking that distribution's own page for the CVE), package and state, and in a group the CVEs a line holds for when not
// all (the conditions' id mark). The credit line under it, inside the fold: each source linked, its licence where given.
// Only for a row with no Summary yet; an Incident with one has them in 수정 현황 (distroBox).
const linkOr = (url, text) => (/^https?:\/\//i.test(url) ? anchor(url, text, false) : text);
// a later update's notice in its brackets, never broken at its hyphen
const laterNotice = (later) => { const box = el('span', 'nw'); box.append('(', linkOr(later.url, later.notice), ')'); return box; };
function distroFold(incident) {
  const table = distroTable(incident, lang);
  if (!table) return [];
  const t = TEXT[lang];
  const list = el('ul', 'cve-lines');
  list.append(...table.lines.map((l) => {
    const li = el('li');
    const name = el('strong');
    name.append(linkOr(l.url, l.label));
    li.append(name, l.package ? `${l.package} · ${l.state}` : l.state);
    if (l.later) li.append(' ', el('span', 'nw', `· ${t.distroLater}`), ` ${l.later.version} `, laterNotice(l.later));
    if (l.ids.length) li.append(' ', ...idMarks(l.ids));
    return li;
  }));
  const body = el('div');
  body.append(list);
  if (table.credits.length) body.append(creditLine(table.credits));
  const head = el('summary', '', table.title);
  head.append(el('span', 'sr-only', t.newTabAll)); // said once for the table, not after each of its links
  return [foldable(el('details', 'models'), head, body)];
}

// Under 대처법, the one official notice's link, or a jump to this row's 참고 자료 (a button: the Board's address is its
// state, so no #refs)
function officialLine(incident) {
  const o = officialNotice(incident, lang);
  if (!o) return [];
  const line = para('official', '');
  if (o.url) line.append(anchor(o.url, `${TEXT[lang].lead.advisory} · ${host(o.url)}`));
  else {
    const jump = Object.assign(el('button', 'refs-jump', WORDS[lang].officialMany(o.n)), { type: 'button' });
    jump.addEventListener('click', () => jump.closest('.details')?.querySelector('[data-refs]')?.scrollIntoView({ block: 'start' }));
    line.append(jump);
  }
  return [line];
}

function summary(incident) {
  const s = incident.summary[lang];
  const cves = incident.cves;
  const parts = [...(oneLine(s) ? [para('one-line', oneLine(s))] : []), secHead(TEXT[lang].mitigation), ...todoParts(incident), ...officialLine(incident)];
  parts.push(secHead(TEXT[lang].aboutHead), para('summary', s.summary), ...fixSection(incident));
  // One condition stays on its line; several are a list ("팩스·SMS" has its own dot, so " · " between them misread).
  if (s.conditions.length) parts.push(secHead(TEXT[lang].conditions));
  if (s.conditions.length === 1) {
    const line = para('conditions', '');
    line.append(...condition(s.conditions[0], cves));
    parts.push(line);
  }
  if (s.conditions.length > 1) parts.push(...foldedConditions(s.conditions.map((c) => { const li = el('li', ''); li.append(...condition(c, cves)); return li; })));
  const note = conditionsNote(incident, s.conditions, lang);
  if (note) parts.push(para('cond-note', note));
  return [...parts, ...detailSection(incident)];
}

// 대처법 in the Normal view: board.mjs todoBlocks in the Board's own parts (a command with its copy button, the fixed
// versions' table with its fold), its words TODO's and WORDS's, never the Easy view's.
function todoParts(incident) {
  const t = TEXT[lang];
  // Four or more fixed lines as an aligned list. Beside a folded one the mitigation spells out the same versions
  // (Microsoft: 17 of them), so it steps down a weight rather than set ten bold lines.
  const more = Boolean(fixTable(incident.summary)?.more);
  return todoBlocks(incident, lang).flatMap((b) => {
    if (b.table) return fixList(b.table, `normal:${incident.id}`, t.fixesCount(b.table.rows.length)); // Its count
    if (b.fixes) {
      const list = el('ul', 'fixes');
      for (const f of b.fixes) {
        const li = el('li', '');
        li.append(el('strong', '', f.for), ' ', versionIn('span', 'ver', f.version));
        list.append(li);
      }
      return [list];
    }
    if (b.code && b.shell) return [commandLine(b.code)];
    if (b.code) { // a config line: no copy button that invites pasting it into a terminal
      const line = el('p', 'command');
      line.append(Object.assign(el('code', '', b.code), { translate: false }));
      return [line];
    }
    if (b.list) {
      const list = el('ul', 'devices');
      list.append(...b.list.map((d) => el('li', '', d)));
      return [list];
    }
    return [para(b.cls === 'mitigation' && more ? 'mitigation listing' : b.cls || '', b.p)];
  });
}

// 세부 정보 in the Normal view: board.mjs detailParts, the Incident page's sentences, drawn at once with what is known
// and again in place when the row's EPSS file and the CWE names table come (a first opening; both are kept).
let cweTable = null;
let cweAsked = null;
// web/cwe-names.mjs (130 ids), asked the first time a row opens, never with the Board's first load; a failed load leaves
// every id named by the record's English text
const ensureCwe = () => (cweAsked ||= import('./cwe-names.mjs').then((m) => { cweTable = m.CWE_NAMES; }, () => { cweTable = {}; }));
const RUN_TAGS = { strong: ['strong', ''], judge: ['strong', 'judge'], nw: ['span', 'nw'], en: ['span', ''], pct: ['span', 'pct'] };
const runNodes = (runs) => runs.map((x) => {
  if (typeof x === 'string') return x;
  if (x.tag === 'bar') { // A band's bar, its width the share (the number beside it says it)
    const bar = el('span', 'bar');
    bar.setAttribute('aria-hidden', 'true');
    bar.style.setProperty('--share', String(Number(x.share)));
    return bar;
  }
  const node = el(...RUN_TAGS[x.tag]);
  if (x.tag === 'en') node.lang = 'en';
  if (x.tag === 'nw') node.translate = false; // an id, a day or a version: page translation leaves it (edge/page.mjs RUN_TAGS)
  node.append(...runNodes(x.kids));
  return node;
});
const withRuns = (node, runs) => { node.append(...runNodes(runs)); return node; };
// 수정 현황's distribution groups (board.mjs distroUnit), as the Incident page draws them, each group a fold with the
// Board's fold motion when they fold.
function distroBox(d) {
  const t = TEXT[lang];
  const box = el('div', 'distro');
  box.append(el('span', 'sr-only', t.newTabAll)); // said once for the groups' links, not after each
  d.groups.forEach((g) => {
    const line = [g.name, ...(g.state ? [' ', el('span', 'dg-state', `· ${g.state}`)] : [])];
    const rows = el('dl', d.several ? 'dg-rows multi' : 'dg-rows');
    for (const r of g.rows) {
      const dt = el('dt');
      dt.append(linkOr(r.url, r.label));
      const dd = withRuns(el('dd', r.cls), r.state);
      // The " · " with its words and the notice in its brackets each unbroken, as the page's row.
      if (r.later) dd.append(' ', el('span', 'nw', `· ${t.distroLater}`), ' ', ...runNodes(r.later.version), ' ', laterNotice(r.later));
      if (r.ids.length) dd.append(' ', ...idMarks(r.ids));
      rows.append(dt, dd);
    }
    if (!d.fold) {
      const name = el('p', 'dg-name');
      name.append(...line);
      box.append(name, rows);
      return;
    }
    const head = el('summary');
    head.append(...line);
    const fold = el('details', 'models dg');
    fold.open = g.open;
    box.append(foldable(fold, head, rows));
  });
  if (d.credits.length) box.append(creditLine(d.credits));
  return box;
}
// The credit line under the groups and in the old fold alike, as the page draws it (edge/page.mjs distroGroups). Each
// source with its licence is one unit, kept whole where it fits a line, the licence bound to its brackets; the " · "
// before a source opens its unit, so a unit that starts a line carries it into the strip board.css clips (.credits
// .cr): never last on a line, and not seen first.
function creditLine(credits) {
  const line = el('span', 'cr');
  credits.forEach((c, n) => {
    const unit = el('span', 'src');
    unit.append(n ? el('span', 'sep', ' · ') : `${TEXT[lang].distroSources} `, linkOr(c.url, c.name));
    if (c.licence) {
      const licence = el('span', 'nw');
      licence.append('(', linkOr(c.licenceUrl, c.licence), ')');
      unit.append(' ', licence);
    }
    line.append(unit);
  });
  const p = el('p', 'credits');
  p.append(line);
  return p;
}
// A table and the attack's list, as the Incident page draws them (edge/page.mjs detailTable, detailList): past `open`
// rows the rest in a second table under a fold, its head out of sight.
function detailTable(b) {
  const table = (caption, list, headCls) => {
    const box = el('table', `detail-table ${b.cls}`);
    if (caption) box.append(el('caption', '', caption));
    const head = el('thead', headCls);
    const line = el('tr');
    line.append(...b.cols.map((c) => el('th', '', c)));
    head.append(line);
    const body = el('tbody');
    for (const [first, ...rest] of list) {
      const tr = el('tr');
      tr.append(withRuns(el('th'), first), ...rest.map((c) => withRuns(el('td'), c)));
      body.append(tr);
    }
    box.append(head, body);
    return box;
  };
  if (b.open >= b.rows.length) return [table(b.caption, b.rows, '')];
  const rest = el('div', 'table-rest');
  rest.append(table('', b.rows.slice(b.open), 'vh'));
  return [table(b.caption, b.rows.slice(0, b.open), ''), foldable(el('details', 'models table-more'), el('summary', '', b.rest), rest)];
}
function detailList(b) {
  const list = el('dl', 'metrics');
  for (const [k, v] of b.rows) list.append(el('dt', '', k), withRuns(el('dd'), v));
  return [el('p', 'dl-head', b.head), list];
}
const detailBlocks = (blocks) => blocks.flatMap((b) => {
  if (b.distro) return distroBox(b.distro);
  if (b.table) return detailTable(b.table);
  if (b.dl) return detailList(b.dl);
  if (!b.ul) return withRuns(el('p', 'detail-text'), b.p);
  const list = el('ul', 'detail-list');
  list.append(...b.ul.map((x) => withRuns(el('li'), x)));
  return list;
});
// 수정 현황 under 요약, drawn once: nothing in it waits for the EPSS file or the CWE table
function fixSection(incident) {
  const fix = detailParts(incident, lang).find((g) => g.key === 'fix');
  if (!fix) return [];
  const group = el('div', 'detail-group');
  group.append(...detailBlocks(fix.blocks));
  return [secHead(fix.label), group];
}
function detailSection(incident) {
  const box = el('div', 'detail-box');
  const draw = () => {
    const epss = epssDocs.get(incident.id);
    const groups = detailParts(incident, lang, epss instanceof Promise ? null : epss ?? null, cweTable).filter((g) => g.key !== 'fix');
    box.replaceChildren(...(groups.length ? [secHead(WORDS[lang].detail.head)] : []), ...groups.map((g) => {
      const group = el('div', 'detail-group');
      group.append(el('h5', 'detail-label', g.label), ...detailBlocks(g.blocks));
      return group;
    }));
  };
  const waits = [];
  if (incident.cves.length && epssOf(incident) instanceof Promise) waits.push(epssDocs.get(incident.id));
  if (!cweTable) waits.push(ensureCwe());
  draw();
  if (waits.length) Promise.all(waits).then(draw);
  return [box];
}

// One CVE's own score (점수 대기 when the Pipeline keeps scores per CVE but has none for it; nothing on older data, whose
// ring is the only score) and 악용 발생 with its source: the KEV catalogue, else the source reporting the attacks.
function cveMarks(incident, cve, note = true) {
  const t = TEXT[lang];
  const out = [];
  if (incident.cve_scores) {
    const score = cveScore(incident, cve);
    out.push(el('span', 'cve-src', score == null ? t.unratedWhy : `CVSS ${score.toFixed(1)}`));
  }
  const hit = cveExploit(incident, cve);
  if (hit) {
    const mark = el('span', 'cve-src');
    const a = anchor(hit.url, hit.kind === 'kev' ? t.kevSource : host(hit.url), note);
    // Astryx Link, Best Practices: "Don't: Set `label` on text links; `aria-label` prevents assistive technology from reading the actual link content."
    if (!note) a.prepend(el('span', 'sr-only', `${cve} ${t.kevReason}: `));
    mark.append(el('span', 'kev', t.kevReason), ' ', a);
    out.push(mark);
  }
  return out.flatMap((part, n) => (n ? [' · ', part] : [part]));
}

// One release's CVEs grouped into one Incident: the Normal view names what each one does, from the Summary's
// Korean/English lines, else each CVE record's own description (English) until the Summary comes; every CVE of a
// group, each linked once (the fold of ids went).
function cveList(incident) {
  const lines = cveRows(incident, lang);
  if (!lines.length) return [];
  const item = (line) => {
    const li = el('li');
    const id = Object.assign(el('strong'), { translate: false });
    id.append(anchor(cveUrl(line.cve), line.cve, false));
    li.append(id, ...(conditionPending(incident, line.cve, lang) ? [' ', el('span', 'orig nw', WORDS[lang].conditionPending)] : []), ...(line.text ? [' ', line.text] : []));
    const marks = cveMarks(incident, line.cve, false);
    if (marks.length) li.append(' ', ...marks);
    const own = incident.cve_links?.[line.cve] || [];
    if (own.length) {
      const src = el('span', 'cve-src');
      const many = (kind) => own.filter((l) => l.kind === kind).length > 1; // two advisories read 공지 1 · 공지 2
      const seen = {};
      own.forEach((l, n) => {
        seen[l.kind] = (seen[l.kind] || 0) + 1;
        const name = TEXT[lang].linkKind[l.kind] || host(l.url);
        const a = anchor(l.url, many(l.kind) ? `${name} ${seen[l.kind]}` : name, false);
        a.prepend(el('span', 'sr-only', `${line.cve} `)); // Astryx Link, Best Practices: "Don't: Set `label` on text links; …" (as above)
        src.append(...(n ? [' · '] : []), a);
      });
      li.append(' ', src);
    }
    return li;
  };
  const list = el('ul', 'cve-lines');
  list.append(...lines.slice(0, 3).map(item));
  const head = para('cve-lines-head', TEXT[lang].cveLines(lines.length));
  head.append(el('span', 'sr-only', TEXT[lang].newTabAll)); // said once for the list, not after each of its links
  const out = [head, list];
  if (lines.length > 3) {
    const fold = el('details', 'models');
    const rest = el('ul', 'cve-lines');
    rest.append(...lines.slice(3).map(item));
    const label = el('summary', '', TEXT[lang].moreLines(lines.length - 3));
    out.push(foldable(fold, label, rest, (on) => { label.textContent = on ? TEXT[lang].foldLess : TEXT[lang].moreLines(lines.length - 3); }));
    // the searched CVE in the folded part: the fold comes open, so its painted id is in sight (markSearch)
    const searched = searchedCve(filter.query, incident, lang)?.cve;
    if (searched && lines.slice(3).some((l) => l.cve === searched)) { fold.open = true; label.textContent = TEXT[lang].foldLess; }
  }
  return out;
}

// Until the Summary arrives the row's title is the quick title, else the Brief; the panel is the same in both views:
// the note, then the source's own line under its label, then the links.
const briefNote = (incident) => {
  const source = para('brief-src', '');
  source.append(el('span', 'orig', TEXT[lang].originalEn), ' ');
  source.append(Object.assign(el('span', '', incident.brief.text), { lang: 'en' })); // the source's own words, not the quick title
  return [para('preparing', TEXT[lang][briefMarker(incident)]), source];
};

// One or two CVE IDs on a line, each kept whole ("CVE-2026-" never ends a line).
function idLine(cves) {
  const p = para('cve-line', '');
  if (cves.length > 2) {
    const head = cveHead(cves);
    p.append(Object.assign(el('span', 'nw', head.id), { translate: false }), TEXT[lang].moreCves(head.more));
  } else cves.forEach((cve, n) => p.append(...(n ? [', '] : []), Object.assign(el('span', 'nw', cve), { translate: false }))); // Never broken at a hyphen
  return p;
}

// The Lead mention is always the rule-based one, never the model's pick.
function leadLine(incident) {
  const lead = el('p', 'lead');
  // Named by what it is, then where.
  const kind = incident.mentions.find((m) => m.url === incident.brief.lead)?.kind;
  const words = TEXT[lang].lead;
  lead.append(anchor(incident.brief.lead, `${words[kind] || words.other} · ${host(incident.brief.lead)}`));
  return lead;
}

// A command from a source, shown as is, with a button that copies exactly the text shown (COPY_ICON: web/board.mjs,
// the Incident page's command box draws the same button).
function commandLine(text) {
  const p = el('p', 'command');
  const code = Object.assign(el('code', '', text), { translate: false });
  const button = Object.assign(el('button', 'copy'), { type: 'button' });
  faces(button, COPY_ICON, TEXT[lang].copy);
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      // A stamp: the button says 복사됨 with a check and the command lights up, then both settle back.
      stampFace(button, () => p.classList.remove('stamped'));
      p.classList.add('stamped');
    } catch {
      getSelection().selectAllChildren(code); // clipboard blocked: select it for a manual copy
      stampFailed(button);
      // Astryx CodeBlock, Props, onCopyError: "The copy button shows a cross and is named and announced as "Failed to copy value to clipboard."" (ours: said, the selection shown)
      $('announce').textContent = TEXT[lang].copyFailed;
    }
  });
  p.append(code, button);
  return p;
}

// A config line, not a shell command: no copy button that invites pasting it into a terminal, and a warning.
// file: the config file a source names for it ("/etc/ssh/sshd_config"), else the reader is told only "the config file".
function settingLine(text, file = '', cls = 'action') {
  const t = TEXT[lang];
  const e = WORDS[lang].easy; // the Easy view's own lines (only easyAnswer calls this)
  const p = el('p', 'command');
  p.append(Object.assign(el('code', '', text), { translate: false }));
  const caution = para('caution', '');
  caution.innerHTML = WARN;
  caution.append(el('span', '', t.caution));
  return [para(cls, typeof file === 'string' && file ? e.settingIn(file) : e.setting), p, caution];
}

// product: the row's first Product, so an update line says what to update ("OpenEMR 8.3.0 이상으로"). library: a part
// built into other programs (isLibrary), whose version the reader cannot see on any screen. key: the row's id in its
// view, so a shown fixed-version list stays shown through a redraw (fixList).
function easyAnswer(s, cve = '', product = '', library = false, key = '', partly = false) {
  const t = TEXT[lang];
  const e = WORDS[lang].easy; // the Easy view's own lines (TEXT[lang].easy is the view's name)
  const action = actionOf(s);
  const parts = []; // the plain sentence is already the row's second line
  // Product lines with their own fixed versions (SonicWall Gen7 7.3.4-7013, Gen8 8.2.3-8015): one line each, and the
  // long model list folded away under them. From four lines on, the aligned list.
  const fixes = usableFixes(s);
  const table = fixTable(s);
  if (table) parts.push(para('action', fixesLead(s, lang)), ...fixList(table, key));
  else if (fixes.length > 1) {
    const list = el('ul', 'fixes');
    for (const f of fixes) {
      const li = el('li', '');
      li.append(el('strong', '', f.for), ' ', versionIn('span', 'ver', f.version));
      list.append(li);
    }
    parts.push(para('action', e.fixesIntro), list);
  } else {
    const where = s[lang].command_for; // "Alpine 리눅스라면": the command is for one system only
    // A command for one system only: everyone else (OpenWrt, Buildroot…) still gets the version to reach, first.
    const others = action.kind === 'command' && where && s.fixed && !fixes.length;
    if (others) parts.push(para('action', e.version(s.fixed, product)));
    if (action.kind === 'command') parts.push(...(isShellCommand(action.command) ? [para(others ? 'step' : 'action', where ? e.commandFor(where) : e.command), commandLine(action.command)] : settingLine(action.command)));
    if (action.kind === 'version') parts.push(para('action', e.version(action.fixed, product)));
    // No fixed version, command or devices: the Summary's plain action sentence; Summaries made before it existed fall
    // back to the normal advice ("run newer than 7.3.3-7015"), else say we have not confirmed one.
    if (action.kind === 'none') parts.push(para('action', s[lang].easy_action || s[lang].mitigation || t.noneEasy));
    if (action.kind === 'devices') {
      const list = el('ul', 'devices');
      list.append(...action.devices.map((d) => el('li', '', d)));
      parts.push(para('action', easyLine(e.devices)), ...(action.devices.length > MANY_DEVICES ? [] : [list]));
      // partly fixed: "fixed in X" would say X fixes all of it, against the label 일부만 수정
      if (action.fixed && !partly) parts.push(para('fixed', e.fixedIn(action.fixed)));
    }
  }
  // A version to compare with: one line on where to look, not a how-to.
  const versionToCheck = fixes.length > 1 || action.kind === 'version' || (action.kind === 'devices' && action.fixed)
    || (action.kind === 'command' && s[lang].command_for && s.fixed && !fixes.length);
  if (versionToCheck) parts.push(para('hint', library ? t.libraryHelp : t.versionHelp(cve)));
  if (action.stopgap) parts.push(para('stopgap', e.stopgap), ...(isShellCommand(action.stopgap) ? [commandLine(action.stopgap)] : settingLine(action.stopgap, s.stopgap_file, 'step')));
  // The step the stopgap needs to take effect ("바꾼 뒤 sshd를 다시 시작하세요."), when a source says it.
  if (action.stopgap && s[lang].stopgap_then) parts.push(para('step', s[lang].stopgap_then));
  return parts;
}

// Fix lines that name their own models (SonicWall Gen7: TZ270, TZ370...), so the reader finds their model under its line.
const fixLines = (s) => (Array.isArray(s.fixes) ? s.fixes : []).filter((f) => typeof f?.for === 'string' && f.for
  && Array.isArray(f.devices) && f.devices.length && f.devices.every((d) => typeof d === 'string'));

// A long list of affected models, folded: the reader opens it only to find their own model. With fix lines, the models
// sit under their line's name, and any model no line names comes last.
function modelList(models, lines = []) {
  const box = el('details', 'models');
  const list = el('ul', lines.length ? 'lines' : '');
  const plain = (names) => names.map((m) => el('li', '', m));
  if (lines.length) {
    const named = new Set(lines.flatMap((f) => f.devices));
    for (const f of lines) {
      const li = el('li', '');
      const sub = el('ul', '');
      // Under "SonicWall Gen7" the models drop the vendor they share with it: "TZ 270", not "SonicWall TZ 270" 22 times.
      const vendor = `${f.for.split(' ')[0]} `;
      sub.append(...plain(f.devices.map((d) => (d.startsWith(vendor) && d.length > vendor.length ? d.slice(vendor.length) : d))));
      li.append(el('strong', '', f.for), sub);
      list.append(li);
    }
    list.append(...plain(models.filter((m) => !named.has(m))));
  } else list.append(...plain(models));
  return foldable(box, el('summary', '', TEXT[lang].models(models.length)), list);
}

// The conditions of either view: CONDITIONS_OPEN in view, the rest folded, as the Incident page.
function foldedConditions(items) {
  const list = (part) => { const ul = el('ul', 'cond-list'); ul.append(...part); return ul; };
  if (items.length <= CONDITIONS_OPEN) return [list(items)];
  const more = WORDS[lang].conditionsMore(items.length - CONDITIONS_OPEN);
  const label = el('summary', '', more);
  return [list(items.slice(0, CONDITIONS_OPEN)),
    foldable(el('details', 'models'), label, list(items.slice(CONDITIONS_OPEN)), (on) => { label.textContent = on ? TEXT[lang].foldLess : more; })];
}

// A folded list in an opened row opens and shuts with the row's own fold: the browser would snap it. Enter and Space on
// a summary click it, so the keyboard takes the same path. onSwitch(opening) runs at the press (a label swap).
function foldable(box, summary, body, onSwitch = () => {}) {
  summary.addEventListener('click', (event) => {
    event.preventDefault();
    const opening = !box.open || Boolean(box.dataset.closing); // clicked while closing: open again
    delete box.dataset.closing;
    onSwitch(opening);
    if (opening) {
      box.open = true;
      fold(body, true);
    } else {
      box.dataset.closing = '1';
      fold(body, false, () => { if (box.dataset.closing) box.open = false; delete box.dataset.closing; });
    }
  });
  box.append(summary, body);
  return box;
}

// The row's start: the rule-based Risk word as a ring sign in its colour (both views, all three levels).
function riskCell(incident) {
  const level = riskLevel(incident);
  const easy = defaultView === 'easy';
  // In both views the risk word is a sign (index.html, .loud), in the same words. Not rated yet: 참고 is only the level
  // for now, not a low score; its sign is dashed like the empty score ring, and 점수 대기 sits under it like 악용 발생, one
  // word in both views.
  const pending = !isExploited(incident) && !cvssRating(incident.cvss);
  const cell = el('span', `c-risk risk-${level} loud${pending ? ' unrated' : ''}`);
  cell.append(el('b', 'word', TEXT[lang].levels[level]));
  // Why it is this high when the score alone would not say so: exploited (KEV, or attacks its sources report) lifts it to the top level.
  // The space keeps screen readers from running the two words together ("긴급악용 발생"); flex hides it on screen.
  if (isExploited(incident)) cell.append(' ', el('small', 'why kev', (easy && TEXT[lang].kevReasonEasy) || TEXT[lang].kevReason));
  else if (pending) cell.append(' ', el('small', 'why unrated', pendingWhy(incident, TEXT[lang])));
  return cell;
}

// The ring's drawing: parsed once, then copied, not parsed again for every row of every redraw (a function, so the first
// render, which runs above this line, can call it).
function ringSvg() {
  ringSvg.svg ||= Object.assign(document.createElement('template'), {
    innerHTML: '<svg viewBox="0 0 40 40" aria-hidden="true"><circle class="track" cx="20" cy="20" r="17" pathLength="1"/><circle class="arc" cx="20" cy="20" r="17" pathLength="1"/></svg>',
  }).content.firstChild;
  return ringSvg.svg.cloneNode(true);
}
// CVSS in both views: a ring filled to the score out of 10 with the number inside, coloured by its rating.
// "Exploited" is said once, under the risk word.
function scoreCell(incident) {
  const t = TEXT[lang];
  const cell = el('span', 'c-score');
  const rating = cvssRating(incident.cvss);
  if (!rating) {
    // No score yet: a quiet dash, not an empty ring or the same words down the Board; the meaning is in the
    // tooltip and for screen readers.
    const ring = Object.assign(el('span', 'gauge unrated', '—'), { title: t.unrated });
    ring.setAttribute('role', 'img');
    ring.setAttribute('aria-label', t.unrated);
    cell.append(ring);
    return cell;
  }
  const gauge = el('span', `gauge sev-${rating}`);
  gauge.setAttribute('role', 'img');
  // In a group the score names the CVE it belongs to (tooltip and screen readers only, the row has no room).
  const top = scoreCve(incident);
  const named = top ? ` · ${t.scoreOf(top)}` : '';
  gauge.setAttribute('aria-label', `CVSS ${incident.cvss}${named}`); // the risk word is the one severity word
  gauge.style.setProperty('--fill', Math.min(incident.cvss, 10) / 10);
  gauge.append(ringSvg());
  gauge.title = `CVSS ${incident.cvss.toFixed(1)}${named}`;
  gauge.append(el('b', 'num', incident.cvss.toFixed(1)));
  // The ring alone: the risk word is the one severity word, and the reading guide names the ring.
  cell.append(gauge);
  return cell;
}

// The Incident's own title: the Summary's, else the Brief marked as source text (English).
function describe(incident) {
  const t = TEXT[lang];
  if (incident.summary?.[lang].title) return [incident.summary[lang].title]; // empty for some news replies
  if (incident.quick_title?.[lang]?.title) return [incident.quick_title[lang].title]; // titles first, Summary later
  const brief = Object.assign(el('span', '', incident.brief.text), { lang: 'en' });
  return t.original ? [el('span', 'orig', t.original), ' ', brief] : [brief];
}

// A station sign: in the normal view the CVE ID is the bold name and the title the line under it. The
// Easy view leads with the plain headline over the one plain sentence; with no Summary yet, or no CVE
// yet, the title leads and the CVE line goes under it.
function titleCell(incident, vendor = '') {
  const t = TEXT[lang];
  const cell = el('span', 'c-title');
  const head = cveHead(incident.cves);
  const id = el('span', head ? 'cve' : 'cve none');
  if (head) {
    id.append(Object.assign(el('span', '', head.id), { translate: false })); // a page translation leaves the id alone, not the words after it
    if (head.more) id.append(el('span', 'cve-more', t.moreCves(head.more)));
    id.title = incident.cves.join(', ');
  } else id.append(t.noCve);
  const name = el('strong', 'title');
  const line = el('small', 'sub');
  const s = incident.summary?.[lang];
  // An Easy headline names its product: the row's first Product, in this language and the other.
  const product = firstProduct(incident, lang);
  // Inside a vendor fold the title names that vendor.
  const led = (title) => (vendor ? vendorLedTitle(title, vendor, product) : title);
  const named = (title) => led(namedHeadline(title, [product, firstProduct(incident, lang === 'ko' ? 'en' : 'ko')].filter(Boolean)));
  if (defaultView === 'easy' && s?.title) {
    name.append(s.easy_title ? named(s.easy_title) : led(s.title)); // Summaries made before 11-08 have no easy_title
    line.append(...keepIds(easyLine(s.easy || s.summary)));
    line.classList.add('say');
  } else if (defaultView === 'easy' && !s?.title) {
    const quick = incident.quick_title?.[lang]?.easy_title;
    // No quick title and no Product to name: the source's own line, not a blank "새 보안 문제".
    name.append(quick ? named(quick) : product ? t.easyBrief(product) : Object.assign(el('span', '', incident.brief.text), { lang: 'en' }));
    // A Summary that failed for good is not "coming": the row says the source is all there is. Plain hint words in
    // the line under the title, not a square tag that reads like 묶음 / 함께 공개.
    line.append(briefMarker(incident) === 'unavailable' ? t.origOnly : t.easyPrepTag);
  } else {
    // Both views lead with what happened: the CVE ID is the line under it.
    name.append(...describe(incident).map((part) => (typeof part === 'string' ? led(part) : part)));
    line.append(id);
    // EPSS rise: a row of board/epss-rises.json says it after its CVE, "· EPSS" and the badge's 16 px cut in one unbroken
    // box centred on the line (board.css .epss-up); hidden with the line once the row opens, where the facts carry the badge
    const badge = epssBadge(listRise(epssRises.find((r) => r.id === incident.id), incident));
    if (badge) {
      const mark = el('span', 'epss-up');
      mark.append(el('span', '', '· EPSS'), badge);
      line.append(' ', mark);
    }
  }
  cell.append(name, line);
  return cell;
}

// A Product's line badge, in the fixed colour of the name it shows (nameLine), so one name is one colour on every
// screen. Callers still pass the Product id as a second argument; it no longer decides the colour.
function lineBadge(name) {
  // A long name wraps inside the pill, never cut; the title repeats it on hover.
  const badge = Object.assign(el('span', 'ln'), { title: name });
  badge.append(el('span', 'ln-t', name));
  if (plainTag(name)) return Object.assign(badge, { className: 'ln plain' }); // a sentence, not a Product: no line
                                                                              // colour
  const { bg, ink } = nameLine(name);
  badge.style.setProperty('--line', bg);
  badge.style.setProperty('--line-ink', ink);
  return badge;
}

// An operating system the software runs on: an outline, not a line colour, so it never reads as the Product.
// Screen readers hear "(OS)" once, after the last one ("Windows macOS Linux (OS) Perl"); sighted readers see the outline.
const osBadge = (name, last = true) => {
  // the same inner label as a line badge, so a closed row can end a long name with "…" (the title gives it whole)
  const badge = Object.assign(el('span', 'ln os'), { title: name });
  badge.append(el('span', 'ln-t', name));
  if (last) badge.append(el('span', 'sr-only', ' (OS)'));
  return badge;
};

// A release group (more than two CVEs fixed together) or a vendor fold: one row standing for several Incidents.
const isGroup = (incident) => (incident.cves?.length || 0) > 2;
// Its tag leads the badge cell: a square-cornered outline in ink, so it never reads as a Product (filled pill) or an
// OS (outlined pill). Each kind of group has its own colour, on its tag and its frame's band: CSS .grp-fold and
// .grp-patch.
const groupTag = () => el('span', 'grp grp-fold', TEXT[lang].groupTag);
// A release group is one Incident (CVEs fixed by one update), not a fold: its own word, so 묶음 풀기 leaves it alone without contradiction.
const patchTag = () => el('span', 'grp grp-patch', TEXT[lang].patchTag);

function tagsCell(incident) {
  const cell = el('span', 'c-tags');
  if (isGroup(incident)) cell.append(patchTag(), ' ');
  const os = new Set(rowPlatforms(incident));
  const keys = lineKeys(incident, lang);
  // Past five tags the row shows four and says how many more (foldTags); opened, the panel's top takes them over (p-side).
  const { shown: names, more } = foldTags(rowTags(incident, lang));
  const lastOs = names.findLastIndex((name) => os.has(name));
  // Spaces between badges keep screen readers from running the names together; the flex row hides them.
  names.forEach((name, n) => cell.append(...(n ? [' '] : []), os.has(name) ? osBadge(name, n === lastOs) : lineBadge(name, keys.get(name))));
  if (more) cell.append(' ', el('span', 'tag-more', TEXT[lang].tagsMore(more)));
  // The patch status ends the cell, a square outline in Secondary Ink: no risk colour, no Product's pill, no group's
  // fill, outside the tags' count
  if (patchWord(incident, lang)) cell.append(' ', el('span', 'fix-tag', patchWord(incident, lang)));
  return cell;
}

const relativeFormats = {}; // one per language: making one per row cost ~17 ms of a redraw at 4x CPU
const relativeFormat = (code) => (relativeFormats[code] ||= new Intl.RelativeTimeFormat(code, { numeric: 'always' }));
const dayFormats = {}; // a day alone's age: 오늘, 어제, 3일 전
const dayFormat = (code) => (dayFormats[code] ||= new Intl.RelativeTimeFormat(code, { numeric: 'auto' }));
// "2시간 전" / "2 hours ago"; the date from 30 days on.
function ago(iso) {
  const age = relativeAge(iso, Date.now());
  return age ? relativeFormat(lang).format(age.value, age.unit) : iso.slice(0, 10);
}

// When the news first broke, in the visitor's time zone: the date over the time; how long ago in the tooltip.
function dateCell(incident) {
  const at = publishedAt(incident);
  const day = publishedDay(incident);
  const time = el('time', 'c-date');
  if (day) {
    // A source that wrote a day alone: that day as written and, where the clock stands, "시각 없음"; its age in whole
    // days, and why.
    time.dateTime = day;
    time.append(el('span', '', day), ' ', el('span', '', TEXT[lang].noTime));
    const age = dayAge(day, new Date());
    time.title = `${TEXT[lang].published} · ${age == null ? day : dayFormat(lang).format(-age, 'day')} · ${TEXT[lang].dayOnly}`;
    return time;
  }
  time.dateTime = at;
  const clock = localTime(at).slice(11); // "19:00 KST": the zone named
  // No source gave a time: the Board's first sighting, said as such, never passed off as the publish time. The space
  // keeps screen readers from reading the date and time as one run; flex hides it on screen.
  time.append(el('span', '', localDay(at)), ' ', el('span', '', incident.published ? clock : TEXT[lang].firstSeenAt(clock)));
  time.title = `${incident.published ? TEXT[lang].published : TEXT[lang].firstSeen} · ${ago(at)}`;
  return time;
}

// A timeline row's value as the page draws it (edge/page.mjs facts): a moment in the visitor's zone, a day alone with
// "시각 없음", a KEV day.
function stepValue(v) {
  if (v.at) return [Object.assign(el('time', '', localTime(v.at)), { dateTime: v.at })];
  if (!v.noTime) return keepWhole(v.day);
  const both = el('span');
  both.append(el('time', 'nw', v.day), ' ', TEXT[lang].noTime);
  return [both];
}

// Both views end with the Lead and every Mention, so links a CVE record gains later show up in either. What to do
// comes first in both views. The Normal panel keeps its small ID, score and date lines on top as a header strip; the
// Easy panel opens on the red line and the action, and keeps those identifiers at its foot. Since 11-19 both open on
// the row's ring and tags, moved down from the header (p-side). Astryx SegmentedControl ("Use for switching between
// 2–5 mutually exclusive views or modes where all options should be visible"; not ToggleButton, which is on or off,
// nor TabList, which navigates), its sm size, hug layout, a label for the group; Left and Right pick the other option
// and take the focus, as the header's switch did. A change keeps the switch, so the selection can slide
// (slideSegment), and redraws what follows .p-top (swapPanel).
function rowViews(incident, onStrip) {
  if (!incident.summary) return []; // a Brief has one panel
  const box = el('div', 'row-views');
  box.setAttribute('role', 'group');
  box.setAttribute('aria-label', TEXT[lang].views);
  for (const view of ['normal', 'easy']) {
    const button = Object.assign(el('button', '', TEXT[lang][view]), { type: 'button' });
    button.setAttribute('aria-pressed', (view === 'easy') === easyRows.has(incident.id));
    button.addEventListener('click', () => {
      if (button.getAttribute('aria-pressed') === 'true') return;
      if (view === 'easy') easyRows.add(incident.id);
      else easyRows.delete(incident.id);
      slideSegment(box, button);
      button.focus({ preventScroll: true });
      swapPanel(box, incident, onStrip);
    });
    box.append(button);
  }
  // landed: the segment paints its own surface again (slideSegment)
  box.addEventListener('transitionend', (event) => {
    if (event.pseudoElement === '::after' && event.propertyName === 'left') box.classList.remove('slid', 'ready');
  });
  // a row closed mid-slide cancels it (a second change retargets it, also a cancel, but the switch is still shown)
  box.addEventListener('transitioncancel', (event) => {
    if (event.pseudoElement === '::after' && !box.checkVisibility()) box.classList.remove('slid', 'ready');
  });
  box.addEventListener('keydown', (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || !['ArrowLeft', 'ArrowRight'].includes(event.key)) return;
    event.preventDefault();
    box.querySelector('[aria-pressed="false"]').click();
  });
  return [box];
}
// Astryx SegmentedControl's selection under a mouse (useSegmentedSelectionMotion.ts, SegmentedSelectionMotion): the
// selected surface travels to the new segment as one layer (the track's ::after, as the header's #views draws its pill,
// placePill, on #views' timing in board.css) and, at rest, the segment paints its own surface again. Only a change
// slides, never a first draw; reduced motion: the surface moves at once, as #views'.
function slideSegment(track, to) {
  const from = track.querySelector('[aria-pressed="true"]');
  const place = (segment) => {
    track.style.setProperty('--pill-x', `${segment.offsetLeft}px`);
    track.style.setProperty('--pill-w', `${segment.offsetWidth}px`);
  };
  const slides = !reducedMotion.matches && from;
  if (slides && !track.classList.contains('slid')) {
    place(from); // measured with the old selection's weight
    track.classList.add('slid');
    void getComputedStyle(track, '::after').left; // the surface drawn at the start before it can travel
    track.classList.add('ready');
  }
  for (const segment of track.querySelectorAll('button')) segment.setAttribute('aria-pressed', segment === to);
  if (track.classList.contains('slid')) place(to); // its new box, with the new weights
}
// A view change in an opened row, as the Board's own: only what follows .p-top, in place, with el.animate, not a View
// Transition (as carryParts says: its overlay pauses the row's own motion, the switch's slide here, and blocks
// clicks). The switch, the searched CVE's line and .p-top stay on screen untouched; the height jumps at the swap.
// Reduced motion: at once. One swap per panel at a time, drawn from the row's view when it runs, so a change asked
// during the fade ends in the view last asked for, and every node after .p-top is replaced: none is left stale.
const pendingSwaps = new WeakSet();
function swapPanel(box, incident, onStrip) {
  const panel = box.closest('.details');
  const top = panel.querySelector(':scope > .p-top');
  const draw = () => {
    pendingSwaps.delete(panel);
    if (!top.isConnected || top.parentElement !== panel) return; // the Board redrew the row meanwhile
    panel.classList.toggle('easy', easyRows.has(incident.id)); // here, or the old words would restyle while they fade
    while (top.nextSibling) top.nextSibling.remove();
    const fresh = details(incident, onStrip);
    const parts = fresh.slice(fresh.findIndex((n) => n.classList.contains('p-top')) + 1);
    top.after(...parts);
    if (!reducedMotion.matches) for (const n of parts) n.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 180, easing: 'ease-out' });
  };
  if (reducedMotion.matches) return void draw();
  if (pendingSwaps.has(panel)) return; // the swap under way draws the view last asked for
  pendingSwaps.add(panel);
  const old = [];
  for (let n = top.nextElementSibling; n; n = n.nextElementSibling) old.push(n);
  // from the opacity shown (a fade-in still running included), so nothing jumps back to full first
  Promise.allSettled(old.map((n) => n.animate([{ opacity: 0 }], { duration: 120, easing: 'ease-in', fill: 'forwards' }).finished)).then(draw);
}
// The Easy view's severity line under its headline, in place of its red lines: attacks at any level; else Score
// pending; else 긴급, with or without public exploit code; else 위험 and 참고 by whether exploit code is public.
function severityLine(incident) {
  const level = riskLevel(incident);
  const key = isExploited(incident) ? 'attack' : riskChoice(incident) === 'pending' ? 'pending' : level === 'highest' ? 'highest'
    : incident.summary.poc_public === true ? `${level}Poc` : level;
  const text = Object.hasOwn(TEXT[lang].easySeverity, key) ? TEXT[lang].easySeverity[key] : '';
  return text ? [para(key === 'attack' ? 'easy-risk kev' : 'easy-risk', text)] : [];
}
// The Easy view's last line: back to the row's Normal view, through its switch's own 기본 button (rowViews).
function backLine() {
  const line = para('easy-back', '');
  const back = Object.assign(el('button', '', TEXT[lang].easyBack), { type: 'button' });
  back.addEventListener('click', () => back.closest('.details')?.querySelector('.row-views button')?.click());
  line.append(back);
  return line;
}
function details(incident, onStrip = false) {
  const t = TEXT[lang];
  const easy = easyRows.has(incident.id) && Boolean(incident.summary);
  const body = !incident.summary ? briefNote(incident) : easy ? easyPanel(incident) : summary(incident);
  // The Normal view of an Incident with a Summary says what its Incident page says (summary and the facts and links
  // below); a Brief's panel, which has no page, stays as it was in both views
  const asPage = !easy && Boolean(incident.summary);
  const head = [];
  // The CVE the visitor searched for, when it is not the Lead, gets one line on top of the card: its own line, score
  // and whether it is attacked. Title and Summary stay the Incident's.
  const searched = searchedCve(filter.query, incident, lang);
  if (searched) {
    const line = para('why-line', `${t.searched(searched.cve)}:`);
    if (searched.text) line.append(' ', searched.text);
    const marks = cveMarks(incident, searched.cve);
    if (searched.exploited === false) marks.push(...(marks.length ? [' · '] : []), t.notExploited);
    if (marks.length) line.append(' · ', ...marks);
    head.push(line);
  }
  const facts = [];
  // Every Incident with a CVE has the same line, as the row header writes it ("CVE-… 외 212건"), so it can be copied;
  // the full list stays in the fold.
  if (incident.cves.length) facts.push([t.cveHead, [...idLine(incident.cves).childNodes]]);
  // The group's score with the CVE it belongs to, in both views. A score a page raised shows both standards' scores
  // there instead, one-CVE Incidents too: "CVSS 9.2(4.0 기준) / CVSS 8.1(3.1 기준) · CVE-…". Every scored row shows its
  // score here, one-CVE rows too.
  const top = scoreCve(incident);
  const pair = scorePair(incident, lang);
  if (pair || Number.isFinite(incident.cvss)) facts.push([t.scoreHead, keepIds([pair || `CVSS ${incident.cvss.toFixed(1)}`, top].filter(Boolean).join(' · '))]);
  // The Lead CVE's Public date, when it is not the day of the Published time.
  if (publicDay(incident)) facts.push([t.publicDate, [publicDay(incident)]]);
  // A Brief has no plain sentence to lead with, so its identifiers stay on top in both views. An Incident with a
  // Summary shows the same facts in both views, in the same place.
  const withSummary = Boolean(incident.summary);
  // Why the row is 악용 발생: the KEV listing, else the source that reports the attacks. A Highlight's strip already says
  // "CISA KEV 등재 <day>" (evidenceCell), so its panel does not say it again unless it names the attacked CVEs of a
  // group; a reporting source stays, as the strip has no link. With the facts on top it is one of them (공격 발생).
  const reason = exploitReason(incident);
  const hit = reason && incident.cves.length > 1 ? exploitedCves(incident) : [];
  let why = null;
  // a Highlight's strip has no ransomware tail: with one, its Normal panel says the row
  if (reason && !(onStrip && reason.kind === 'kev' && !hit.length && !(withSummary && ransomwareKnown(incident)))) {
    why = para('why-line', reason.kind === 'kev' ? t.kevListed : '');
    // the day never breaks at its hyphens; a " · " travels with what follows it, never hanging at a line's end
    if (reason.kind === 'kev' && reason.date) why.append(' ', el('span', 'nw', `· ${reason.date}`));
    if (reason.kind === 'source') why.append(anchor(reason.url, host(reason.url)));
    // In a group, which CVEs are attacked (older data names none).
    if (hit.length) why.append(' ', ...hit.flatMap((cve, n) => [...(n ? [', '] : []), el('span', 'nw', n ? cve : `· ${cve}`)]));
    // the catalog's Known, as 세부 정보 says it, unbroken, as the Incident page's row
    if (withSummary && ransomwareKnown(incident)) why.append(' ', el('span', 'nw', `· ${t.ransomwareTag}`));
    facts.push([reason.kind === 'kev' ? t.kevReason : t.attackSource.replace(/[:：]\s*$/, ''), [...why.childNodes]]);
  }
  if (!withSummary) facts.push(...kevFacts(incident, lang).map(([k, v]) => [k, keepWhole(v)])); // The catalog's ransomware word when Known
  if (!withSummary && patchWord(incident, lang)) facts.push([t.patchHead, [patchWord(incident, lang)]]);
  // A provisional level: the sign says "제조사 등급"; here the sentence with the advisory's link, as the attack source is
  // shown ("제조사 등급: Critical · <host>").
  const rated = provisionalLevel(incident) ? incident.summary.severity_source : '';
  let vendorLine = null;
  if (rated) {
    vendorLine = para('why-line', '');
    vendorLine.append(`${severityWord(incident)} · `, anchor(rated, host(rated)));
    facts.push([t.vendorRating, [...vendorLine.childNodes]]);
  }
  // the timeline's rows, the page's (board.mjs stepRows): 처음 게시 or 처음 확인 too, beside the row's own date, and the KEV
  // step when 공격 발생 does not show its day
  if (withSummary) facts.push(...stepRows(incident, lang).map(([label, v]) => [label, stepValue(v)]));
  const ids = facts.length ? [factList(facts)] : [];
  if (ids.length) withEpss(incident, ids[0], withSummary); // with a Summary only a rise joins the facts (the page's do the same)
  // Opening a row moves its ring and tags from the header down into the panel's top, the tags as working filters, so
  // no one scrolls past a long panel to pick one; they travel there with the fold (carry). They stand straight under
  // their header places from 768px (index.html .p-top), beside the facts, in both views.
  const side = el('div', 'p-side');
  side.append(scoreCell(incident));
  const tags = tagLine(incident);
  if (tags.length) {
    const products = el('div', 'p-prod');
    products.append(el('span', 'p-label', t.tagsHead), ...tags);
    side.append(products);
  }
  const block = el('div', 'p-top');
  block.append(...ids, side);
  head.push(block);
  // DRAFT: the Easy panel's plain headline, its severity line and its one plain sentence, first under the facts (the
  // closed row said them while 쉬운 설명 was the whole Board's view, and the row now keeps its Normal title)
  if (easy) {
    const said = incident.summary[lang];
    const line = el('p', 'easy-line');
    line.append(...keepIds(easyLine(said.easy || said.summary)));
    const box = el('div', 'easy-lead');
    box.append(...(said.easy_title ? [para('easy-title', namedHeadline(said.easy_title,
      [firstProduct(incident, lang), firstProduct(incident, lang === 'ko' ? 'en' : 'ko')].filter(Boolean)))] : []), ...severityLine(incident), line);
    head.push(box);
  }
  // Public exploit code without reported attacks: no sign, a red line, in the Normal view after the summary sentence,
  // as before, so 대처법 still leads; the Easy view says it in its severity line (severityLine).
  if (!easy && incident.summary?.poc_public === true && !isExploited(incident)) {
    body.splice(body.findIndex((n) => n.classList.contains('summary')) + 1, 0, para('kev', t.poc));
  }
  const parts = [...rowViews(incident, onStrip), ...head, ...body];
  // Under the answer, the Board filtered to the row's first Product when it had other Incidents in the last 30 days;
  // same tab, as the address is this page's own filter.
  ensureOthers();
  const elsewhere = productOthers(incident, lang, productCounts);
  const others = [];
  if (elsewhere) {
    const line = para('others', '');
    line.append(Object.assign(el('a', '', t.productOthers(elsewhere.n)), { href: elsewhere.hash }));
    others.push(line);
  }
  if (!asPage && !easy) parts.push(...others); // with a Summary, under 관련 사건 at the foot, as the page; Easy: after
                                               // its links
  if (!easy && !asPage) parts.push(...distroFold(incident)); // Normal view only; with a Summary, 수정 현황's groups
  const list = easy ? [] : cveList(incident); // every CVE's issue in the Normal view
  const mentions = el('ul', 'mentions');
  const lastPart = (url) => {
    try {
      const u = new URL(url);
      return u.searchParams.get('id') || decodeURIComponent(u.pathname.split('/').filter(Boolean).pop() || ''); // cve.org: ?id=CVE-…
    } catch {
      return ''; // a malformed address from a source: the site name stands in
    }
  };
  const linkOf = (m, fallback) => {
    // On the Korean page an English title shows the Summary's Korean line; the original stays in the tooltip.
    const gloss = lang === 'ko' && m.title && (incident.summary?.titles_ko || []).find((g) => g?.url === m.url && typeof g.title === 'string')?.title;
    const link = anchor(m.url, gloss || m.title || fallback);
    if (gloss) link.title = m.title;
    return link;
  };
  const linkedAbove = incident.cves.length > 2; // a group links each CVE record from its CVE list
  // An advisory or write-up is left out only when a drawn CVE line links it; the Easy view draws none.
  const onLines = new Set(easy ? [] : cveLines(incident, lang).flatMap((l) => (incident.cve_links?.[l.cve] || []).map((x) => x.url)));
  // The Incident page's list (board.mjs listedMentions: a group's NVD record kept), and the CVE record of one or two
  // ids no Mention links, which the page links from its facts; here the ids stay text, so they can be copied by a
  // drag
  const records = asPage && incident.cves.length <= 2 ? incident.cves.filter((cve) => !incident.mentions.some((m) => m.url === cveUrl(cve))) : [];
  const listed = easy ? officialRefs(incident, lang) : asPage ? [...listedMentions(incident, lang), ...records.map((cve) => ({ kind: 'cve_record', url: cveUrl(cve), title: cve }))]
    : incident.mentions.filter((m) => !((linkedAbove && m.kind === 'cve_record') || (['advisory', 'writeup'].includes(m.kind) && onLines.has(m.url))));
  // A kind with more links than MENTIONS_SHOWN folds into one line (mentionGroups). Inside, an untitled link is named by the
  // last part of its address (GHSA-xxxx) when its site repeats there, else by its site.
  for (const { kind, list, sites, fold } of mentionGroups(listed)) {
    const label = t.mentionKinds[kind] ?? kind;
    if (!fold) {
      for (const m of list) {
        const item = el('li', '');
        item.append(`${label}: `, linkOf(m, host(m.url)));
        mentions.append(item);
      }
      continue;
    }
    const inner = el('ul', '');
    for (const m of list) {
      const li = el('li', '');
      const repeats = list.filter((x) => host(x.url) === host(m.url)).length > 1;
      li.append(linkOf(m, (repeats && lastPart(m.url)) || host(m.url)));
      inner.append(li);
    }
    const item = el('li', '');
    item.append(foldable(el('details', 'models'), el('summary', '', t.mentionsMany(label, sites, list.length)), inner));
    mentions.append(item);
  }
  // Each Nuclei template's page, named by its file, as the Incident page lists it
  if (asPage) {
    for (const url of nucleiPages(incident)) {
      const item = el('li', '');
      item.append(`${t.nucleiHead}: `, anchor(url, lastPart(url) || host(url)));
      mentions.append(item);
    }
  }
  // The CVE block, 참고 자료 with its counts (board.mjs refsHead), 관련 사건
  const refs = asPage ? [secHead(refsHead(incident, lang))] : [];
  refs.forEach((h) => h.setAttribute('data-refs', ''));
  // The Easy view: the official notices only, then the product's other Incidents, and last a way back to the Normal
  // view, where the CVE IDs, the details and every source are
  if (easy) return [...parts, ...(mentions.childElementCount ? [mentions] : []), ...others, shareLine(incident), backLine()];
  return [...parts, ...list, ...refs, leadLine(incident), mentions, ...(asPage && others.length ? [secHead(WORDS[lang].relatedHead), ...others] : []), shareLine(incident)];
}

// The opened row's 제품 line (at the panel's top since 11-19): each tag as a button that adds its Product or OS to the
// picks (or takes it out again), or searches a device name; only here, since the closed row is one button already. A
// release group's 함께 공개 leads it as on the row, as a mark, not a button. Past five tags the line shows four and a 나머지
// N개 보기 toggle that opens the rest in place (foldTags); a pressed tag always shows with the first ones, so a filter
// in force is never folded away. Opened lines stay open through a redraw.
const openTagLines = new Set();
function tagLine(incident) {
  const t = TEXT[lang];
  const tags = tagFilters(incident, lang);
  if (!tags.length) return [];
  const line = el('div', 'tag-line');
  if (isGroup(incident)) line.append(patchTag());
  const isPicked = (tag) => Boolean(tag.pick) && filter.picks.includes(tag.pick);
  const folded = new Set(tags.slice(foldTags(tags).shown.length).filter((tag) => !isPicked(tag)));
  const rest = [];
  tags.forEach((tag, n) => {
    if (plainTag(tag.name)) { // shown, never a filter
      const plain = lineBadge(tag.name);
      if (folded.has(tag)) rest.push(plain);
      else line.append(plain);
      return;
    }
    const button = Object.assign(el('button', 'tag-btn'), { type: 'button' });
    button.dataset.n = n;
    button.append(tag.kind === 'os' ? osBadge(tag.name, false) : lineBadge(tag.name, tag.pick));
    button.setAttribute('aria-label', t.tagOnly(tag.name));
    const picked = isPicked(tag);
    if (tag.pick) button.setAttribute('aria-pressed', picked);
    button.addEventListener('click', () => {
      if (!tag.pick) $('search').value = tag.query;
      const drawn = tag.pick ? update({ picks: picked ? filter.picks.filter((p) => p !== tag.pick) : [...filter.picks, tag.pick] })
        : update({ query: tag.query });
      // The redrawn row keeps the focus on the same tag (folded away again: on the toggle); gone from the list, the
      // first row or the Board's head takes it.
      drawn.then(() => {
        const find = () => [...document.querySelectorAll('li[data-ids]')].find((x) => x.dataset.ids === incident.id);
        // moved past the redraw's first part (a pick removed brings rows in above it): the owed rows drawn, so it is there
        let li = find();
        if (!li && owed.length) {
          drawNow();
          li = find();
        }
        (li?.querySelector(`.tag-btn[data-n="${n}"]:not([hidden])`) || li?.querySelector('.tag-toggle') || $('highlights').querySelector('button.row')
          || $('board').querySelector('button.row') || $('board-start')).focus({ preventScroll: true });
      });
    });
    if (folded.has(tag)) rest.push(button);
    else line.append(button);
  });
  if (rest.length) {
    const toggle = Object.assign(el('button', 'tag-toggle'), { type: 'button' });
    const show = (on) => {
      toggle.setAttribute('aria-expanded', on);
      toggle.textContent = on ? t.foldLess : t.tagsRest(rest.length);
      for (const button of rest) button.hidden = !on;
    };
    let fades = [];
    toggle.addEventListener('click', () => {
      const on = !openTagLines.has(incident.id);
      if (on) openTagLines.add(incident.id);
      else openTagLines.delete(incident.id);
      // The line moves its height as fold() does, so the rows below glide; a press mid-way turns it from where it stands.
      const from = line.getBoundingClientRect().height;
      line.folding?.cancel();
      fades.forEach((a) => a.cancel());
      show(on); // the focus stays on the toggle
      if (reducedMotion.matches) return;
      const to = line.getBoundingClientRect().height;
      for (const button of rest) button.hidden = false; // closing: they fade inside the shrinking line, hidden at the end
      const timing = { duration: on ? 300 : 240, easing: FOLD_EASE };
      line.style.overflow = 'hidden';
      line.folding = line.animate([{ height: `${from}px` }, { height: `${to}px` }], timing);
      fades = rest.map((button) => button.animate([{ opacity: on ? 0 : 1 }, { opacity: on ? 1 : 0 }], timing));
      line.folding.onfinish = () => {
        line.style.overflow = '';
        line.folding = null;
        show(on);
      };
    });
    show(openTagLines.has(incident.id));
    line.append(toggle, ...rest);
  }
  return [line];
}

let rowCount = 0;

// The Summary's fixed versions from four lines on, one dt/dd pair per line in one grid, so the versions line up. Past
// FIXES_SHOWN lines the whole list folds under the panel's one action, with the panel's own fold motion; whether it
// is open is kept by row and view (key) through every redraw.
const openFixLists = new Set();
function fixList(table, key, head = '') {
  const t = TEXT[lang];
  const list = el('dl', 'fix-list');
  for (const f of table.rows) list.append(el('dt', '', f.for), versionIn('dd', '', f.version));
  if (!table.more) return [...(head ? [para('fix-head', head)] : []), list];
  const box = Object.assign(el('details', 'models fix-fold'), { open: openFixLists.has(key) });
  const label = el('summary', '', head || t.fixesFold(table.rows.length)); // the Normal view's: the page's head with
                                                                           // its count
  return [foldable(box, label, list, (on) => { if (on) openFixLists.add(key); else openFixLists.delete(key); })];
}

// A vendor's bulk push as one line ("IBM 보안 공지 25건 · 최고 9.9"); opened, its rows follow it as ordinary rows.
const openFolds = new Set();

// The fold is drawn as an ordinary row (same risk sign, ring, title, badge and date columns), so it reads as part of
// the list: the gravest member's risk and the highest score, the vendor as its badge, the newest date; the title says
// how many it holds and the line under it names the products. Opened, the fold and its members stand on the panel
// ground (as an opened row's details do) in one list item, members in their own list, and a closing line 〈IBM 묶음 접기〉
// marks where the group ends, so the sort below it is not read as broken. Columns stay aligned.
function foldRows(group) {
  const t = TEXT[lang];
  const opened = openFolds.has(group.fold);
  const members = group.incidents;
  const gravest = members.toSorted((a, b) => RISKS.indexOf(riskLevel(a)) - RISKS.indexOf(riskLevel(b)))[0];
  const top = members.toSorted((a, b) => (b.cvss || 0) - (a.cvss || 0))[0];
  const newest = foldNewest(group);
  const li = el('li', opened ? 'vendor-fold open' : 'vendor-fold');
  li.dataset.ids = members.map((i) => i.id).join(' ');
  if (members.some((i) => fresh.has(i.id))) li.classList.add('fresh');
  li.dataset.vt = rowName(`fold:${group.fold}`);
  const button = Object.assign(el('button', 'row'), { type: 'button' });
  button.dataset.fold = group.fold;
  button.setAttribute('aria-expanded', opened);
  const wp = group.vendor === WORDPRESS; // the WordPress fold: same row, its own words
  const vendor = wp ? t.wpFold : vendorName(group.vendor);
  const foldTitle = wp ? t.wpFoldTitle(members.length) : t.vendorFold(vendor, members.length);
  const listId = `fold-${group.fold.replace(/[^\w-]/g, '-')}`;
  if (opened) button.setAttribute('aria-controls', listId);
  const title = el('span', 'c-title');
  const products = uniqueNames(members.map((i) => firstProduct(i, lang)).filter(Boolean).map((n) => (wp ? pluginName(n) : n)));
  title.append(el('strong', 'title', foldTitle),
    el('small', 'sub', products.slice(0, 3).join(', ') + (products.length > 3 ? ` ${t.moreProducts(products.length - 3)}` : '')));
  const tags = el('span', 'c-tags');
  // Product names are never translated. A vendor named like an OS ("Linux") keeps the OS outline its name has on every row.
  tags.append(groupTag(), ' ', OSES.includes(vendor) ? osBadge(vendor, false) : lineBadge(wp ? 'WordPress' : vendor));
  const chevron = el('i', 'chev');
  chevron.setAttribute('aria-hidden', 'true');
  button.append(riskCell(gravest), title, scoreCell(top), tags, dateCell(newest), chevron);
  const foldRow = () => document.querySelector(`button.row[data-fold="${CSS.escape(group.fold)}"]`);
  const key = `fold:${group.fold}`; // held like a row (holdRow), by the name its li carries
  const placeOf = () => foldRow()?.closest('li').getBoundingClientRect().top;
  // Only this fold's item is drawn again: nothing else on the Board changes with it (the whole Board was, 200 to 300 ms
  // on a slowed phone); then what render() does after the rows.
  const redrawFold = () => {
    // the fold as the last render drew it (a refresh may have drawn the Board again since this row was made)
    const now = drawn.items?.find((x) => x.fold === group.fold);
    const item = foldRow()?.closest('#board > li');
    if (!now || !item) {
      render();
      return placeJump();
    }
    item.replaceWith(...foldRows(now));
    watchFresh();
    placeJump();
    holdRow();
  };
  const toggle = (closing) => {
    const top = placeOf();
    if (closing) {
      // a member open in it closes with it (no motion of its own), its hold let go; a Highlight never folds, so a
      // member keys by its id
      if (members.some((i) => i.id === openRow)) {
        if (held?.key === openRow) letGo();
        openRow = null;
      }
      const body = foldRow()?.closest('li').querySelector(':scope > .fold-body');
      const back = held?.key === key;
      if (back) {
        Object.assign(held, { ms: 240, back: true, at: performance.now(), from: top });
        holdRow();
      }
      const done = () => {
        const was = placeOf();
        openFolds.delete(group.fold);
        redrawFold();
        clearTimeout(announcing);
        $('announce').textContent = t.foldClosed(vendor);
        foldRow()?.focus({ preventScroll: true });
        const now = placeOf();
        if (was !== undefined && now !== undefined) scrollBy(0, now - was); // the redraw's shift (holdRow)
        if (!back) foldRow()?.scrollIntoView({ block: 'nearest' }); // closed from the bottom: bring the row back into view
      };
      return body ? fold(body, false, done) : done();
    }
    openFolds.add(group.fold);
    redrawFold();
    const body = foldRow()?.closest('li').querySelector(':scope > .fold-body');
    foldRow()?.focus({ preventScroll: true });
    held = { key, top, from: top, ms: 300, still: true, at: performance.now() };
    holdRow();
    if (body) {
      fold(body, true, () => { if (held?.key === key) holdRow(); });
      if (!reducedMotion.matches) {
        [...body.querySelectorAll('.fold-members > li')].slice(0, 10).forEach((m, n) => m.animate(
          [{ opacity: 0, translate: '0 -6px' }, { opacity: 1, translate: '0 0' }],
          { duration: 240, delay: 40 + n * 24, easing: EASE_OUT, fill: 'backwards' }));
      }
    }
    clearTimeout(announcing);
    $('announce').textContent = t.foldOpened(vendor, members.length, wp);
  };
  button.addEventListener('click', () => toggle(opened));
  const heading = el('h3', 'row-h');
  heading.append(button);
  li.append(heading);
  if (opened) {
    const list = Object.assign(el('ol', 'fold-members'), { id: listId });
    list.setAttribute('aria-label', foldTitle);
    list.append(...members.map((i) => row(i, false, knownVendor(group.vendor))));
    const end = el('div', 'fold-end');
    const close = Object.assign(el('button', 'btn'), { type: 'button' });
    const up = el('i', 'chev');
    up.setAttribute('aria-hidden', 'true');
    close.append(up, t.foldEnd(vendor));
    close.addEventListener('click', () => toggle(true));
    end.append(close);
    const body = el('div', 'fold-body');
    body.append(list, end);
    li.append(body);
  }
  return [li];
}


// A Highlight's header strip says in a few words why it is 공격 발생; the link stays in the panel (the row is a button).
function evidenceCell(incident) {
  const reason = exploitReason(incident);
  if (!reason) return null;
  const t = TEXT[lang];
  return el('small', 'c-ev', reason.kind === 'kev' ? [t.kevListed, reason.date].filter(Boolean).join(' ') : t.reportedBy(host(reason.url)));
}

// Opening or closing a row carries its ring and tags between the header and the panel's top as one motion with the
// fold (same duration and curve). A ghost, a copy of the header's (the panel clips its own while it folds), travels
// inside the row while the real copies are held invisible by animations, so a finish or a cancel leaves no trace. The
// ring travels whole and hands over on landing, on phones too. The tags move one by one (FLIP, Paul Lewis,
// aerotwist.com/blog/flip-your-animations): each pill of the ghost line slides from where it is seen to its own place
// in the other line, matched by name, so none blinks; a piece only one line has (외 N개, 나머지 N개 보기, a tag past the
// header's four) fades out early or in late, and a pill whose size differs (a name the header cut with "…")
// cross-fades with its real copy at the far end. Not a View Transition (Chrome's modern-web-guidance, same-document
// and scoped-component transitions): it draws snapshots on an overlay over the root, where "any animations will
// appear to be paused" (the fold, the scroll glide in holdRow); the overlay blocks pointer events, so a click could
// not turn the row round mid-way; one runs at a time (the Board's redraws use it); and Element.startViewTransition,
// scoped to the row, is Chrome 147+ only. Reduced motion: no travel, a 200ms cross-fade. starts: where each piece is
// seen before the change (in its ghost when a click turns it round mid-way), from carryStarts. The header's ring and
// tags and the panel's, by index (0 ring, 1 tags); null where one is missing.
function carryParts(button, body) {
  const side = body.querySelector(':scope > .p-top > .p-side');
  return [[button.querySelector(':scope > .c-score'), side?.querySelector(':scope > .c-score')],
    [button.querySelector(':scope > .c-tags'), side?.querySelector('.tag-line')]];
}
// A tag line's shown pieces (a tag button by its pill, which is what both lines show) and the name that pairs them.
const carryPieces = (line) => [...(line?.children || [])].filter((x) => x.getClientRects().length).map((x) => (x.matches('.tag-btn') ? x.firstElementChild : x));
const pieceKey = (x) => x.querySelector(':scope > .ln-t')?.textContent ?? x.className;
function carryStarts(button, body, flights, opening) {
  const [[ring, ringThere], [tags, line]] = carryParts(button, body);
  // a ghost still in flight is where its copy is seen; one that has landed is gone from the page
  const flying = (n) => flights[n]?.ghost.isConnected && flights[n].ghost;
  const pieces = [...carryPieces(opening ? tags : line), ...(flying(1) ? flying(1).children : [])];
  return [(flying(0) || (opening ? ring : ringThere))?.getBoundingClientRect(),
    { box: tags?.getBoundingClientRect(), pieces: new Map(pieces.map((x) => [pieceKey(x), x.getBoundingClientRect()])) }];
}
function carry(li, button, body, opening, starts, flights) {
  flights.forEach((f) => f?.stop());
  const [[ring, ringThere], [tags, line]] = carryParts(button, body);
  if (!ringThere) return []; // no group in the panel (a row still loading): the header keeps its own
  const box = li.getBoundingClientRect();
  const still = reducedMotion.matches;
  const timing = { duration: still ? 200 : opening ? 300 : 240, easing: still ? EASE_OUT : FOLD_EASE, fill: 'forwards' };
  const runs = [];
  const ghosts = [];
  // Every box is read before anything is written: the animations start together at the end (play) and the ghosts are
  // placed once, as each write between two reads made the browser restyle and lay out the row again (a group's dozen
  // pills, a dozen layouts in the tap's frame).
  const plays = [];
  const play = (x, keys) => plays.push([x, keys]);
  // opacity frames as [offset, value]; offsets are of the eased way, so "late" is near the landing place
  const fade = (x, ...frames) => play(x, frames.map(([offset, opacity]) => ({ offset, opacity })));
  const move = ([x, y]) => `translate(${x}px, ${y}px)`;
  const ghostOf = (x, at) => {
    const ghost = x.cloneNode(true);
    for (const y of [ghost, ...ghost.querySelectorAll('[id]')]) y.removeAttribute('id');
    ghost.classList.add('ghost');
    ghost.setAttribute('aria-hidden', 'true');
    Object.assign(ghost.style, { left: `${at.left - box.left}px`, top: `${at.top - box.top}px`, width: `${x.getBoundingClientRect().width || at.width}px`, fontSize: getComputedStyle(x).fontSize });
    return ghost;
  };
  let placed = false;
  const place = () => { // the ghosts' frame, then the ghosts, once
    if (placed) return;
    placed = true;
    li.classList.add('carrying');
    li.append(...ghosts.filter(Boolean));
  };
  const a = starts[0];
  if (ring?.childElementCount && a?.width) {
    const b = (opening ? ringThere : ring).getBoundingClientRect();
    ghosts[0] = ghostOf(ring, a);
    play(ghosts[0], [{ transform: 'none', opacity: 1 }, { transform: still ? 'none' : move([b.left - a.left, b.top - a.top]), opacity: still ? 0 : 1 }]);
    fade(opening ? ring : ringThere, [0, 0], [1, 0]);
    fade(opening ? ringThere : ring, [0, 0], [1, still ? 1 : 0]);
  }
  const { box: was, pieces: seen } = starts[1];
  if (tags?.childElementCount && line && (!opening || was?.width)) {
    // the ghost line stands at the header's place (gone from the layout once open on narrow screens: where it was)
    const ghost = ghostOf(tags, opening ? was : tags.getBoundingClientRect());
    ghosts[1] = ghost;
    place(); // the pills' own places are read from the ghost line below
    const panel = new Map(carryPieces(line).map((x) => [pieceKey(x), x]));
    const same = (p, q) => Math.abs(p.width - q.width) < 1 && Math.abs(p.height - q.height) < 1;
    const shows = new Map(); // a paired pill's ghost seen at the start and at the end (0: its real copy is, cross-fading)
    // Closing below 1024px the header's line comes back into the layout and pushes the panel down in the click's frame:
    // what the panel shows of its own then goes at once rather than step down (the pills fly from where they were seen).
    const pushed = !opening && !was?.width;
    let way = [[0, 0], [0, 0]]; // the last pill's travel: a piece only the header has goes along with it
    [...ghost.children].forEach((g, n) => {
      const key = pieceKey(g);
      const home = g.getBoundingClientRect();
      const now = seen.get(key);
      const there = panel.get(key)?.getBoundingClientRect();
      const off = (r) => [r.left - home.left, r.top - home.top];
      const from = now ? off(now) : way[0];
      const to = opening ? (there ? off(there) : way[1]) : [0, 0];
      let frames;
      if (there) {
        way = [from, to];
        const ends = [now && (pushed || same(now, home)) ? 1 : 0, opening && !same(there, home) ? 0 : 1];
        shows.set(key, ends);
        frames = still ? [[0, ends[0]], [1, 0]] : [[0, ends[0]], [0.1, 1], [0.9, 1], [1, ends[1]]];
      } else if (opening) frames = still ? [[0, 1], [1, 0]] : [[0, 1], [0.4, 0], [1, 0]];
      else frames = still ? [[0, 0], [1, 0]] : [[0, 0], [0.6, 0], [1, 1]];
      const keys = frames.map(([offset, opacity]) => ({ offset, opacity }));
      keys[0].transform = move(from);
      keys.at(-1).transform = move(still ? from : to);
      play(g, keys);
      if (!opening) fade(tags.children[n], [0, 0], [1, still ? 1 : 0]); // the header's own shows when the ghost lands
    });
    // the panel's own: held while its ghost is seen, else shown late (opening) or gone early (closing)
    for (const [key, x] of panel) {
      const ends = shows.get(key);
      if (still) fade(x, [0, opening ? 0 : 1], [1, opening ? 1 : 0]);
      else if (ends?.[opening ? 1 : 0]) fade(x, [0, 0], [1, 0]);
      else if (opening) fade(x, [0, 0], [ends ? 0.9 : 0.6, 0], [1, 1]);
      else fade(x, [0, pushed ? 0 : 1], [ends ? 0.1 : 0.4, 0], [1, 0]);
    }
    // What stands in the pills' way shows once they have passed it and goes before they come: the line's 제품 label, and
    // below 1024px, where the header's line sits above the facts and the panel's under them, the facts.
    const label = line.parentElement.querySelector(':scope > .p-label');
    const facts = line.closest('.p-top').querySelector(':scope > .facts');
    const [f, l, h] = [facts, line, ghost].map((x) => x?.getBoundingClientRect());
    const crossed = f && f.top < Math.max(l.top, h.top) && f.bottom > Math.min(l.top, h.top) && f.left < l.right && f.right > l.left;
    if (!still) for (const [x, go] of [[label, 0.1], [crossed && facts, 0.15]]) if (x) fade(x, ...(opening ? [[0, 0], [0.9, 0], [1, 1]] : [[0, pushed ? 0 : 1], [go, 0], [1, 0]]));
  }
  place();
  for (const [x, keys] of plays) runs.push(x.animate(keys, timing));
  const stop = () => {
    runs.forEach((r) => r.cancel());
    ghosts.forEach((g) => g?.remove());
    if (!li.querySelector(':scope > .ghost')) li.classList.remove('carrying');
  };
  if (!runs.length) return stop() || [];
  runs[0].onfinish = stop;
  return ghosts.map((ghost) => ghost && { ghost, stop });
}

// One board row: a button that opens the details below it, like opening a post. A Highlight is one alert of the
// 주요 사건 band: a header strip (risk sign, 공격 발생 and its evidence, time, chevron) over its title, ring and badges.
function row(incident, pinned, vendor = '') {
  const li = el('li', pinned ? `alert risk-${riskLevel(incident)}` : isGroup(incident) ? 'grouped' : '');
  li.dataset.ids = incident.id;
  if (fresh.has(incident.id)) li.classList.add('fresh');
  // A Highlight's list copy keys apart (rowKey): its own open state and transition name, never a duplicate.
  const key = rowKey(incident, highlightedNow, pinned);
  // A Highlight in the list says so in words under its sign.
  const marked = !pinned && highlightedNow.has(incident);
  li.dataset.vt = rowName(key); // boardTransition names it: the same row before and after a redraw
  const body = Object.assign(el('div', easyRows.has(incident.id) && incident.summary ? 'details easy' : 'details'), { id: `details-${++rowCount}`, hidden: openRow !== key });
  const button = Object.assign(el('button', 'row'), { type: 'button' });
  button.setAttribute('aria-controls', body.id);
  button.setAttribute('aria-expanded', !body.hidden);
  const chevron = el('i', 'chev');
  chevron.setAttribute('aria-hidden', 'true');
  const risk = riskCell(incident);
  const why = pinned && pinReason(incident);
  if (why) risk.append(el('small', 'why', TEXT[lang].why[why]));
  if (marked) risk.append(' ', el('small', 'why pin', TEXT[lang].pinOne)); // part of the row's name, read after its level
  const ev = pinned && evidenceCell(incident);
  const cells = { risk, title: titleCell(incident, vendor), score: scoreCell(incident), tags: tagsCell(incident), date: dateCell(incident), ...(ev ? { ev } : {}) };
  for (const [k, cell] of Object.entries(cells)) cell.id = `${body.id}-${k}`;
  cells.title.querySelector('.title').id = `${body.id}-name`;
  cells.title.querySelector('.sub').id = `${body.id}-sub`;
  // Screen readers hear the bold title and risk as the row's name, the rest as its description, not one long name.
  button.setAttribute('aria-labelledby', `${body.id}-name ${body.id}-risk`);
  button.setAttribute('aria-describedby', `${body.id}-sub ${ev ? `${body.id}-ev ` : ''}${body.id}-score ${body.id}-tags ${body.id}-date`);
  if (pinned) {
    const strip = el('span', 'strip');
    strip.append(cells.risk, ...(ev ? [ev] : []), cells.date, chevron);
    button.append(strip, cells.title, cells.score, cells.tags);
  } else button.append(cells.risk, cells.title, cells.score, cells.tags, cells.date, chevron);
  // Details are built when a row first opens: every closed row's hidden details made 62% of the page's elements, and
  // a phone took half a second to redraw them on a view switch. A row view (rows.json) has no details: a loading line
  // until ensureFull redraws the Board with the full Incident, the load error if that fails; after a failure a redraw
  // shows the error and only opening the row asks again. Its page file (pageOf) here already and drawing the same
  // row: this row is the whole Incident from now on, its panel built and folded as any whole row's. Else the loading
  // line until the page's redraw (wholeCame), or the week's when there is no page; a page that draws the row
  // otherwise is held already (wholeCame), and the row is drawn anew from it.
  const fill = (asked = false) => {
    // a row view older than the week (a day file's) has its page alone: a click asks again after a miss
    const older = Date.parse(incident.first_seen) < Date.parse(weekSince);
    if (asked && older && pageDocs.get(incident.id) === null) pageDocs.delete(incident.id);
    const page = incident.rows ? pageOf(incident) : null;
    if (page && !(page instanceof Promise) && rowShows(page) === rowShows(incident)) {
      incident = page;
      body.replaceChildren(); // the loading line of an earlier opening
    }
    if (!incident.rows) return body.childElementCount || body.append(...details(incident, Boolean(ev)));
    if (!page && (older || (fullFailed && !asked))) return body.replaceChildren(errorBanner());
    body.replaceChildren(para('preparing', TEXT[lang].loading));
    if (page && !(page instanceof Promise)) {
      // held again (a refresh or an older load put a row view back over it): else the redraw would land here for ever
      incidents = incidents.map((i) => (i.id === page.id && i.rows ? page : i));
      return setTimeout(() => holdPlace(() => render(true)));
    }
    Promise.resolve(page).then((doc) => doc || (older ? Promise.reject(new Error('no page')) : ensureFull())).catch(() => { // Astryx Banner, Best Practices: "Announce async outcomes from the transition handler with useAnnounce."
      body.replaceChildren(errorBanner());
      $('announce').textContent = TEXT[lang].loadError;
    });
  };
  // board/others.json came after this panel was built (ensureOthers): it gains its Product's line, as a redraw would draw
  // it; a closed one is emptied, so its next opening builds it anew (fill). A row view waits for ensureFull's redraw.
  body.refill = () => {
    if (!body.isConnected || incident.rows || !productOthers(incident, lang, productCounts)) return;
    if (body.hidden) return body.replaceChildren();
    // the class as a new row sets it: inside the view switch's fade the new view is drawn here, and swapPanel's own draw,
    // which would set it, then finds its .p-top gone
    body.classList.toggle('easy', easyRows.has(incident.id) && Boolean(incident.summary));
    body.replaceChildren(...details(incident, Boolean(ev)));
    if (held) holdRow(); // a panel grown past the window's edge rises (Open and hold)
  };
  let flights = []; // the ring and tags in flight between the header and the panel (carry)
  button.addEventListener('click', () => {
    const opening = openRow !== key;
    const top = li.getBoundingClientRect().top; // where the row stood, to go back to on close (held)
    // The row open elsewhere closes first, through its own button (its aria-expanded, its ring and tags, its fold), where
    // it is: its hold let go, so it does not glide back; this row's hold below keeps it in place meanwhile (holdRow).
    // Its focus stays here and nothing is announced for it. One not drawn (a filter hides it) is only replaced.
    const other = opening && openRow !== null && document.querySelector(`li[data-vt="${rowName(openRow)}"] > h3.row-h > button.row[aria-expanded="true"]`);
    if (other) {
      letGo();
      // laid out, so it closes for real: a list row past the tenth is skipped off the screen at its last height (board.css)
      const item = other.closest('#board > li');
      if (item) item.style.contentVisibility = 'visible';
      other.click();
    }
    // Where the ring and tags are seen now and how tall the header is, before the change moves them.
    const starts = carryStarts(button, body, flights, opening);
    const before = heading.offsetHeight;
    button.setAttribute('aria-expanded', opening);
    if (opening) {
      openRow = key;
      fill(true);
      body.hidden = false;
    } else openRow = null;
    const shift = Math.max(0, opening ? before - heading.offsetHeight : heading.offsetHeight - before);
    flights = carry(li, button, body, opening, starts, flights);
    // the row is held after every box above was read (a ghost flies from where its copy was seen) and before the panel
    // folds, whose full height says whether it fits; once the panel is out it is brought up again, as a row near the
    // Board's end could not rise while the panel was still short
    // closing goes back by the row, not the old scrollY: a row above that changed meanwhile would leave this one elsewhere
    if (opening || held?.key === key) {
      held = opening ? { key, top, ms: 300, still: true } : { ...held, ms: 240, back: true };
      Object.assign(held, { at: performance.now(), from: li.getBoundingClientRect().top });
      holdRow();
    }
    if (opening) foldOrFade(body, true, () => { if (held?.key === key) holdRow(); }, shift);
    else foldOrFade(body, false, () => { // reopened mid-way: stay open
      body.hidden = openRow !== key;
      holdRow(); // a row held below takes the height this one gives up in the same frame (reduced motion: all at once)
    }, shift);
  });
  if (!body.hidden) fill();
  const heading = el('h3', 'row-h');
  heading.append(button);
  li.append(heading, body);
  return li;
}

main();
