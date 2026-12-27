"""Each names a problem that costs a try with the draft kept, never the Summary; on the last try the draft is stored as
it is. Pure."""

import json
import re
from pathlib import Path

from pipeline import records
from pipeline.inputs import CVE_ID, SOURCE_RE
from pipeline.summarizer import sheets
from pipeline.summarizer.attacks import attack_reported, attack_reported_ko
from pipeline.summarizer.checks import input_cves, lang_text, record_affected, version_order
from pipeline.summarizer.numbers import LINE_AFTER, NUMBER_RE, ko_numbers, numbers, tailed

SCHEMA = json.loads((Path(__file__).parent / "texts" / "summary.schema.json").read_text("utf-8"))
AFFECTED_LABEL = "a fixes entry is named after an affected build: "  # retry() gives it its own sentence


# Words the prompt bans from easy (the one-line summary) and the Easy view (easy_title, easy_action, easy_conditions), checked in code because the model still
# slips now and then (11-08: "SonicWall 방화벽 인증 우회 위험"). Keep in step with INSTRUCTIONS; a test checks it.
EASY_BANNED = ("OAuth", "SAML", "MFA", "WSDL", "CGI", "FIPS", "SQL", "API", "hash", "root", "RCE", "SSRF", "injection",
               "buffer", "protocol", "코드 실행", "임의 코드", "권한 상승", "인증 우회", "서비스 거부", "주입", "역직렬화",
               "버퍼 오버플로", "경로 조작", "세션", "토큰", "자격 증명", "취약점 악용")
EASY_FIELDS = ("easy", "easy_title", "easy_action", "easy_conditions")


# The Easy view's words, which `easy` must not use: each as the prompt's `easy` rule names it, and the forms it is
# found by. 털 only as a verb's form ("디지털", "포털"); "hack" not inside "Hacker". Keep in step with INSTRUCTIONS; a test
# checks it.
EASY_VIEW_WORDS = {"해킹": "해킹", "뚫림": "뚫", "뺏김": "뺏", "털림": "털[리려릴림렸]", "엿봄": "엿[보봄볼봐본]",
                   "hack": r"(?<![A-Za-z])hack(?:s|ed|ing|able)?(?![A-Za-z])"}


def easy_view_words(summary):
    """The Easy view's words in each language's `easy`, as (language, word)."""
    return [(lang, word) for lang in ("ko", "en") for word, form in EASY_VIEW_WORDS.items()
            if re.search(form, summary[lang]["easy"], re.I)]


def easy_said(word, where):
    """A banned word written as a word: not \\b, as Hangul is a word character, and not a bare substring either ("RCE" in
    "Datasource", "API" in "capital"; 11-19: CVE-2026-87956's titles were dropped)."""
    return re.search(rf"(?<![A-Za-z]){re.escape(word)}(?![A-Za-z])", where, re.I) if word.isascii() else word in where


def easy_jargon(summary):
    """The banned words in the Easy fields, leaving out a word that is part of a Product's own name: "Perl SQL::Abstract"
    may stay, and so may "Perl CGI" or "CGI.pm" for "CGI for Perl" (11-16: only the whole name was let through, so
    CVE-2026-120631 was rejected again and again for "CGI")."""
    names = " / ".join(n for n in {*summary["products"], *summary["devices"], *summary["ko"]["names"], *summary["en"]["names"]}
                       if isinstance(n, str))  # parse leaves a name that is not text in place
    fields = [summary[lang][field] for lang in ("ko", "en") for field in EASY_FIELDS]
    text = " / ".join(" / ".join(f) if isinstance(f, list) else f for f in fields)  # easy_conditions is a list
    return sorted(word for word in EASY_BANNED if easy_said(word, text) and not easy_said(word, names))


# A setting named in the Easy action, which the rule bans ("Never a path, a setting name, a command"; 12-14:
# CVE-2026-147571 "--enable-ssrf-protection", a re-draw's "$uri"): a variable, an option, a key and its value, text in
# backticks, or a word of the reply's own stopgap, stopgap file or command written as a name ("LoginGraceTime",
# "/etc/ssh/sshd_config").
SETTING_RE = re.compile(r"\$\{?[A-Za-z_]\w*|(?<![\w-])--[A-Za-z][\w-]*|`[^`]+`"
                        r"|(?<![\w.-])[A-Za-z_][\w.-]*\s?=\s?[\w\"'$/-]+(?:\.[\w\"'$/-]+)*", re.A)
NAMED_WORD = re.compile(r"[\w$./=-]*(?:[_$=/]|[a-z][A-Z])[\w$./=-]*", re.A)


def easy_settings(summary):
    """The setting names in each language's Easy action, a product's own name left out (as `easy_jargon` does)."""
    names = " / ".join(n for n in {*summary["products"], *summary["devices"], *summary["ko"]["names"], *summary["en"]["names"]}
                       if isinstance(n, str)).lower()
    own = " ".join(str(summary.get(k) or "") for k in ("stopgap", "stopgap_file", "command"))
    actions = [summary[lang]["easy_action"] for lang in ("ko", "en")]
    found = [m[0] for action in actions for m in SETTING_RE.finditer(action)]
    found += [w for w in NAMED_WORD.findall(own) if len(w) > 3 and any(w in action for action in actions)]
    return list(dict.fromkeys(f for f in found if f.strip("`$-").lower() not in names))


OPENING, CLOSING = "([（［", ")]）］"
QUOTES = ('"', '"'), ("“", "”"), ("「", "」"), ("『", "』")


def unbalanced_title(summary):
    """A bracket or quote opened or closed alone in a title (11-16, CVE-2025-15711: "... 저장형 XSS 기준)", the tail of a cut
    phrase). Round and square brackets count together, so a version range "[1.0, 2.0)" passes. The reason, or ""."""
    for lang in ("ko", "en"):
        for field in ("title", "easy_title"):
            text, depth = summary[lang][field], 0
            for c in text:
                depth += (c in OPENING) - (c in CLOSING)
                if depth < 0:
                    break
            if depth or any(text.count(a) % 2 if a == b else text.count(a) != text.count(b) for a, b in QUOTES):
                return f"unbalanced brackets or quotes in the {lang} {field}"
    return ""


RESTART_RE = re.compile(r"restart|reload|reboot|재시작|다시 시작|재부팅", re.I)


def missing_stopgap_step(summary):
    """The Easy view shows the stopgap without the normal view's prose, so when the mitigation says a restart or reload
    makes it work (sshole: "restart sshd"), stopgap_then must carry it in both languages. Empty string when fine."""
    if not summary["stopgap"]:
        return ""
    for lang in ("ko", "en"):
        # Only a restart said after the stopgap is its step: one after the update is the update's.
        after = summary[lang]["mitigation"].partition(summary["stopgap"])[2]
        if RESTART_RE.search(after) and not summary[lang]["stopgap_then"]:
            return f"stopgap step missing in {lang}: the mitigation says to restart"
    return ""


# An empty stopgap beside a mitigation that gives a setting or command as one (emptied 3 of 6 library rows' stopgaps
# while each still stood in the new mitigation).
EMPTY_STOPGAP = "stopgap empty while mitigation names a setting or command"
STOPGAP_LEAD = re.compile(r"\bUntil (?:then|you update|updating)\b|\bIf you (?:cannot|can't|can not)\b|\bBefore updating\b"
                          r"|\bstopgap|\bFor now\b|\bMeanwhile\b|\bworkaround"
                          r"|당장|그때까지|업데이트 전|바로 (?:못|업데이트할 수 없|올릴 수 없)|임시 조치", re.I)
SETTING_VERB = r"(?i:set|setting|lower|raise|unset|leave|pass|remove|enable|disable|keep|narrow|add|turn (?:on|off))"
SETTING_NAME = (r"(?:[A-Za-z_]\w*\.)*(?:[a-z][a-z0-9]*(?:_[a-z0-9]+)+|[a-z]{2,}[a-z0-9]*(?:[A-Z][a-z0-9]*)+"
                r"|[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+){2,})")
CODE_WORD = re.compile(r"(?<![\w.$/-])(?:--[A-Za-z][\w-]*"                # an option
                       r"|[A-Za-z_][\w.]*\([^)\s][^)]*\)"                # a call with something in its brackets
                       r"|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b"                # a name in capitals
                       r"|[A-Za-z_][\w.-]{2,}\s?=\s?[\w\"'$/-]+"         # key=value ("cn=config" is an LDAP name)
                       r"|[A-Za-z_][\w.-]*: (?:true|false)\b)"
                       rf"|\b{SETTING_VERB} (?:the |a |an )?({SETTING_NAME})(?![\w(])", re.A)


def stopgap_named(summary):
    """The code-like words each language's mitigation gives after a stopgap lead, the entry's product names left out."""
    names = {w.lower() for n in (*summary["products"], *summary["devices"], *summary["ko"]["names"], *summary["en"]["names"])
             if isinstance(n, str) for w in (n, *n.split())}
    found = []
    for lang in ("ko", "en"):
        lead = STOPGAP_LEAD.search(summary[lang]["mitigation"])
        after = summary[lang]["mitigation"][lead.end():] if lead else ""
        # A word directly followed by "" is a bare function name, no setting.
        found += [m[1] or m[0] for m in CODE_WORD.finditer(after)
                  if (m[1] or m[0]).lower() not in names and not after.startswith("()", m.end())]
    return list(dict.fromkeys(found))


# A stopgap the reply wrote and the sources do not give letter for letter, which a repair emptied: asked once.
STOPGAP_NOT_FOUND = "stopgap not found character for character in the sources"
# A stopgap that is only a function name and "()" is no setting a reader changes: the repair empties it, no retry.
BARE_CALL = re.compile(r"[A-Za-z_]\w*\(\)")


def empty_stopgap(summary):
    """The reason when the stopgap is empty, the Incident is one, and the mitigation gives a setting or command as a
    stopgap; else ""."""
    return EMPTY_STOPGAP if not summary["stopgap"] and summary.get("incident") is not False and stopgap_named(summary) else ""


# Up to eight words of one clause between a fix word and its verb ("A fixed version for the 6.19 and 7.4 lines is not
# confirmed"), never a verb or "but" ("The fix is out and exploitation is not confirmed" is no missing fix).
FIX_GAP = r"(?: (?!(?:is|are|was|were|has|have|had|but|exists?)\b)[\w.,/-]+){0,8}"
# A fix said to be unconfirmed counts as none, the same in both languages (11-22, GL.iNet: "No router fix is confirmed
# yet." beside "라우터용 수정 버전은 아직 확인되지 않았습니다." blanked the English Easy action only).
NO_FIX_RE = re.compile(r"(수정|고친|고쳐진) 버전[은이]? (아직 )?없|패치[가는]? (아직 )?없|\bno (known |confirmed )?(fix|patch|fixed version)\b"
                       r"|\bnot (yet )?(been )?fixed\b|이 문제는 앞으로도 고쳐지지 않|\bThis will not be fixed\b"
                       r"|(?:수정 버전|고친 버전|수정|패치|펌웨어)[은는이가]? (?:아직 )?확인되지 않"
                       rf"|\bno{FIX_GAP} (?:fix|fixed version|patch|firmware)(?:es)?\b{FIX_GAP} (?:is|are|has been|have been) (?:yet )?confirmed\b"
                       rf"|\b(?:fix|fixed version|patch|firmware)(?:es)?\b{FIX_GAP} (?:is|are|has|have)(?: been)? not (?:yet )?(?:been )?confirmed\b", re.I)
UPDATE_RE = re.compile(r"업데이트|업그레이드|\bupdate|\bupgrade", re.I)
# The sentences a mitigation begins with when there is no fix: not yet; will not be fixed; and the older "no longer
# maintained" one, which stored Summaries still hold.
NO_FIX_START = ("수정 버전은 아직 없습니다", "There is no fix yet", "더 이상 지원되지 않아 수정 버전이 없습니다",
                "It is no longer maintained, so no fixed version exists", "이 문제는 앞으로도 고쳐지지 않습니다",
                "This will not be fixed")
WONT_FIX_START = ("이 문제는 앞으로도 고쳐지지 않습니다", "This will not be fixed")
# Waiting for a release that is not out yet ("새 버전이 나오면", "as soon as the new version is out"): a release word in the
# same clause, so "이상한 창이 나오면" or "when it appears" is not one. Not "새로 나온 버전으로" (already out) nor "as soon as
# possible".
RELEASE_WORD = r"\b(?:version|update|patch|release|fix|build)\w*\b"
WAIT_WORD, OUT_WORD = r"\b(?:as soon as|when|once)\b", r"\b(?:out|available|released|arrives?|appears?)\b"
# Also the maker as the subject ("as soon as the maker releases a fixed version", "고친 펌웨어를 내면": CVE-2026-146685:
# refused as no wait, and the retry wrote two sentences).
WAIT_RE = re.compile(rf"(?:버전|업데이트|패치|커널|드라이버|펌웨어)[이가을를]?\s?(?:나오면|나오는 대로|출시되면|배포되면|공개되면|내면|내놓으면)"
                     rf"|{RELEASE_WORD}[^.,;]*?{WAIT_WORD}[^.,;]*?{OUT_WORD}|{WAIT_WORD}[^.,;]*?{RELEASE_WORD}[^.,;]*?{OUT_WORD}"
                     rf"|{WAIT_WORD}[^.,;]*?\b(?:releases?|ships?|issues?|publishes?)\b[^.,;]*?\b(?:version|update|patch|fix|build|firmware)\w*\b",
                     re.I)
# A mitigation that itself says the fix is not out: waiting is then right (CVE-2026-104254 "not yet released",
# CVE-2026-43603 "planned release date").
NOT_OUT_RE = re.compile(r"출시되지 않|출시 전|출시 예정|출시될 예정|나올 예정|배포될 예정|예정일|배포 예정|공개되면|아직 나오지 않"
                        r"|\bnot (?:yet )?released\b|\bplanned release\b|\bonce released\b|\bupcoming release\b"
                        r"|\bscheduled (?:for|on|in|to be released)\b|\bnot (?:yet )?out\b|\bwill be (?:released|out|available)\b"
                        r"|\b(?:is|are) due\b", re.I)

# An update to a version past a bound ("Update GrandNode to a version newer than 2.4.1", "2.4.1보다 새 버전으로
# 업데이트하세요"): the bound made a fix. Not "check that you run a version newer than 2.4.1, or update it", nor "check
# that you have updated to a version newer than 2.48.0" (a check, as the mitigation's).
# A patch the mitigation names as out (CVE-2026-111357: "Ivanti released a patch"), and a wait in other words
# (CVE-2026-147446: "check the update notices until a fixed version is out"): no update past a bound.
# A mitigation that says nothing is fixed or checks the reader's version against a bound: the clause's ground.
BOUND_SAID_RE = re.compile(r"\b(?:newer|later|higher) than\b|\bor (?:earlier|older|lower)\b|\bup to\b|\baffected\b"
                           r"|보다 ?(?:새|최신|높)|이하|해당", re.I)
PATCH_OUT_RE = re.compile(r"\bpatch|패치", re.I)
APPLY_PATCH_RE = re.compile(r"\bapply\b[^.]*?\b(?:patch|update)|패치[^.]*?적용", re.I)
UNTIL_OUT_RE = re.compile(r"\buntil\b|\bis out\b|나오|나올", re.I)
# Also to "the latest" or "the fixed" version, which no source names (CVE-2026-8277: "제조사 안내를 확인해 고친 버전으로 업데이트하세요."
# beside empty fixed and fixes).
PAST_BOUND_RE = re.compile(r"\b(?:update|upgrade|move)\b[^.;]*?\b(?:(?:newer|later|higher) than|past)\s+v?\d"
                           r"|\b(?:update|upgrade|move)\b[^.;]*?\b(?:latest|newest|fixed|patched) (?:version|release)"
                           r"|(?:보다\s?(?:새|최신|새로운|높은)|최신|고친|수정된?|패치된)\s?버전으로\s?(?:업데이트|업그레이드|올리|바꾸)(?!했는지)",
                           re.I)


def easy_action_mismatch(summary):
    """The Easy action must agree with the normal mitigation: every version it names is one fixed, fixes or the
    mitigation names, and the other language's Easy action names it too; it never sends the reader to update now when
    the mitigation begins by saying there is no fix, and it never says to wait for a release when fixed or fixes names
    one and the mitigation does not itself say the fix is not out (11-16: "새 버전이 나오면 바로 업데이트하세요" beside a fixed
    1.6.3). A partly fixed Incident (11-22, GL.iNet: KVM fixed, routers not yet) passes both ways: fixed or fixes
    names a version and the mitigation says another's fix is not out, so "install it now" and "update the rest when
    theirs is out" both agree, and the no-fix rule above holds only when nothing is fixed (a line it names, "move off
    7.2", is no update to a version no fix exists for; the version rules before it still hold). The languages that
    disagree."""
    # A bare package version `checks.summary` emptied from fixed is a fix for its distribution (CVE-2026-135901).
    released = bool(summary["fixed"] or summary["fixes"] or summary.get("fixed_package"))
    named = numbers("\n".join([summary["fixed"], *(str(f.get("version", "")) for f in summary["fixes"] if isinstance(f, dict))]))
    acted = {lang: {t for t in numbers(summary[lang]["easy_action"]) if "." in t} for lang in ("ko", "en")}
    # A library's OS tail waits for the OS maker's update even beside a named version: no wait of the reader's.
    bundled = summary.get("library") is True and opening(summary) is OS

    def disagrees(lang):
        fields, versions = summary[lang], acted[lang]
        action, mitigation = fields["easy_action"], fields["mitigation"]
        wait = WAIT_RE.search(action)
        return bool(versions - numbers(mitigation) - named or versions - acted["en" if lang == "ko" else "ko"]
                    # CVE-2026-135901: a mitigation that itself says to update to that version, with "no fix confirmed
                    # for the other products" after it, agrees with an action that says the same.
                    or versions and not released and NO_FIX_RE.search(mitigation) and UPDATE_RE.search(action)
                    and not any(UPDATE_RE.search(part) and versions <= numbers(part)
                                for part in re.split(r"(?<=[.!?])\s+", mitigation))
                    # After "This will not be fixed." the mitigation gives the source's "upgrade to a newer NETGEAR
                    # device" (a replacement, no update of the product): an action that says the same agrees. Only
                    # after that opening, where no update of the product can be meant.
                    or mitigation.startswith(NO_FIX_START) and UPDATE_RE.search(action) and not wait
                    and not (mitigation.startswith(WONT_FIX_START)
                             and UPDATE_RE.search(mitigation.partition(". ")[2]))
                    # CVE-2026-149101: "Update GrandNode to a version newer than 2.4.1" beside a mitigation that only
                    # checks the version: nothing fixed, and the mitigation names no update.
                    or not released and PAST_BOUND_RE.search(action) and not UPDATE_RE.search(mitigation) and not wait
                    and not PATCH_OUT_RE.search(mitigation) and not UNTIL_OUT_RE.search(action)
                    and (NO_FIX_RE.search(mitigation) or NO_SOURCE_FIX_RE.search(mitigation) or BOUND_SAID_RE.search(mitigation))
                    or released and wait and not bundled and not NO_FIX_RE.search(mitigation)
                    and not NOT_OUT_RE.search(mitigation)
                    # Oracle Hyperion CVE-2026-127583: "Apply security patches without delay, and update as soon as a
                    # fixed version is out" beside a mitigation that applies the patch and waits for none.
                    or not released and wait and APPLY_PATCH_RE.search(mitigation) and not WAIT_RE.search(mitigation)
                    and not NO_FIX_RE.search(mitigation) and summary.get("library") is not True)
    return [lang for lang in ("ko", "en") if disagrees(lang)]


GROUP_SCOPE = "a group's summary says who is not affected: move it to conditions with its CVE ids"
NOT_AFFECTED_RE = re.compile(r"해당하지 않|해당되지 않|영향을 받지 않|영향받지 않|영향이 없|\bnot affected\b|\bnot vulnerable\b"
                             r"|\bdoes not affect\b|(?<!\bor )\bunaffected\b(?! versions? (?:is|are) listed)|\b(?:are|is) safe\b", re.I)


def group_scope(summary):
    """A group's summary or Easy view saying who is not affected, which holds for one of its CVEs at most (MongoDB kept
    "단독 mongod는 해당하지 않습니다" under the prompt's rule). Conditions, mitigation and cve_lines may. The reason, or ""."""
    for lang in ("ko", "en"):
        for field in ("summary", "easy", "easy_title"):
            if NOT_AFFECTED_RE.search(summary[lang][field]):
                return f"{GROUP_SCOPE} ({lang} {field})"
    return ""

NO_FIX_RELEASE = "a group with no fixed version says a release fixes its other flaws"
# "같은 릴리스는 … 도 고칩니다", "The same update also fixes …": the group rule's second sentence where nothing is fixed.
RELEASE_FIXES_RE = re.compile(r"같은 (?:릴리스|업데이트|수정판|수정 버전|수정|패치|버전)[^.!?]*?(?:고치|고칩|고쳐|수정)"
                              r"|\bthe same (?:release|update|fix|patch|version)\b[^.!?]*?\bfix(?:es|ed)?\b", re.I)
NOT_FIXED_IN_RE = re.compile(r"\bnot (?:yet )?(?:been )?fixed (?:in|by|until|before) (?:version |v)?\d", re.I)
NO_SOURCE_FIX_RE = re.compile(r"No source names a fixed version|수정 버전을 밝힌 출처가", re.I)
# An update that is out with no version number: the mitigation says to install or apply it, that updates are out, or
# names a dated security update or a build (CVE-2026-0053 Android, Intel, IBM Fix Central, ASUS firmware: 9 of 36 on the
# month of 11-16, each beside "no source names a fixed version"). Then "the same update also fixes" is true.
UPDATE_OUT_RE = re.compile(r"\b(?:install|apply)\b[^.]*?\b(?:update|patch|firmware|fix\b|commit|pull request)|\bupdates? (?:is |are )?out\b"
                           r"|\bsecurity update from\b|\bto the (?:build|latest available version)\b", re.I)


def release_without_fix(summary):
    """A group's summary saying the same release or update fixes its other flaws while no fix exists: fixed and fixes
    empty, and the mitigation says there is none or no source names one. Decided from the mitigation, not from fixed
    alone: a vendor's monthly update with no version (Android) has an update to install. The reason, or ""."""
    if summary["fixed"] or summary["fixes"]:
        return ""
    if not any(NO_FIX_RE.search(summary[lang]["mitigation"]) or NO_SOURCE_FIX_RE.search(summary[lang]["mitigation"])
               for lang in ("ko", "en")) or UPDATE_OUT_RE.search(summary["en"]["mitigation"]):
        return ""
    return NO_FIX_RELEASE if any(RELEASE_FIXES_RE.search(summary[lang]["summary"]) for lang in ("ko", "en")) else ""

def unfixed_member(summary, own):
    """A sentence of either mitigation naming one of the group's CVEs (`own`) beside a no-fix phrase (vLLM
    CVE-2026-151506: "CVE-2026-151245 has no fix yet." beside fixed 0.34.0 and partly_fixed false). A CVE a fixes line
    names is fixed, and "not fixed in 5.1.1" names a version that does not fix it, never no fix."""
    named = {c for f in summary["fixes"] if isinstance(f, dict) for c in CVE_ID.findall(str(f.get("for") or ""))}
    unnamed = [cve for cve in own if cve not in named]
    return any(any(cve in part for cve in unnamed) and NO_FIX_RE.search(NOT_FIXED_IN_RE.sub("", part))
               for lang in ("ko", "en") for part in re.split(r"(?<=[.!?])\s+", summary[lang]["mitigation"]))


# Partly fixed false beside "the 4.3 line to 4.3.2" while the CVE's GitHub advisory reads "Affected versions >= 3.7.0,
# < 4.5.0 ## Patched versions 4.5.0". A range needs its upper bound, and a build tail ("<= 1.6.0-1") is left out:
# neither orders by numbers alone.
ADVISORY_RE = re.compile(r"## Affected versions (.{0,300}?) ## Patched versions (.{0,200}?) ##")
ADVISORY_CVE_RE = re.compile(r"### CVE ID (CVE-\d{4}-\d{4,})")
ADVISORY_BOUND_RE = re.compile(r"(>=|<=|>|<|=)\s*v?(\d+(?:\.\d+)+)(?![\w.+-])")
PLAIN_VERSION_RE = re.compile(r"(?<![\w.])\d+(?:\.\d+)+(?![\w.+-])")


def advisory_ranges(text):
    """{CVE id: [(lower, upper, patched)]} from the GitHub advisories in the input; a bound is (operator, version
    tuple); `patched` the advisory's patched versions, which a range written loosely never holds."""
    found = {}
    for chunk in text.split("published GHSA-")[1:]:
        affected, cve = ADVISORY_RE.search(chunk), ADVISORY_CVE_RE.search(chunk)
        if not (affected and cve):
            continue
        low, patched = None, {tuple(int(x) for x in v.split(".")) for v in PLAIN_VERSION_RE.findall(affected[2])}
        for op, version in ADVISORY_BOUND_RE.findall(affected[1]):
            bound = (op, tuple(int(x) for x in version.split(".")))
            if op == "=":
                found.setdefault(cve[1], []).append(((">=", bound[1]), ("<=", bound[1]), patched))
            elif op in (">=", ">"):
                low = bound
            else:
                found.setdefault(cve[1], []).append((low, bound, patched))
                low = None
    return found


def advisory_unfixed(summary, own, text):
    """A version the reply offers (the fixes entries naming the CVE, else every fixed version) that one of the group's
    CVEs' own GitHub advisory calls affected: that version leaves it unfixed, so the Incident is partly fixed."""
    ranges = advisory_ranges(text)
    fixes = [f for f in summary["fixes"] if isinstance(f, dict)]
    for cve in own:
        mine = [f.get("version") for f in fixes if cve in CVE_ID.findall(str(f.get("for") or ""))]
        offered = mine or [summary["fixed"], *(f.get("version") for f in fixes)]
        for token in (t for v in offered for t in PLAIN_VERSION_RE.findall(str(v or ""))):
            version = tuple(int(x) for x in token.split("."))
            for low, high, patched in ranges.get(cve, ()):
                above = low is None or (version_order(version, low[1]) >= 0 if low[0] == ">=" else version_order(version, low[1]) > 0)
                below = version_order(version, high[1]) <= 0 if high[0] == "<=" else version_order(version, high[1]) < 0
                if above and below and version not in patched:
                    return True
    return False


def unfixed(summary):
    """No fix exists: fixed and fixes empty, the mitigation says there is none or no source names one, and no update
    without a version is out (`release_without_fix`'s reading of the mitigation), and the mitigation names no version
    (CVE-2026-96516: one product of several has a fixed version the fields leave out)."""
    return (not summary["fixed"] and not summary["fixes"] and not UPDATE_OUT_RE.search(summary["en"]["mitigation"])
            and not VERSION_TOKEN.search(summary["en"]["mitigation"])
            and any(NO_FIX_RE.search(summary[lang]["mitigation"]) or NO_SOURCE_FIX_RE.search(summary[lang]["mitigation"])
                    for lang in ("ko", "en")))


OLD_WITHOUT_FIX = "the Easy view calls the affected version old while no fix exists"
# "구버전을 쓰는 경우" where every version up to 5.7.3 is affected and none is fixed. A part's version not up to date ("최신 버전이
# 아닌", "not up to date") is the prompt's own form for built-in parts: passes.
OLD_RE = {"ko": re.compile(r"구버전|예전 버전|오래된 버전|업데이트하지 않은"),
          "en": re.compile(r"\b(?:older|outdated|old) versions?\b|\bnot (?:yet )?(?:been )?updated\b"
                        r"|(?<!\d and )(?<!\d or )\bearlier\b(?:\s+[\w-]+){0,2}?\s+versions?\b", re.I)}


def old_without_fix(summary):
    """An Easy field that calls the affected version old or not updated while no fix exists (`unfixed`): every version
    the sources name is affected, so a reader on the newest one reads himself safe. The reason, or ""."""
    if not unfixed(summary):
        return ""
    for lang in ("ko", "en"):
        fields = summary[lang]
        text = "\n".join([fields["easy"], fields["easy_title"], fields["easy_action"], *fields.get("easy_conditions", [])])
        if OLD_RE[lang].search(text):
            return f"{OLD_WITHOUT_FIX} ({lang})"
    return ""


FIXED_AS_AFFECTED = "a fixed version is written as the end of the affected range"
VERSION_TOKEN = re.compile(r"\d+(?:\.\d+)+[\w.-]*")


def fixed_as_affected(summary):
    """A version the reply names as fixed (fixed, fixes) written in either language as the last affected one: "1.25.0 or
    older", "through 1.25.0", "1.25.0 이하", "~1.25.0". A partly fixed group passes: another CVE may run through that
    version. The reason, or ""."""
    if summary.get("partly_fixed"):
        return ""
    named = [summary["fixed"], *(f.get("version") for f in summary["fixes"] if isinstance(f, dict))]
    # A version that is the whole entry or one of a list, never one with words after it ("12.0 Service Pack 1": 12.0
    # alone is affected, CVE-2026-8334).
    versions = {m[0].rstrip(".-") for n in named if isinstance(n, str) for m in VERSION_TOKEN.finditer(n)
                if re.match(r"\s*(?:$|[,;/(]|(?:or|and|및|또는)\b)", n[m.end():])}
    for v in sorted(versions):
        at = rf"(?<![\d.]){re.escape(v)}(?![\w])(?!\.\d)(?!-\w)"  # never a pre-release of it
        forms = {"en": re.compile(rf"{at}\s+(?:or|and)\s+(?:older|earlier|below|prior)\b|\b(?:through|thru|up to)\s+v?{at}", re.I),
                 "ko": re.compile(rf"{at}\s*(?:버전\s*)?이하|~\s*v?{at}(?!\s*(?:버전\s*)?미만)")}  # "4.0.0~5.3.56 미만" is a range before it
        for lang in ("ko", "en"):
            if forms[lang].search(lang_text(summary[lang])):
                return f"{FIXED_AS_AFFECTED}: {v} ({lang})"
    return ""


RELEASE_SPLIT = "a group's summary says one release fixes CVEs the fixes give separate versions"
AT_ONCE_RE = re.compile(r"한 번에|\bat once\b|\ball at the same time\b", re.I)


def release_split(summary):
    """A group's summary saying the same release, or one update at once, fixes its flaws while fixes gives its CVEs their
    own versions (Postiz CVE-2026-150703: "The same release fixes other flaws ... each fixed in a separate commit";
    ORBIT CVE-2026-152634: "The same release also fixes ... but those need their own fixed versions"). Lines of one
    product (XWiki 16.10, 17.10) name no CVE and pass. The reason, or ""."""
    entries = [f for f in summary["fixes"] if isinstance(f, dict)]
    versions = {str(f.get("version") or "").strip() for f in entries} | {summary["fixed"].strip()} - {""}
    if len(versions) < 2 or not any("CVE-" in str(f.get("for") or "") for f in entries):
        return ""
    for lang in ("ko", "en"):
        text = summary[lang]["summary"]
        for found in (*RELEASE_FIXES_RE.finditer(text), *AT_ONCE_RE.finditer(text)):
            sentence = re.match(r"[^.!?]*", text[found.start():])[0]  # "… 고쳐지지는 않습니다" says it the other way
            if not re.search(r"\bnot\b|않|못", sentence):
                return f"{RELEASE_SPLIT} ({lang})"
    return ""


TRAIN_AS_LINES = "the CVE records give each CVE its own fixed version of one product, and fixes writes them as product lines"


def train_as_lines(summary, text):
    """Each CVE record naming one fixed version of the same product, those versions differing (one release train: 15.7.0
    for one CVE, 15.8.0 for the next), while fixes lists two or more of them as product lines with no CVE id
    (Cyberwatch CVE-2026-153067: "Vulnerability Manager 15.8 line" fixed at 15.8.0, which leaves the CVEs fixed in
    15.9.0 to 16.3.0 open). A record naming several (Django 6.1.4, 6.0.11, 5.2.20) is lines. The reason, or ""."""
    trains = {}
    for block in SOURCE_RE.finditer(text):
        if block[1]:
            continue
        try:
            named = [f for f in json.loads(block[3]).get("fixed_per_record", []) if isinstance(f, str)]
        except (ValueError, AttributeError, TypeError):
            continue
        record = {}  # product: the versions this record names for it
        for f in named:
            version = VERSION_TOKEN.search(f)
            if version:
                record.setdefault(VERSION_TOKEN.sub("", f).strip(), []).append(version[0])
        for product, versions in record.items():
            trains.setdefault(product, []).append(versions)
    single = set()
    for lists in trains.values():
        versions = {v for l in lists for v in l}
        if len(versions) > 1 and all(len(l) == 1 for l in lists):
            single |= versions
    lined = [f for f in summary["fixes"] if isinstance(f, dict) and "CVE-" not in str(f.get("for") or "")
             and str(f.get("version") or "").strip() in single]
    return TRAIN_AS_LINES if len(lined) >= 2 else ""


PATCH_UNSAID = "a source gives a patch to apply (the vendor's patch update, a fix commit or pull request) and the mitigation gives no step"
# Oracle's "Critical Patch Update Advisory" as the Lead with "No source names a fixed version yet." alone (Oracle
# Internet Directory CVE-2026-127445); NASA SBN-Client CVE-2026-151155, "Fixed in PR #12." with the same alone.
PATCH_GIVEN_RE = re.compile(r"\bCritical (?:Security )?Patch Update\b"
                            r"|\b(?:fixed|patched|resolved|addressed) (?:in|by|with) (?:PR|pull request|commit)\b", re.I)
STEP_GIVEN_RE = re.compile(r"\bapply\b|\binstall\b|\bcommit\b|\bpull request\b|\bPR\b|적용|설치|커밋", re.I)


def patch_unsaid(summary, text):
    """Nothing fixed, the mitigation says no source names a fixed version, gives no step to apply or install, and the
    input names the vendor's patch update or says the flaw was fixed in a commit or pull request. The reason, or ""."""
    if summary["fixed"] or summary["fixes"] or not PATCH_GIVEN_RE.search(text):
        return ""
    if any(NO_SOURCE_FIX_RE.search(summary[lang]["mitigation"]) and not STEP_GIVEN_RE.search(summary[lang]["mitigation"])
           for lang in ("ko", "en")):
        return PATCH_UNSAID
    return ""


ONLY_FIX = "a group's mitigation calls the update the only fix for CVEs whose records give a workaround"
# group.txt's "the update is the only fix for the others" and its Korean forms in stored replies.
ONLY_FIX_RE = re.compile(r"\bonly fix\b|유일한 (?:해결책|해결 방법|수정)|업데이트만이 (?:해결책|해결 방법|수정 방법)", re.I)
# A value that gives none, or only points elsewhere ("Refer to Edalex Documentation. Implement the mitigation measures").
NO_WORKAROUND_RE = re.compile(r"^\W*none\W*$|\bno (?:known )?(?:workarounds?|mitigations?)\b|\bnot available\b"
                              r"|^\s*(?:refer to|see|check)\b", re.I)


def only_fix_left(summary, text):
    """A group's mitigation calling the update the only fix while a member CVE record it does not name beside the stopgap
    gives a workaround (CVE-2026-33925: "The update is the only fix for the others" beside two of the five ids whose
    records give one). The reason with the ids left out, or ""."""
    from pipeline.summarizer.sheets import record_map
    given = [cve for cve, record in record_map(text).items()
             if any(isinstance(w, dict) and str(w.get("value") or "").strip() and not NO_WORKAROUND_RE.search(str(w["value"]))
                    for w in record.get("workarounds") or [])]
    for lang in ("en", "ko"):
        said = "\n".join(str(summary[lang].get(k) or "") for k in ("mitigation", "stopgap_then")) + "\n" + str(summary.get("stopgap") or "")
        left = [cve for cve in given if cve not in said]
        if ONLY_FIX_RE.search(summary[lang]["mitigation"]) and left:
            return f"{ONLY_FIX} ({', '.join(left)})"
    return ""


INFORMAL = "a Korean per-CVE line in 해요 style"
INFORMAL_RE = re.compile(r"(?:[아어여해]요|이?에요|예요|죠)[.!?]?\s*$")


def informal_lines(summary):
    """A Korean cve_lines entry in 해요 style beside the 합니다 Summary. The reason with the first such CVE, or ""."""
    for line in summary["ko"].get("cve_lines") or []:
        if isinstance(line, dict) and INFORMAL_RE.search(line.get("text") or ""):
            return f"{INFORMAL} ({line.get('cve')})"
    return ""


BOUND_CHECK = "the mitigation asks for a version newer than the bound only of those who run the bound or older"
# The newer version as a question ("새 버전인지", "새 버전을 쓰는지"), not a wait, an upgrade or a fact ("…면 취약하므로").
BOUND_RE = {"ko": re.compile(r"이하.*?(?:다면|라면|면(?!\s?취약)|경우).*?(?:보다\s?(?:새|높은|최신)|새 버전|새로운).*?(?:인지|는지|운지)\s.*?확인"),
            "en": re.compile(r"\bif you (?:run|use)\b.*?(?:or older|or earlier|and older|and earlier|through|up to)\b"
                             r".*?\bcheck\b.*?\bnewer\b", re.I)}


def bound_check(summary):
    """"If you run X or older, check that you run a version newer than X": the check is the instruction for everyone, as
    the prompt's upper-bound sentence says. Read sentence by sentence (a version's dots are no sentence end). The
    reason, or ""."""
    return next((f"{BOUND_CHECK} ({lang})" for lang in ("ko", "en")
                 for sentence in re.split(r"(?<=[.!?])\s+", summary[lang]["mitigation"]) if BOUND_RE[lang].search(sentence)), "")


NO_ACTION = "the Easy action is no action"
# The Easy fields are 해요체 since 12-13, so each Korean statement in both styles.
NON_ACTION = re.compile(r"^(?:(?:아직 고친 버전이|수정 버전은 아직|수정 버전을 밝힌 출처가 아직) 없(?:습니다|어요)"
                        r"|(?:이 |그 )?\S+(?:을|를) 쓰(?:고 있)?는지 확인하세요|There is no fix yet|No source names a fixed version yet"
                        r"|No fixed version is (?:confirmed|known)(?: yet)?|Check whether you (?:use|run) (?:this|the) \S+)[.!]?$", re.I)


# The rule's "When no version is fixed, never end on waiting or a check" (12-14: "Check your Palmr version and read
# the vendor's advisory."): the last clause of the last sentence waits, reads a notice, or checks a version, a notice
# or an update. A check of something else is a remedy and passes. Korean: the sentence's ending, its clause after the
# last "-고", "-거나", "-니" or "-며". English: the clause after the last comma, semicolon, or "and"/"or" before a verb
# (not "Check A and B").
ENDS_ON_CHECK_KO = re.compile(r"(?:(?:확인|점검)(?:하세요|해 보세요|해 주세요)|살펴보세요|살피세요|[을를] 보세요|읽(?:으세요|어 보세요)"
                              r"|찾(?:으세요|아 보세요)|기다리세요|지켜보세요)[.!]?$")
CHECK_VERB = re.compile(r"(?:check|verify|confirm|make sure|see (?:whether|if|which)|find out|look (?:for|at|out for)|read"
                        r"|review|wait|watch|monitor)\b", re.I)
WAIT_OR_READ = re.compile(r"읽|기다리|지켜보|[을를] 보세요|read|wait|watch|monitor", re.I)
CHECK_ABOUT = re.compile(r"버전|공지|권고|안내|노트|업데이트|패치|수정|고친|인지|는지|여부|소식|up to date|\b(?:whether|that|if|version"
                         r"|notice|advisor|advice|guidance|note|update|patch|fix|release|bulletin|announcement|news|newest|latest)",
                         re.I)
NOT_A_VERB = r"(?:the|a|an|your|its|their|this|that|these|those|whether|if|which|any|all|other|older|earlier|newer|later|v?\d)\b"
CLAUSE_START = re.compile(rf"[,;:]\s*|\b(?:and|or)\s+(?!{NOT_A_VERB})", re.I)
CLAUSE_LEAD = re.compile(r"^(?:(?:and|or|so|then|also|please|first|now)\s+)+", re.I)
CLAUSE_KO = re.compile(r"(?:고|거나|니|며),?\s+")


def ends_on_check(sentence, lang):
    if lang == "ko":
        ending, clause = ENDS_ON_CHECK_KO.search(sentence), CLAUSE_KO.split(sentence)[-1]
    else:
        clause = CLAUSE_LEAD.sub("", sentence[max((m.end() for m in CLAUSE_START.finditer(sentence)), default=0):])
        ending = CHECK_VERB.match(clause)
    return bool(ending and (WAIT_OR_READ.search(ending[0]) or CHECK_ABOUT.search(clause)))


def no_action(summary):
    """An Easy action that only states there is no fix or asks whether the reader uses the product, or, when no version
    is fixed, ends on a check or a wait; or that is empty beside a mitigation that is not (CVE-2026-136528: sent empty
    twice; the prompt's "never empty"), unless the entry is no Incident. The reason, or ""."""
    released = summary["fixed"] or summary["fixes"]
    mitigated = summary.get("incident") is not False and any(summary[lang]["mitigation"].strip() for lang in ("ko", "en"))
    for lang in ("ko", "en"):
        sentences = [x.strip() for x in re.split(r"(?<=[.!?])\s+", summary[lang]["easy_action"].strip()) if x.strip()]
        if (not sentences and mitigated or sentences and (all(NON_ACTION.match(x) for x in sentences)
                                                          or not released and ends_on_check(sentences[-1], lang))):
            return f"{NO_ACTION} ({lang})"
    return ""


# When the flaw will not be fixed, whatever the cause, and no source gives a workaround, migration or replacement, one
# fixed mitigation text and one fixed Easy text, each verbatim and alone; the mitigation opens with the
# will-not-be-fixed sentence. The texts, the opening and the blend reason (answer-9 line 36 up to its colon, kept) are
# in `texts/wont_fix.json`.
WONT_FIX = json.loads((Path(__file__).parent / "texts" / "wont_fix.json").read_text("utf-8"))
WONT_FIX_EASY, WONT_FIX_MITIGATION = WONT_FIX["easy"], WONT_FIX["mitigation"]
WONT_FIX_BLEND = WONT_FIX["reason"]
WONT_FIX_PARTS = {*(s for text in WONT_FIX_EASY.values() for s in re.split(r"(?<=[.!?])\s+", text)),
                  "앞으로도 고쳐지지 않", "will not be fixed"}
WONT_FIX_START = tuple(WONT_FIX["opening"][lang].rstrip(".") for lang in ("ko", "en"))


# The mitigation's own two faults beside the fixed text: the fixed text in one language only, and a wait line after
# the will-not-be-fixed opening. Each has its retry sentence under its reason; neither is counted "asked once"
# (shortcut: bounded by max_tries only, add to `checks.summary`'s told families if a run shows it loops).
WONT_FIX_ONE_LANGUAGE = "mitigation is the fixed will-not-be-fixed text in one language only"
WONT_FIX_WAITS = "mitigation waits for a fix after the will-not-be-fixed opening"
WONT_FIX_HAS_STOPGAP = "mitigation is the fixed will-not-be-fixed text while stopgap is not empty"  # answer-17, check 2
WONT_FIX_NOT_OPENED = "mitigation opens with no fix yet while a source says it will not be fixed"  # answer-17, check 1
WONT_FIX_REPORTED = "mitigation reports the maker's advice after the will-not-be-fixed opening instead of a direct command"  # check 3
# shortcut: words only, so "older versions are unsupported" asks once more than needed; narrow when a run shows it.
WONT_FIX_WORD = re.compile(r"\b(?:EOL|EOS|end[- ]of[- ](?:life|support|service)|unsupported|no longer (?:supported|maintained)"
                           r"|retired|discontinued|(?:will not|won't) (?:be fixed|fix)|no (?:fix|patch) (?:is |will be )?planned"
                           r"|declined to fix|unmaintained|not plan|not planned to fix|cannot be updated|impossible to update)\b", re.I)
LINE_WAY_OUT_RE = re.compile(r"\b(?:upgrade|update) (?:\w+ )?to [^.]*?\d", re.I)
KO_WONT_FIX_RE = re.compile(r"지원이 끝|지원되지 않|단종|고칠 계획이 없|고쳐지지 않|업데이트할 수 없|수명이 다")
REPORTED_RE = re.compile(r"recommend|advis|suggest|urge|권장|권고|당부", re.I)
NOT_YET_START = ("수정 버전은 아직 없습니다", "There is no fix yet")
# The line for an input that names no fixed version and says nothing of one (`texts/summary.txt`, letter for letter).
NO_SOURCE_START = ("수정 버전을 밝힌 출처가 아직 없습니다", "No source names a fixed version yet")
WHEN_ASSIGNED = re.compile(r"[\s*_-]*when[\s_-]+assigned", re.I)


SENTENCE_STOP = re.compile(r"[.!?\n]")


# A guess states nothing either.
HEDGE_RE = re.compile(r"\b(?:appears?|appeared|seems?|seemed|apparently|may|might|possibly|probably|likely|perhaps"
                      r"|reportedly|presumably|suspected)\b|것 같|듯하|듯합|듯 보|보입니다|보인다|추정|가능성", re.I)
SENTENCE_START = re.compile(r"[.!?\n][^.!?\n]*$")


def wont_fix_words(text):
    """The input's will-not-be-fixed words outside a question or a guess: neither states anything (CVE-2026-151681: Red
    Hat's FAQ heading "What can I do if my product is listed as "Will not fix"?" on every CVE page)."""
    found = []
    for m in WONT_FIX_WORD.finditer(text):
        stop = SENTENCE_STOP.search(text, m.end())
        start = SENTENCE_START.search(text, 0, m.start())
        sentence = text[start.start() + 1 if start else 0:stop.start() if stop else len(text)]
        if (not stop or stop[0] != "?") and not HEDGE_RE.search(sentence):
            found.append(m)
    return found


def wont_fix_said(text):
    """A will-not-be-fixed word of the input that is no code and no bare "unsupported": the silent line's read
    (CVE-2026-147419: "a 417 response for an unsupported `Expect` value"; "$eol"). "UNSUPPORTED WHEN ASSIGNED" counts."""
    return any(text[m.start() - 1:m.start()] not in ("$", "`")
               and (m[0].lower() != "unsupported" or WHEN_ASSIGNED.match(text, m.end()))
               for m in wont_fix_words(text))


WONT_FIX_UNSAID = "the mitigation says this will not be fixed while no source says so"


# Said in other words, read by this check only (MinIO CVE-2026-97731: "archived its open-source repository ... so the
# open-source server gets no patch" refused twice); `WONT_FIX_WORD` also forces the opening.
LOOSE_WONT_RE = re.compile(r"\b(?:repository|repo|project) (?:was|is|has been) archived\b|\barchived (?:its|the|this) "
                           r"(?:open-source )?(?:repository|repo|project)\b|\bgets? no (?:patch|fix)(?:es)?\b"
                           r"|\bwill (?:never|not) (?:get|receive) (?:a )?(?:patch|fix)", re.I)


def wont_fix_unsaid(summary, text):
    """The will-not-be-fixed opening where the input says it nowhere outside a question or code (CVE-2026-152151: "This
    will not be fixed." from Red Hat's FAQ heading alone). The reason, or ""."""
    opened = any(summary[lang]["mitigation"].strip().startswith(WONT_FIX_START[n]) for n, lang in enumerate(("ko", "en")))
    return WONT_FIX_UNSAID if (opened and not wont_fix_said(text) and not KO_WONT_FIX_RE.search(text)
                               and not LOOSE_WONT_RE.search(text)) else ""


STOP_UNSAID = "the mitigation tells readers to stop using or replace the product while no source says so"
# PureVPN CVE-2026-150717: "stop using it or move to another VPN" beside a vendor that did not respond. "stop running
# programs that use this code" ("프로그램을 사용하지 않도록 하세요") from no source.
STOP_RE = re.compile(r"\bstop using (?:it|them|this (?:app|product|device|plugin|software|VPN)|the (?:app|product|device|"
                     r"router|camera|plugin|software|VPN))\b|\b(?:move|switch|migrate|moving|switching|migrating) to (?:another|"
                     r"a different|an alternative|other)\b|\bconsider (?:moving|switching|migrating) to\b|사용을 (?:중단|멈추)|"
                     r"다른 (?:제품|VPN|펌웨어|앱|서비스|프로그램|기기|공유기|플러그인)(?:으)?로 (?:바꾸|옮기|교체)"
                     r"|\bstop running (?:it|them|programs?|software|the|this|any)\b"
                     r"|(?:프로그램|제품|앱|소프트웨어|기기|플러그인|라이브러리)(?:을|를) (?:사용하지|쓰지) (?:말|마|않도록)", re.I)
SOURCE_STOP_RE = re.compile(r"\bstop using\b|\b(?:move|switch|migrate|moving|switching|migrating) to\b|\buninstall\b|"
                            r"\balternative\b", re.I)


def stop_unsaid(summary, text):
    """Mitigation or Easy action telling readers to drop the product, while the input neither says it will not be fixed
    nor says to stop using, move off or uninstall it. The reason, or ""."""
    said = " ".join(summary[lang][k] for lang in ("ko", "en") for k in ("mitigation", "easy_action"))
    return STOP_UNSAID if (STOP_RE.search(said) and not wont_fix_said(text) and not KO_WONT_FIX_RE.search(text)
                           and not SOURCE_STOP_RE.search(text)) else ""


FIXED_BESIDE_NONE = "fixed or fixes names a version while the mitigation opens saying there is none"


def fixed_beside_none(summary):
    """A version named as fixed beside a mitigation that opens with a no-fix line (shadow-utils CVE-2026-145195:
    rsyslog's 8.2612.10 carried as fixed beside "No source names a fixed version yet.")."""
    opens = any(summary[lang]["mitigation"].startswith((NO_SOURCE_START[n] + ".", NOT_YET_START[n] + "."))
                for n, lang in enumerate(("ko", "en")))
    return FIXED_BESIDE_NONE if (summary["fixed"] or summary["fixes"]) and opens else ""


DEV_ADVICE = "the mitigation gives a change to the product's own code, which only its developers can make"
# BlackVue CVE-2026-150457 ("pass it to iwconfig through execve without a shell") and the stored Inventory Management
# System CVE-2026-150462 ("Switch the userid input to prepared statements"): the only two flags over the 1,032. A
# library's reader builds it into code: not read there.
DEV_RE = re.compile(r"\bexecve\b|\bstrn?cpy\b|\bsnprintf\b|\bsaniti[sz]|\bescap(?:e|ing) (?:embedded|the|user|special|input)"
                    r"|\bparameteri[sz]ed quer|\bprepared statements?\b|\ballow-?list\b[^.]{0,60}\bbefore use\b"
                    r"|\bvalidat(?:e|ion)\b[^.]{0,40}\b(?:input|length|against)\b|\bbounds? check|\bstack (?:canar|protection)"
                    r"|\bASLR\b|\bin the (?:source )?code\b|입력(?:값)?을? 검증|길이(?:를)? 검증", re.I)


def dev_advice(summary):
    """Mitigation or Easy action giving a change to the product's code or build (summary.txt: "Leave out advice written
    for the product's developers"), outside a library. The reason, or ""."""
    return DEV_ADVICE if summary.get("library") is not True and any(
        DEV_RE.search(summary[lang][k]) for lang in ("ko", "en") for k in ("mitigation", "easy_action")) else ""


NET_UNSAID = "the mitigation tells readers to keep the product off the internet while no source speaks of network access"
# php-travel-agency-system CVE-2026-151172: "Keep the admin pages away from the internet" from no source; the only
# flag over the 1,032.
NET_RE = re.compile(r"\b(?:off|away from|from) the (?:public )?internet\b|\buntrusted networks?\b|인터넷에 (?:노출|공개)"
                    r"|인터넷에서 (?:막|차단|떼)|외부(?:에서)? 접근을 (?:막|차단)"
                    r"|\b(?:do not|don't|never) expose\b[^.]{0,60}\b(?:outside|external|public|untrusted)\b"
                    r"|외부(?: 사용자)?(?:에|에게) (?:열어 두지|노출하지|공개하지)"
                    r"|\brestrict(?:ing)? (?:external|outside|outsider|public|internet) access\b|외부(?:에서의?)? 접근을 제한"
                    # trudesk: "restrict access to the API until the project issues a fix" from no source.
                    r"|\brestrict(?:ing)? access to (?:the |its |your )?(?:\w+ )?(?:API|endpoints?|server|service|instance|interface"
                    r"|admin(?:istration)? (?:panel|page|console))\b"
                    r"|(?:API|엔드포인트|서버|서비스|관리 ?(?:화면|페이지|패널|콘솔))(?:에 대한|로의|에의)? 접근을 제한", re.I)
SOURCE_NET_RE = re.compile(r"internet|expos|untrusted network|firewall|restrict(?:ing)? (?:network )?access|network access"
                           r"|block(?:ing)? access|외부|인터넷|reverse proxy|API gateway|non-administrative networks", re.I)


def net_unsaid(summary, text):
    """Mitigation or Easy action keeping the product off the internet or untrusted networks while the input says
    nothing of network access. The reason, or ""."""
    return NET_UNSAID if any(NET_RE.search(summary[lang][k]) for lang in ("ko", "en")
                             for k in ("mitigation", "easy_action")) and not SOURCE_NET_RE.search(text) else ""


CVE_FALSE = "incident is false on an input with CVE ids while no source says it is no security flaw"
# 12-16, ADBS CVE-2026-127505: a CVE row stays on the Board whatever incident says, so false only empties its
# mitigation. A rejected or disputed CVE, or a source calling it no security flaw, leaves the model's false alone. The
# CVE program's marks ("** REJECT **", "** DISPUTED **", a record's REJECTED state or rejected reason, a dispute by
# the maker) or a sentence that the CVE is none ("is not a vulnerability"), never a patch that is not a fix ("not a
# vulnerability fix", Internxt) or an upper-case REJECT of a firewall rule. A miss costs one retry that a source can
# answer; a false match silences the check, so the words are narrow.
NO_FLAW_RE = re.compile(r"\*\*\s*(?:REJECT|DISPUTED)\s*\*\*|\"state\": \"REJECTED\"|(?i:\brejected reason\b"
                        r"|\bdisputed by the (?:vendor|maintainer|maker|developer)s?\b|\b(?:is|was|are)(?: not|n't) (?:considered )?"
                        r"(?:an? )?(?:security (?:vulnerabilit(?:y|ies)|flaws?|issues?|bugs?)|vulnerabilit(?:y|ies))\b(?! fix))")


def cve_false(summary, text):
    """A reply calling an input with CVE ids no Incident while no source says the CVE is no security flaw. The reason,
    or ""."""
    return CVE_FALSE if summary.get("incident") is False and input_cves(text) and not NO_FLAW_RE.search(text) else ""


NO_FLAW_SAID = "incident is true on an input with no CVE id while the Summary names no security flaw or attack"
HARM_RE = re.compile(r"vulnerab|flaw|attack|exploit|malicious|malware|hack|breach|leak|bypass|inject|overflow|execut"
                     r"|privilege|unauthori|unauthentic|steal|stolen|ransom|backdoor|compromis|phish|spoof|crafted"
                     r"|takeover|zero-day|0-day|escape|root shell|out-of-bounds|use-after-free|denial of service", re.I)


def no_flaw_said(summary, text):
    """A reply calling an input with no CVE id an Incident while its English title, summary and easy line name no
    security flaw or attack. The reason, or ""."""
    said = " ".join(str(summary["en"].get(k) or "") for k in ("title", "summary", "easy"))
    return NO_FLAW_SAID if summary.get("incident") is True and not input_cves(text) and not HARM_RE.search(said) else ""


MAKER_FIXED_UNSAID = "the mitigation says no source names a fixed version while a source says the maker fixed it on a date"
# 12-16, the CVE-row rule's draws (Clibo CVE-2026-133722): "No source names a fixed version yet." while INCIBE's
# record says "The vulnerabilities were fixed by the Quantico Web team in September 2026". A maker's fix dated by a
# month name or a full date, never by a number alone ("fixed in 4.4.0" is a version). 4 inputs say so (Kubysoft,
# Clibo, guard.io's Microsoft 365 post, an AWS portal with a commit), none of their stored Summaries opens with the
# no-source sentence.
MAKER_FIXED_RE = re.compile(r"\b(?:was|were|has been|have been|is|are) (?:fixed|patched|resolved|remediated)"
                            r"(?: by (?:the )?[A-Z][\w.&-]*(?: [A-Z][\w.&-]*){0,3}(?: team)?)? (?:on|in) (?:January|February"
                            r"|March|April|May|June|July|August|September|October|November|December|\d{4}-\d{2}-\d{2}\b)")


def maker_fixed_unsaid(summary, text):
    """The mitigation opens with the sentence that no source names a fixed version, nothing fixed, while the input says
    the maker fixed the flaw on a date. The reason, or ""."""
    opens = any(summary[lang]["mitigation"].strip().startswith(NO_SOURCE_START[n]) for n, lang in enumerate(("ko", "en")))
    released = summary["fixed"] or summary["fixes"]
    return MAKER_FIXED_UNSAID if opens and not released and MAKER_FIXED_RE.search(text) else ""


FIX_DENIED = "the mitigation says a CVE or product has no confirmed fix while its CVE record gives one"
# JetBrains Hub "No fixed version is confirmed for CVE-2026-151786." beside its record's "In JetBrains Hub before
# 2026.3.2121 ..."; Keycloak "No fixed version is confirmed for Red Hat Single Sign-On 7.6 on RHEL 9 or for RHEL-8
# based Middleware Containers." beside the records' fixed packages for both (`fixed_per_record`). A product is read
# only in a sentence naming no CVE id: "No Grails fix is confirmed for CVE-X" may stand beside Grails's fix of Y.
RECORD_RE = re.compile(r"^CVE record (CVE-\d{4}-\d+):\n(.*)$", re.M)
RECORD_FIX_RE = re.compile(r"\b(?:before|prior to|fixed in|upgrade to|update to|upgrading to)\s+(?:version\s+)?v?\d+(?:\.\d+)+",
                           re.I)
# Netty CVE-2026-152760: the Red Hat record's workarounds give "Upstream fix: JGRP-3062 (jgroups 5.4.14 / 5.5.9 /
# 5.6.0)" and said "No fixed version is confirmed for CVE-2026-152760". A record's solutions and workarounds sentences
# that say a fix is out give their versions (Mojarra "The fix is released in 4.0.32, 4.1.23", Ash "Fixed in 3.42.0");
# "will not receive a fix" gives none.
RECORD_NOTE_FIX_RE = re.compile(r"\b(?:fixed in|upstream fix|fix(?:es)? (?:is |are )?(?:released|available|shipped) in)\b",
                                re.I)
SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
CLAUSE_END = re.compile(r"(?<=[.!?;])\s+")
VERSION_RE = re.compile(r"(?<![\w.:])\d+(?:\.\d+)*")


OPEN_PR_FIX = "the mitigation tells readers to apply a pull request no source says was merged"
# NooBaa CVE-2026-94368: "Apply the fix in pull request #10079." and the Easy action "Apply the published fix." beside
# the source's table row "PR #10079, open" and "... still have no fix". FFmpeg CVE-2026-150646: "Apply the fix in pull
# request #26813." where the only line is the issue's "referenced this issue from a pull request that will close it"
# (…/pulls/26813). "[Patch Proposal](…/pull/973)" is a patch a source links, so it stays unflagged. A bare reference
# link (libEtPan "…/pull/474") says neither, so it stays unflagged too.
PR_RE = re.compile(r"\b(?:pull request|PR|풀 리퀘스트)\s*#(\d+)", re.I)
PR_OPEN_SAID_RE = re.compile(r"\bopen\b|\bnot (?:yet )?merged\b|\bunmerged\b|열려|병합되지", re.I)
PR_MERGED_RE = re.compile(r"\bmerged\b|\blanded\b|\bfixed (?:in|by)\b|\bpatch", re.I)
PR_UNMERGED_RE = re.compile(r"\bopen\b|\bnot (?:yet )?merged\b|\bunmerged\b|\bwill close\b|\bproposed\b|\bdraft\b", re.I)


def open_pr_fix(summary, text):
    """A mitigation sentence telling readers to apply a pull request, not saying it is open, while the input calls that
    pull request open, proposed or one that "will close" the issue, and says nowhere near it that it was merged or is a
    patch. The reason, or ""."""
    for lang in ("ko", "en"):
        for sentence in SENTENCE_END.split(summary[lang]["mitigation"]):
            for number in PR_RE.findall(sentence):
                near = re.findall(rf".{{0,160}}(?:#|/pulls?/){number}\b.{{0,160}}", text)
                if (STEP_GIVEN_RE.search(PR_RE.sub("", sentence)) and not PR_OPEN_SAID_RE.search(sentence)
                        and any(PR_UNMERGED_RE.search(window) for window in near)
                        and not any(PR_MERGED_RE.search(window) for window in near)):
                    return OPEN_PR_FIX
    return ""


def plain_name(name):
    return " ".join(re.sub(r"\b(?:for|on|in|the)\b", " ", name.lower().replace("-", " ")).split())


def record_fixes(text):
    """The fixed versions the input's CVE records give: per CVE id (a `fixed_per_record` entry's version, the version
    after "before" or "fixed in" in a description, or the versions of a solutions or workarounds sentence saying a fix
    is out), and per product (`plain_name`) from `fixed_per_record`."""
    fixed, products = {}, {}
    for cve, body in RECORD_RE.findall(text):
        try:
            record = json.loads(body)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        named = [f.strip() for f in record.get("fixed_per_record") or [] if isinstance(f, str) and " " in f.strip()]
        versions = [f.rsplit(" ", 1)[1] for f in named]
        versions += [re.search(r"\d+(?:\.\d+)+", m[0])[0] for d in records.description_texts(record)
                     for m in RECORD_FIX_RE.finditer(d)]
        notes = [i.get("value") for k in ("solutions", "workarounds") for i in record.get(k) or []
                 if isinstance(i, dict) and isinstance(i.get("value"), str)]
        versions += [v for note in notes for sentence in re.split(r"(?<=\.)\s+", note)
                     if RECORD_NOTE_FIX_RE.search(sentence) for v in re.findall(r"(?<![\w.])\d+(?:\.\d+)+", sentence)]
        if versions:
            fixed.setdefault(cve, []).extend(versions)
        for f in named:
            products.setdefault(plain_name(f.rsplit(" ", 1)[0]), []).append(f.rsplit(" ", 1)[1])
    return fixed, products


def fix_denied(summary, text):
    """A mitigation clause saying no fix is confirmed (or no source names one) for a CVE whose record gives a fix (a
    `fixed_per_record` entry, or "before" or "fixed in" a version in its description), or, naming no CVE, for a
    product a record's `fixed_per_record` gives a fixed version of. A clause naming a release line ("Parse Server 8",
    "No fixed 2.18 release") counts only when a fixed version of that line is given. The reason, or ""."""
    fixed, products = record_fixes(text)
    for lang in ("ko", "en"):
        for clause in CLAUSE_END.split(summary[lang]["mitigation"]):
            if not (NO_FIX_RE.search(clause) or NO_SOURCE_FIX_RE.search(clause)):
                continue
            cves = set(CVE_ID.findall(clause))
            lines = set(VERSION_RE.findall(CVE_ID.sub(" ", clause)))
            # The numbers of a product's own name ("RHEL-8 based Middleware Containers") are no release line.
            given = ([(v, lines) for c in cves for v in fixed.get(c, [])] if cves else
                     [(v, lines - set(VERSION_RE.findall(p))) for p, vs in products.items()
                      if p and p in plain_name(clause) for v in vs])
            if any(not named or any(on_line(v, line) for line in named) for v, named in given):
                return FIX_DENIED
    return ""


FIX_DENIED_LATER = "the mitigation says a version and later leave a CVE unfixed while its record fixes it there"
# JetBrains Hub, Korean only: "2026.3.2121 이상에서도 CVE-2026-151791은 고쳐지지 않습니다" (even 2026.3.2121 and later do not fix
# it) beside the record's "before 2026.3.2523"; the English said "Version 2026.3.2121 does not fix CVE-2026-151791",
# which is true. A fixed version of another major line ("1.4 and later are not fixed; 2.0 fixes it") is not read as
# "and later".
LATER_RE = re.compile(r"(?<![\w.:])(\d+(?:\.\d+)+)\s*(?:버전\s*)?(?:이상|이후|부터)"
                      r"|(?<![\w.:])(\d+(?:\.\d+)+)\s+(?:and|or)\s+(?:later|above|newer)\b", re.I)
NOT_FIXED_SAID_RE = re.compile(r"(?:고쳐지|수정되|해결되|패치되|고치|수정하|해결하)지\s*않"
                               r"|\b(?:does|do|did) not (?:fix|patch|address|resolve)\b"
                               r"|\b(?:is|are|remains?|stays?) (?:still )?(?:not |un)(?:fixed|patched)\b|\bnot (?:yet )?fixed\b", re.I)


def version_key(version):
    return tuple(int(n) for n in re.findall(r"\d+", re.sub(r"^\d+:", "", version.strip().lstrip("vV"))))


def fix_denied_later(summary, text):
    """A mitigation clause saying a CVE stays unfixed in a version "and later" (이상, 이후, or later, and above)
    while its record gives a fixed version of the same major line at or above it. The reason, or ""."""
    fixed, _ = record_fixes(text)
    for lang in ("ko", "en"):
        for clause in CLAUSE_END.split(summary[lang]["mitigation"]):
            if not NOT_FIXED_SAID_RE.search(clause):
                continue
            floors = [version_key(m[1] or m[2]) for m in LATER_RE.finditer(CVE_ID.sub(" ", clause))]
            for cve in set(CVE_ID.findall(clause)):
                fixes = {version_key(v) for v in fixed.get(cve, [])}
                # "..., which is fixed in 2026.3.2523 or later": a floor that is the fix itself denies nothing.
                for have in fixes:
                    if any(have[:1] == floor[:1] and have >= floor for floor in floors if floor not in fixes):
                        return FIX_DENIED_LATER
    return ""


FIX_UNNAMED = "a CVE's record gives a fixed version the Summary leaves out"


def fix_unnamed(summary, text):
    """A Summary stating a fix while a CVE's record gives fixed versions none of the Summary's versions reach: none on
    the same major line at or above one of them. A record version with a build tail ("1.6.0-2") is left out; the
    Summary's own versions are read by their numbers. The reason with the CVE and its versions, or ""."""
    if not (str(summary.get("fixed") or "").strip()
            or any(isinstance(f, dict) and str(f.get("version") or "").strip() for f in summary["fixes"])):
        return ""
    said = " ".join([str(summary.get("fixed") or ""), summary["en"]["mitigation"], summary["ko"]["mitigation"],
                     *(str(f.get("version") or "") for f in summary["fixes"] if isinstance(f, dict))])
    mine = [version_key(v) for v in re.findall(r"(?<![\w.])\d+(?:\.\d+)+", said)]
    fixed, _ = record_fixes(text)
    for cve, versions in fixed.items():
        plain = [v for v in dict.fromkeys(versions) if re.fullmatch(r"\d+(?:\.\d+)+", v)]
        if plain and not any(m[:1] == version_key(v)[:1] and m >= version_key(v) for v in plain for m in mine):
            return f"{FIX_UNNAMED} ({cve}: {', '.join(plain)})"
    return ""


RANGE_DROPPED = "a condition gives a CVE's affected versions but leaves out one of its record's affected ranges"
# ShareFile Storage Zones Controller: "CVE-2026-130606, CVE-2026-130605, CVE-2026-130607, CVE-2026-130604: version
# 5.12.7 and below in use" beside records giving CVE-2026-130604 and CVE-2026-130605 both 0 to 5.12.7 and 6.0.0 to
# 6.0.3: a 6.0.x reader is told the unauthenticated flaw does not reach them. Read from the record's own `affected`
# list: a range is given when a version of the condition falls in it or shares its line (the first two numbers of its
# bound), or the condition's lowest and highest versions hold it; a single listed version, when a version of the
# condition is at or above it on its major line ("up to 2.2.9" beside vuldb's 2.2.0, 2.2.1, ...).
DOTTED_RE = re.compile(r"^v?\d+(?:\.\d+)*$")


def record_ranges(text):
    """Per CVE id, its record's affected entries as (start, end, single): numbers only, both bounds inclusive."""
    ranges = {}
    for cve, body in RECORD_RE.findall(text):
        try:
            record = json.loads(body)
        except ValueError:
            continue
        for product in (record.get("affected") or []) if isinstance(record, dict) else []:
            for entry in (product.get("versions") or []) if isinstance(product, dict) else []:
                if not isinstance(entry, dict) or entry.get("status") != "affected":
                    continue
                start, end = str(entry.get("version") or "0"), entry.get("lessThanOrEqual") or entry.get("lessThan")
                if end is None and not DOTTED_RE.match(start) or end is not None and not DOTTED_RE.match(str(end)):
                    continue  # a commit, "n/a" or a wildcard: no number to read
                start = start if DOTTED_RE.match(start) else "0"
                ranges.setdefault(cve, []).append((version_key(start), version_key(str(end or start)), end is None))
    return ranges


def range_dropped(summary, text):
    """A condition naming CVE ids and versions that gives some of a named CVE's affected ranges and not another. The
    reason, or ""."""
    ranges = record_ranges(text)
    for lang in ("ko", "en"):
        for field in ("conditions", "easy_conditions"):
            # A CVE's versions may be split over items ("A, B: 5.12.7 and below", "B, C: 6.0.0 through 6.0.3"):
            # each CVE is read over the whole field, each item's span apart.
            spans = {}
            for item in summary[lang].get(field) or []:
                head, _, rest = item.partition(":")
                given = [version_key(v) for v in VERSION_RE.findall(CVE_ID.sub(" ", rest)) if "." in v]
                for cve in CVE_ID.findall(head) if given else []:
                    spans.setdefault(cve, []).append(given)
            for cve, items in spans.items():
                found = ranges.get(cve, [])
                # Only a version on one of the record's major lines is read as one ("SOAP 1.1" beside Apache CXF's 3.x
                # and 4.x ranges is none); an item's whole span may hold a range.
                majors = {bound[:1] for start, end, _ in found for bound in (start, end) if bound != (0,)}
                kept = [v for given in items for v in given if v[:1] in majors]
                if not kept:
                    continue
                covered = [any(v[:1] == start[:1] and v >= start if single else
                               start <= v <= end or v[:2] in (start[:2], end[:2]) for v in kept)
                           or any(len(given) > 1 and min(given) <= start and end <= max(given) for given in items)
                           for start, end, single in found]
                if any(covered) and not all(covered):
                    return RANGE_DROPPED
    return ""


NO_LOGIN_UNSAID = "the Summary says no login is needed while no source says so"
NO_LOGIN_RE = re.compile(r"\bwithout (?:logging|signing) in\b|\bwithout (?:an? |any )?(?:account|login|credentials|authentication)\b"
                         r"|\bunauthenticated\b|\banyone (?:online|remote(?:ly)?|(?:on|over|from) the (?:internet|network))\b|로그인(?:하지)? 없이|로그인하지 않(?:은|고)"
                         # "원격의 누구나" beside "Anyone over the internet".
                         r"|(?:원격|인터넷|외부)(?:의|에서|에 있는)? 누구나"
                         r"|인증 없이|인증 없는|인증(?:하지|되지) 않(?:은|고)|계정 없이"
                         r"|외부인|\boutsiders?\b", re.I)
SOURCE_NO_LOGIN_RE = re.compile(r"unauthenticat|\bunauthori[sz]ed (?:remote )?(?:attackers?|users?|actors?|persons?|part(?:y|ies))\b"
                                r"|\bwithout (?:any |prior |valid )?(?:authentication|authenticating|logging in|login|credentials|an account)"
                                r"|\b(?:not require|does not require|doesn't require|requires no|needs no|no) (?:any |prior )?"
                                r"(?:authentication|login|credentials|privileges|user account)\b|PR:N\b|Au:N\b"
                                r"|Privileges Required:? None|\bpre-?auth|\banonymous|\bmissing authentication|\bguests?\b"
                                r"|\bany (?:remote )?(?:user|visitor|attacker)\b|\bbypass(?:es|ing)? (?:the )?authentication"
                                r"|\bauthentication bypass|인증 없이|로그인 없이|인증되지 않은|인증하지 않은|비인증|绕过认证"
                                r"|无需(?:登录|认证)|未授权|未经(?:身份)?认证", re.I)
CLAIM_FIELDS = ("title", "summary", "easy", "easy_title", "easy_action", "conditions", "easy_conditions", "cve_lines")


def claims(summary, lang, fields=CLAIM_FIELDS):
    """The text a reader sees in `lang`'s `fields`, the lists' items and the per-CVE lines' texts included."""
    out = []
    for key in fields:
        value = summary[lang].get(key)
        for item in value if isinstance(value, list) else [value]:
            out.append(str(item.get("text", "")) if isinstance(item, dict) else str(item or ""))
    return " ".join(out)


def no_login_unsaid(summary, text):
    """A Summary saying the attack needs no login or account while the input says nothing of it (no unauthenticated,
    no PR:N, no "without authentication"). The reason, or ""."""
    return NO_LOGIN_UNSAID if any(NO_LOGIN_RE.search(claims(summary, lang)) for lang in ("ko", "en")) and not \
        SOURCE_NO_LOGIN_RE.search(text) else ""


LOGGED_IN_UNSAID = "the Summary names a logged-in attacker while no source speaks of login, accounts or roles"
# Easy Elementor Addons CVE-2026-150939: "로그인한 사용자가 악성 스크립트를 저장해" from a record that names no privilege, no role and
# no vector. A forged request (CSRF) rides on a logged-in victim's session, so a source naming one speaks of login
# (Create and Uncanny Automator: "a logged-in user who opens a malicious page", read as right). "Users who are not
# logged in" (Podlove CVE-2026-150555) and "로그인 상태를 끊을" (RuoYi-Cloud CVE-2026-150693) name no logged-in attacker.
LOGGED_IN_RE = re.compile(r"(?<!not )(?<!n't )\b(?:logged|signed)[- ]in\b|\bauthenticated (?:users?|attackers?|accounts?)\b"
                          r"|\bwith an account\b|\baccount holders?\b|\bregistered users?\b"
                          r"|로그인한|로그인된|계정을 가진|계정이 있는|인증된 사용자|가입한", re.I)
SOURCE_LOGIN_RE = re.compile(r"PR:[LH]\b|Au:[SM]\b|authenticat|\blog(?:ged)?[- ]?in|\bsign(?:ed)?[- ]?in|subscriber"
                             r"|contributor|\bauthor\b|editor|administrator|\badmin|privileg|credential|\baccounts?\b"
                             r"|\broles?\b|registered|\bmembers?\b|\busers? with\b|\bpermission|request forgery"
                             r"|\bX?CSRF\b", re.I)


def logged_in_unsaid(summary, text):
    """A Summary naming a logged-in or registered attacker while the input says nothing of login, accounts, roles or
    privileges (no PR:L or PR:H either). The reason, or ""."""
    return LOGGED_IN_UNSAID if any(LOGGED_IN_RE.search(claims(summary, lang)) for lang in ("ko", "en")) and not \
        SOURCE_LOGIN_RE.search(text) else ""


ADMIN_UNSAID = "the Summary names an administrator no source names"
# iConvert Promoter CVE-2026-148818, a CSRF record that says nothing of who: "A logged-in admin who opens a malicious
# page".
ADMIN_RE = re.compile(r"\b(?:an?|the|logged[- ]in|site|wordpress|any) admin(?:istrator)?s?\b(?! (?:password|panel|page|screen"
                      r"|area|interface|account|console|dashboard|settings|menu|list|rights|access))"
                      r"|\badmin(?:istrator)?s? (?:who|can|could|may|might|must|opens?|clicks?|visits?)\b"
                      r"|관리자가|관리자는|관리자를 속|관리자 권한(?:을 가진|이 있는)", re.I)
SOURCE_ADMIN_RE = re.compile(r"admin|privileg|PR:H\b|관리자|super ?user|\broot\b", re.I)


def admin_unsaid(summary, text):
    """A Summary naming an administrator as the attacker or the victim while the input names no administrator,
    privilege or PR:H. The reason, or ""."""
    return ADMIN_UNSAID if any(ADMIN_RE.search(claims(summary, lang)) for lang in ("ko", "en")) and not \
        SOURCE_ADMIN_RE.search(text) else ""


ROUTE_UNSAID = "the Summary names a remote or outside route while no source speaks of a network, the web or requests"
REMOTE_RE = re.compile(r"\bremote(?:ly)?\b|\bover the (?:internet|network)\b|\bonline\b|원격(?:에서|으로|의)?"
                       r"|인터넷(?:으로|에서|을 통해)|네트워크(?:로|를 통해|에서)", re.I)
OUTSIDE_RE = re.compile(r"\bfrom (?:the )?outside\b|\boutside requests?\b|외부에서", re.I)
ROUTE_RE = re.compile(REMOTE_RE.pattern + "|" + OUTSIDE_RE.pattern, re.I)
SOURCE_ROUTE_RE = re.compile(r"AV:[NA]\b|remote|network|internet|online|unauthenticat|\bHTTP\b|\brequests?\b|\bURL\b"
                             r"|\bweb\b|browser|website|\bsite\b", re.I)
SOURCE_OUTSIDE_RE = re.compile(r"untrusted|attacker[- ]controlled|\bpeers?\b", re.I)
ROUTE_FIELDS = ("title", "summary", "easy", "easy_title", "cve_lines")


def route_unsaid(summary, text):
    """A Summary naming a remote, outside or network route while the input speaks of no network, web, site or request
    (no AV:N or AV:A either); an outside route is also given by untrusted or attacker-controlled data. The reason, or
    ""."""
    if SOURCE_ROUTE_RE.search(text):
        return ""
    said = [claims(summary, lang, ROUTE_FIELDS) for lang in ("ko", "en")]
    remote = any(REMOTE_RE.search(words) for words in said)
    outside = any(OUTSIDE_RE.search(words) for words in said) and not SOURCE_OUTSIDE_RE.search(text)
    return ROUTE_UNSAID if remote or outside else ""


XSS_KIND_UNSAID = "the Summary names a kind of cross-site scripting no source names"
# Jeg Kit for Elementor CVE-2026-150839: "stored XSS" from a record of "Basic XSS".
XSS_KIND_RE = re.compile(r"\b(stored|persistent|reflected|DOM[- ]based)\s+(?:cross[- ]site scripting|XSS)\b", re.I)
XSS_KIND_SOURCE = {"stored": r"\bstored\b|\bpersistent\b", "persistent": r"\bstored\b|\bpersistent\b",
                   "reflected": r"\breflected\b", "dom": r"\bDOM\b"}
# The same row's: English "basic XSS", Korean "저장형 XSS". Jeg Kit: "저장 XSS" without 형.
KO_XSS_KIND_RE = re.compile(r"(저장형?|지속형|반사형?|DOM ?기반)\s*(?:XSS|크로스 ?사이트 ?스크립팅|교차 ?사이트 ?스크립팅)", re.I)
KO_XSS_KIND = {"저장형": "stored", "저장": "stored", "지속형": "stored", "반사형": "reflected", "반사": "reflected"}


def xss_kind_unsaid(summary, text):
    """Either language naming stored, reflected or DOM-based cross-site scripting while the input never says that kind.
    The reason, or ""."""
    kinds = [found[1].lower().split("-")[0].split()[0] for found in XSS_KIND_RE.finditer(claims(summary, "en"))]
    kinds += [KO_XSS_KIND.get(found[1], "dom") for found in KO_XSS_KIND_RE.finditer(claims(summary, "ko"))]
    return XSS_KIND_UNSAID if any(not re.search(XSS_KIND_SOURCE[kind], text, re.I) for kind in kinds) else ""


PATCH_ID_DROPPED = "a CVE record names the patch to apply and the mitigation leaves it out"
# Shinobi CVE-2026-150742: VulDB's "The identifier of the patch is b5ad2a54... It is recommended to apply a patch to
# fix this issue." left out, "No fixed version is confirmed" said instead. Only that form: with a release VulDB
# recommends the upgrade.
PATCH_ID_RE = re.compile(r"identifier of the patch is ([0-9a-f]{7,40})\b\.? It is recommended to apply a patch", re.I)


def patch_id_dropped(summary, text):
    """A record's patch to apply whose commit (its first seven characters) neither language's mitigation names. The
    reason, or ""."""
    for found in PATCH_ID_RE.finditer(text):
        short = found[1][:7].lower()
        if any(short not in summary[lang]["mitigation"].lower() for lang in ("ko", "en")):
            return PATCH_ID_DROPPED
    return ""


ATTACK_NAME_AS_SETTING = "the Summary reads the attack's name, Exploiting Incorrectly Configured Access Control Security Levels, as a misconfigured site"
# WPSubscription CVE-2026-150815: the record's "allows Exploiting Incorrectly Configured Access Control Security
# Levels" (the CAPEC name of the attack, written by the CVE's issuer for every missing authorization check) became the
# condition "access control settings are misconfigured".
ATTACK_NAME_RE = re.compile(r"Exploiting Incorrectly Configured Access Control Security Levels", re.I)
MISCONFIGURED_RE = re.compile(r"misconfigur|incorrectly configured|wrong(?:ly)? (?:configured|set)\b|settings? (?:are|is) wrong"
                              r"|wrong (?:access|permission|security) settings?|잘못 (?:설정|구성)|설정이 잘못", re.I)
SOURCE_MISCONFIGURED_RE = re.compile(r"misconfigur|incorrectly configured|wrongly configured|configuration", re.I)


def attack_name_as_setting(summary, text):
    """The summary, Easy view or a condition saying the site's settings are wrong while the input's only words of it
    are that attack name. The reason, or ""."""
    if not ATTACK_NAME_RE.search(text) or SOURCE_MISCONFIGURED_RE.search(ATTACK_NAME_RE.sub(" ", text)):
        return ""
    fields = ("summary", "easy", "conditions", "easy_conditions", "cve_lines")
    return ATTACK_NAME_AS_SETTING if any(MISCONFIGURED_RE.search(claims(summary, lang, fields))
                                         for lang in ("ko", "en")) else ""


SETTINGS_UNSAID = "the Summary says the site's settings get changed while no source speaks of settings"
SETTINGS_CHANGED_RE = re.compile(r"\bsettings?\b[^.]{0,40}?\b(?:changed|altered|modified|tampered)\b"
                                 r"|\b(?:change|changes|changing|alter|modify|tamper with) (?:\w+ ){0,3}settings?\b"
                                 r"|설정(?:이|을|값)? (?:\w+ )?(?:바뀌|바꿀|바꾸|바꿔|변경)", re.I)
# What a source may call by another name that a Summary rightly words as settings.
SOURCE_SETTINGS_RE = re.compile(r"setting|configur|\bconfig|option|preference|htaccess|metadata|\bassociations?\b"
                                r"|설정", re.I)


def settings_unsaid(summary, text):
    """The summary, Easy view or a per-CVE line saying settings get changed while the input says nothing of settings.
    The reason, or ""."""
    if SOURCE_SETTINGS_RE.search(text):
        return ""
    fields = ("title", "summary", "easy", "easy_title", "cve_lines")
    return SETTINGS_UNSAID if any(SETTINGS_CHANGED_RE.search(claims(summary, lang, fields))
                                  for lang in ("ko", "en")) else ""


CONDITION_AS_STEP = "the mitigation tells readers to call a function the sources name only as the flaw's condition"
# libEtPan CVE-2026-152981: with the sheet's stopgap gone (`sheets.steps_only`), both draws still read VulnCheck's
# "skips certificate verification unless mailstream_ssl_set_server_certicate is called" as "Call
# mailstream_ssl_set_server_certicate", though the hostname check is missing either way.


def condition_as_step(summary, text):
    """A call the mitigation, Easy action or stopgap names that the input gives only as the flaw's condition ("unless
    X() is called"). The reason, or ""."""
    said = " ".join([claims(summary, lang, ("mitigation", "easy_action")) for lang in ("ko", "en")]
                    + [str(summary.get("stopgap") or "")])
    names = dict.fromkeys(sheets.CALL_NAME.findall(said))
    return CONDITION_AS_STEP if any(sheets.trigger_only(f"{n}()", text) for n in names) else ""


UNTRUSTED_STEP = "the mitigation tells readers to keep away from untrusted input while no source gives that step"
# Fastcore "Avoid extracting untrusted TAR archives", pdfminer.six "do not process untrusted PDFs", Logseq "Do not run
# logseq login or logout after cloning untrusted repositories": each made from the input's "applications that extract
# untrusted archives ... are affected", none a source's step.
UNTRUSTED_STEP_RE = re.compile(
    r"\b(?:do not|don't|never|avoid|stop)\b(?:(?!\.\s)[^\n]){0,80}?\b(?:untrusted|unknown|unverified|untrustworthy)\b"
    r"|(?:신뢰할 수 없는|신뢰하지 않는|출처를 알 수 없는|모르는)[^.]{0,60}?(?:마세요|말고|피하세요|않도록|멈추세요)", re.I)
UNTRUSTED_GIVEN_RE = re.compile(
    r"\b(?:do not|don't|never|avoid|should not|must not|refrain from|advises? against|recommends? against)\b(?:(?!\.\s)[^\n]){0,80}?"
    r"\b(?:untrusted|unknown|unverified|untrustworthy)\b"
    r"|\bonly\b[^.\n]{0,40}?\btrusted\b|\b(?:untrusted|unknown)\b[^.\n]{0,60}?\b(?:should not|must not|should be avoided)\b", re.I)


def untrusted_step(summary, text):
    """A mitigation, Easy action or stopgap that tells readers to keep away from untrusted input, while no source
    gives such a step. The reason, or ""."""
    said = " ".join([claims(summary, lang, ("mitigation", "easy_action")) for lang in ("ko", "en")]
                    + [str(summary.get("stopgap") or "")])
    return UNTRUSTED_STEP if UNTRUSTED_STEP_RE.search(said) and not UNTRUSTED_GIVEN_RE.search(text) else ""


CONDITION_FROM_FIX = "a condition repeats what a source says a fix needs"
# Dropbear CVE-2026-146431 "built against the system libtomcrypt" from "If Dropbear SSH is linked against libtomcrypt
# from an OS, then a patched libtomcrypt is required to address this issue"; PAN-OS CVE-2026-0343 "the management
# interface is reachable from untrusted networks" from "The security risk posed by this issue is minimized by
# restricting access to the management interface".
FIX_NEEDS_RE = re.compile(r"\brequired to (?:address|fix|resolve|remediate)\b|\bpatched [\w.-]+ (?:is|are) (?:also )?required\b", re.I)
REQUIRED_RE = re.compile(r"\bonly (?:when|if)\b|\bonly affect|\brequires?\b[^.]{0,40}?\bto exploit|\bmust be (?:enabled|"
                         r"exposed|configured|reachable)|\b(?:is|are) (?:affected|vulnerable) (?:when|if|only)\b"
                         r"|\bonly\b[^.]{0,80}?\b(?:is|are) (?:affected|vulnerable)\b", re.I)
COMMON_WORDS = {"from", "with", "that", "this", "when", "have", "been", "into", "only", "also", "them", "they", "their",
                "there", "than", "then", "used", "uses", "using", "user", "users", "where", "which", "while", "before",
                "after", "version", "versions", "able", "such", "some", "more", "other", "does", "must", "will", "would",
                "could", "should", "issue", "flaw", "vulnerability", "attacker", "attackers", "affected"}


def condition_from_fix(summary, text):
    """An English condition that shares two words (beside the products' names and common words) with a line of the
    input saying what a fix also needs or what lowers the risk, while no other line shares more of its words and no
    line sharing them says exposure requires it ("only when", "must be enabled"). The reason, or ""."""
    names = {w for p in summary.get("products") or () for w in re.findall(r"[a-z]+", str(p).lower())}
    lines = [(s, set(re.findall(r"[a-z]{4,}", re.sub(r"(?:https?://|www\.|\b[\w-]+\.(?:com|org|net|io|gov)\b)\S*", " ", s).lower())) - COMMON_WORDS - names)
             for s in re.split(r"(?<=[.!?])[\"')\]]*\s+|\n+|(?:\\n)+|</?(?:p|br|li|div|tr|td)\b[^>]*>|\"\s*[,:}\]]+\s*\"?", text) if s.strip()]
    for item in summary["en"].get("conditions") or ():
        condition = re.sub(r"^\s*(?:CVE-\d{4}-\d+(?:,\s*)?)+:\s*", "", str(item.get("text", "") if isinstance(item, dict) else item))
        words = set(re.findall(r"[a-z]{4,}", condition.lower())) - COMMON_WORDS - names
        fix = max((len(words & w) for s, w in lines if FIX_NEEDS_RE.search(s)), default=0)
        other = max((len(words & w) for s, w in lines if not FIX_NEEDS_RE.search(s)), default=0)
        if fix >= 2 and other <= fix and not any(REQUIRED_RE.search(s) for s, w in lines if len(words & w) >= 2):
            return CONDITION_FROM_FIX
    return ""


BORROWED_BOUND = "the summary gives a lower version that only another CVE of the group has"
# Mail:DKIM2 CVE-2026-129847: "Versions from 0.18 before 0.35 are affected"; the Lead CVE's record says 0.22, and
# "Since 0.18" is CVE-2026-129849's. A line in the never-join sentence did not move it.
LOWER_BOUND_RE = re.compile(r"\b(?:from|versions?)\s+(\d+(?:\.\d+)+)\s+(?:up to|before|through|to)\b"
                            r"|\b(\d+(?:\.\d+)+)\s+or later,?\s+before\b", re.I)


def borrowed_bound(summary, text):
    """In a group, an English summary's lower version that the Lead CVE's part of the input (before its mentions, and its CVE record) never
    gives while another part does. The reason, or ""."""
    if len(re.findall(r"CVE-\d{4}-\d+", text.split("\n", 1)[0])) < 2:
        return ""
    lead = re.search(r"^Lead CVE: (CVE-\d{4}-\d+)", text, re.M)
    head = text.split("Mentions:")[0] + "".join(  # the Lead CVE's own record sits after the mentions
        re.findall(r"CVE record " + re.escape(lead.group(1)) + r":\n?[^\n]*", text) if lead else ())
    for m in LOWER_BOUND_RE.finditer(str(summary["en"].get("summary") or "")):
        own = r"(?<![\d.])" + re.escape(m.group(1) or m.group(2)) + r"(?![\d])"
        if not re.search(own, head) and re.search(own, text):
            return BORROWED_BOUND
    return ""


RUNTIME_AS_FIXED = "fixed holds the version of a runtime the flaw depends on, not the product's"
# Fastcore CVE-2026-65320: fixed "3.14" from "when running on Python versions before 3.14".
RUNTIME_RE = r"(?:Python|PHP|Node(?:\.js)?|Java|JDK|JRE|Ruby|Perl|Go|Rust|\.NET|OpenSSL|glibc|Windows|Android|iOS|macOS)"


def runtime_as_fixed(summary, text):
    """`fixed` that the input writes only after a runtime's name (Python, PHP, Node.js ...) that is not one of the
    reply's products. The reason, or ""."""
    fixed = str(summary.get("fixed") or "").strip()
    if not fixed or any(re.search(rf"\b{RUNTIME_RE}\b", str(p), re.I) for p in summary.get("products") or ()):
        return ""
    found = [m.start() for m in re.finditer(rf"(?<![\w.]){re.escape(fixed)}(?![\w])", text)]
    before = re.compile(rf"\b{RUNTIME_RE}(?:\s+(?:versions?|releases?))?(?:\s+(?:before|prior to|older than|below|<|>=|or later|and later))?\s*$", re.I)
    return RUNTIME_AS_FIXED if found and all(before.search(text[max(0, at - 40):at]) for at in found) else ""


FIXES_DROPPED = "fixes leaves out a product a source gives a fixed version for"
# Fixes listed eight lines and no Safari, beside "This issue is fixed in Safari 27.2, iOS 26.7.4 ..." and the
# mitigation's "Find your product's fixed version in the list below".


def fixes_dropped(summary, text):
    """A product of the reply that no `fixes` line names (a line names it when it holds the first word of its name
    but "Apache" and the like: "TeamViewer 15" names TeamViewer Host) and the mitigation does not name either, while `fixes` lists two lines or more and
    a sentence of the input says a version of that product fixes the flaw. The reason, naming the product, or ""."""
    lines = [set(re.findall(r"[a-z]+", str(f.get("for") or "").lower())) for f in summary.get("fixes") or ()]
    if len(lines) < 2:
        return ""
    said = " ".join(summary[lang]["mitigation"] for lang in ("ko", "en")).lower()
    fixed_said = [s for s in SENTENCE_END.split(text) if re.search(r"\bfixed in\b|\bfixed versions?\b", s, re.I)]
    for product in summary.get("products") or ():
        name = str(product).strip()
        words = [w for w in re.findall(r"[a-z]+", name.lower()) if w not in {"apache", "the"}][:1]
        if words and name.lower() not in said and not any(words[0] in line for line in lines) and any(
                re.search(rf"(?<![\w-]){re.escape(name)}\s+v?\d+(?:\.\d+)+", s, re.I) for s in fixed_said):
            return f"{FIXES_DROPPED}: {name}"
    return ""


# The words of the refused reply each reason was found in.
REFUSED_WORDS = {NO_LOGIN_UNSAID: (NO_LOGIN_RE,), LOGGED_IN_UNSAID: (LOGGED_IN_RE,), ADMIN_UNSAID: (ADMIN_RE,), ROUTE_UNSAID: (ROUTE_RE,), XSS_KIND_UNSAID: (XSS_KIND_RE, KO_XSS_KIND_RE), NET_UNSAID: (NET_RE,),
                 STOP_UNSAID: (STOP_RE,), ATTACK_NAME_AS_SETTING: (MISCONFIGURED_RE,),
                 SETTINGS_UNSAID: (SETTINGS_CHANGED_RE,)}


def refused_words(parts, reply, text):
    """The words of `reply` behind each of the refusal's `parts` that a pattern finds, once each, in order."""
    if not isinstance(reply, dict) or not all(isinstance(reply.get(lang), dict) for lang in ("ko", "en")):
        return []
    said = " ".join(claims(reply, lang, CLAIM_FIELDS + ("mitigation",)) for lang in ("ko", "en")) + " " + str(reply.get("stopgap") or "")
    found = []
    for part in parts:
        for reason, patterns in REFUSED_WORDS.items():
            if part.startswith(reason):
                found += [m[0] for pattern in patterns for m in pattern.finditer(said)]
        if part.startswith(CONDITION_AS_STEP):
            found += [f"{n}()" for n in dict.fromkeys(sheets.CALL_NAME.findall(said)) if sheets.trigger_only(f"{n}()", text)]
    return list(dict.fromkeys(found))


def on_line(version, line):
    version = re.sub(r"^\d+:", "", version.strip().lstrip("vV"))
    return version == line or version.startswith((line + ".", line + "-"))


def wont_fix_mitigation(summary, text=""):
    """The reasons, of the five above, that hold of the mitigation; `text`: the request's input, read for check 1."""
    texts = [summary[lang]["mitigation"].strip() for lang in ("ko", "en")]
    fixed = [text == WONT_FIX_MITIGATION[lang] for text, lang in zip(texts, ("ko", "en"))]
    waits = any(text.startswith(WONT_FIX_START[n]) and WAIT_RE.search(text) for n, text in enumerate(texts))
    held = all(fixed) and bool(summary.get("stopgap"))  # the reply itself names something to do
    # Whatever it opens with (ESP32: since the model opens with the silent line or with nothing): nothing fixed, a
    # will-not-be-fixed word in the input, and a language not opening so. The input's word alone reads code and CWE
    # names ("$eol", "unsupported content type"): past the "no fix yet" opening, the mitigation itself must say it
    # ("The ROM cannot be updated on shipped silicon"). The silent line too (ESP32, beside the input's "The ROM cannot
    # be updated"), on `wont_fix_said`'s read.
    not_opened = (not summary.get("fixed") and not summary.get("fixes") and bool(wont_fix_words(text))
                  and (any(t.startswith(NOT_YET_START[n]) for n, t in enumerate(texts))
                       or any(t.startswith(NO_SOURCE_START[n]) for n, t in enumerate(texts)) and wont_fix_said(text)
                       or bool(WONT_FIX_WORD.search(texts[1]) or KO_WONT_FIX_RE.search(texts[0]))
                       and not LINE_WAY_OUT_RE.search(texts[1])  # a line's way out (OpenWrt: "upgrade to OpenWrt 25.12")
                       and any(t and not t.startswith(WONT_FIX_START[n]) for n, t in enumerate(texts))))
    reported = any(t.startswith(WONT_FIX_START[n]) and REPORTED_RE.search(t) for n, t in enumerate(texts))
    return [reason for reason, holds in ((WONT_FIX_ONE_LANGUAGE, fixed[0] != fixed[1]), (WONT_FIX_WAITS, waits),
                                         (WONT_FIX_HAS_STOPGAP, held), (WONT_FIX_NOT_OPENED, not_opened),
                                         (WONT_FIX_REPORTED, reported)) if holds]


UNOPENED = "the mitigation opens with none of the no-fix sentences while nothing is fixed"
SERVED_RE = re.compile(r"\balready (?:fixed|patched|updated|resolved)\b|\bneeds? do nothing\b|\bnothing to (?:install|change|do)\b"
                       r"|\bno action is (?:needed|required)\b|이미 (?:고쳐|고쳤|수정|해결|패치|업데이트)|할 일[은이]? 없|바꿀 것은 없"
                       # 12-16, the CVE-row rule (Kubysoft CVE-2026-132146, Clibo CVE-2026-133722): the maker's own word
                       # that it fixed the flaw, with a date and no version ("The maker says it fixed this on October 28.").
                       r"|\b(?:says|said|reports|reported) (?:it|they) (?:has |have )?(?:already )?(?:fixed|patched|resolved)\b"
                       r"|\b(?:fixed|patched|resolved) (?:it|this|these|them)(?: \w+)?? (?:on|in) \w"
                       r"|(?:고쳤|수정했|패치했|해결했)다고 밝혔",
                       re.I)
STEP_KO = re.compile(r"(?:세요|십시오)(?![가-힣])")  # a Korean instruction, a parenthesis after it or not ("…두세요(…).")


def update_first(mitigation):
    """The first sentence tells the reader to update, and does not wait (PLAIN; CVE-2026-135901: "…4.20.0-2.1.hum1
    이상으로 업데이트하세요.", a build-tailed version the named-fix reads miss). shortcut: "업데이트할 수 없다면 …끄세요"
    passes too; narrow when a run shows one."""
    first = re.split(r"(?<=[.!?])\s+", mitigation.strip())[0]
    return bool(UPDATE_RE.search(first) and not WAIT_RE.search(first)
                and (STEP_KO.search(first) or re.match(r"(?:Update|Upgrade|Install|Apply)\b", first)))


def unopened(summary, text=""):
    """`UNOPENED` when it holds of the mitigation (`text`: the request's input, for `named_fix`), else ""."""
    if summary["fixed"] or summary["fixes"] or summary.get("fixed_package") or summary.get("incident") is False:
        return ""
    texts = [summary[lang]["mitigation"].strip() for lang in ("ko", "en")]
    if all(not t or t.startswith(NO_FIX_START + NO_SOURCE_START) for t in texts):  # with the older no-longer-maintained one
        return ""
    out = any(named_fix(NAMED_FIX_RE[lang], t, text) or named_fix(UPDATE_TO_RE[lang], t, text) or PATCH_OUT_RE.search(t)
              or UPDATE_OUT_RE.search(t) or SERVED_RE.search(t) or update_first(t) for lang, t in zip(("ko", "en"), texts))
    return "" if out else UNOPENED


# The same night (CVE-2026-149045, GodotPlay: "… 영향을 받는 버전은 GodotPlay 0.1.0과 0.1.1입니다."): after the silent
# sentence, words with no instruction to the reader. Read on the Korean text; the English follows it.
SILENT_NO_STEP = "the mitigation adds words that are no step after its sentence that no source names a fixed version"


def silent_no_step(summary):
    """`SILENT_NO_STEP` when it holds of the mitigation, else ""."""
    ko = summary["ko"]["mitigation"].strip()
    rest = ko[len(NO_SOURCE_START[0]) + 1:].strip() if ko.startswith(NO_SOURCE_START[0] + ".") else ""
    return SILENT_NO_STEP if rest and not STEP_KO.search(rest) else ""


def whole_wont_fix(summary):
    """Both languages' Easy actions are the fixed Easy text, whole."""
    return all(summary[lang]["easy_action"].strip() == WONT_FIX_EASY[lang] for lang in ("ko", "en"))


def wont_fix_blend(summary):
    """An Easy action holding a sentence of the fixed Easy text, or its words, without being the whole fixed text; or one
    language's whole fixed text beside any other text in the other. The reason, or ""."""
    whole = [summary[lang]["easy_action"].strip() == WONT_FIX_EASY[lang] for lang in ("ko", "en")]
    for lang, alone in zip(("ko", "en"), whole):
        if not alone and any(part in summary[lang]["easy_action"] for part in WONT_FIX_PARTS):
            return WONT_FIX_BLEND
    return WONT_FIX_BLEND if whole[0] != whole[1] else ""


def wont_fix_mismatch(summary):
    """The languages whose Easy action is the fixed Easy text while the mitigation is not the fixed mitigation text, or
    waits for a release while the mitigation opens with the will-not-be-fixed sentence (`WAIT_RE`, not `UPDATE_RE`:
    R7000's source says "upgrade to a newer NETGEAR device"). Asked once under the mismatch reason (`checks.summary`)."""
    def disagrees(n, lang):
        action, mitigation = summary[lang]["easy_action"].strip(), summary[lang]["mitigation"].strip()
        return (action == WONT_FIX_EASY[lang] and mitigation != WONT_FIX_MITIGATION[lang]
                or mitigation.startswith(WONT_FIX_START[n]) and bool(WAIT_RE.search(action)))
    return [lang for n, lang in enumerate(("ko", "en")) if disagrees(n, lang)]


# The English runs up to the product's name.
OPENINGS = (("만들거나 쓰는 소프트웨어나 기기에 들어 있다면", "If your software or device uses "),
            ("사용 중인 운영체제에 들어 있다면", "If your OS includes "))
SOFTWARE_OR_DEVICE, OS = OPENINGS
NO_OPENING = "library is true but easy_action does not start with the same library opening in both languages"  # answer-4, text 1
OPENING_NOT_LIBRARY = "library is false but easy_action starts with a library opening"  # answer-4, text 2


def opening(summary):
    """The opening pair both languages' Easy actions start with, or None (none, or not the same one)."""
    ko, en = (summary[lang]["easy_action"].strip() for lang in ("ko", "en"))
    # The product's name after the English opening, never "it" or "this" ("If you build software with it, …",
    # CVE-2026-133286).
    return next((pair for pair in OPENINGS if ko.startswith(pair[0]) and en.startswith(pair[1])
                 and not re.match(r"(?:it|this)\b", en[len(pair[1]):], re.I)), None)


def library_opening(summary):
    """The library rule's checks. `library` true (incident not false, Easy action not empty): both languages start
    with the same opening; `library` false: no opening. The reason, or ""."""
    actions = [summary[lang]["easy_action"].strip() for lang in ("ko", "en")]
    if summary.get("incident") is False or not any(actions) or whole_wont_fix(summary):  # a fixed text stands alone
        return ""
    if summary.get("library") is not True:
        said = any(a.startswith(pair[n]) for pair in OPENINGS for n, a in enumerate(actions))
        return OPENING_NOT_LIBRARY if summary.get("library") is False and said else ""
    return NO_OPENING if opening(summary) is None else ""


# The hand-kept list of libraries first, the model second. When the list decided (`products.library_by`), the request
# carries the group's note and the reply is read against the group in place of `library_opening`, whose sentences
# leave `library` to the model. The names of the Incident's products on the list.
LIST_NOTE = json.loads((Path(__file__).parent / "texts" / "library_list.json").read_text("utf-8"))
AGAINST_LIST = "library or easy_action opening does not match the maintained product list"
LIST_OPENING = {"library": SOFTWARE_OR_DEVICE, "os": OS}


def list_note(group, names):
    """The note on a request whose `library` the list decided for this group, or "" when the model decides."""
    return LIST_NOTE[group].replace("{products}", ", ".join(names)) if group else ""


def against_list(summary, group):
    """The reason when a reply goes against the list's group, or "". `library` and `os`: `library` is not true, or the
    Easy actions do not both start with the group's own opening (none, another in one language, the other group's).
    `not`: `library` is not false, or an Easy action starts with an opening. Where `library_opening` asks for no
    opening (what is no Incident; no Easy action in either language) `library` alone is read: there is no sentence an
    opening could start."""
    actions = [summary[lang]["easy_action"].strip() for lang in ("ko", "en")]
    if group == "not":
        fits = summary.get("library") is False and not any(a.startswith(pair[n]) for pair in OPENINGS
                                                            for n, a in enumerate(actions))
    else:
        fits = summary.get("library") is True and (summary.get("incident") is False or not any(actions)
                                                   or opening(summary) is LIST_OPENING[group] or whole_wont_fix(summary))
    return "" if fits else AGAINST_LIST


NO_SOURCE_NAMES = "the mitigation says no source names a fixed version, yet names one"
# "26.3 RTM or newer", "update to 26.3", "26.3 RTM 이상", "26.3으로 업데이트": a version given as the fix. Not "newer
# than 7.0.0" (BOUND_CHECK's sentence: the bound is the last affected version).
NAMED_FIX_RE = {"en": re.compile(r"(?<![\w.])v?\d+(?:\.\d+)+\b[^.;,]{0,15}?\s(?:or|and) (?:newer|later|above|higher)\b"
                                 r"|\b(?:update|upgrade) to\b[^.;]{0,30}?(?<![\w.])v?\d+(?:\.\d+)+", re.I),
                "ko": re.compile(r"(?<![\w.])\d+(?:\.\d+)+[^.;,]{0,15}?\s?이상|(?<![\w.])\d+(?:\.\d+)+[^.;,]{0,15}?\s?(?:으로|로) "
                                 r"(?:업데이트|업그레이드)")}
# "Update Greenshift to 13.2.4 or later": a version after update in its sentence, not "newer than" one, and not "v3.0
# or later" alone (ESP32: a replacement chip beside "There is no fix yet"). No hit.
UPDATE_TO_RE = {"en": re.compile(r"\b(?:update|upgrade)\b[^.;]{0,40}?(?<!than )(?<![\w.])v?\d+(?:\.\d+)+", re.I),
                "ko": re.compile(r"(?<![\w.])\d+(?:\.\d+)+[^.;,]{0,15}?\s?(?:으로|로) (?:업데이트|업그레이드)")}


def range_start(version, text):
    """The input says the affected range starts at `version` ("Xen versions 4.7 and onwards are vulnerable", "affects
    gen_rpc: from 1.0.0 onward"): naming it "or later" names no fix."""
    v = re.escape(version.lstrip("vV"))
    return bool(re.search(rf"\bfrom\s+v?{v}\s+onwards?\b|(?<![\w.])v?{v}\s+(?:and|or)\s+(?:onwards?|later|newer|above)\b"
                          rf"[^.\n]{{0,40}}?\b(?:are|is)\s+(?:vulnerable|affected)\b", text, re.I))


def named_fix(regex, mitigation, text):
    """Whether the mitigation names a version as the fix (`regex`), past the versions the input starts the affected
    range at."""
    return any(not all(range_start(v, text) for v in re.findall(r"v?\d+(?:\.\d+)+", m[0]))
               for m in regex.finditer(mitigation))


def no_source_names(summary, text=""):
    """A mitigation that says no source names a fixed version while it names one ("Check whether you run 26.3 RTM or
    newer", 11-18: Imagination's Graphics DDK, whose records list 26.3 RTM unaffected after the affected releases); or,
    with fixed and fixes empty, says in other words that there is no fix and still names a version to update to (12-14:
    CVE-2026-136584, "Update Greenshift to 13.2.4 or later. No fixed version is named by the sources."). The reason, or
    ""."""
    released = summary["fixed"] or summary["fixes"]
    return next((f"{NO_SOURCE_NAMES} ({lang})" for lang in ("ko", "en") if NO_SOURCE_FIX_RE.search(summary[lang]["mitigation"])
                 and named_fix(NAMED_FIX_RE[lang], summary[lang]["mitigation"], text) or not released
                 and NO_FIX_RE.search(summary[lang]["mitigation"])
                 and named_fix(UPDATE_TO_RE[lang], summary[lang]["mitigation"], text)), "")


EMPTY_WITH_FIX = "fixed names a version, yet a field is empty"


def empty_with_fix(summary):
    """An empty mitigation or Easy action beside a fixed version, in both languages: one language alone is
    language_gaps'. The reason, or ""."""
    if not (summary["fixed"] or summary["fixes"]) or summary.get("incident") is False:
        return ""
    return next((f"{EMPTY_WITH_FIX} ({field})" for field in ("mitigation", "easy_action")
                 if all(not summary[lang][field].strip() for lang in ("ko", "en"))), "")


HANGUL_IN_EN = "Korean text in an English field"
HANGUL_RUN = re.compile(r"[가-힣]+(?:\s+[가-힣]+)*")


def hangul_in_english(summary, text):
    """Hangul in an English field that the input itself never writes; a Korean product name the input writes passes. The
    reason, or ""."""
    for field, value in summary["en"].items():
        values = [value] if isinstance(value, str) else [v for v in value if isinstance(v, str)] if isinstance(value, list) else []
        values += [line.get("text") or "" for line in value if isinstance(line, dict)] if isinstance(value, list) else []
        if any(run not in text for v in values for run in HANGUL_RUN.findall(v)):
            return f"{HANGUL_IN_EN} (en {field})"
    return ""


HANGUL_IN_FIXES = "Korean text in a fixes line"


def hangul_in_fixes(summary, text):
    """Hangul in a fixes line's "for" or devices that the input never writes (shadow-utils CVE-2026-145195: "shadow-utils
    4.20 계열"): both pages show the line. The reason, or ""."""
    return HANGUL_IN_FIXES if any(run not in text for f in summary["fixes"] if isinstance(f, dict)
                                  for v in [str(f.get("for") or ""), *map(str, f.get("devices") or [])]
                                  for run in HANGUL_RUN.findall(v)) else ""


ATTACKED_UNNAMED = "a group's summary says a flaw is exploited without the CVE the input lists as attacked"
KEV_LINE = re.compile(r"^Exploited in the wild \(CISA KEV\): yes \(([^)]*)\)", re.M)
CLAIM_RE = re.compile(r"이미 (?:공격에|악용)|공격에 (?:쓰이|사용되|이용되)|악용되고 있|실제 공격|exploited in the wild|used in attacks"
                      r"|under (?:active )?attack|\b(?:already|actively|being|been|is|are|was|were)\s+(?:being\s+)?exploited\b", re.I)


def attacked_unnamed(summary, text):
    """A group whose input lists CVEs as attacked (CISA KEV) and whose summary says a flaw is exploited in a sentence
    that names none of them. The reason, or ""."""
    kev = KEV_LINE.search(text)
    if not kev or len(input_cves(text)) < 2:
        return ""
    listed = set(kev[1].split(", "))
    for lang in ("ko", "en"):
        for sentence in re.split(r"(?<=[.!?])\s+", summary[lang]["summary"]):
            if CLAIM_RE.search(sentence) and not listed & {c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,}", sentence, re.I)}:
                return f"{ATTACKED_UNNAMED} ({lang}): {', '.join(sorted(listed))}"
    return ""


MANY_VERSIONS = "the mitigation lists four or more fixed versions"
MANY_VERSIONS_AT = 4  # no setting: the prompt states this number (`texts/summary.txt`, `texts/retry.json`)
# What a version is in a sentence, read from the words after a list of them ("A, B, C 이상으로" / "or later": versions to
# install; "미만", "이하", "부터", "보다 낮은", "newer than", "up to": bounds of what is affected or thresholds to compare with).
LIST_SEP = re.compile(r"^[A-Za-z]{0,3}(?:-[\w.]+)?\)?\s*(?:,|/|·|또는|or|and|및|와|과|, or|, and)?\s*\(?v?$", re.I)
TARGET_WORDS = re.compile(r"[A-Za-z]{0,3}(?:-[\w.]+)?\)?\s*(?:이상(?!\s*\S*\s*(?:미만|이하|까지))(?![도은는]\s*해당)|으?로|이후|\+"
                          r"|(?:or|and) (?:later|above|higher)(?!\s+and\s+(?:before|below|up to)))", re.I)
BOUND_WORDS = re.compile(r"[A-Za-z]{0,3}(?:-[\w.]+)?\)?\s*(?:미만|이하|부터|까지|~|–|-\s?\d|보다|up to\b|through\b|to\s+v?\d|(?:and|or) "
                         r"(?:earlier|older|below|lower)|(?:or|and) (?:later|above|higher)\s+and\s+(?:before|below|up to)"
                         r"|이상\s*\S*\s*(?:미만|이하|까지)|이상[도은는]\s*해당)", re.I)
BEFORE_TARGET = re.compile(r"(?<![\d.]\s)(?<![\d.])\bto\s+(?:version\s+)?v?$", re.I)
BEFORE_BOUND = re.compile(r"(?:\bfrom|\bthrough|\bbefore|\bup to|\bprior to|\bbelow|\bthan|~|–)\s*v?$", re.I)


def version_roles(text):
    """{version: "target" | "bound" | None} for the dotted versions of a sentence, line names left out ("10.86 계열",
    "the 6.1 line", a prefix of another version named). A list takes the role its last item's next words give, or its
    first item's previous word ("Update to A, B or C")."""
    found = [m for m in NUMBER_RE.finditer(text) if "." in m[0] and not LINE_AFTER.match(text, m.end())]
    groups = []
    for m in found:
        if groups and LIST_SEP.match(text[groups[-1][-1].end():m.start()]):
            groups[-1].append(m)
        else:
            groups.append([m])
    roles = {}
    for group in groups:
        after, before = text[group[-1].end():], text[:group[0].start()]
        role = ("bound" if BOUND_WORDS.match(after) or BEFORE_BOUND.search(before)
                else "target" if TARGET_WORDS.match(after) or BEFORE_TARGET.search(before) else None)
        for m in group:
            t = m[0].lower()
            roles[t] = "target" if roles.get(t) == "target" else role or roles.get(t)
    return {t: r for t, r in roles.items() if not any(o.startswith(f"{t}.") for o in roles)}


def many_versions(summary):
    """Four (`MANY_VERSIONS_AT`) or more fixed versions listed in a mitigation or an Easy action, which fixes carries for
    the page to list: four versions fixed and fixes hold, named as no bound; or four versions to install while fixes
    holds fewer (CVE-2026-63282: seven "X 이상", fixes empty). The reason, or ""."""
    held = {t for t in numbers("\n".join([summary["fixed"], *(str(f.get("version", "")) for f in summary["fixes"]
                                                              if isinstance(f, dict))])) if "." in t}
    for field in ("mitigation", "easy_action"):
        for lang in ("ko", "en"):
            roles = {}
            for sentence in re.split(r"(?<=[.!?])\s+", summary[lang][field]):
                for t, r in version_roles(sentence).items():
                    roles[t] = "target" if "target" in (r, roles.get(t)) else r or roles.get(t)
            named = {t for t, r in roles.items() if r != "bound"} & held
            targets = {t for t, r in roles.items() if r == "target"}
            if (len(named) >= MANY_VERSIONS_AT
                    or len(targets) >= MANY_VERSIONS_AT and len(summary["fixes"]) < len(targets)):
                return f"{MANY_VERSIONS} ({lang} {field})"
    return ""


FIELD_NAME = "a field name in the text"
# The reply's own field names, from the schema (top level and each language's), never a hand list.
FIELD_NAMES = sorted({*SCHEMA["properties"], *SCHEMA["properties"]["ko"]["properties"]} - {"ko", "en"}, key=len, reverse=True)
FIELD_WORD = rf"`?(?:{'|'.join(map(re.escape, FIELD_NAMES))})`?"
# Korean text: any field name as an ASCII word. English text: a name with "_" anywhere, or a plain word used as a name
# ("see fixes", "in fixes", "the fixes list"), never the ordinary word ("the update fixes three flaws", "the fixes below").
# Not inside a file or page name (".library-ms", "@@check-modifier-conditions"), and not "the fixed key".
FIELD_IN = {"ko": re.compile(rf"(?<![A-Za-z_.@/-]){FIELD_WORD}(?![A-Za-z_-])"),
            "en": re.compile(rf"(?<![A-Za-z_])`?(?:{'|'.join(map(re.escape, (n for n in FIELD_NAMES if '_' in n)))})`?(?![A-Za-z_])"
                             rf"|\b(?:see|check|under|refer to|listed in|shown in|given in|is in|are in)\s+(?:the\s+)?{FIELD_WORD}"
                             rf"(?:\s+(?:field|list|entry|entries|item|items|section))?(?=\s*(?:[.,;:)]|$|\bfor\b))"
                             rf"|\bthe\s+{FIELD_WORD}\s+(?:field|list|entry|entries|item|items|section)\b", re.I)}


def field_names(summary):
    """A reply's field name in the text a reader sees. The reason, or ""."""
    for lang in ("ko", "en"):
        for field, value in summary[lang].items():
            if field in ("names", "command_for"):
                continue  # product names and the system a command is for are written as their makers write them
            values = [value] if isinstance(value, str) else [v for v in value if isinstance(v, str)] if isinstance(value, list) else []
            values += [line.get("text") or "" for line in value if isinstance(line, dict)] if isinstance(value, list) else []
            # A Korean value with no Hangul is English text: a language fault, not this one (CVE-2026-44627).
            if any(FIELD_IN[lang].search(v) for v in values if lang == "en" or HANGUL.search(v)):
                return f"{FIELD_NAME} ({lang} {field})"
    return ""


GAP_FIELDS = ("title", "summary", "mitigation", "easy", "easy_title", "easy_action")
GAP_ENDS = (" in Korean only", " in English only", " is not in Korean")  # retry() gives these their own sentence
VERSION_GAP = "a version stands in one language only"  # retry() gives these three their own sentences too
WORDING_GAP = "Korean wording"
RANGE_GAP = "an English range word in Korean"
# A range written in English inside Korean text, never a word alone: ":before" (a CSS selector) and product names
# stay.
EN_RANGE = re.compile(r"\d\S*\s+(?:through|thru|to|before|until)\s+v?\d|\b(?:prior to|before|up to|through)\s+v?\d"
                      r"|\d\S*\s+(?:and|or)\s+(?:earlier|later|older|newer|above|below)\b", re.I)
HANGUL = re.compile(r"[가-힣]")
# Words the prompt forbids in Korean text, with the word to write.
KO_FORBIDDEN = ((re.compile(r"(?<![가-힣])소스(?:에는|에서는|에서|에|는|가|도)"
                            r"(?=.{0,25}?(?:버전|명시|나와|언급|적혀|없|따르면|확인|나오|조치|밝히))"), "소스", "출처"),
                (re.compile(r"고정된? 버전"), "고정 버전", "수정 버전"),
                (re.compile(r"(?<![가-힣])벤더"), "벤더", "제조사"),
                # "release line" put word for word: 줄 right after a dotted version, an R-numbered release or 버전. A
                # plain number before 줄 is a count of lines ("10 줄짜리"), and 줄바꿈 is no line. A product's line: 줄 a
                # space after a product name or a release number, or after 제품/해당/그/각/쓰는 when a version or an update
                # follows; never a count glued to it ("5줄"), "한 줄", "아래 줄", the verb ("줄 수 있습니다", "줄이세요"). Nor a line
                # of text, told by what follows: 줄 단위, 줄 길이, 줄 번호, 줄 끝, 줄씩.
                (re.compile(r"(?:\d++(?:\.\d++)++[A-Za-z0-9.-]*+|(?<![A-Za-z])R\d+|(?<![가-힣])버전)\s?줄(?!바꿈|씩|\s?(?:단위|길이|번호|끝))"
                            r"|(?:(?<![A-Za-z])[A-Z][a-z]+[A-Za-z]*|(?<![\d.-])\d+(?:\s?[·,]\s?\d+)*)\s줄"
                            r"(?!바꿈|짜리|일|여|씩|\s수\s|\s?(?:단위|길이|번호|끝))"
                            r"|(?<![가-힣])(?:제품|해당|그|각|쓰는|사용하는|중인)\s줄"
                            r"(?=마다|별|[의을를은도만]?[^.]{0,15}?(?:버전|최신|업데이트|올리))"), "줄", "계열"),
                # 라인 likewise, after a version, a codename ("Ulmo 라인", "GraalVM 라인"), a release word or a modifier
                # ("해당 라인", "그 라인", "21 이상 라인"), or opening "라인별"/"라인마다"; never glued to a syllable (온라인, 파이프라인, 메인라인,
                # 카메라인지), never 라인업, and not after a plain word or an acronym ("기본 라인", "DNS 라인": a DNS feature,
                # CVE-2026-129468).
                (re.compile(r"(?:(?:\d++(?:\.\d++)*+(?:\.x)?+[A-Za-z0-9.-]*+|(?<![A-Za-z])R\d+|(?<![A-Za-z])[A-Z][a-z]+[A-Za-z]*)\s?"
                            r"|(?:(?<![가-힣])(?:버전|해당|제품(?:과|이나)?|여러|각|그|다른|같은|최신|기존|이전|이상|이하|모든)"
                            r"|[가-힣]*(?:는|인|된))\s"
                            r"|(?<![가-힣A-Za-z])(?=라인(?:별|마다)))라인(?!업)"), "라인", "계열"))


def language_gaps(summary):
    """A field written in one language and empty in the other, a Korean title or summary without one Hangul syllable (a
    ko.title identical to the English), a dotted version in one language only (CVE-2026-113555: "26.5" became "26.5.3"
    in Korean), or a Korean word the prompt forbids (KO_FORBIDDEN), or a range written in English in Korean text
    (EN_RANGE). The reason, or ""."""
    for field in GAP_FIELDS:
        ko, en = bool(summary["ko"][field]), bool(summary["en"][field])
        if ko != en:
            return f"{field} is empty in {'English' if ko else 'Korean'} only"
    for field in ("title", "summary", "easy", "easy_title", "mitigation", "easy_action"):
        if summary["ko"][field] and not HANGUL.search(summary["ko"][field]):
            return f"the Korean {field} is not in Korean"
    if any(isinstance(line, dict) and str(line.get("text") or "").strip() and not HANGUL.search(str(line["text"]))
           for line in summary["ko"].get("cve_lines") or []):
        return "the Korean cve_lines is not in Korean"
    # The token sets parse() compares, so "580만" and "5.8 million" already agree; parse() lets these through.
    ko_text, en_text = lang_text(summary["ko"]), lang_text(summary["en"])
    # A version written with a build tail is compared whole: "12.1.10" beside it is another.
    tails = tailed(ko_text) ^ tailed(en_text)
    heads = {numbered for tail in tails for numbered in numbers(tail)}  # named by the whole version instead
    alone = sorted({t for t in ko_numbers(ko_text) ^ numbers(en_text) if "." in t} - heads | tails)
    if alone:
        return f"{VERSION_GAP}: {alone[:5]}"
    words = [f"{word} (write {fix})" for pattern, word, fix in KO_FORBIDDEN if pattern.search(ko_text)]
    if words:
        return f"{WORDING_GAP}: {', '.join(words)}"
    ranges = sorted({m[0] for m in EN_RANGE.finditer(ko_text)})
    return f"{RANGE_GAP}: {ranges[:3]}" if ranges else ""

ATTACKS_UNFLAGGED = "the text reports attacks but exploited is false"


def attacks_unflagged(summary, denial, hedge):
    """A reply that takes down a stored attack (exploited_disputed) while its own text still reports one contradicts
    itself: another try. The reason, or "". `denial`, `hedge`: `attack_reported`'s."""
    if not summary.get("exploited_disputed"):
        return ""
    en = f"{summary['en'].get('title', '')}\n{summary['en'].get('summary', '')}"
    ko = f"{summary['ko'].get('title', '')}\n{summary['ko'].get('summary', '')}"
    return ATTACKS_UNFLAGGED if attack_reported(en, denial, hedge) or attack_reported_ko(ko) else ""

BUILD = re.compile(r"(?<![\w.])\d+(?:u\d+|(?:\.\d+)+)(?:\([\w.]+\))?[\w.+-]*")  # Zyxel's "5.63(ACLD.2)b3_D0" whole


def affected_label(summary, input_text):
    """A `fixes` entry whose `for` holds a version the input calls affected: the label must name the product line, not
    the vulnerable build. Affected: a CVE record's affected versions, or a version its text calls affected, or the
    fact sheet's "Affected" lines. The reason, or ""."""
    affected, descriptions = set(), []
    for block in SOURCE_RE.finditer(input_text):
        if block[1]:
            continue
        try:
            record = json.loads(block[3])
        except ValueError:
            continue
        descriptions += records.description_texts(record)
        for product in record.get("affected", []) if isinstance(record.get("affected"), list) else []:
            for v in (product.get("versions") or []) if isinstance(product, dict) else []:
                # A single affected build, never a range's start ("7.2.2" with lessThan "7.2.2-72806" names a line).
                if (isinstance(v, dict) and v.get("status", "affected") == "affected" and isinstance(v.get("version"), str)
                        and not v.get("lessThan") and not v.get("lessThanOrEqual")):
                    affected.add(v["version"].strip())
    affected |= record_affected(descriptions)
    affected |= {b for line in re.findall(r"^- Affected: (.*) \[", input_text, re.M) for b in BUILD.findall(line)}
    for fix in summary.get("fixes") or []:
        label = str(fix.get("for", ""))
        # A label's number that is the release line of the entry's own version ("rack 3.1" for 3.1.24) names the line,
        # as `fixes` asks, never a build (Rack lost its 3.0 line in the retries).
        version = str(fix.get("version", ""))
        hit = [b for b in BUILD.findall(label) if b in affected and b != version and not version.startswith(f"{b}.")]
        if hit:
            return f"{AFFECTED_LABEL}{label}"
    return ""


RECORD_AFFECTED = "a CVE record's text calls "  # retry() gives it its own sentence
JARGON = "jargon in the Easy view"
EASY_MISMATCH = "Easy action disagrees with the mitigation"
SEPARATOR = "; "  # between the soft problems of one reply


CARRY_LEFT = "the reply leaves out what the pages give: "
# Beside the input, never in the cached instructions.
CARRY_HEAD = ("Carry these from the pages, in the summary or the mitigation, in both languages, in the input's words"
              " (each is in the input; leave one out only if the input contradicts it):")
CARRY_LINE = {"stopgap": "the stopgap ", "upstream_project": "the upstream project the flawed code comes from: ",
              "flawed_component": "the flawed component: ",
              "fixed_version": "the fixed version: ", "line_step": "the step for a release line with no fix of its own: ",
              "affected_version": "an affected version the mitigation must name: ",
              "affected_bound": "an affected range the mitigation must name, this version and every earlier one: "}


def carry_note(items):
    """The must-carry list (`sheets.must_carry`) as the note gives it, or ""."""
    return "\n".join([CARRY_HEAD, *(f"- {CARRY_LINE[c['kind']]}{c['words']} ({c['source']})" for c in items)]) if items else ""


def problems(summary, text, must, rules, gap=True, listed="", list_gap=True, not_found=False, blend=True, wont_fix=True,
             held=()):
    """A group's own checks only for more than one CVE. A fixed version the records' own text calls affected is marked on
    the reply (`fixes_flagged`, which the site does not read). `must`: the page sheets' must-carry list, given on the
    first try only (one retry at most); the items the reply leaves out are the last problem. `rules`: the settings'
    numbers. `gap`: whether an empty stopgap is asked about this time (`checks.summary` says when it is not).
    `listed`: the group of the list that decided `library` ("": the model decides, and `library_opening` reads the
    reply); the reply is read against it when `list_gap` (as `gap`), first of all, so that a cut reason keeps it.
    `not_found`: a repair emptied the reply's stopgap as not in the sources, and it is asked about this time. `blend`:
    whether a fixed "will not be fixed" text blended with other text is asked about this time (once, as `gap`);
    `wont_fix`: whether `wont_fix_mismatch` is (once: not after a try refused for the mismatch reason). `held`: the
    fixes lines code adds after the checks (`checks.sheet_lines`), which the must-carry list reads as the reply's."""
    from pipeline.summarizer.checks import flagged_fixes
    flagged = flagged_fixes(summary, text)
    if flagged:
        summary["fixes_flagged"] = flagged
    jargon, mismatch, group = easy_jargon(summary) + easy_settings(summary), easy_action_mismatch(summary), len(input_cves(text)) > 1
    if wont_fix:  # one mismatch reason for both
        mismatch = [lang for lang in ("ko", "en") if lang in mismatch or lang in wont_fix_mismatch(summary)]
    whole = summary | {"fixes": [*summary["fixes"], *held]} if held else summary  # the fixes the reply is stored with
    left = sheets.carry_left(whole, must)
    # One opening at a time: where the will-not-be-fixed opening is asked for, neither the other opening nor the silent
    # sentence alone is.
    wont = wont_fix_mitigation(whole, text)
    opened = WONT_FIX_NOT_OPENED not in wont
    return [p for p in (
        listed and list_gap and against_list(summary, listed),
        flagged and f"{RECORD_AFFECTED}{flagged[0]} affected, yet the reply names it as fixed",
        jargon and f"{JARGON}: {jargon}", missing_stopgap_step(summary), gap and empty_stopgap(summary),
        not_found and STOPGAP_NOT_FOUND, mismatch and f"{EASY_MISMATCH} in {', '.join(mismatch)}", language_gaps(summary), unbalanced_title(summary),
        group and group_scope(summary), group and release_without_fix(summary), group and only_fix_left(summary, text),
        informal_lines(summary),
        bound_check(summary), no_action(summary), blend and wont_fix_blend(summary), *wont,
        opened and unopened(whole, text), opened and silent_no_step(summary),
        not listed and library_opening(summary), no_source_names(summary, text), empty_with_fix(summary),
        many_versions(summary), field_names(summary), hangul_in_english(summary, text), hangul_in_fixes(summary, text),
        old_without_fix(whole), fixed_as_affected(summary), group and release_split(summary), patch_unsaid(summary, text),
        wont_fix_unsaid(summary, text), group and train_as_lines(summary, text), stop_unsaid(summary, text),
        fixed_beside_none(summary), dev_advice(summary), net_unsaid(summary, text), cve_false(summary, text),
        maker_fixed_unsaid(summary, text), fix_denied(summary, text), fix_denied_later(summary, text),
        fix_unnamed(summary, text),
        range_dropped(summary, text), no_login_unsaid(summary, text), logged_in_unsaid(summary, text), admin_unsaid(summary, text), route_unsaid(summary, text),
        xss_kind_unsaid(summary, text),
        patch_id_dropped(summary, text), attack_name_as_setting(summary, text), settings_unsaid(summary, text),
        condition_as_step(summary, text), untrusted_step(summary, text), runtime_as_fixed(summary, text),
        fixes_dropped(summary, text), open_pr_fix(summary, text), no_flaw_said(summary, text),
        condition_from_fix(summary, text), borrowed_bound(summary, text), attacked_unnamed(summary, text),
        attacks_unflagged(summary, rules["attack_denial_words"], rules["attack_hedge_words"]),
        affected_label(summary, text),
        left and CARRY_LEFT + ", ".join(f"{c['kind']} {c['words']}" for c in left)) if p]
