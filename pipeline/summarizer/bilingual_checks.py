"""The checks of a bilingual reply (`bilingual.SCHEMA`), found by code before it is published. Pure: a reply and the
digest of its input (`bilingual.Given.digest`) in, the faults out; nothing here changes a text.

`reply_faults` names what contradicts itself in the reply, or the digest: a version that is no fix, a gap no note
tells, a field in the other language. `ko_faults` and `name_faults` name the faults of one Korean string beside its
English: a CVE ID, version, year or release name in one language only, the register, the glossary. Every rule compares
the reply with itself or with the digest, never with a row, a CVE or a product.

The reading that both the digest and the checks need (the order of versions, the ranges, a product's names, the marks of
a text) stands here too."""

import json
import re

from pipeline.inputs import CVE_ID
from pipeline.records import ZERO
from pipeline.summarizer.soft import EN_RANGE, KO_FORBIDDEN

TEXTS = ("title", "summary", "easy_title", "easy")  # the reply's own texts, each with its `_ko`
SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
KO_SENTENCE_END = re.compile(r"(?<=[.!?])(?<!\bInc\.)(?<!\bLtd\.)(?<!\bCorp\.)\s+")  # "Acme Inc. 제품을": one sentence


# ---- versions, ranges, products

PRERELEASE = re.compile(r"[-._+~]?(?:alpha|beta|rc|cr|dev|pre(?:view)?|snapshot|ea|milestone|[abm](?=\d))", re.I)
NUMBERED = re.compile(r"v?\d+(?:\.\d+)*(?:[-+.][\w.+-]+|[a-z]\d*)?", re.I)  # "27", "4.4a", "7.0.0-1", never a commit hash
WILDCARD = re.compile(r"\*|(?:^|\.)[xX]$")
LIST_CAP = 5  # CVE IDs a message lists before their count
# not a setting: the wording of a message to the model, as measured


def number(digits):
    """The number of a run of digits; of one longer than `int` reads, no version, that of its start."""
    return int(digits[:4000])


def split_version(v):
    """A version's numeric core without its trailing zeros ("1.0.0" is "1") and the rest after it ("-rc1", "-M15")."""
    m = re.match(r"v?(\d+(?:\.\d+)*)(.*)", str(v or "").strip(), re.I)
    if not m:
        return (), str(v or "").strip().lower()
    core = [number(x) for x in m[1].split(".")]
    while len(core) > 1 and core[-1] == 0:
        core.pop()
    return tuple(core), m[2].lower()


def is_prerelease(v):
    return bool(PRERELEASE.match(split_version(v)[1]))


def vkey(v):
    """A version's order: its numeric core, then a pre-release ("1.0.0-rc1", "5.0.0-M15") before the release and a
    suffix after it ("7.0.0-1"), then the suffix's own parts."""
    core, rest = split_version(v)
    rank = 0 if PRERELEASE.match(rest) else 1 if not rest.strip("-._+~ ") else 2
    return core, rank, tuple((0, number(x)) if x.isdigit() else (-1, x) for x in re.findall(r"\d+|[a-z]+", rest))


def nums(v):
    return [number(x) for x in re.findall(r"\d+", str(v))]


def zero(v):
    return not str(v or "").strip() or bool(ZERO.fullmatch(str(v).strip()))


def holds(lo, op, up, v, single=False):
    """The range (lo, op, up) holds version v. A range from 0 to a lessThan says nothing of v's line, unless
    that is the lessThan's own (major, minor) line or the product has one line alone (`single`); an open one ("< *")
    holds every version from its lower bound, a line's one ("< 6.1.*") every version of that line."""
    if op == "=":
        return vkey(lo) == vkey(v)
    if op == "<=":
        return vkey(lo) <= vkey(v) <= vkey(up)
    if up == "*":
        return zero(lo) or vkey(lo) <= vkey(v)
    if WILDCARD.search(up):
        line = nums(up)
        return (zero(lo) or vkey(lo) <= vkey(v)) and nums(v)[:len(line)] == line
    if zero(lo):
        return (bool(NUMBERED.fullmatch(v) and NUMBERED.fullmatch(up)) and (single or nums(v)[:2] == nums(up)[:2])
                and vkey(v) < vkey(up))
    return vkey(lo) <= vkey(v) < vkey(up)


def same_product(product, names):
    """A record's product is one of these names or stands in one, word for word ("PAN-OS" in "PAN-OS 12.2", not "go" in
    "django" nor "os" in "macos"); with no name, any is."""
    def one(x):
        return " ".join(str(x or "").lower().split())

    def within(a, b):
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(a)}(?![a-z0-9])", b))
    product, names = one(product), [one(n) for n in names if one(n)]
    return not names or bool(product) and any(within(product, n) or within(n, product) for n in names)


def capped(ids):
    """IDs as a list, or past `LIST_CAP` as their count and the first ones: "28 CVEs: CVE-…, … (+23 more)"."""
    ids = list(ids)
    return ", ".join(ids) if len(ids) <= LIST_CAP else (
        f"{len(ids)} CVEs: {', '.join(ids[:LIST_CAP])} (+{len(ids) - LIST_CAP} more)")


MARKS = re.compile(r"CVE-\d{4}-\d+|(?<![A-Za-z0-9.])v?\d+(?:\.\d+)+(?:[-.]?[A-Za-z][A-Za-z0-9]*)*"
                   r"|(?:(?<![A-Za-z0-9.-])|(?<=(?<![A-Za-z0-9.-])(?:19|20)\d\d-))(?:19|20)\d\d(?!\d|\.\d)"
                   r"|(?<![A-Za-z0-9])(?:\d\dH\d|KB\d{4,})(?![A-Za-z0-9])")  # a year (each of "2022-2025", none of
# "RHSA-2026"), a release (24H2), an update (KB5135659)
_WORD_END = r"(?:이|가|은|는|을|를|의|에|에서|에게|로|으로|과|와|도|까지|부터|보다|이며|이고|입니다|이상|이하|미만)?(?![가-힣])"
AMOUNT = re.compile(r"(?<![A-Za-z0-9.])(?<!\bversion )(?<!\bversions )(?<!\bv )(?<!버전)(?<!버전 )[0-9]{1,9}\.[0-9]{1,9} ?"
                    r"(?:(?:thousand|million|billion|trillion)(?![A-Za-z0-9_])"
                    rf"|[천억조](?:여|달러|유로|위안|원)?{_WORD_END})", re.I)  # "$1.25 billion", "12.5억 달러", never
# "1.25 조치"; not 만, which is also "only" ("2.0만 달러 결제 시")


def marks(text):
    """The CVE IDs, dotted versions, years and release and update names a text names, for the same ones to stand in
    both languages; a line's name ("11.0.x", "11.x") and an amount ("$1.25 billion", 12억 5천만 달러) are left out, for
    they are written in more than one way."""
    return {m.lstrip("v") for m in MARKS.findall(AMOUNT.sub(" ", text)) if not re.search(r"\.[xX]$", m)}


RECORD = re.compile(r"^CVE record (CVE-\d{4}-\d{4,}):\n(.*)$", re.M)


def records_in(text):
    """The fields of each CVE record the input holds, read as JSON; a line that is no JSON object is none."""
    out = []
    for m in RECORD.finditer(text):
        try:
            fields = json.loads(m[2])
        except ValueError:
            continue
        if isinstance(fields, dict):
            out.append(fields)
    return out


def names(d):
    """The product and vendor names of the input's header and CVE records, which the Korean keeps as written."""
    entries = [a for record in records_in(d["clean_input"]) for a in record.get("affected") or [] if isinstance(a, dict)]
    told, flat = list(d["products"]), " ".join(d["clean_input"].split())
    for a in entries:
        product, vendor = (" ".join(str(a.get(k) or "").split()) for k in ("product", "vendor"))
        whole = f"{vendor} {product}"  # a name the record splits in two, when the sources write it whole
        told += ([whole] * bool(vendor and product and whole in flat) + [product]
                 + [vendor] * (vendor != vendor.lower()))  # "custom" alone is a plain word
    return [n for n in dict.fromkeys(told)
            if re.search(r"[A-Za-z]", n) and n.lower() not in ("n/a", "unknown", "unspecified")]


# ---- one Korean string beside its English

INFORMAL = re.compile(r"[가-힣]*(?<![세])요(?=[.!]|$)")  # 해요체 where 합니다체 belongs; ~세요 belongs to both
# Korean the prompt forbids or no reader follows, with what to write
KO_WRONG = [(re.compile(rule), write) for rule, write in (
    (r"고(?:침|칠|친|쳐진) 버전", "수정 버전"),
    (r"(?:^|[.!?]\s+)(?:흐름|플로우)에 따라", "취약점에 따라"),
    (r"(?:사용|이용) 가능한 (?:자료|출처)에|가용한 (?:자료|출처)", "확인된 자료"),
    (r"(?<!에 )(?<!에서 )나열된 (?:[가-힣\d]{1,3} ?(?:개|가지)?(?:의)? ?)?(?:취약점|CVE)", "이 취약점들"),
    (r"운영 전이 아닌", "운영 환경이 아닌"),
    (r"사용자에게서 빼앗", "권한을 제거"),
    (r"(?<![트드]가 )(?:주입된|심긴|삽입된) 페이지", "스크립트가 심긴 페이지"),
    (r"(?<!\d)(?:1[0-2]|[1-9])월 20[23]\d(?![\d.]|년|비)", "2026년 12월 (the year first)"),
    (r"\b(?:through|before|prior to) v?\d[\w.]*(?=[가-힣 ,])", "9.1 이하, 9.1 미만"),
    (r"(?<![가-힣])[1-9]번 경우", "what that case is, in words"),
    (r"(?:아요|어요|해요|돼요|예요|세요|니다), (?:그래서|하지만|그리고|그러나|그러니|그러므로|따라서|다만)",
     "two sentences, or ~아서/~지만 inside one"),
    (r"어드바이저리", "권고문"),
    (r"자격 증명 공급자", "ID 공급자 (identity provider)"),
    (r"페이지가 실행", "페이지를 열면 스크립트가 실행"),
    (r"(?<!- )(?<!Document, )\b(?:January|February|March|April|May|June|July|August|September|October|November|December)"
     r" 20\d\d\b", "2026년 7월"),
    (r"줄(?:별|마다)", "계열별"),
    (r"사람으로만 관리자로|사람만으로 관리자",
     "배포 환경의 사용자를 관리자로 신뢰할 수 있는 사람으로만 제한하세요 (when that is what the step says)"),
    (r"^(?:(?!공격자|사용자|[을를] )[^,.]){3,60}[은는] [^,.]*때, ", "one subject: \"공격자가 …할 때 …할 수 있습니다\""))]
KO_ENGLISH = re.compile(r"(?<![A-Za-z`'\"/_.-])(?:flaw|victim|write-?up)s?(?=[가-힣\s,.)])")
KO_GLUE = re.compile(r"[가-힣,.)] (at least|at most|up to|before|until|or|and|with|from|for) (?=[가-힣\d])")
GLOSS_EN = (r"vulnerabilit(?:y|ies)|flaws?|victims?|advisor(?:y|ies)|workarounds?|stopgaps?|write-?ups?|release lines?"
            r"|sources?|fixed versions?|vendors?")
DUPLICATE = re.compile(rf"[가-힣]\s?\((?:{GLOSS_EN})\)", re.I)  # "취약점(vulnerability)"
OPERATORS = re.compile(r"\bOLMv\d|OperatorHub|ClusterServiceVersion|Apache Airflow")  # the input is about Operators
# A glossary term or a source's or the digest's heading left in English in a Korean string (never in a path or a link)
NAKED_EN = re.compile(r"(?<![\w`/.-])(?:(release lines?)|(advisor(?:y|ies))|affected ranges|mitigating factors)"
                      r"(?![A-Za-z`/_-]|\.\w)", re.I)
PLURAL_SOURCES = re.compile(r"출처들|출처에는")  # "the available sources", many
TWO_SENTENCES = re.compile(r"(?:니다|세요|요)[.!?]\s+\S")
# A sentence's end in Korean: ~습니다, ~입니다, ~ㅂ니다 (합니다, 됩니다: a syllable closed by ㅂ), ~아요 and the rest; a
# noun ending in 필요 or 개요 is none
B_FINAL = "".join(chr(c) for c in range(0xAC00, 0xD7A4) if (c - 0xAC00) % 28 == 17)
KO_SENTENCE = re.compile(rf"(?:습니다|[{B_FINAL}]니다|입니다|[아어해돼예에세]요)[.!]?$")
ONE_LANGUAGE = "in one language only"  # what `ko_faults` says of a CVE ID, version, year or release name
CONDITION_FORM = 'a condition is one phrase ending in "경우"'  # ... and of a fault of form alone


def ko_faults(item, ko, text=""):
    """The faults of one Korean string: `item` {"id", "style", "en"}, the style "noun_phrase" (a title),
    "condition_phrase" or "hapsyo" (full sentences). `text`: the input, whose Operators (the software kind) make
    운영자 and 연산자 wrong."""
    en, style, out = item["en"], item["style"], []
    if not ko.strip():
        return ["missing"]
    if apart := marks(ko) ^ marks(en):
        out.append(f"{', '.join(sorted(apart)[:8])} stands {ONE_LANGUAGE}: keep every CVE ID, version, year and release"
                   " name")
    if not re.search(r"[가-힣]", ko):
        out.append("not written in Korean")
    elif m := next((s for s in KO_SENTENCE_END.split(ko) if not re.search(r"[가-힣]", s)
                    and len(re.findall(r"\b[A-Za-z]{2,}\b", CVE_ID.sub("", s))) > 3), None):
        out.append(f'holds a sentence not written in Korean ("{m[:60]}")')
    rules = [(rule, write) for rule, _, write in KO_FORBIDDEN] + KO_WRONG + [
        (KO_ENGLISH, "it in Korean (취약점, 피해자, 분석 글)"), (KO_GLUE, "it in Korean"),
        (EN_RANGE, "the range in Korean (1.0.0~1.0.4, 1.0.5 미만, 1.0.4 이하)"),
        (DUPLICATE, "no English in parentheses"), (re.compile("크래프트된"), "조작된")]
    out += [f'says "{m[0].strip()}": write {write}' for rule, write in rules if (m := rule.search(ko))]
    words = [("권한이 필요한", r"\bprivileged\b", "높은 권한의 / 특권"),
             (r"우회 ?(?:방법|책|조치)", r"\b(?:workaround|stopgap)s?\b", "임시 조치")]
    if OPERATORS.search(text):  # an operator elsewhere is 운영자, rightly
        words.append((r"(?<!피)연산자|운영자", r"\boperators?\b", "오퍼레이터"))
    for ko_word, en_word, write in words:
        if (m := re.search(ko_word, ko)) and re.search(en_word, en, re.I):
            out.append(f'says "{m[0]}": write {write}')
    if m := NAKED_EN.search(ko):
        out.append(f'leaves "{m[0]}" in English: write {"계열" if m[1] else "권고문" if m[2] else "it in Korean"}')
    if (m := PLURAL_SOURCES.search(ko)) and re.search(r"\bsources\b", en, re.I):
        out.append(f'says "{m[0]}": write 확인된 자료')
    if style == "hapsyo" and (m := re.search(r"[가-힣]+십시오", ko)):
        out.append(f'says "{m[0]}": write an instruction in ~(으)세요')
    if style == "hapsyo" and (m := INFORMAL.search(ko)):
        out.append(f'ends a sentence with "{m[0]}": write 합쇼체 (~ㅂ니다, ~습니다, ~세요)')
    if style == "condition_phrase" and not ko.rstrip(" .").endswith("경우"):
        out.append(CONDITION_FORM)
    if style == "noun_phrase" and KO_SENTENCE.search(ko.strip()):
        out.append("a noun phrase, not a sentence")
    if item["id"] == "easy" and TWO_SENTENCES.search(ko):
        out.append("easy is more than one sentence: make it one")
    return out


def name_faults(told, en, ko):
    """A fault for each of these names (`names`) an English string holds that its Korean does not. A lowercase word
    alone may be plain English and a list of names ("iOS and iPadOS") has Korean between them, so neither is asked for.
    Of a name with a quoted part (Extension "Shop") only that part is the name: the word before it is said in Korean."""
    own = {n: m[1] if (m := re.fullmatch(r'[^"]*"([^"]+)"', n)) else n for n in told}
    return [f'the name "{own[n]}" must stand exactly as written' for n in told
            if (n != n.lower() or " " in n) and not re.search(r", | and ", n)
            and re.search(rf"(?<!\w){re.escape(n)}(?!\w)", en) and own[n] not in ko]


# ---- what `reply_faults` reads by

NO_FIX_EN = re.compile(r"\bnames? no (?:fix|patch)|\bno (?:fixed|patched) (?:[\w.]+ )?(?:version|release)"
                       r"|\bno fix (?:is|was|has)\b", re.I)
# Never "수정 버전으로 …": that says of one version
NO_FIX_KO = re.compile(r"(?:수정|패치)(?:된|한)? ?(?:버전|릴리스)(?:이|가|은|는|도)? [^.]{0,25}(?:없|않)")
# The same said in other words: enough to answer the plain sentence of the other language, never a flag of its own
_FIX = r"(?:fix(?:es)?|fixed|patch(?:es)?|patched|hotfix|security updates?)\b"
NO_FIX_EN_ALSO = re.compile(
    rf"\bno (?:(?!need|other|further|more|additional)[\w-]+ ){{0,2}}{_FIX}|\bwithout (?:an? )?(?:[\w-]+ )?{_FIX}"
    r"|(?:\b(?:not|never)|n't) (?:yet )?(?:be|been|get|receive|have|offer|provide|issue|publish|release|plan|name|list)"
    rf"\w* (?:(?:an?|any|the|to) )?(?:[\w-]+ )?{_FIX}"
    r"|\b(?:fix|patch|fixed (?:version|release)) (?:is|was|has been|will be) (?:not|never) (?:yet )?"
    r"(?:available|out|released|published|planned|named|listed|given|known)\b", re.I)
NO_FIX_KO_ALSO = re.compile(
    r"(?:수정|패치|보안 업데이트)(?:(?:된|한|할)? ?(?:버전|릴리스|계획)(?:이|가|은|는|도|을|를)?|이|가|은|는|도|을|를) "
    r"[^.]{0,25}(?:없[습다어고으]|않[습았을고으]|못[했합])|(?:수정|패치)(?:되|하)지 않[습았을]")
# A sentence saying that a version leaves a flaw open or is not named as its fix
LEAVES_OPEN = re.compile(
    r"\b(?:leaves?|leaving)\b[^.;]*\b(?:open|unfixed|unpatched|affected|vulnerable)\b"
    r"|\bnot (?:listed|named|given) as (?:fix|patch)"
    r"|\b(?:do|does|did) not (?:fix|(?:say|state) that \S+ fixes|(?:name|list) .{1,60}? as (?:fixing|fixed|a fix))"
    r"|\b(?:remains?|stays?) (?:open|unfixed|affected|vulnerable|in \d)|\bstill (?:open|affected|vulnerable)\b"
    r"|\bno (?:available )?source (?:(?:lists?|names?|gives?) \S+ as (?:fixing|fixed|an? fix|the fix)"
    r"|says (?:that )?\S+ fixes)\b"
    r"|\bfix(?:es)?\b[^.;]{0,60}\bonly (?:for|in)\b"
    r"|\bno fixed (?:\S+ )?(?:version|release)\b[^.;]*(?:\bfor\b|\bnamed\b)", re.I)
# A dotted version as one whole token, with all that is written to it: "2.0(AB.4)C0", "2.0MP2", "2.0.4+b5",
# "2.0.4.Final", "2.0.4-h7". Never a part (atomic), a line ("2.0.x") nor what a Korean range joins ("2.0~2.4",
# "v2.0~v2.4") nor a remark ("2.0.4(LTS)"); a Korean particle may follow
VERSION = (r"v?((?>\d+(?:\.\d+)+(?:\((?=[A-Za-z.]*\d)[A-Za-z0-9.]+\)|[-+_]?[A-Za-z0-9]+|~(?!v\d)[A-Za-z][A-Za-z0-9]*"
           r"|\.(?![xX](?![A-Za-z0-9]))[A-Za-z0-9]+)*))(?![A-Za-z0-9_*-]|\.[\dxX*])")
DOTTED = re.compile(r"(?<![\w.-])" + VERSION)
SPACED = re.compile(r"(?<![\w.-])v?(\d+(?:\.\d+)+) ([A-Z][A-Za-z]* ?\d\w*(?:\.\w+)*(?: [A-Z][A-Za-z]* ?\d\w*(?:\.\w+)*)?)")
# ^ "8.0 U3", "8.0 Update 3", "15.2 SP2": the number alone does not order it
SAID_VERSION = re.compile(r"(?<![\w.-])v?(\d+(?:\.\d+)*(?:-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?)(?!\w)")
# A commit hash: seven or more lower-case hex digits, a letter and a number among them, part of no longer word, version,
# UUID or file name
HASH = re.compile(r"(?<![A-Za-z0-9_.…-])(?=\d*[a-f])(?=[a-f]*\d)[0-9a-f]{7,}(?![A-Za-z0-9_-]|\.\w)")
# What a version in `affected_range` ends: "through 1.4", "up to and including 1.4", "1.4 and earlier"; "before 1.5",
# "up to, not including, 1.5"
THROUGH = re.compile(r"(?:\bthrough|\bup to(?:,? and including,?)?)\s+" + VERSION + "|" + DOTTED.pattern
                     + r"(?: ?\([A-Za-z]+\))?\s+(?:and|or) (?:earlier|below|older|prior)", re.I)
BEFORE = re.compile(r"(?:\bbefore|\bprior to|\bup to,? (?:but )?not including,?)\s+" + VERSION, re.I)
OLDER_TOO = re.compile(r"\b(?:earlier|older|below|prior|all versions)\b", re.I)
OPEN_LIST = re.compile(r"\b(?:such as|including|include|for example|e\.g\.|among)\b", re.I)  # the IDs after it: not all
FIXED_IN = re.compile(r"\bfix(?:e[sd])?\b[^.;]*?\bin\s+v?\d", re.I)  # "flaws fixed only in 2.1": 2.1 is the fix
OLDER_THAN = re.compile(r"\b(?:before|below|under|prior to|(?:earlier|older|lower) than)\s+v?\d", re.I)
# "CVE-… is not listed as fixed in 2.1": the CVEs denied stand before the words, right beside them
DENIED_BEFORE = re.compile(rf"(?P<ids>{CVE_ID.pattern}(?:(?:,| and| or|, and|, or) {CVE_ID.pattern})*) "
                           r"(?P<be>is|was|are|were) not (?:listed|named|given) as (?:fixed|patched)\b", re.I)
OWN_FIXED_IN = re.compile(r"\b(as (?:fixed|patched)) (?:in|by|with)\b", re.I)  # those words' own "fixed in"
# An action as "If you use X, <action>." needs it: a verb first, after "once it is out, " or "on Acme OS, ", a range's
# label ("2.0 to 2.3: install …") or an adverb ("manually install") at most. "update 2.4", "build 2.4" and "patch 2.4"
# alone are nouns
INSTRUCTS = re.compile(
    r"(?:(?:once|on|for|if|when|after)\b[^,]*,\s*)?(?:[^:]*\d[^:]*:\s*)?(?:(?:first|then|also|\w+ly)\s+)?"
    r"(?:(?:update|build)\b(?!\s+(?:KB|v)?\d\S*$)|patch to\b|back up\b"
    r"|(?:install|reinstall|upgrade|downgrade|apply|use|rebuild|compile|deploy|redeploy|move|migrate|switch|change"
    r"|replace|remove|uninstall|delete|disable|enable|set|follow|get"
    r"|obtain|download|pull|run|add|merge|wait|contact|ask|stop)\b)", re.I)
INSTRUCTS_KO = re.compile(r"세요|십시오|시오\b|바랍니다|야 합니다|권장|권고합니다")  # generous: with none of these it tells
# nobody what to do
HANGUL = re.compile(r"[가-힣]+")
PLAIN_EN = re.compile(r"(?<![\w./:-])[a-z]+(?![\w/:-]|\.\w)")  # an ordinary word: "example-server" and "Linux" are none
EARLY = re.compile(r"nightly|canary|snapshot|preview|insider|unstable|experimental|daily|edge|next|dev", re.I)
# ^ in a version's suffix, beside `PRERELEASE`'s
# A source's words on a fix that does not hold, with the CVE they give it ("the fix for CVE-… was incomplete", "an
# incomplete fix of CVE-…"); never "Fix an authentication bypass", a changelog's line
_BAD = r"(?:incomplete|insufficient|partial|ineffective)"
UNSOUND_FIX = re.compile(
    r"\b(?:fix|patch)(?:es)?\b(?:[^.;]|\.(?=\d)){0,80}?\b(?:is|are|was|were|be|been|proved|proven) (?:[\w-]+ )?"
    rf"(?:{_BAD}|reverted|rolled back|bypassed|circumvented)\b"
    rf"|\b(?:{_BAD} (?:[\w-]+ ){{0,2}}(?:fix|patch)|patch bypass)(?:es)?\b(?: (?:for|of|to) {CVE_ID.pattern})?"
    r"|\b(?:bypass(?:es|ed|ing)?|revert(?:s|ed|ing)?|rolled back) "
    r"(?:the|this|that|its|an?|previous|earlier|original|initial) (?:[\w.-]+ ){0,2}(?:fix|patch)\b"
    rf"(?: (?:for|of) {CVE_ID.pattern})?"
    r"|\b(?:not (?:fully|completely|entirely)|(?:only )?(?:partially|partly)) (?:fix|patch|address|resolv|mitigat)\w*",
    re.I)
# A release line named in words: "2.6.x", "the 2.6 branch", "branch 2.6", "on 2.6,"; and the words alone, never "event
# stream" or "command line"
_LINE_WORD = r"(?:branch|line|series|stream|train|track)"
LINE_NAMED = re.compile(rf"(?<![\w.-])v?(\d+(?:\.\d+)*)(?:\.[xX*](?!\w)| (?:release |maintenance |LTS )?{_LINE_WORD}\b)"
                        rf"|\b{_LINE_WORD} v?(\d+(?:\.\d+)*)|\b(?:on|for|in) (?:the )?v?(\d+\.\d+)(?![\w-]|\.\w)", re.I)
LINE_WORD = re.compile(rf"\bbranch\b|\b(?:release|maintenance|version|support|stable|LTS|major|minor) {_LINE_WORD}\b",
                       re.I)
PATCH_TOLD = re.compile(r"\b(?:recommend\w*|advis\w+|urg\w+|should|must)\b[^.\n]{0,100}\b(?:apply|install)\b"
                        r"[^.\n]{0,80}\b(?:patch(?:es)?|hotfix(?:es)?)\b", re.I)
PATCH_SAID = re.compile(r"\b(?:patch(?:es)?|hotfix(?:es)?|security update|commit)\b", re.I)
# English left in a Korean text. A quoted span is the source's own words, and what stands right before one of ID_NOUN is
# an identifier
QUOTED = re.compile(r"`[^`]*`|\"[^\"]*\"|“[^”]*”|‘[^’]*’|(?<![A-Za-z0-9])'[^']*'")
_GRADE = r"(?:critical|high|medium|moderate|low|important|severe)"
GRADE_LEFT = re.compile(rf"(?<![\w./-])({_GRADE}) ?(?:심각도|등급|위험도|취약점)"
                        rf"|(?:심각도|등급|위험도)[가-힣]{{0,3}}:? ({_GRADE})(?![\w./-]*[A-Za-z0-9]| [A-Za-z])", re.I)
ID_NOUN = (r"(?:명령|설정|값|인자|인수|매개변수|파라미터|변수|옵션|속성|필드|요소|역할|권한|함수|메서드|메뉴|키|태그|플래그"
           r"|지시어)")
WORDS_LEFT = re.compile(rf"(?<![\w./:@\\$%<=&?{{\[(*-])[a-z]{{2,}}(?: [a-z]{{2,}})+(?= ?[가-힣])(?! ?{ID_NOUN})")
# ^ two or more lower-case words, then Korean
ALLOWED_LEFT = re.compile(r"(?<![\w./-])((?:[A-Z][A-Za-z-]*)(?: [A-Z][A-Za-z-]*| (?:of|to|in|and|by|with|for)(?= [A-Z]))*)"
                          r"[을를이가] 허용")  # "Overread Buffers가 허용된다"
# The input's own label of a source or CVE ("Lead CVE: …", "(the Lead: its numbers win …)"), which no reader has
LEAD_TOLD = re.compile(r"\b[Tt]he Lead\b(?! ?-?[A-Z])"
                       r"|(?<![\w-])Lead(?: CVE\b|(?=[가-힣])| (?=출처|자료|권고문|페이지|취약점))")
# "Fixed in" said of a range itself. In English no word from there to the clause's end may start another statement
# ("fixed in 2.4.1 for versions before 2.4.1"); in Korean the range stands right before "에서 수정", or in a bare list
# after its colon
FIXED_IN_EN = re.compile(r"\b(?:fixed|patched|corrected|resolved|addressed) in\b(?P<said>(?:[^.;]|\.(?=\d))*)", re.I)
OTHER_SAID = re.compile(
    r"\b(?:for|from|which|that|who|while|but|so|if|when|where|with|is|are|was|were|be|has|have|does|do|not|affect\w*"
    r"|leav\w+|remain\w*|vulnerable|users?|released|published|install|update|upgrade)\b", re.I)
SPAN_EN = re.compile(rf"\b(?P<word>before|prior to|below|through|up to)\s+{VERSION}"
                     rf"|(?<![\w.-])v?(?P<low>\d+(?:\.\d+)+)\s*(?:to|-|–)\s*{VERSION}", re.I)
_FIXED_KO = r"에서 (?:모두 |각각 )?(?:수정|패치|해결)(?:되|됐|됩)[가-힣]*"
FIXED_IN_KO = re.compile(
    r"(?P<said>(?<![\w.-])v?\d[\w.()+-]*(?: ?\([A-Za-z]+\))?(?: (?:미만|이하)|\s?~\s?v?\d[\w.()+-]*?)(?:의)?"
    rf"(?: (?:버전|빌드|계열|릴리스))?){_FIXED_KO}|{_FIXED_KO}: ?(?P<list>.*)")
SPAN_KO = re.compile(rf"(?<![\w.-]){VERSION}(?: ?\([A-Za-z]+\))? (?P<word>미만|이하)"
                     rf"|(?<![\w.-])v?(?P<low>\d+(?:\.\d+)+)\s?~\s?{VERSION}")
STRAY = re.compile(r"[.!?]\s+(limit|text|quote|note|timing|cves|action|status|ko)[.]?\s*$")  # a field's name at a text's
# end


# ---- the versions a reply tells, held against the digest

def dotted(text):
    """The dotted versions of `text`, CVE IDs aside, in order."""
    return [m[1] for m in DOTTED.finditer(CVE_ID.sub(" ", text))]


def plain(version):
    """A version of numbers with at most a "-" suffix, which `vkey` orders; any other ("2.0(AB.4)C0", "2.0MP2") only as
    `order` says."""
    return bool(SAID_VERSION.fullmatch(version))


def order(v, w):
    """-1, 0 or 1, or None where the order is not certain: with a version that is not `plain`, only the same version or
    numbers that differ before either's suffix ("2.0(AB.4)C0" and "2.1") say it, never "2.0(AB.3)C0" and "2.0(AB.4)C0",
    nor "2.0" and "2.0(AB.4)C0"."""
    a, b = vkey(v), vkey(w)
    if not (plain(v) and plain(w)) and split_version(v) != split_version(w):
        a, b = ([number(n) for n in re.match(r"v?([\d.]*)", x)[1].split(".") if n] for x in (v, w))
        if a[:len(b)] == b[:len(a)]:
            return None
    return (a > b) - (a < b)


def spaced(version, text):
    """What `text` writes after `version` as a part of it: {"u3m"} for "8.0 U3m"."""
    return {x.lower() for v, x in SPACED.findall(text) if vkey(v) == vkey(version)}


def highest(versions):
    """The highest of `versions`, or "" for none and where that is not certain."""
    return next((v for v in versions if all(order(v, w) in (0, 1) for w in versions)), "")


def settled(version, cve, product, d):
    """The order of `version` and each version that the sources' ranges and fixes give of this CVE and product is
    certain."""
    given = [(p, x) for c, p, lo, _, up in d["affected_ranges"] if c == cve for x in (lo, up)]
    given += [(f["product"], f["version"]) for f in d["fixes"] if f["cve"] == cve]
    return all(order(version, x) is not None for p, x in given
               if not zero(x) and (plain(x) or DOTTED.fullmatch(x) or SPACED.match(x))
               and (not p or not product or same_product(p, [product])))


def same_line(v, w):
    return nums(v)[:2] == nums(w)[:2]


def named_in(version, text):
    """`version` stands in `text` as a whole version: 27.3 is not in 27.3.1 nor in 127.3."""
    return bool(version) and bool(re.search(rf"(?<![\d.]){re.escape(version)}(?!\d|\.\d)", text))


def whole_in(version, text):
    """`named_in`, but not as the start of a longer version ("2.0" in "2.0(AB.4)C0")."""
    return named_in(version, DOTTED.sub(lambda m: m[0] if plain(m[1]) or order(m[1], version) == 0 else " ", text))


def rows_of(product, d):
    """The version matrix's rows of `product`; with no name on either side, any is."""
    return [x for x in d["version_matrix"]
            if not x["product"] or not product or same_product(x["product"], [product])]


def fix_rows(fixes, d):
    """The matrix rows of the versions the reply's `fixes` give."""
    return [x for f in fixes if f["version"] for x in rows_of(f["for"], d) if vkey(x["version"]) == vkey(f["version"])]


def told(update, d):
    """The version matrix's rows an update's action tells to install."""
    return [x for x in rows_of(update["product"], d) if whole_in(x["version"], update["action"])]


def says_no_fix(text, update, words, sentence_end, about):
    """`text` says in other words (`words`: NO_FIX_EN_ALSO or NO_FIX_KO_ALSO) that this update's product has no fix: a
    sentence on a version the update does not name as its product or range says it of that alone, and so does one on a
    CVE, unless the other language's sentence names it too (`about`, that sentence's CVEs)."""
    own = set(dotted(f"{update['product']} {update['affected_range']}"))
    said = re.sub(r"(?<=\d)(?=[가-힣])", " ", text)  # "2.0.4는": the particle apart, for DOTTED
    return any(words.search(s) and set(CVE_ID.findall(s)) <= about and set(dotted(s)) <= own
               for s in sentence_end.split(said))


def no_fix_cves(text, words, sentence_end):
    """The CVEs that the sentences of `text` saying plainly (`words`: NO_FIX_EN or NO_FIX_KO) that no fixed version is
    named say it of."""
    return {c for s in sentence_end.split(text) if words.search(s) for c in CVE_ID.findall(s)}


def lines_named(text):
    """The versions `text` names as a line or a start ("Acme 2.0", "from 2.0"), less those its ranges end at ("before
    2.0.4")."""
    text = BEFORE.sub(" ", THROUGH.sub(" ", text))
    return dotted(text) + SAID_VERSION.findall(DOTTED.sub(" ", text))


def under_alias(version, d):
    """The CVEs `version` fixes under a name the header does not list: a package's ("org.acme:acme-core"), whose record
    may call the product by its plain name."""
    known = {p.lower() for p in d["products"]}
    return {c for x in d["version_matrix"]
            if x["product"].lower() not in known and vkey(x["version"]) == vkey(version) for c in x["fixed_cves"]}


def said_open(sentence, given):
    """The sentence says that one of the versions `given` leaves a flaw open: the last version before those words, or
    none is named there. What older versions leave open says nothing of them."""
    m = LEAVES_OPEN.search(sentence)
    return (bool(m) and not OLDER_TOO.search(sentence[:m.start()])
            and (not (before := dotted(sentence[:m.start()])) or vkey(before[-1]) in given))


def left_by(row, d):
    """The CVEs a matrix row's version leaves: still affected, fixed only in other versions, or fixed in other major
    versions alone ("unknown": its list of fixed versions names the product's other lines, not this one); none whose
    order is not `settled`."""
    majors = {}
    for f in d["fixes"]:
        if f["product"].lower() == row["product"].lower():
            majors.setdefault(f["cve"], set()).add(nums(f["version"])[0])
    major = nums(row["version"])[0]
    left = {*row["still_affected_cves"], *row["other_line_cves"]} | {
        c for c in row["unknown_cves"] if major not in majors.get(c, {major})}
    return {c for c in left - under_alias(row["version"], d) if settled(row["version"], c, row["product"], d)}


def line_less(product):
    """A product's name without its line and what follows ("Acme OS 12.2", "Acme OS before 12.1": "Acme OS")."""
    return re.split(r",?\s+(?:(?:versions?|before|prior to|through|up to|from)\s+)*v?\d", product, flags=re.I)[0]


def others_of(update, updates):
    """The other updates of the same product, whatever their lines."""
    return [u for u in updates
            if u is not update and same_product(line_less(u["product"]), [line_less(update["product"])])]


def affected_at(version, product, d):
    """The CVEs whose sources call `version` of `product` affected, when no matrix row gives it as a fix: a version
    named as the update that is none."""
    if not re.search(r"\d", version) or any(vkey(x["version"]) == vkey(version) and x["fixed_cves"]
                                            for x in rows_of(product, d)):
        return set()
    return {c for c, p, lo, op, up in d["affected_ranges"]
            if c and (not p or not product or same_product(p, [product]))
            and holds(lo, op, up, version, d["one_line"][p.lower()])}


def affected_there(version, product, d):
    """`affected_at`, less the CVEs whose range holding `version` starts at 0 and ends in another line: it says nothing
    of this one; and less those whose order is not `settled`."""
    return {c for c in affected_at(version, product, d) if settled(version, c, product, d) and any(
        x == c and (not p or same_product(p, [product])) and (not zero(lo) or same_line(up, version))
        and holds(lo, op, up, version, False) for x, p, lo, op, up in d["affected_ranges"])}


def about_one(cve, d):
    """The sentences of the source texts that name no other of the entry's CVEs; a record's JSON strings and a table's
    cells apart."""
    return [s for cves, text in d["cited"] if set(cves) <= {cve}
            for s in re.split(r'(?<=[.!?])\s+|\\n|["|]', " ".join(text.split()))]


def or_later(fix, version, cve, d):
    """A source says of this CVE that the fix goes on from `fix` ("1.4.2 or later", "patched versions >= 1.4.2"; never
    ">= 1.4.2, < 1.5", an affected range) as far as `version`: a sentence that names release lines says it of those
    alone."""
    v = re.escape(fix)
    goes_on = re.compile(rf"(?<![\w.-])v?{v},? (?:or|and) (?:any )?(?:later|newer|above|higher)\b"
                         rf"|(?:>=|≥) ?v?{v}(?![\w(-]|\.\d)(?!,? ?(?:and )?<)", re.I)

    def reaches(sentence):
        lines = [nums(x) for m in LINE_NAMED.finditer(sentence) for x in m.groups() if x]
        return any(nums(fix)[:len(x)] == x == nums(version)[:len(x)] for x in lines) if lines else (
            not LINE_WORD.search(sentence))
    return any(goes_on.search(s) and reaches(s) for s in about_one(cve, d))


def unsound(cve, d):
    """A source calls the fix of this CVE incomplete, reverted or bypassed: the CVE is the one these words name, else
    the one their sentence or, when that names none, their text is about. "An incomplete fix of CVE-…" in another CVE's
    record is that one's."""
    for cves, text in d["cited"]:
        for s in SENTENCE_END.split(" ".join(text.split())):
            for m in UNSOUND_FIX.finditer(s):
                named = CVE_ID.findall(m[0].upper()) or CVE_ID.findall(s.upper())
                if cve in named or not named and set(cves) <= {cve}:
                    return True
    return False


def apart(v, w):
    """Two versions that no order puts on one line: either has a hotfix's suffix ("1.4-h7", "1.4a"), or four parts and
    another third."""
    (a, end), (b, other_end) = (re.match(r"v?(\d+(?:\.\d+)*)(.*)", x, re.S).groups() for x in (v, w))
    a, b = a.split("."), b.split(".")
    return bool(end.strip() or other_end.strip()) or max(len(a), len(b)) > 3 and nums(v)[2:3] != nums(w)[2:3]


def early(version):
    return is_prerelease(version) or bool(EARLY.search(split_version(version)[1]))


def fix_reaching(row, cve, d):
    """Why the matrix row's version has the fix of `cve`, in words, or "": it is the fix, an earlier version of its
    major.minor line is, or the sources say "or later" of an earlier one. Never by a pre-release, across versions that
    are `apart`, or when a source calls the fix `unsound`."""
    v = row["version"]
    if early(v) or unsound(cve, d):
        return ""
    fixes = sorted({f["version"] for f in d["fixes"]
                    if f["cve"] == cve and not early(f["version"]) and vkey(f["version"]) <= vkey(v)
                    and (not f["product"] or f["product"].lower() == row["product"].lower())}, key=vkey, reverse=True)
    if fixes and vkey(fixes[0]) == vkey(v):
        return f'the sources give {v} itself as the fix, or as the end of the affected range ("before {v}")'
    fixes = [f for f in fixes if not apart(f, v)]
    if on_line := [f for f in fixes if same_line(f, v)]:
        return f"{on_line[0]} is given as the fix, and {v} is later on that line"
    return next((f"the sources give {f} or later as the fix, and {v} is later" for f in fixes
                 if or_later(f, v, cve, d)), "")


def denied(sentence, d, product):
    """What is wrong in a sentence saying that a version does not fix some CVEs, or "": the CVEs that version has the
    fix of (`fix_reaching`), with the fix; only a sentence of one version and, with no `product`, a version of one
    product."""
    s = OWN_FIXED_IN.sub(r"\1", sentence)
    versions, said = set(dotted(s)), LEAVES_OPEN.search(s)
    if len(versions) != 1 or not said or OLDER_THAN.search(s) or FIXED_IN.search(s):
        return ""
    v = versions.pop()
    rows = [x for x in rows_of(product, d) if vkey(x["version"]) == vkey(v)]
    if not product and len({x["product"].lower() for x in rows}) > 1:
        return ""
    if before := DENIED_BEFORE.search(s):
        ids = CVE_ID.findall(before["ids"])
        ids = ids if before["be"].lower() in ("are", "were") else ids[-1:]  # "2.1 fixes CVE-1 and CVE-2 is not listed …"
    else:
        ids = list(dict.fromkeys(CVE_ID.findall(s[said.start():])))
    wrong = {}
    for c in ids:
        if why := next((w for x in rows if c in x["fixed_cves"] and (w := fix_reaching(x, c, d))), ""):
            wrong.setdefault(why, []).append(c)
    if not wrong:
        return ""
    others = len(ids) - sum(map(len, wrong.values()))
    listed = "; nor ".join(f"{', '.join(cves)}: {why}" for why, cves in wrong.items())
    rest = f". The other {f'{others} CVEs' if others > 1 else 'CVE'} of that sentence may be right" if others else ""
    return f"wrongly says that {v} does not fix {listed}{rest}"


def range_as_fix(sentence, fixed_in, span, updates, d):
    """The range `sentence` says the flaw is fixed in, or "": its end is the end of an affected range or a version to
    install of these updates, that version stands nowhere in the sentence by itself, and a span's start ("6.0.0 to
    6.0.9") is no fix."""
    installed = {vkey(v) for u in updates for v in dotted(u["action"])}
    before = installed | {vkey(v) for u in updates for v in BEFORE.findall(u["affected_range"])}
    through = {vkey(v) for u in updates for m in THROUGH.finditer(u["affected_range"]) for v in m.groups() if v}
    fixes = installed | {vkey(f["version"]) for f in d["fixes"]}
    for m in fixed_in.finditer(sentence):
        said = next((x for x in m.groupdict().values() if x), "")
        if OTHER_SAID.search(said) or re.search(r"(?<!입)니다|영향|[가-힣][은는] |, (?!and\b|or\b)[a-z]{2,}", said):
            continue
        for x in span.finditer(said):
            groups = x.re.groupindex
            version = next(v for k, v in enumerate(x.groups(), 1) if v and k not in (groups["word"], groups["low"]))
            alone = [vkey(v) for v in dotted(re.sub(r"(?<=\d)(?=[가-힣])", " ", span.sub(" ", sentence)))]
            ends = (through if (x["word"] or "").lower() in ("through", "up to", "이하")
                    else before | through if x["low"] else before)
            if vkey(version) in ends and vkey(version) not in alone and not (
                    x["low"] and (vkey(x["low"]) in fixes or order(x["low"], version) != -1)):
                return x[0]
    return ""


def one_version_told(updates, d):
    """The one version that every released update of the incident's own product tells to install, or "": none when they
    tell several (a version for each line: no main one), nor when a product is no_fix and only another, its replacement
    or a fork, is released."""
    own = [u for u in updates if same_product(line_less(u["product"]), d["products"])]
    unfixed = {line_less(u["product"]).lower() for u in own if u["status"] != "released"}
    released = [u for u in own if u["status"] == "released" and dotted(u["action"])]
    if unfixed and not any(line_less(u["product"]).lower() in unfixed for u in released):
        return ""
    versions = {vkey(v): v for u in released for v in dotted(u["action"])}
    return next(iter(versions.values())) if len(versions) == 1 else ""


def strange_hashes(text, source):
    """[(a commit hash of `text` that is none of `source` (in lower case) nor the start of one, the one it was meant for
    or "")]: the only one there with the same first or last seven digits, git's own short form."""
    source = re.sub(r"\\u[0-9a-f]{4}", " ", source)  # JSON's ">"
    strange = [x for x in dict.fromkeys(HASH.findall(text))
               if not re.search(rf"(?:(?<![0-9a-f])|(?<=%[0-9a-f]{{2}})){x}", source)]  # "%2F": a link's "/"
    given = set(HASH.findall(source)) if strange else set()
    given = {h for h in given if not any(h != g and g.startswith(h) for g in given)}  # a short and full form are one
    like = {x: [h for h in given if h[:7] == x[:7] or h[-7:] == x[-7:]] for x in strange}
    return [(x, hs[0] if len(hs) == 1 else "") for x, hs in like.items()]


# ---- each text in its own language

def english_fields(raw):
    """(field, its text, whether it is a product's name) of each English text of the reply; a quote is the source's own
    words."""
    yield from ((k, raw.get(k, ""), False) for k in TEXTS)
    for group, fields in (("conditions", ("text",)), ("updates", ("product", "affected_range", "action", "note")),
                          ("steps", ("text", "limit"))):
        yield from ((f"{group}.{i}.{k}", x[k], k == "product") for i, x in enumerate(raw[group]) for k in fields)
    yield from ((f"meta.fixes.{i}.for", x["for"], True) for i, x in enumerate(raw["meta"]["fixes"]))


def korean_fields(raw):
    """(field, its text) of each Korean text of the reply."""
    yield from ((f"{k}_ko", raw.get(f"{k}_ko", "")) for k in TEXTS)
    yield from ((f"{group}.{i}.ko", x["ko"]) for group in ("conditions", "updates", "steps")
                for i, x in enumerate(raw[group]))


def in_korean(text, named):
    """`text` has more Hangul words, those `named` aside, than ordinary English ones."""
    return len([w for w in HANGUL.findall(text) if w not in named]) > len(PLAIN_EN.findall(text))


def in_prose(words, text):
    """`text` (one line) has these lower-case words as ordinary prose: beside an article, a preposition or the like, or
    up to two words after one ("the Layer C hole fragment endpoint"), and nowhere as a command with its option ("oc
    apply -f")."""
    said = rf"(?<![\w./-]){re.escape(words)}(?![\w/=-]|\.\w)"
    near = r"(?:the|an?|of|in|on|by|with|via|for|to|and|or|from|through)"
    if re.search(rf"\b(?:run|running|execute|type) {said}|{said} (?:settings?|options?|commands?|parameters?|flags?"
                 r"|roles?|permissions?|fields?|arguments?)\b", text, re.I):
        return False
    return not re.search(rf"{said} --?[a-z]", text) and bool(re.search(
        rf"\b{near} (?:[\w/-]+(?:\.\w+)* ){{0,2}}{said}|{said} (?:{near}|is|are|was|were|that|which)\b", text))


def left_in_english(text, told_names, d):
    """The English a Korean text has where Korean has words, as far as shape and the Incident's own data tell it from a
    name: a severity grade beside its Korean noun, a phrase the sources write in lower case as `in_prose`, and an attack
    a source says the flaw "allows" ("Overread Buffers가 허용된다"), no CWE title of the records. Neither a lone word
    ("admin", "yank") nor another capitalized one is judged."""
    text, flat = QUOTED.sub(" ", text), " ".join(d["clean_input"].split())
    known = " ".join(told_names).lower()
    kinds = [p for fields in records_in(d["clean_input"]) for p in fields.get("problemTypes") or [] if isinstance(p, dict)]
    cwes = " ".join(str(x.get("description")) for p in kinds for x in p.get("descriptions") or []
                    if isinstance(x, dict)).lower().replace("-", " ")
    grades = [g for m in GRADE_LEFT.finditer(text)
              if (g := m[1] or m[2]).lower() not in {n.lower() for n in told_names}
              and not re.match(r"(?:으로|로) (?:설정|지정|변경)", text[m.end():])]
    phrases = [m[0] for m in WORDS_LEFT.finditer(text) if m[0] not in known and in_prose(m[0], flat)
               and not NAKED_EN.search(m[0]) and not KO_ENGLISH.search(m[0] + " ")]
    attacks = [m[1] for m in ALLOWED_LEFT.finditer(text)
               if m[1].lower() not in known and m[1].lower().replace("-", " ") not in cwes and " " in m[1]
               and re.search(r"\b(?i:vulnerability|flaw|issue|weakness)\b[^.\"]{0,200}\ballows? "
                             rf"{re.escape(m[1])}\b", flat)]
    return list(dict.fromkeys(grades + phrases + attacks))


# ---- the reply

class Found:
    """The faults found so far, in order: [{"code", "field", "message"}]."""

    def __init__(self):
        self.faults = []

    def __call__(self, code, field, message, about=()):
        """`about`: the CVEs and versions it is on, where the message shortens their list."""
        self.faults.append({"code": code, "field": field, "message": message}
                           | ({"about": sorted(marks(message) | set(about))} if about else {}))


def reply_faults(raw, d, own_cves, told_names=None, source=""):
    """What contradicts itself in a reply of `bilingual.SCHEMA`, or its input: [{"code", "field", "message"}], with
    "about" (CVE IDs and versions) where the message shortens its list. `d`: `bilingual.Given.digest`.
    `told_names`: the names the Korean keeps, else the digest's own (`names`). `source`: the input as it was sent, where
    a commit hash must stand, else the digest's.

    What `ko_faults` finds is not repeated here: a CVE ID, dotted version, year or release name in one language only.
    Run both."""
    own, fault = set(own_cves), Found()
    told_names = told_names or names(d)
    language_faults(raw, d, told_names, fault)
    label_and_hash_faults(raw, d, told_names, (source or d["clean_input"]).lower(), fault)
    for field, end, fixed_in, span in (("summary", SENTENCE_END, FIXED_IN_EN, SPAN_EN),
                                       ("summary_ko", KO_SENTENCE_END, FIXED_IN_KO, SPAN_KO)):
        if said := next((x for s in end.split(raw.get(field, ""))
                         if (x := range_as_fix(s, fixed_in, span, raw["updates"], d))), ""):
            fault("range_told_as_fixed", field,
                  f'says the flaw is fixed in "{said}", an affected range: name the fixed version alone')
    for i, u in enumerate(raw["updates"]):
        update_faults(i, u, raw["updates"], d, own, fault)
    meta_faults(raw, d, own, fault)
    texts = [(f"updates.{i}.note", u["note"], u["product"]) for i, u in enumerate(raw["updates"])]
    for where, text, product in texts + [("summary", raw["summary"], "")]:
        for s in SENTENCE_END.split(text):
            if said := denied(s, d, product):  # in every place: a repeated sentence is to be corrected in each
                fault("fix_denied", where, said)
    for i, u in enumerate(raw["updates"]):
        update_language_faults(i, u, fault)
    if raw["updates"] and all(u["status"] == "no_fix" and not u["action"].strip() for u in raw["updates"]) and not any(
            PATCH_SAID.search(u["note"]) for u in raw["updates"]):
        if said := d["patch_refs"] or [m[0] for m in PATCH_TOLD.finditer(d["clean_input"])]:
            fault("patch_untold", "updates", "every update is no_fix, but the sources tell of a patch: "
                                             f'"{" ".join(said[0].split())[:160]}"')
    return fault.faults


def language_faults(raw, d, told_names, fault):
    """Korean in an English field, a field's name at a Korean text's end, English left in a Korean text."""
    if korean := [x for x in english_fields(raw) if HANGUL.search(x[1])]:
        # `names` leaves out a name without a Latin letter
        named = set(HANGUL.findall(" ".join([*names(d), *d["products"], *(p for _, p, *_ in d["affected_ranges"])])))
        for field, text, is_name in korean:
            if in_korean(text, named | set(HANGUL.findall(d["clean_input"])) if is_name else named):
                fault("en_not_english", field,
                      f'this English field is written in Korean: "{text[:140]}"; write it in English')
    for key in ("conditions", "updates", "steps"):
        for i, x in enumerate(raw[key]):
            if m := STRAY.search(x["ko"]):
                fault("stray_key", f"{key}.{i}.ko",
                      f'the Korean ends in the bare word "{m[1]}", a name of the reply\'s own fields')
    for field, text in korean_fields(raw):
        for words in left_in_english(text, told_names, d):
            fault("en_left_in_ko", field, f'the Korean leaves "{words}" in English: write it in Korean')


def label_and_hash_faults(raw, d, told_names, source, fault):
    """The input's own label of a source told to the reader, and a commit hash the sources have not."""
    both = [*((f, t) for f, t, _ in english_fields(raw)), *korean_fields(raw)]
    if not any(re.search(r"\blead\b", n, re.I) for n in told_names) and not re.search(
            r"(?<![\w-])Lead\b(?! CVE:|: its numbers| to\b)", d["clean_input"]):
        for field, text in both:
            if m := LEAD_TOLD.search(QUOTED.sub(" ", text)):
                fault("input_label_told", field, f'"{m[0].strip()}" is a label of the input, which no reader has: name '
                                                 "the source or the CVE itself")
    meta = raw["meta"]
    for field, text in [*both, ("meta.fixed", meta["fixed"]),
                        *((f"meta.fixes.{i}.version", x["version"]) for i, x in enumerate(meta["fixes"]))]:
        for wrong, right in strange_hashes(text, source):
            fault("hash_not_in_input", field, f"gives the hash {wrong}, which does not stand in the sources"
                                              + (f"; the one they give is {right}" if right else ""))


def update_faults(i, u, updates, d, own, fault):
    """One update against the digest: its status and action, the version it tells to install, what it leaves unsaid."""
    at, action, status = f"updates.{i}", u["action"].strip(), u["status"]
    rows, versions, others = told(u, d), dotted(action), others_of(u, updates)
    if status == "no_fix":
        ends = [x["version"] for x in rows_of(u["product"], d) if x["fixed_cves"] and not x["prerelease"]
                and any(vkey(v) == vkey(x["version"]) for v in BEFORE.findall(u["affected_range"]))]
        if action:
            fault("no_fix_with_action", at, f'status is no_fix, but action says "{action}"')
        if ends and not (versions or PATCH_SAID.search(action)):
            fault("no_fix_but_source_fix", at,
                  f"status is no_fix, but the sources give {ends[0]}, the end of its own range, as the fix")
        return
    if not action:
        fault("no_action", at, f"status is {status}, but action is empty")
        return
    if not INSTRUCTS.match(action):
        fault("action_without_verb", at, f'action has no instruction verb: "If you use {u["product"]}, {action[:100]}" '
                                         "tells nobody what to do")
    planned = {vkey(v) for v in d["planned_versions"]}
    out_now = [f["version"] for f in d["fixes"] if (not f["product"] or same_product(f["product"], [u["product"]]))
               and vkey(f["version"]) not in planned and whole_in(f["version"], action)] if status == "planned" else []
    if out_now:
        fault("planned_but_released", at,
              f"status is planned, but the sources give {out_now[0]} as a fix already out")
    if status == "released" or out_now:
        install_faults(at, u, rows, highest(versions), others, d, own, fault)
        older_faults(at, u, rows, others, d, fault)


def install_faults(at, u, rows, top, others, d, own, fault):
    """The version an update tells to install (`top`, the highest its action names: one action may give each maintenance
    release its own) against its own range, its line's later fixes and the CVEs it leaves."""
    action, affected_range = u["action"].strip(), u["affected_range"]
    through = [v for m in THROUGH.finditer(affected_range) for v in m.groups() if v]
    before = BEFORE.findall(affected_range)
    ties = {vkey(v) for v in through
            if (a := spaced(v, action)) == (b := spaced(v, affected_range)) or a and a <= b}  # never "U3m" and "U3k"
    if top and (inside := [v for v in through if order(top, v) == -1 or order(top, v) == 0 and vkey(v) in ties]
                + [v for v in before if order(top, v) == -1]):
        fault("install_inside_own_range", at,
              f"tells to install {top}, but its own affected_range goes to {inside[0]}")
    affected = own & (affected_there(top, u["product"], d) - under_alias(top, d) if top else set())
    later = [x["version"] for x in rows_of(u["product"], d) if top and not x["prerelease"] and same_line(x["version"], top)
             and order(x["version"], top) == 1 and affected & set(x["fixed_cves"])
             and not any(named_in(x["version"], o["action"]) for o in others)]
    if later:
        fault("install_below_fix", at, f"tells to install {top}, still affected by {capped(sorted(affected))}; "
                                       f"{later[-1]} of the same line fixes more", affected)
        return
    left = own & (set.intersection(*(left_by(x, d) for x in rows)) if rows else affected)
    notes = [u["note"]] + [x["note"] for x in others if x["status"] == "no_fix"]
    in_words = any(LEAVES_OPEN.search(s) and (not CVE_ID.search(s) or OPEN_LIST.search(s))
                   for n in notes for s in SENTENCE_END.split(n))
    if (gap := left - set(CVE_ID.findall(" ".join(notes)))) and not in_words:
        fault("gap_unsaid", at, f"no note says that {', '.join(x['version'] for x in rows) or top} is not given as the "
                                f"fix of {capped(sorted(gap))}", gap)


def older_faults(at, u, rows, others, d, fault):
    """An update for one line alone, where the sources' range starts in an older one no update tells."""
    whole = f"{u['product']} {u['affected_range']}"
    line = [vkey(v) for v in lines_named(u["product"])]  # only a product that names its line leaves older ones out
    if not (rows and line and all(map(plain, lines_named(whole) + [x["version"] for x in rows]))
            and not OLDER_TOO.search(whole)):
        return
    low = min(line + [vkey(v) for v in lines_named(u["affected_range"])])
    ends = {vkey(x["version"]) for x in rows}
    older = [(lo, up) for _, p, lo, op, up in d["affected_ranges"]
             if op == "<" and vkey(up) in ends and same_product(p, [u["product"]])
             and vkey(lo) < low and (not zero(lo) or d["one_line"].get(p.lower()))]
    texts = [f"{x['product']} {x['affected_range']}" for x in others]
    if older and not any(OLDER_TOO.search(t) or min(map(vkey, lines_named(t)), default=()) < low for t in texts):
        lo, up = min(older, key=lambda r: vkey(r[0]))
        fault("older_versions_untold", at, f"is for {u['product']} alone, but the sources' range is "
                                           f"{'' if zero(lo) else f'from {lo} '}before {up}, and no update tells the older "
                                           "versions")


def meta_faults(raw, d, own, fault):
    """`meta` against the updates and the digest: the versions it holds, and partly_fixed."""
    meta, updates, planned = raw["meta"], raw["updates"], {vkey(v) for v in d["planned_versions"]}
    listed = [("meta.fixed", "", meta["fixed"])] * bool(meta["fixed"]) + [
        (f"meta.fixes.{i}", x["for"], x["version"]) for i, x in enumerate(meta["fixes"]) if x["version"]]
    if not meta["fixed"].strip() and (only := one_version_told(updates, d)) and not any(
            order(only, v) in (0, None) for v in d["planned_versions"]):
        fault("meta_fixed_empty", "meta.fixed", f"is empty, but the released updates tell to install {only}")
    told_of = set()
    for where, product, version in listed:
        if vkey(version) in told_of:  # one flag a version
            continue
        before = len(fault.faults)
        if vkey(version) in planned:
            fault("planned_in_meta", where, f"holds {version}, which the sources say is still to come")
        mine = [u for u in updates if product and same_product(u["product"], [product])] or updates
        if where == "meta.fixed" and not any(named_in(version, u["action"]) for u in mine) or not any(
                named_in(version, f"{u['action']} {u['note']}") for u in mine):
            fault("meta_not_told", where, f"holds {version}, which no action{'' if where == 'meta.fixed' else ' or note'}"
                                          f" of {product or 'the updates'} tells")
        told_of |= {vkey(version)} if len(fault.faults) > before else set()

    notes = [s for u in updates if u["status"] != "no_fix" for s in SENTENCE_END.split(u["note"])]
    open_said = [s for s in notes if said_open(s, {vkey(v) for _, _, v in listed})]
    rows = fix_rows(meta["fixes"], d)
    leaves = [x for x in rows if own & left_by(x, d)]
    if listed and not meta["partly_fixed"] and (open_said or leaves):
        left = own & left_by(leaves[0], d) if leaves else set()
        fault("partly_fixed_false", "meta.partly_fixed", "is false, but " + (
            f'a note says "{open_said[0].strip()[:140]}"' if open_said else
            f"{leaves[0]['product']} {leaves[0]['version']} is not given as the fix of {capped(sorted(left))}"),
            marks(open_said[0]) if open_said else left)
    if meta["partly_fixed"] and rows and not leaves and not open_said and own <= set.intersection(*(
            {c for c in x["fixed_cves"] if settled(x["version"], c, x["product"], d)} for x in rows)):
        fault("partly_fixed_true", "meta.partly_fixed", "is true, but the sources give each version of fixes "
              f"({', '.join(dict.fromkeys(x['version'] for x in rows))}) as the fix of every CVE and no note says "
              "otherwise")


def update_language_faults(i, u, fault):
    """An update whose two languages differ on whether there is a fix, or whose Korean tells nobody what to do."""
    en, ko = bool(NO_FIX_EN.search(u["note"])), bool(NO_FIX_KO.search(u["ko"]))
    if en:
        other = says_no_fix(u["ko"], u, NO_FIX_KO_ALSO, KO_SENTENCE_END, no_fix_cves(u["note"], NO_FIX_EN, SENTENCE_END))
    else:
        other = says_no_fix(u["note"], u, NO_FIX_EN_ALSO, SENTENCE_END, no_fix_cves(u["ko"], NO_FIX_KO, KO_SENTENCE_END))
    # no_fix without a note: `bilingual.parts_of` writes the sentence in both
    if en != ko and not other and (u["note"].strip() or u["status"] != "no_fix"):
        fault("no_fix_one_language", f"updates.{i}.ko",
              f"only the {'English' if en else 'Korean'} says that no fixed version is named")
    if (u["status"] != "no_fix" and u["ko"].strip() and INSTRUCTS.match(u["action"].strip())
            and not INSTRUCTS_KO.search(u["ko"])):
        fault("ko_no_instruction", f"updates.{i}.ko",
              f'the English tells to "{u["action"].strip()[:100]}", the Korean gives no instruction')
