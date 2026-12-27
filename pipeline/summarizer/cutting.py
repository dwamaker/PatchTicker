"""Cuts from the text of one page (an advisory, an issue, a write-up, a news story) link targets, pictures, digests,
signatures and the phrases of `furniture.txt`; the code between two fence marks where it stands in a PoC's or a test's
section, or is plainly a stack trace, an HTTP dump or a diff; and a repository's source file. Nothing else is cut:
code without fences stays, and so does what is not certainly code.

`cut_page(url, text)` gives (the text to give on, the removed pieces, the kept spans). The kept text is the page's own
characters in their order; added are `MARK` where something was cut, `POC_LABEL` and `END_LABEL` around a PoC or test
section and `CODE_LABEL` before words kept out of code. A link loses its target without a mark, but for one that
holds a version, a tag or a commit the text given on does not name. Every character is in one kept span or one removed
piece. A page's text is data: quoted, never followed."""
import bisect
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

MARK = "[…]"
POC_LABEL = "[PoC/test section:]"
CODE_LABEL = "[words in code:]"
END_LABEL = "[end of PoC/test/code]"
QUIET = {"link target", "image"}  # cut without a mark: the link's own brackets stay, a picture says nothing
CODE = {"program code", "shell session", "HTTP dump", "stack trace", "diff", "source file"}

# ---- links, pictures, digests, a site's own phrases

TARGET = r"\((?P<url><[^<>\n]*>|[^\s()<>]*(?:\([^\s()]*\)[^\s()]*)*)(?P<title>\s+\"[^\"]*\")?\)"
LINK = re.compile(r"(?P<picture>!?)\[(?P<text>(?:[^\[\]]|\[[^\[\]]*\]){0,2000})\](?P<target>" + TARGET + ")")
IMAGE = re.compile(r"(?<!`)<img\b(?=[^<>]{0,3000}\ssrc=[\"']?(?:https?:)?/)(?![^<>]{0,3000}\son\w{1,20}=)[^<>]{0,3000}>(?!`)")  # not one that is shown as code
DIGEST = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{56,}(?![0-9A-Za-z])|(?<![^\s`])[A-Za-z0-9+/=_-]{200,}(?![^\s`])")  # longer than a commit's; base64
SIGNATURE = re.compile(r"-----(BEGIN|END) PGP (?:SIGNATURE|SIGNED MESSAGE)-----(?: Hash: SHA\d{1,3}\b)?")
# a version with its suffixes, a tag, a commit; no date and no CVE's number
NAMED = re.compile(r"(?<![\d.])(?<!cve-)(?!20\d\d[-_/]\d\d[-_/]\d\d)\d+(?:(?:\.\d+)+|(?:[-_]\d+){2,})(?:[-+_.]?[a-z]{1,8}[-_.]?\d+|[-_]\d+)*|(?<=/tag/)[^/?#]+|(?<=/tags/)[^/?#]+?(?=\.zip|\.tar|[/?#]|$)"
                   r"|(?<=/commit/)[0-9a-f]{7,40}|(?<![0-9a-z])(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}(?![0-9a-z])", re.I)


def _phrase(line):
    """A line of `furniture.txt` as (its longest word, its pattern): word for word, "[x]" being a link of that text."""
    parts = re.split(r"\[([^\[\]]+)\]", line)
    words = [r"\s+".join(map(re.escape, re.split(r"\s+", p))) if k % 2 == 0 else re.escape(f"[{p}]") + re.sub(r"\?P<\w+>", "?:", TARGET) for k, p in enumerate(parts)]
    return max(re.sub(r"[\[\]]", " ", line).split(), key=len), re.compile(r"(?<!\S)" + "".join(words) + r"(?!\w)")


FURNITURE = [_phrase(x) for x in (Path(__file__).parent / "texts" / "furniture.txt").read_text(encoding="utf-8").splitlines() if x and not x.startswith("//")]

# ---- words and code

_MARKS = r"""[`*_"'“”‘’()\[\]<>.,:;!?…]*"""
_WORD = re.compile(_MARKS + r"[^\W\d_]+(?:['’/-][^\W\d_]+)*" + _MARKS)
_NUMBER = re.compile(r"[(\[]?(?:CVE-\d{4}-\d{4,}|[vV]?\d+(?:\.\w+)*[\w+~-]*|[<>=]{1,2})[)\],.:;]*")
_CJK = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")
COMMENT = {"#", "//", "/*", "/**", "*", "--", "<!--", ";", "##", "%"}
# what only a program, a session, a dump, a trace or a diff holds; every repeat is bounded, so that a line costs its length
SHAPES = {
    "HTTP dump": r"\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) \S{1,300} HTTP/\d|\bHTTP/\d(?:\.\d)? \d{3}\b|\b(?:Host|User-Agent|Accept(?:-Encoding|-Language)?|Content-(?:Type|Length)|Set-Cookie|Cookie|Connection): \S",
    "stack trace": r"#\d+ 0x[0-9a-f]{6,16}|==\d{1,9}==|\bTraceback \(most recent|\bat [\w.$]{3,120}\([\w.]{1,80}:\d+\)",
    "diff": r"\bdiff --git |@@ -\d+|(?<!\S)(?:---|\+\+\+) [ab]/",
    "shell session": r"(?<!\S)\$ [a-z]|\bcurl (?:-|https?://|\"|')|\bpython3? [\w./-]{1,80}\.py\b|\bsqlmap(?:\.py)? -|\bdocker (?:run|build|exec) |\buid=\d+\(",
    "program code": r"\bfrom [\w.]{1,80} import\b|\bimport (?:[\w.]{1,80};|[\w.{} ,]{1,80} from ['\"])|\bdef \w{1,80}\(|\bfunction(?: \w{1,80})? ?\(|#include ?[<\"]|\b(?:const|let|var) \w{1,80} ?=|<\?php|\$_(?:GET|POST|REQUEST|SERVER|FILES)\b"
                    r"|\b(?:public|private|protected|static) (?:static |final |async |const |inline |unsigned )?(?:function|class|void|int|char|bool|String|struct)\b|\breturn [\w.&*-]{1,80}[;(]|\bif ?\([^()\n]{1,80}[=!<>&|]"
                    r"|\w\([^()\n]{0,80}\) ?;|[{,] ?\"[\w$-]{1,40}\" ?:|</?(?:script|svg|iframe|form|input|soap:\w+)\b|\?xml ",
}
SHAPES = {k: re.compile(v) for k, v in SHAPES.items()}
# how a dump, a diff or a trace begins, after a language's name
PLAIN = re.compile(r"\s*(?:[\w+-]{1,15}\s+)?(?:(?P<HTTP>(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) \S{1,300} HTTP/\d|HTTP/\d(?:\.\d)? \d{3}\b)|(?P<diff>diff --git |@@ -\d+|--- [ab]/)|(?P<trace>Traceback \(most recent|==\d{1,9}==|#0 0x))")
PAIR = re.compile(r"(?<![\w\"'./@-])[\"']?[A-Za-z@][\w./@-]{0,80}[\"']?[ ]{0,3}[<>=~^:@]{0,3}[ ]{0,3}[\"'<>=^~v]{0,4} ?\d+\.\d[\w.+-]{0,40}(?:[ ,]{1,3}(?:- )?[<>=~^]{0,2} ?\d+\.\d[\w.+-]{0,40}){0,6}[\"']?")


def tokens(text):
    """[(start, end, words it counts for, whether a number)]; what is neither a word nor a number has (…, 0, False). A
    run of CJK letters counts as half as many words, a link's target and a lone mark as nothing."""
    out = []
    plain = LINK.sub(lambda m: " " * (m.start("text") - m.start()) + m["text"] + " " * (m.end() - m.end("text")), text)
    for m in re.finditer(r"\S+", plain):
        t = m[0]
        if _CJK.search(t):
            out.append((m.start(), m.end(), max(1, len(_CJK.findall(t)) // 2), False))
        elif t in (":", ">", "|", "-", "–", "—", "+", "•", "&", "…"):
            continue
        else:
            out.append((m.start(), m.end(), int(bool(_WORD.fullmatch(t))), bool(_NUMBER.fullmatch(t))))
    return out


def runs(text):
    """The stretches of words and numbers on end: (start, end, how many words, whether a comment's mark stands before
    it and it has five words, a CVE or a version). One name of code between two stretches of three words parts none."""
    out, run, before, gap = [], [], "", False  # gap: one name alone stands between this stretch and the last
    for t in [*tokens(text), (len(text), len(text), 0, False)]:
        if t[2] or t[3]:
            run.append(t)
            continue
        token = text[t[0]:t[1]]
        if run:
            count, words = sum(x[2] for x in run), text[run[0][0]:run[-1][1]]
            named = before in COMMENT and (count >= 5 or bool(re.search(r"CVE-\d{4}-\d|\d\.\d", words)))
            if gap and count >= 3 and out[-1][2] >= 3:
                out[-1] = (out[-1][0], run[-1][1], out[-1][2] + count, out[-1][3])
            else:
                out.append((run[0][0], run[-1][1], count, named))
        gap = bool(run) and bool(re.search(r"\w", token)) and not re.search(r"[;{}=]", token)
        run, before = [], token
    return out


def shape(text):
    """(the kind of code whose marks the text holds most, how many marks of any)."""
    counts = {k: sum(1 for _ in p.finditer(text)) for k, p in SHAPES.items()}
    return max(counts, key=counts.get), sum(counts.values())


def code_kind(text):
    """The kind of code a text between fences certainly is, or "": it holds the marks of code, few of its words stand five
    on end, and it is no list of names with versions or ranges."""
    t = tokens(text)
    pairs = [m[0] for m in PAIR.finditer(text)]
    if len(t) < 2 or len(pairs) >= 2 and sum(map(len, pairs)) >= .5 * len(text.strip("{} ")):
        return ""
    kind, marks = shape(text)
    prose = sum(n for _, _, n, _ in runs(text) if n >= 5) / sum(max(1, x[2]) for x in t)
    return kind if marks and prose < .35 or marks >= 3 and prose < .6 else ""  # a request's header names stand on end like words


def plain_kind(text):
    """"stack trace", "HTTP dump" or "diff" where a text between fences plainly is one, or ""."""
    kind, start = code_kind(text), PLAIN.match(text)
    if kind and start:
        return {"HTTP": "HTTP dump", "diff": "diff", "trace": "stack trace"}[start.lastgroup]
    return kind if kind == "stack trace" and sum(1 for _ in SHAPES[kind].finditer(text)) > 1 else ""


# ---- sections: only which of them are a PoC's or a test's

_LEAD = r"(?:(?:\d{1,2}(?:\.\d{1,2})*|[IVX]{1,4}|[A-Z]|[一二三四五六七八九十]+)(?:[.)、:]\s*|\s+))?[*_`]*"
_POC = r"(?!no |without )(?:[\w-]{1,20} ){0,2}(?:[(\[]?PoCs?[)\]]?|proofs?[- ]of[- ]concepts?)(?: (?:#?\d{1,2}|code|scripts?|exploit|videos?|requests?|responses?|output|details|steps|results?|environment|setup|of (?:the )?attack))?"
_TEST = (r"(?:(?:local|independent|unit|minimal|manual|live|full) )?(?:(?:(?:steps?|how) (?:to|for) |to )?reproduc(?:e|tion|ing)(?: steps?| environment| setup| output| results?| the (?:issue|bug|vulnerability|problem|behaviou?r))?|exploit(?:ation)? (?:steps?|code|scripts?|demo\w*|example)"
         r"|test(?:ing)? (?:environment|setup|steps?|cases?|results?|code|script)|tested (?:environment|on|with|against|versions?)|(?:verification|validation|lab|reproduction) (?:environment|setup|steps?|results?)"
         r"|(?:observed|expected|actual) (?:results?|behaviou?r|output)|(?:漏洞)?(?:复现|验证)(?:步骤|过程|环境|方法|路径)?|(?:测试|实验)环境)")
_AND = r"(?: (?:and|&) | ?/ ?)"
_BOTH = rf"(?:(?:{_POC}|{_TEST})(?:{_AND}(?:{_POC}|{_TEST}|exploits?))?|exploits?{_AND}{_POC})"
_COMMAND = r"(?:git|curl|wget|python3?|docker|npm|pip3?|cd|sudo|\$)\s"
_VAGUE = r"exploit|demo|demonstration|verification|validation|payloads?|requests?|tests?|testing"  # a PoC's title only where it surely ends there
_KIND = (r"(?:impacts?|(?:affected|vulnerable|patched|fixed)(?: (?:in|versions?|products?|components?|packages?|files?|systems?)){0,2}|patch(?:es)?|fix(?:es)?|mitigations?|workarounds?|remediations?|solutions?|resolution|recommend(?:ation|ed fix|ed action)s?"
         r"|severity|cvss|cwe|weakness(?:es)?|credits?|acknowledge?ments?|references?|(?:disclosure )?timeline|root cause|conclusion|vendor (?:response|status)|versions?|(?:漏洞)?影响(?:范围|版本)?|修复(?:建议|方案)?|参考(?:链接)?)")
_CLOSED = r"(?: ?\([^()\n]{0,80}\))?[*_`]*\s*(?:$|[\n:：.#`|\[<>(…*]|[-–—]\s|\d{1,2}[.)]\s)"  # a title ends for certain …
_ENDED = rf"(?:{_CLOSED}|(?: ?\([^()\n]{{0,80}}\))?\s+(?:[A-Z\d\"'“]|[^\x00-\x7f]))"  # … or as far as a page on one line shows: a capital follows
_GOES_ON = r"(?!\s+(?i:in|was|detected|observed|status|activity|requirements?|prerequisites?|conditions?|likelihood|timeline)\b)"  # "Exploitation in the wild"
POC_TITLE = re.compile(rf"{_LEAD}(?i:{_POC})\s+(?:for|against|using|via)\s|{_LEAD}(?i:{_BOTH})(?:{_ENDED}|\s+{_COMMAND})|{_LEAD}(?i:{_VAGUE}){_CLOSED}|{_LEAD}(?i:exploitation){_GOES_ON}{_ENDED}")
KIND_TITLE = re.compile(rf"{_LEAD}(?i:{_KIND}){_ENDED}")
HEADING = re.compile(r"(?:^|(?<=\s))(#{1,6}) (?=\S)")
LABEL = re.compile(rf"\*\*(?P<bold>[^*|\n]{{2,60}})(?:[:：]\s?\*\*|\*\* ?[:：])|(?<![\w|/-])(?=[A-Z\u4e00-\u9fff])(?P<plain>(?i:{_BOTH}|{_KIND})) ?[:：](?=\s)")
OPENS = re.compile(r"(?:\n|[.!?。！？][*_)\"'”`]*|```|(?<!\S)(?:[-*+•]|\d{1,2}[.)]))\s*$")  # what stands before a line, a list item or a sentence
SENTENCE = re.compile(r"(?<=[.!?])[)\"'”*`]*\s+(?=[A-Z`\"'“(\[*#])|(?<=[。！？；])|\s(?=[*+-] \S)|\n")
ITEM = re.compile(r"\s(?=[*+-] \S)")
GAP = re.compile(r"(?<!\S)…(?!\S)")


def fences(body):
    """The (start, end) of each fenced block: the marks pair in their order, each closed by the next as long. None is given
    where one mark more or less may be missing: behind an earlier cut's "…", and on a page whose marks do not come out even
    or whose closing mark has a language's name."""
    out, start = [], None
    gap = GAP.search(body)
    for m in re.finditer("```+", body[:gap.start()] if gap else body):
        if start is None:
            start = m
        elif len(m[0]) >= len(start[0]):
            if re.match(r"\w", body[m.end():m.end() + 1]):
                return []
            out.append((start.start(), m.end()))
            start = None
    return [] if start else out


def sections(body, blocks):
    """[(start, title, whether a PoC's or a test's)], in order. A PoC's section ends at the next heading that is not deeper
    and at any heading or label of the text's own kinds ("Impact", "Workaround:"); one that a label opens at its list item's
    end too, and "Tested on:" at its sentence's."""
    marks = [(m.start(), len(m[1]), body[m.end():m.end() + 120], m.end()) for m in HEADING.finditer(body)]
    marks += [(m.start(), 7, m["bold"] or m["plain"], m.end()) for m in LABEL.finditer(body)]
    inside = [False] * (len(body) + 1)
    for a, b in blocks:
        inside[a:b] = [True] * (b - a)
    breaks = {p: [m.start() for m in p.finditer(body)] for p in (SENTENCE, ITEM)}
    out, level, until = [(0, "", False)], 0, None  # level: that of the PoC's heading, 7 for a label's, 0 outside of one
    for at, own, title, end in sorted(m for m in marks if not inside[m[0]]) + [(len(body), 0, "", 0)]:
        if until is not None and until <= at:
            out.append((until, out[-1][1], False))
            level, until = 0, None
        if not own:
            break
        poc = POC_TITLE.match(title) and not (own == 1 and title.startswith("["))  # "# [PoC] Foo reads files" is a page's title
        if own == 7:
            before = body[max(0, at - 12):at]
            if poc and level in (0, 7) and (not before.strip() or OPENS.search(before)):
                level, until = 7, None
                stop = SENTENCE if title.lower().startswith("tested") else ITEM if re.search(r"(?<!\S)[*+-] $", before) else None
                if stop and (k := bisect.bisect_left(breaks[stop], end + 1)) < len(breaks[stop]):
                    until = breaks[stop][k]
            elif not poc and level and KIND_TITLE.match(title):
                level = 0
            else:
                continue
        elif poc:
            level, until = min(own, level or own), None
        elif level and (own <= level or KIND_TITLE.match(title)):
            level = 0
        out.append((at, re.split(r"\s(?=[#*|…`])|(?<=[.:!?])\s|\n", title)[0][:60].strip(), bool(level)))
    return out


# ---- one page

def is_source(url, body):
    """A repository's file shown as source: a file view's or raw address, no document's or data file's name, and a text that is code."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if not (re.search(r"/(?:blob|raw|plain)/", parts.path) or parts.netloc.startswith("raw.")) or re.search(r"\.(?:md|markdown|rst|txt|adoc|html?|json|ya?ml|toml|xml|csv)$", parts.path, re.I):
        return False
    return bool(code_kind(body)) and shape(body)[1] >= 3


def _says(alt):
    """Whether a picture's own words say something: a sentence, or a version or CVE."""
    return sum(t[2] for t in tokens(alt)) >= 4 or bool(re.search(r"CVE-\d|\d\.\d", alt))


def _spelled(name):
    """A version, tag or commit as it is held against the text's: "2_4_1" is 2.4.1, a commit its first seven digits."""
    name = name.lower()
    return name[:7] if re.fullmatch(r"[0-9a-f]{7,40}", name) else re.sub(r"[-_]", ".", name).lstrip("v")


def cut_page(url, body):
    n = len(body)
    rule, label, title = [""] * n, [""] * n, [""] * n

    def cut(a, b, name):
        for i in range(a, b):
            rule[i] = rule[i] or name

    def cut_code(a, b, name):
        """Cuts code but for the words in it that stand eight on end, or in a comment of five words or one that names a CVE or a version."""
        said = [(a + x, a + y) for x, y, words, named in runs(body[a:b]) if words >= 8 or named]
        for x, y in said:
            cut(a, x, name)
            label[x:y] = [label[x] or CODE_LABEL] * (y - x)
            a = max(a, y)
        cut(a, b, name)

    source = is_source(url, body)
    blocks = [] if source else fences(body)
    parts = [(0, "", False)] if source else sections(body, blocks)
    for (a, name, poc), (b, *_) in zip(parts, [*parts[1:], (n,)]):
        title[a:b], label[a:b] = [name] * (b - a), [POC_LABEL if poc else ""] * (b - a)
    if source:
        cut_code(0, n, "source file")
    for a, b in blocks:
        text = body[a:b].strip("`")
        if kind := code_kind(text) if label[a] else plain_kind(text):
            cut_code(a, b, kind)
    for word, p in FURNITURE:
        for m in p.finditer(body) if word in body else ():
            cut(m.start(), m.end(), "site furniture")
    for m in DIGEST.finditer(body):
        cut(m.start(), m.end(), "digest or base64")
    opened = None
    for m in SIGNATURE.finditer(body):  # with its lines, when its end is there and nothing but such lines stands between
        lines = body[opened:m.start()].split() if opened and m[1] == "END" else None
        if lines is not None and sum(map(len, lines)) >= 25 * len(lines):
            cut(opened, m.start(), "signature")
        opened = m.end() if m[1] == "BEGIN" else None
        cut(m.start(), m.end(), "signature")
    for m in IMAGE.finditer(body):
        if not _says(m[0].split("alt=")[-1] if "alt=" in m[0] else ""):
            cut(m.start(), m.end(), "image")
    links = [m for m in LINK.finditer(body)]
    links += [k for m in links if "](" in m["text"] for k in LINK.finditer(body, m.start("text"), m.end("text") + 1)]
    for m in (m for m in links if m["picture"] and not _says(m["text"])):
        cut(m.start(), m.end("target"), "image")
    given = [" " if r else c for c, r in zip(body, rule)]  # what is given on whatever the links hold
    for m in links:
        given[m.start("target"):m.end("target")] = " " * (m.end("target") - m.start("target"))
    given = "".join(given).lower()
    known = {_spelled(x[0]) for x in NAMED.finditer(given)}
    words = {w.strip(".:'\"") for w in re.split(r"[\s\[\]()`*,;<>]+", given)}  # a tag may be any word
    for m in links:
        a, b = m.span("target")
        names = NAMED.finditer(unquote(re.sub(r"^<?\w+://[^/]*", "", m["url"].strip("<>")))) if "CVSS" not in m["url"].upper() else ()
        if all(_spelled(x[0]) in known or x[0].lower() in words for x in names):
            said = (m["title"] or "").strip().strip('"')
            cut(a, b if said in m["text"] or not said else m.start("title"), "link target")
    return _join(url, body, rule, label, title)


def _join(url, body, rule, label, title):
    n, spans, i = len(body), [], 0
    while i < n:
        j = i
        key = (rule[i], label[i] if not rule[i] else "")
        while j < n and (rule[j], label[j] if not rule[j] else "") == key and title[j] == title[i]:
            j += 1
        spans.append([i, j, *key])
        i = j
    loud = [bool(s[2]) and s[2] not in QUIET for s in spans]
    for k, s in enumerate(spans):  # marks without a letter beside a cut go with it, and an earlier cut's "…" after one
        if not s[2] and not re.search(r"\w", body[s[0]:s[1]]) and (near := next((x for x in (k - 1, k + 1) if 0 <= x < len(spans) and loud[x]), None)) is not None:
            s[2:], loud[k] = [spans[near][2], ""], True
    out, removed, kept, now, gap = "", [], [], "", False
    for a, b, name, said in spans:
        if name:
            if removed and removed[-1]["end"] == a and removed[-1]["rule"] == name:
                removed[-1]["text"] += body[a:b]
                removed[-1]["end"] = b
            else:
                removed.append({"page": url, "rule": name, "heading": title[a], "text": body[a:b], "start": a, "end": b})
            gap = gap or name not in QUIET and bool(body[a:b].strip())
            continue
        kept.append((a, b, said))
        if not body[a:b].strip():
            out += "" if gap else body[a:b]
            continue
        added = [MARK] * gap + ([said or END_LABEL] if said != now or said and gap else [])
        out = " ".join([*([out.rstrip()] if out.strip() else []), *added, body[a:b].lstrip()]) if added else out + body[a:b]
        gap, now = False, said
    return (out.rstrip() + " " + MARK).lstrip() if gap else out, removed, kept
