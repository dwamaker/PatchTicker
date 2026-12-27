"""Input: the facts in, the text of a request out. Pure.

The header (the CVEs in order, the leading CVE, the score, attacked, the products, the brief text), the Mentions, up
to `pages_per_summary` page texts, the whole record of the first `cves_in_full` CVEs, and the other CVEs' descriptions
within `other_cves_chars`. Nothing is fetched: the pages are those the Processor kept, the records those it kept
whole. What goes after the input (the same-event candidates, a retry's note) is not part of it: the runner joins it
after, so that a reply is checked against the input alone."""

import json
import re
from collections import Counter
from itertools import accumulate

from pipeline import picking, records

LEAD_MARK = " (the Lead: its numbers win when sources disagree)"
CVE_LINES_ONLY = "Per-CVE lines only for:"
OTHERS_HEAD = "Other CVEs, each with its own description:"  # one line a CVE after it, "CVE-X (CVSS …): text"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
# A page's or a record's block of the input.
SOURCE_RE = re.compile(rf"^(?:Text of (\S+)({re.escape(LEAD_MARK)})?|CVE record \S+):\n(.*)$", re.M)
MENTION_LINE = re.compile(r"^- (\w+) (\S+)", re.M)


def mention_kinds(input_text):
    """{url: kind} of the input's Mentions list (its head, before any page text, so no page can forge a line)."""
    blocks = list(SOURCE_RE.finditer(input_text))
    head = input_text[:blocks[0].start()] if blocks else input_text
    return {url: kind for kind, url in MENTION_LINE.findall(head)}
OTHERS_FRAME = 100  # room for the code's own two lines around the other CVEs: their heading and the closing line
# not a setting: room for the code's own two lines, not a chosen value; other_cves_chars is the setting
PAGE_KINDS = ("advisory", "writeup", "discussion")  # the Mentions list's order when it is cut; repos are never read


def summary(facts, numbers, sheet=""):
    """`numbers`: the settings' numbers (pages_per_summary, page_chars, mentions_listed, cves_in_full,
    other_cves_chars). `sheet`: the page sheets' rendered text (`sheets.text`), or none."""
    full, listed_max = numbers["cves_in_full"], numbers["mentions_listed"]
    cves, group = facts.order, len(facts.cves) > 1
    scores = facts.scores if group else {}
    top = facts.top if group else None
    listed = [c for c in cves if c in facts.attacked] if group else []
    lines = [
        f"Incident: {', '.join(cves) or 'no CVE yet'}",
        *([f"Lead CVE: {cves[0]}"] if group else []),
        *([f"{CVE_LINES_ONLY} {', '.join(cves[:full])}"] if len(cves) > full else []),
        f"CVSS: {'not rated yet' if facts.score is None else facts.score}" + (f" (highest, {top})" if top else ""),
        f"Exploited in the wild (CISA KEV): {'yes' if facts.attacked else 'no'}" + (f" ({', '.join(listed)})" if listed else ""),
        f"Products: {', '.join(facts.products) or 'unknown'}",
        f"Description: {facts.text}",
        "Mentions:",
    ]
    preferred = sorted(facts.mentions, key=lambda m: (m.url != facts.lead,
                                                      PAGE_KINDS.index(m.kind) if m.kind in PAGE_KINDS else 99))
    # A short list keeps its order; a long one lists first the Mentions the pages are read from.
    shown = facts.mentions if len(facts.mentions) <= listed_max else preferred[:listed_max]
    lines += [f"- {m.kind} {m.url}" + (f" ({m.title})" if m.title else "") for m in shown]
    if len(shown) < len(preferred):
        kinds = Counter(m.kind for m in preferred[listed_max:]).most_common()
        lines.append(f"… and {len(preferred) - listed_max} more: {', '.join(f'{n} {kind}' for kind, n in kinds)}")
    # Pages come before the CVE records and the Lead is marked: CVE text can round a boundary and the model followed
    # whichever it read first. The pick is cut first, so a page not kept leaves fewer.
    kinds = {m.url: m.kind for m in facts.mentions}
    for address in picking.pages(facts)[:numbers["pages_per_summary"]]:
        if facts.pages.get(address):
            mark = LEAD_MARK if address == facts.lead else ""
            text = page_text(facts.pages[address], facts, numbers, kinds.get(address, ""))
            lines += [f"Text of {address}{mark}:", text] if text else []  # a round-up with nothing of the Incident
    for cve in cves[:full]:
        if cve in facts.whole:
            lines += [f"CVE record {cve}:", records.fields(facts.whole[cve], scores.get(cve))]
        elif cve in facts.kept:  # kept before the whole record was: what the Processor kept of it
            kept, score = facts.kept[cve], scores.get(cve)
            given = {"title": kept.get("title") or "", "descriptions": [{"lang": "en", "value": kept.get("description") or ""}]}
            lines += [f"CVE record {cve}:", json.dumps(given | (records.score_fields(score) if score else {}),
                                                       ensure_ascii=False)]
    lines += [sheet] if sheet else []  # the page sheets' text, after the records
    # The rest get their own one-line description, whitespace folded so that it cannot start a line of its own.
    others = [f"{scored(cve, scores.get(cve))}: {text}" for cve in cves[full:] if (text := description(facts, cve))]
    if others:
        room = numbers["other_cves_chars"] - len("\n".join(lines)) - OTHERS_FRAME
        fits = sum(1 for total in accumulate(len(line) + 1 for line in others) if total <= room)
        lines += [OTHERS_HEAD, *others[:fits]]
        if fits < len(others):
            lines.append(f"… and {len(others) - fits} more CVEs not shown")
    return "\n".join(lines)


def description(facts, cve):
    if cve in facts.whole:
        return records.description(facts.whole[cve])
    kept = facts.kept.get(cve) or {}
    return " ".join((kept.get("description") or kept.get("title") or "").split())


def scored(cve, score):
    """An Other CVEs line's head: "CVE-X (CVSS 7.5, CVSS:3.1/...)", or the bare id without a score."""
    if not score:
        return cve
    own = score.get("record") or score  # a page's raise keeps the record's own score and vector under "record"
    vector = " ".join(own["vector"].split())
    page = f"; {score['cvss']} given by {' '.join(score['by'].split())}" if "by" in score and own is not score else ""
    return f"{cve} (CVSS {own['cvss']}{', ' + vector if vector else ''}{page})"


LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")  # a Markdown link or image: its text stays
MARKS = re.compile(r"[*_`|#]")


def plain(text):
    """A kept page's text as flat text, for a rule that reads a label and what follows it: the page is kept as
    Markdown, and a table's bars, a bold label's stars or a link around the label would stand between the two."""
    return " ".join(MARKS.sub(" ", LINK.sub(r"\1", text or "")).split())


def page_text(text, facts, numbers, kind=""):
    """A kept page on one line (so that it cannot forge a header); one longer than `page_chars` focused on the
    Incident: its sentences up to `page_chars`, and past that only what `focused` brings to name them. `kind`: the
    page's Mention's kind (a "curator" round-up keeps only its sentences naming the Incident, `focused`, short or long)."""
    flat, limit = " ".join(text.split()), numbers["page_chars"]
    return (focused(text, facts, limit, numbers["page_opening_sentences"], numbers["page_neighbour_chars"],
                    numbers["product_word_chars"], numbers["page_own_chars"], numbers["page_section_chars"], kind)
            if len(flat) > limit or kind == "curator" else flat)


# What makes a sentence worth keeping in a long page.
VERSION = re.compile(r"(?<![\w.])v?\d+(?:\.\d+){1,4}(?:[-_.]?[A-Za-z]*\d*)?(?![\w.])|\b\d+u\d+\b")
FOCUS_WORDS = re.compile(r"(?i)\b(?:fix(?:ed|es)?|patch(?:ed|es)?|update|upgrade|affected|vulnerab\w*|exploit\w*|"
                         r"proof.of.concept|PoC|CVSS|workarounds?|mitigat\w*|disable|in the wild|attack\w*|dubbed|named)\b")
SENTENCE = re.compile(r"(?<=[.!?])\s+|\n")
TABLE_RULE = re.compile(r"\s*\|(?:\s*:?-+:?\s*\|)+\s*")  # the line under a Markdown table's header: | --- | :-: |
HEADING = re.compile(r"#{1,6} ")  # a Markdown heading line: one to six # and a space
GENERIC_PRODUCT_WORDS = {"oracle", "edition", "enterprise", "server"}  # in many products' names: they match everything
ANY_CVE_ID = re.compile(r"(?i)\bCVE-\d{4}-\d{4,}(?!\d)")  # any case, never part of a longer id
FIX_HEADING = re.compile(r"(#{1,6}) +(.*)")  # a heading; one of ## to ###### starts a fix section, any ends it
FIX_TITLE = re.compile(r"(?i)\b(?:workarounds?|mitigations?|solutions?|remediations?)\b")


def focused(text, facts, limit, opening, neighbour, word, own=0, section=0, kind=""):
    """A long page's `opening` sentences, then each sentence naming the Incident's CVE ids, a product word (of `word`
    characters or more) or a version,
    or speaking of fixes, exploitation, scores or workarounds, with a neighbour on each side (a sentence `neighbour`
    characters long or longer keeps none), in page order, " … " where sentences were skipped, up to limit. A kept line
    of a Markdown table brings the table's header and rule line, and every kept line the nearest heading at or above
    it, past the limit: no sentence gives way to them. A page where nothing matches keeps its opening text up to
    limit. A cut the limit ended gets the Incident's own lines from past it, up to `own` more characters (`own_lines`),
    and what it lacks of each section a fix heading starts, up to `section` more (`fix_sections`).
    A `kind` "curator" page (a newsletter's round-up of other stories: Row 7's breaches beside its firewall flaw)
    keeps only the sentences naming the Incident's CVE ids or product words, their neighbours and headings, and its
    own lines past the cut: no opening, version, fix-word or fix-section sentence; "" when none names it."""
    curator = kind == "curator"
    terms = {c.lower() for c in facts.cves} | {
        w.lower() for name in facts.products for w in re.split(r"[\s/,()]+", name)
        if len(w) >= word and w.lower() not in GENERIC_PRODUCT_WORDS}
    lines = text.split("\n")
    # The sentences of SENTENCE.split(text), each with its line: a table is made of lines, and a stop splits a row.
    placed = [(i, s.strip()) for i, line in enumerate(lines) for s in SENTENCE.split(line) if s.strip()]
    sentences = [s for _, s in placed]
    opening = 0 if curator else opening
    keep = set(range(min(opening, len(sentences))))
    for n, s in enumerate(sentences):
        if any(t in s.lower() for t in terms) or not curator and (VERSION.search(s) or FOCUS_WORDS.search(s)):
            keep |= {m for m in (n - 1, n, n + 1) if 0 <= m < len(sentences)} if len(s) < neighbour else {n}
    if len(keep) <= opening:  # no match: the opening, as an uncut page would give it; nothing of a round-up
        return "" if curator else " ".join(text.split())[:limit]
    # A kept line is read with what names it: a table's line with the header and rule line (which column is affected,
    # which fixed), any line with the nearest heading at or above it (a fix under "Solution"). A table starts at a
    # header line over a rule line. Each comes once, in page order, and is not counted to the limit (counted, they
    # pushed the last kept sentences of 6 inputs in 30 out, an advisory's answer on attack attempts among them): the
    # cut holds every sentence it held without them. One brought for a sentence the limit cuts off goes with it.
    head, heading, brings, tables = None, None, {}, {}
    for i, line in enumerate(lines):
        if not line.lstrip().startswith("|"):
            head = None
        elif i and TABLE_RULE.fullmatch(line) and lines[i - 1].lstrip().startswith("|"):
            head = (i - 1, i)
        heading = i if HEADING.match(line) else heading
        brings[i] = [j for j in (*(head or ()), heading) if j is not None]
        tables[i] = (head, heading)
    def brought_for(chosen):
        wanted = {i for n in chosen if 0 <= n < len(placed) for i in brings[placed[n][0]]}
        return {n for n, (i, _) in enumerate(placed) if i in wanted} - chosen
    brought = brought_for(keep)
    out, total, last, whole, shown, ended = [], 0, -2, 0, [], False
    for n in sorted(k for k in keep | brought if 0 <= k < len(sentences)):
        piece = (" … " if out and n != last + 1 else " ") + sentences[n]
        if n not in brought:
            if total + len(piece) > limit:
                ended = True
                break
            total, whole = total + len(piece), len(out) + 1
        out.append(piece)
        shown.append(n)
        last = n
    out, shown = out[:whole], set(shown[:whole])
    extra = own_lines(placed, lines, tables, shown, facts, neighbour, word, own) if ended and own and out else set()
    if section and out and not curator:
        extra |= fix_sections(placed, lines, shown | extra, facts, section)
    if extra:
        chosen = sorted(shown | extra | brought_for(extra))
        out = [(" … " if k and n != chosen[k - 1] + 1 else " ") + sentences[n] for k, n in enumerate(chosen)]
    # A first sentence over the limit (a page with no stops) leaves nothing: its opening then, cut like any page; a
    # round-up's first sentence naming the Incident.
    first = next((s for s in sentences if any(t in s.lower() for t in terms)), "") if curator else text
    return " ".join("".join(out).split()) or " ".join(first.split())[:limit]


def own_lines(placed, lines, tables, shown, facts, neighbour, word, room):
    """The Incident's own sentences past a long page's cut (Oracle's advisory of 12-16: 38 Incidents' CVE rows and
    product rows past its first 8,000 characters, each Summary saying the page gave no fix). In this order, each whole
    while `room` lasts: a sentence naming one of its CVE ids (not a longer id), with a neighbour on each side that is
    no table row and names no other CVE; the prose under the heading of a table holding such a row (Oracle's patch note
    stands there); a sentence naming one of its products whole that the cut does not name, unless it names only other
    CVEs. A word of a product's name brings nothing here: "manager" names every product of a roll-up."""
    sentences = [s for _, s in placed]
    mine = {c.upper() for c in facts.cves}

    def is_row(n):
        return lines[placed[n][0]].lstrip().startswith("|")

    def others_only(s):
        ids = {c.upper() for c in ANY_CVE_ID.findall(s)}
        return bool(ids) and not ids & mine

    cve = re.compile("(?:" + "|".join(re.escape(c) for c in facts.cves) + r")(?!\d)", re.I) if facts.cves else None
    named = [n for n, s in enumerate(sentences) if cve and cve.search(s) and n not in shown]
    near = [m for n in named if not is_row(n) and len(sentences[n]) < neighbour for m in (n - 1, n + 1)
            if 0 <= m < len(sentences) and not is_row(m) and not HEADING.match(lines[placed[m][0]])
            and not ANY_CVE_ID.search(sentences[m])]
    under = []
    for n in named:
        head, heading = tables[placed[n][0]]
        if head and heading is not None and heading < head[0]:
            under += [m for m, (i, _) in enumerate(placed) if heading < i < head[0]
                      and not lines[i].lstrip().startswith("|") and not HEADING.match(lines[i])]
    cut = " ".join(sentences[n] for n in shown)
    names = [re.compile(r"(?<!\w)" + re.escape(p) + r"(?!\w)", re.I if len(p) >= word else 0)
             for p in facts.products if p.strip()]
    names = [p for p in names if not p.search(cut)]
    products = [n for n, s in enumerate(sentences) if any(p.search(s) for p in names) and not others_only(s)]
    extra, used = set(), 0
    for n in (*named, *near, *under, *products):
        if n in shown or n in extra or not 0 <= n < len(sentences):
            continue
        if used + len(sentences[n]) + 3 <= room:
            extra.add(n)
            used += len(sentences[n]) + 3
    return extra


def title_line(facts, numbers):
    """What a quick titles request says of one Incident after its address: its products and its brief text,
    `title_line_chars` of it; with no brief text, the start of a kept page. Its titles are checked against it."""
    brief = " ".join((facts.text or next(iter(facts.pages.values()), "") or "").split())[:numbers["title_line_chars"]]
    return f"products: {', '.join(facts.products) or 'unknown'} | {brief}"


def titles(all_facts, numbers):
    """The input of a quick titles request: a line per Incident, its address and its `title_line`."""
    return "Titles for these Incidents:\n" + "\n".join(f"id: {facts.address} | {title_line(facts, numbers)}"
                                                        for facts in all_facts)


SAME_AS_HEAD = 'Candidate Incidents for same_as (id | title | products | affected):'
NONE_RECORDED = 'none recorded'


def short(text, n):
    """Model text that reaches a request: cut to n characters, and empty when it holds a character that is not
    printable."""
    return text[:n] if isinstance(text, str) and text.isprintable() else ""


def same_event(candidates, numbers):
    """The same event's candidates, sent after the input: one short line each, the title, the products and what an
    Incident needs to be exposed (the English conditions, NONE_RECORDED with none) cut at their settings.
    `candidates`: [(an Incident's address, its stored Summary)]."""
    if not candidates:
        return ""
    title, products, affected = (numbers[f"same_event_{one}_chars"] for one in ("title", "products", "affected"))
    line = lambda address, summary: (f"- {address} | {short(summary.get('en', {}).get('title', ''), title)}"
                                     f" | {short(', '.join(summary.get('products') or []), products)}"
                                     f" | {short('; '.join(summary.get('en', {}).get('conditions') or []), affected) or NONE_RECORDED}")
    return "\n".join([SAME_AS_HEAD, *(line(*one) for one in candidates)])


def fix_sections(placed, lines, shown, facts, room):
    """The sentences a long page's cut lacks of each section a fix heading starts (Workarounds, Mitigation, Solution,
    Remediation; 12-20: Oracle's Workarounds past its advisory's cut, Red Hat's RHSB-2026-022 Mitigation cut at its
    heading), in page order while `room` lasts, a section stopping at its first sentence past it. A section ends at the
    next heading of its level or above. Not a question (a FAQ's "What is a mitigation?"), a link card, a heading naming only other CVEs, a heading
    with nothing under it (a menu) or a line in a code block (a script's # comment)."""
    fenced, inside = set(), False
    for i, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            inside = not inside
        elif inside:
            fenced.add(i)
    heads = {i: m for i, line in enumerate(lines) if i not in fenced and (m := FIX_HEADING.match(line.strip()))}
    mine = {c.upper() for c in facts.cves}
    extra, used = set(), 0
    for i, m in heads.items():
        title = m[2].strip()
        ids = {c.upper() for c in ANY_CVE_ID.findall(title)}
        if len(m[1]) < 2 or not FIX_TITLE.search(title) or title.endswith("?") or title.startswith("[") or (ids and not ids & mine):
            continue
        end = next((j for j, o in heads.items() if j > i and len(o[1]) <= len(m[1])), len(lines))
        body = [n for n, (k, _) in enumerate(placed) if i < k < end]
        for n in body:
            if n in shown or n in extra:
                continue
            if used + len(placed[n][1]) + 3 > room:
                break
            extra.add(n)
            used += len(placed[n][1]) + 3
    return extra
