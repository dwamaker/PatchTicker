"""The one document of an Incident: every value the site reads of it, in the site's shape, made from what the Processor
prepared (`reading.Facts`) and what the Summarizer judged. The Summarizer writes it; for an Incident it has not served
yet the Publisher maps the Processor's material with the same function and nothing judged.

Only mapping here, no choice: the distribution rows and their credits are carried as the Processor made them
(`incident.distro`), the moved addresses are the Publisher's map, and nothing here keeps a time of its own writing."""

import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from pipeline import mentions
from pipeline import scores as rule
from pipeline.settings import NUMBERS

SITE_TIME = "%Y-%m-%dT%H:%M:%SZ"  # a time as the site reads it
CVSS_VERSION = re.compile(r"CVSS:(\d\.\d)/")  # "3.1" of a vector; a CVSS 2 vector has no prefix: not known
LINK_KINDS = ("advisory", "writeup")  # a CVE's own links in a group's list
# The keys of three values every document carries: attacked, the provisional level, the level.
STAMPS = ("attacked", "provisional_level", "level")
# The key of a served document's Products, each {id, ko, en} with the name shown in each language: the Summarizer
# writes it, the Publisher reads it.
SHOWN = "shown_products"
# A Summary's severity word: the level it gives with no score. The site's own (`web/board.mjs` `PROVISIONAL`), not a
# setting: another would give a level the site does not draw.
PROVISIONAL = {"critical": "highest", "high": "high"}
DEFAULTS = {name: spec[0] for name, spec in NUMBERS.items()}  # the settings' numbers left out: their defaults
# A WordPress plugin or theme, folded as one on the Board (WordPress itself does not). The site's own rule
# (`board.mjs` `WP_PLUGIN`, `isWordPressPlugin`), on its cases (`tests/fixtures/board/rows-case.json`).
WP_PLUGIN = re.compile(r"(?:wordpress|워드프레스)[^.;:!?\n]{0,40}?(?:plugin|theme|플러그인|테마)"
                       r"|(?:plugin|theme|extension|add-?on)s?\s+for\s+[^.;:!?\n]{0,40}?wordpress|\bwoocommerce\b|우커머스",
                       re.IGNORECASE)


# The operating systems a record Product may be, in the order a row names them: the site's own list (`web/board.mjs`
# `OSES`), as `NEWS_HOSTS` below is; not a setting: another would tag a row otherwise than the site draws it.
OSES = ("Windows", "macOS", "Linux", "Android", "iOS")
# The key of the record Products that are an operating system, {a Product's id: the system}: the Publisher's feed tags
# read it and judge no Product themselves. The name is not settled by any document yet.
PRODUCT_OS = "product_os"


def product_os(products):
    """{PRODUCT_OS: {id: the system}} of the record Products that are an operating system: its name is one, or its id
    after the vendor is one in lower case. No key when none is."""
    found = {}
    for product in products:
        pid = str(product["id"])
        system = next((o for o in OSES if product.get("name") == o or pid[pid.find(":") + 1:] == o.lower()), None)
        if system:
            found[product["id"]] = system
    return {PRODUCT_OS: found} if found else {}


def site_time(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime(SITE_TIME)


def wp_plugin(text, summary, products):
    words = [text, *((summary.get(lang) or {}).get(key) for lang in ("en", "ko")
                           for key in ("title", "summary", "easy_title", "easy")), *(p["id"] for p in products)]
    first = (summary.get("products") or [""])[0]
    return str(first if first is not None else "").lower() != "wordpress" and bool(
        WP_PLUGIN.search("\n".join(str(word) for word in words if word)))


def text(value):
    return isinstance(value, str) and value != ""


def stamps(made, numbers):
    """The values of `STAMPS` of a document made, by the site's rule as the Publisher computed it before it read them,
    its terms in the same order: attacked, the catalog's listing or a Summary's flag with its source; the provisional
    level, a Summary's severity word read from an official notice while no score exists (left out when none); the
    level, highest when attacked, at a score of `urgent_score` or more or provisionally highest, else high at a score
    of `candidate_score` or more or provisionally high, else notice. The same rule and the same two numbers as
    `summarizer/due.py` `level`."""
    summary, score = made.get("summary") or {}, made.get("cvss")
    attacked = bool(made.get("kev")) or (summary.get("exploited") is True and text(summary.get("exploited_source")))
    provisional = None
    if score is None and text(summary.get("severity_source")):
        severity = summary.get("severity")
        provisional = PROVISIONAL.get(severity) if isinstance(severity, str) else None
    at_least = lambda floor: score is not None and score >= floor  # noqa: E731
    if attacked or at_least(numbers["urgent_score"]) or provisional == "highest":
        level = "highest"
    else:
        level = "high" if at_least(numbers["candidate_score"]) or provisional == "high" else "notice"
    return {key: value for key, value in zip(STAMPS, (attacked, provisional, level)) if value is not None}


# The keys of the values every document carries beside `STAMPS`: corroborated, offered to search engines, the title
# shown in English and in Korean.
REST = ("corroborated", "search_worthy", "title_en", "title_ko")
CORROBORATING = ("advisory", "notice", "curator", "discussion")  # a Mention's kinds that corroborate (the site's own,
# `web/board.mjs`: not a setting, another list would give a level the site does not draw)
# shortcut: the site's own list (`web/board.mjs` NEWS_HOSTS), not a setting: a list that differs from the site's would
# give a page the site does not show; when the site reads its list from a document, read it from there. Not the
# setting `news_hosts` either: that one says whose pages are news to the Summarizer, and a subdomain counts there.
NEWS_HOSTS = frozenset({"bleepingcomputer.com", "securityweek.com", "therecord.media"})


def on_board(made):
    """The Board term of `rest`, and the Publisher's page rule (`publisher/pages.py` reads this one): the site's rule
    (`web/board.mjs` `onBoard`): a CVE-less HN or news story is on the Board only once its Summary calls it an
    Incident, or its Summary is given up for good."""
    try:
        news = urlsplit(made["id"]).netloc.lower().removeprefix("www.") in NEWS_HOSTS
    except ValueError:
        news = False
    if made["cves"] or not (made["id"].startswith("https://news.ycombinator.com/") or news):
        return True
    if made.get("summary") is not None:  # the site's `if (i.summary)`: {} is one (never written: `document`)
        return made["summary"].get("incident") is not False
    return bool((made.get("summary_error") or {}).get("final"))


def rest(made, numbers):
    """The values of `REST` of a document made, by the site's rules: corroborated, attacked or a Mention of a kind of
    `CORROBORATING`; offered to search engines, a Summary, on the Board (`on_board`) and a level above notice, or no CVE;
    the title shown in each language, the Summary's title, else the quick title's, else the Brief's text, else the id.
    Attacked and the level: `stamps` by `numbers`."""
    stamped = stamps(made, numbers)
    titles = {f"title_{lang}": ((made.get("summary") or {}).get(lang) or {}).get("title")
              or ((made.get("quick_title") or {}).get(lang) or {}).get("title") or (made.get("brief") or {}).get("text")
              or made["id"] for lang in ("en", "ko")}
    return {"corroborated": stamped["attacked"] or any(m["kind"] in CORROBORATING for m in made["mentions"]),
            "search_worthy": bool(made.get("summary")) and on_board(made)
            and (stamped["level"] != "notice" or not made["cves"])} | titles


# The keys of the Highlights score's terms that have no clock, beside attacked, the level and corroborated: the base,
# and attention. The Publisher reads them and sums them with what changes with the time of writing
# (`publisher/highlights.py` `score`).
TERMS = ("base", "attention")


def cut(number):
    """A level's cut as the base of a row with no score, in the form the site's constant has (9, not 9.0), so that the
    files' bytes are those of before it was read from the settings."""
    return int(number) if float(number).is_integer() else number


def terms(made, numbers, attention=None):
    """The values of `TERMS` of a document made, after `stamps`, by the site's rule as the Publisher computed them before
    it read them: the base, its CVSS, else the highest level's cut when attacked, else its provisional level's cut,
    else 0 (the settings' `urgent_score` and `candidate_score`: the site holds one constant for the highest level's
    cut and this floor, `web/board.mjs` HIGHEST_CVSS, and writes 7 twice for high's); attention, the Processor's as
    given (`reading.Facts.attention`), else, where it wrote none, its rule (`mentions.stamps_of`) over the document's
    Mentions by `numbers`. A float, so that it has one form in the files whichever way it came."""
    score = made.get("cvss")
    floors = {"highest": cut(numbers["urgent_score"]), "high": cut(numbers["candidate_score"])}
    base = score if score is not None else (
        floors["highest"] if made["attacked"] else floors.get(made.get("provisional_level"), 0))
    if attention is None:
        attention = mentions.stamps_of(made["mentions"], numbers)[1]
    return {"base": base, "attention": float(attention)}


def fix_stated(summary):
    """The Summary's fix fields state a version: `fixed`, or the `version` of a `fixes` line, is text that is not blank."""
    stated = lambda value: isinstance(value, str) and value.strip() != ""  # noqa: E731
    return stated(summary.get("fixed")) or any(isinstance(line, dict) and stated(line.get("version"))
                                                for line in summary.get("fixes") or [])


# The sentences the prompt makes a mitigation open with, word for word, when a source says the flaw has no fix, each
# (Korean, English): `summarizer/soft.py` `NO_FIX_START` restated (no part imports another; a test holds them equal).
NO_FIX_YET = ("수정 버전은 아직 없습니다", "There is no fix yet")
NO_LONGER_MAINTAINED = ("더 이상 지원되지 않아 수정 버전이 없습니다", "It is no longer maintained, so no fixed version exists")
# Will not be fixed, whatever the cause: the status of the older "no longer maintained" one.
WONT_FIX = ("이 문제는 앞으로도 고쳐지지 않습니다", "This will not be fixed")


def opens(summary, pair):
    """The mitigation opens, in Korean and in English, with the pair's sentence of its language."""
    return all(str((summary.get(lang) or {}).get("mitigation") or "").startswith(sentence)
               for lang, sentence in zip(("ko", "en"), pair))


def no_fix_opening(summary):
    """The mitigation opens, in Korean or in English, with one of the no-fix sentences."""
    return any(str((summary.get(lang) or {}).get("mitigation") or "").startswith(pair[n])
               for pair in (NO_FIX_YET, NO_LONGER_MAINTAINED, WONT_FIX) for n, lang in enumerate(("ko", "en")))


# The patch status: (the status, its condition on the Summary), the first row that holds giving it. Read are the fix
# fields and the mitigation's opening sentence, no other words. A version stated beside a no-fix opening (the two
# disagree), an opening in one language only, and "No source names a fixed version yet." (no source says there is
# none) are all "unknown". `partial`: a group's Summary says its stated fix leaves another of its CVEs unfixed.
# `vendor_side` has no row: no field tells it. `fixes_flagged` (a stated version the records' own text calls affected,
# a check's mark).
PATCH_STATUS = (
    ("partial", lambda summary: fix_stated(summary) and not no_fix_opening(summary) and summary.get("partly_fixed") is True),
    ("fixed", lambda summary: fix_stated(summary) and not no_fix_opening(summary)),
    ("eol", lambda summary: not fix_stated(summary) and (opens(summary, NO_LONGER_MAINTAINED) or opens(summary, WONT_FIX))),
    ("unpatched", lambda summary: not fix_stated(summary) and opens(summary, NO_FIX_YET)),
    ("unknown", lambda summary: True),  # every other Summary: a status like the others, counted
)


def patch_status(made):
    """{"patch_status": the status of the first row of `PATCH_STATUS` that holds of the document's Summary}; {} when it
    has no Summary (an Incident not summarized has no status)."""
    summary = made.get("summary")
    return {"patch_status": next(status for status, holds in PATCH_STATUS if holds(summary))} if summary else {}


def score_by(facts):
    """The two scores when a page raised the shown one: the page's and the record's, each with its CVSS version."""
    entry = facts.scores.get(facts.top) if facts.top else None
    if not entry or not entry.get("by") or "record" not in entry:
        return {}
    version = CVSS_VERSION.match(entry["record"].get("vector") or "")
    return {"score_by": {"cvss": entry["cvss"], "version": entry.get("version", ""), "record": entry["record"]["cvss"],
                         "record_version": version[1] if version else ""}}


# What each CVE's kept record writes of its CWEs, links, versions, CISA's decision and vectors.
RECORD_FACTS = "cve_facts"  # {a CVE: its pieces}; the name is not settled by any document yet
VECTORS = "vectors"  # a CVE's vectors split into their parts, under its entry of RECORD_FACTS
# The kept record facts' own keys, carried as kept: the CNA's CWEs and CISA's apart.
RECORD_PIECES = ("cwes", "cisa_cwes", "typed_links", "versions", "cisa_ssvc")


def vector_parts(score):
    """One score a record writes, its CVSS vector split into its named parts by the standard's own separators ("/"
    between parts, ":" between a metric's name and its value), in the vector's order; the "CVSS:x.y" prefix is its
    version (a CVSS 2 vector has none: the score's own). Who gave it and the score beside it. No meaning is read. None
    for a vector that is no text or names no part."""
    vector = score.get("vector")
    if not isinstance(vector, str):
        return None
    parts = dict(part.split(":", 1) for part in vector.strip().strip("/").split("/") if ":" in part)
    version = parts.pop("CVSS", None) or score.get("version")
    if not parts:
        return None
    return ({"by": score["by"]} if score.get("by") is not None else {}) | ({"version": version} if version else {}) | (
        {"score": score["score"]} if score.get("score") is not None else {}) | {"parts": parts}


def record_facts(kept, cves):
    """{a CVE: what its kept record writes} for the CVEs in `cves`' order: each of `RECORD_PIECES` as kept, and its
    vectors split (`VECTORS`). A piece the record does not write has no key, a CVE with none no entry, and an Incident
    with none no key. A CVE kept before the Processor kept the pieces has none until its record next changes."""
    found = {}
    for cve in cves:
        own = kept.get(cve) or {}
        vectors = [split for score in own.get("scores") or ()
                   if isinstance(score, dict) and (split := vector_parts(score))]
        pieces = {key: own[key] for key in RECORD_PIECES if key in own} | ({VECTORS: vectors} if vectors else {})
        if pieces:
            found[cve] = pieces
    return {RECORD_FACTS: found} if found else {}


# The page of each Nuclei template of a CVE, made of the path the Processor kept.
TEMPLATES = "nuclei_templates"  # {a CVE: [its templates' pages]}; the name is not settled by any document yet
RAW_HOST = "raw.githubusercontent.com"  # GitHub's host of a repository's files as they are


def template_page(index, path):
    """A template's page on its repository's own host."""
    parts = urlsplit(index)
    steps = parts.path.split("/")  # "", owner, repository, branch, the index
    if parts.scheme != "https" or parts.netloc.lower() != RAW_HOST or len(steps) != 5 or not all(steps[1:]):
        return None
    return f"https://github.com/{steps[1]}/{steps[2]}/blob/{steps[3]}/{path}"


def templates(found, cves):
    """{TEMPLATES: {a CVE: the pages of its templates (`template_page`), in the index's order}} for the CVEs in `cves`'
    order; a CVE with none has no entry, an Incident with none no key."""
    pages = {cve: [page for index, path in found.get(cve, ()) if (page := template_page(index, path))] for cve in cves}
    pages = {cve: own for cve, own in pages.items() if own}
    return {TEMPLATES: pages} if pages else {}


# Of each listed CVE, the catalog's pieces of its listing, as the Processor kept them: no meaning read. FIRST's EPSS
# values are in no document: the Publisher's files of their own.
LISTING = "kev_fields"  # {a listed CVE: its listing's pieces}; the name is not settled by any document yet
# The pieces, under the Processor's keys (`processor/readers.py` `KEV_AS_WRITTEN`, restated: no part imports another; a
# test holds them equal): the ransomware flag as the catalog's word ("Known", "Unknown"), the due day, the action.
LISTING_PIECES = ("ransomware", "due", "action")


def per_cve(key, found, cves):
    """{key: {a CVE: what `found` gives it}} for the CVEs in `cves`' order; a CVE with nothing has no entry, an Incident
    with nothing no key."""
    own = {cve: found[cve] for cve in cves if found.get(cve)}
    return {key: own} if own else {}


def listing_pieces(listings):
    """{a CVE: the pieces of `LISTING_PIECES` its kept listing writes} (`reading.Facts.listings`)."""
    return {cve: {key: kept[key] for key in LISTING_PIECES if key in kept} for cve, kept in listings.items()}


# True while a per-CVE line of the stored Summary is still to come (`summarizer/lines.pending`); absent otherwise.
LINES_PENDING = "lines_pending"

# The Incident's timeline. The name and the points' names are not settled by any document yet.
TIMELINE = "timeline"


def timeline(made):
    """{TIMELINE: [{"point", "date"}]} of a document made: each point dated by a value the document carries, in the form
    it carries it: Published (its day alone when its source stated no time, never a made-up midnight), first seen, the
    catalog's first listing as attacked. A point with no date there is left out, never estimated. By day, points of one
    day in this order (a day alone is no midnight: it is not set before a time of that day)."""
    dated = (("published", made.get("published_day") or made["published"]), ("first_seen", made["first_seen"]),
             ("kev_listed", made.get("kev_date")))
    return {TIMELINE: sorted(({"point": point, "date": date} for point, date in dated if date),
                             key=lambda one: one["date"][:10])}


def document(facts, judged=None, numbers=None):
    """The Incident's document. `judged`: the Summarizer's parts, {"summary", "quick_title", "final", "lines_pending",
    "known"} each optional; None, nothing judged: the Processor's CVSS pick (`incident.scores`) and no mark of the
    Summarizer's. Either way it ends with `rest`, `stamps` and `terms` by `numbers` (the settings' numbers; left out,
    their defaults): the Publisher reads them and works none out; with nothing judged they are of the Processor's
    material alone."""
    made = {"id": facts.address}
    made |= rule.shape(facts.order, facts.score, facts.top, facts.scores) if judged is not None else dict(facts.machine)
    made["first_seen"] = site_time(facts.first_seen)
    made["published"] = site_time(facts.published)
    if facts.published_day:  # a day alone, as its source wrote it: the site draws it with no time
        made["published_day"] = made["published"][:10]
    lead = made["cves"][0] if made["cves"] else None
    given = (facts.kept.get(lead) or {}).get("published") if lead else None
    if given is not None and site_time(given)[:10] != made["published"][:10]:
        made["public_date"] = site_time(given)[:10]  # the CVE's own day beside the Incident's
    made["mentions"] = [{"kind": m.kind, "url": m.url} | ({"title": m.title} if m.title else {})
                        | ({"points": m.points} if m.points is not None else {}) for m in facts.mentions]
    made["brief"] = {"text": facts.text, "lead": facts.lead}
    keys = list(facts.recorded) + [key for key in facts.named if key not in facts.recorded]
    made["products"] = [{"id": key, "name": facts.named[key]} for key in keys]
    # Which of them is an operating system. The Summarizer marks its named Products again when it serves
    # (`Summarizer.shown`); this one stands for a document with nothing judged, which no naming touches.
    made |= product_os(made["products"])
    made["kev"] = bool(facts.attacked)
    if facts.attacked:
        made["kev_date"] = min(facts.attacked.values())
    made |= timeline(made)  # the Incident's dated points
    if len(facts.cves) > 1:
        if facts.attacked:
            made["kev_cves"] = dict(facts.attacked)
        texts = {cve: " ".join((kept.get("description") or kept.get("title") or "").split())
                 for cve, kept in facts.kept.items()}
        made["cve_texts"] = {cve: text for cve, text in texts.items() if text}
        links = {}
        for m in facts.mentions:
            if m.cve and m.kind in LINK_KINDS:
                links.setdefault(m.cve, []).append({"kind": m.kind, "url": m.url})
        made["cve_links"] = links
    made |= record_facts(facts.kept, made["cves"])  # each CVE's, a single CVE's too
    made |= facts.distro
    made |= templates(facts.templates, made["cves"])  # each CVE's Nuclei templates' pages
    made |= per_cve(LISTING, listing_pieces(facts.listings), made["cves"])  # each listed CVE's pieces
    if judged is None:
        made |= rest(made, numbers or DEFAULTS) | stamps(made, numbers or DEFAULTS)
        return made | terms(made, numbers or DEFAULTS, facts.attention)
    summary = judged.get("summary") or {}
    made |= score_by(facts) | ({"summary": judged["summary"]} if judged.get("summary") else {})
    made |= {"quick_title": judged["quick_title"]} if judged.get("quick_title") else {}
    made |= {"summary_error": {"final": True}} if judged.get("final") else {}
    made |= {LINES_PENDING: True} if judged.get("lines_pending") else {}
    made |= judged.get("known") or {}
    made["wp_plugin"] = wp_plugin(facts.text, summary, made["products"])
    made |= rest(made, numbers or DEFAULTS)
    made |= patch_status(made)
    made |= stamps(made, numbers or DEFAULTS)
    return made | terms(made, numbers or DEFAULTS, facts.attention)
