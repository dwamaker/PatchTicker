"""A written item judged about its Incident or naming its CVE only in passing. Behind `judge_passing`, before an
Incident's Summary, one request for each pair of a written item (a Mention from a Source of `KINDS`) and the Incident,
when it holds a CVE, not judged on the item's text as it is now: `about` or `passing`, and nothing more is read of the
reply. A row of `mention_passing` each, which the Summarizer's reading lays over the Mentions
(`reading.Facts.passing`): a pair in passing is not read for that Incident's Summary nor its sheets, and makes it no
candidate; it stays a Mention. An answer that is neither word is a try, as in `judging`; at `max_tries` the pair is
about (today's), and the log says so. The request shows a cut of the item's text of its own (`shown`): the sentences
naming the Incident's CVEs and the text nearest them, then its opening. A pair with nothing to show (its text names
none of them, or those sentences alone pass `passing_text_chars`) is not asked and is read as today, said in the log
once for its text; so is a pair whose item is the Incident."""

import json
import re
from pathlib import Path

from pipeline import inputs, mentions
from pipeline.store import stamp
from pipeline.summarizer import checks
from pipeline.summarizer import model as models
from pipeline.summarizer.sheets import usage

TEXTS = Path(__file__).parent / "texts"
INSTRUCTIONS = (TEXTS / "passing.txt").read_text("utf-8")
SCHEMA = json.loads((TEXTS / "passing.schema.json").read_text("utf-8"))
# The Sources whose items are written ones: a vendor's notice has its own judgment. Not repositories: a repository's
# page is never read and it makes no candidate, so judging it could only hold a Summary back; it comes back when a
# repository's page is read or makes a candidate.
KINDS = ("news", "stories", "mailing-list", "round-up")


def flat(text):
    return " ".join((text or "").split())


def names(text, cves):
    """Whether `text` names one of `cves`, each id whole: not followed by a digit (CVE-2026-1234 is not in
    CVE-2026-12345)."""
    return any(re.search(re.escape(cve) + r"(?!\d)", text or "", re.IGNORECASE) for cve in cves)


def incident_text(facts, chars):
    """The Incident as a request gives it: its CVE IDs, then on one line what its records give (its products, each
    CVE's description), cut at `chars`."""
    kept = " | ".join([f"products: {', '.join(facts.products) or 'unknown'}",
                       *(f"{cve}: {told}" for cve in facts.cves if (told := inputs.description(facts, cve)))])
    return f"Incident: {', '.join(facts.cves)}\nIts CVE records: {kept[:chars]}"


def shown(text, cves, chars):
    """What a request shows of an item's whole text, up to `chars` in all: every sentence naming one of `cves`, never
    cut; then the text nearest them, growing outward from each in turn (for k = 1, 2, ...: the k-th sentence after
    each naming sentence, then the k-th before), up to the first that does not fit, so that a many-CVE advisory's
    section of the CVE, between or after its naming lines, comes before what is far from them; all of it in the text's
    order (" … " where sentences are left out); then its opening, the sentences not shown above from its start, cut to
    what is left. (the naming sentences with the text around them, the opening), or None: no sentence names one, or
    those that do pass `chars` alone."""
    sentences = [flat(s) for s in inputs.SENTENCE.split(text or "") if s.strip()]
    naming = [n for n, s in enumerate(sentences) if names(s, cves)]

    def told(picked):
        return "".join(("" if k == 0 else " " if n == picked[k - 1] + 1 else " … ") + sentences[n]
                       for k, n in enumerate(picked))
    if not naming or len(told(naming)) > chars:
        return None
    picked = set(naming)
    for m in (m for k in range(1, len(sentences)) for n in naming for m in (n + k, n - k)):
        if 0 <= m < len(sentences) and m not in picked:
            if len(told(sorted(picked | {m}))) > chars:  # the whole string: a closed gap drops its " … "
                break
            picked.add(m)
    around = told(sorted(picked))
    return around, " ".join(s for n, s in enumerate(sentences) if n not in picked)[:chars - len(around)]


def item_text(facts, kind, row, numbers):
    """The item as a request gives it: its Source, title and address; then what `shown` shows of its kept page, else
    of its entry's own text. None when it shows nothing."""
    source, _, title, text, address = row
    cut = shown(facts.pages.get(address) or text, facts.cves, numbers["passing_text_chars"])
    return cut and (f"Item: {source} ({kind}) | title: {flat(title)} | address: {address}\n"
                    f"Sentences naming the Incident's CVEs and the text around them: {cut[0]}\nOpening: {cut[1]}")


def unweighed(summarizer, facts):
    """[(source, item, the request's text or None, the digest of the item's text, why None)] of the Incident's pairs
    not judged on the item's text as it is now (its title and its kept page, else its entry's text, whole: not the cut
    a request shows); none while the Incident holds no CVE. A pair with nothing to show (None), or whose item is the
    Incident, is read as today and not asked; whether it has anything is decided again each time (its text, the
    Incident's CVEs, the settings), and one already said in the log on this text is left out."""
    s, numbers = summarizer, summarizer.settings.numbers
    if not facts.cves:
        return []
    head, due = incident_text(facts, numbers["passing_incident_chars"]), []
    for *row, digest, kind, tries in s.tables.written(facts.address, s.written):
        source, item, title, text, address = row
        whole = facts.pages.get(address) or text or ""
        now = mentions.digest(title, whole)
        if kind is not None and digest == now:
            continue
        opened = address == facts.address  # the item opened the Incident: its own, not a Mention in passing of it
        told = None if opened else item_text(facts, s.kinds[source], row, numbers)
        if told is None and digest == now and tries == 0:  # said on this text (a try counts one and more)
            continue
        why = ("the item is the Incident" if opened else None if told
               else "its sentences naming the Incident's CVEs pass passing_text_chars"
               if names(whole, facts.cves) else "its text names none of the Incident's CVEs")
        due.append((source, item, told and f"{head}\n{told}", now, why))
    return due


def judge(summarizer, address, facts):
    """Judges the Incident's pairs not judged on the item's text as it is now, one request each. False when the
    platform gave no reply (`failed`: no try counted; the budget out pauses); else True."""
    s, settings = summarizer, summarizer.settings
    for source, item, text, digest, reason in unweighed(s, facts):
        if text is None:  # not asked (`reason`): read as today, said once for this text, no try counted
            s.tables.unshown(address, source, item, digest, reason, s.clock())
            s.trail.write({"at": stamp(s.clock()), "weighed": item, "source": source, "incident": address,
                           "outcome": "not asked", "reason": reason})
            continue
        request = models.Request("passing", address, settings.model, settings.effort, settings.number("max_tokens"),
                                 settings.number("request_timeout_seconds"), ((INSTRUCTIONS, True),), SCHEMA, text)
        asked, kind = s.clock(), None
        try:
            reply = s.ask(request)
        except models.Failed as error:
            if not error.too_long:
                return s.failed(request, error, asked)
            line = {"outcome": "too long", "reason": s.cut(error)}  # a try: asking the same again cannot help
        else:
            s.answered()
            line = usage(reply)
            try:
                kind = checks.parse(reply, SCHEMA)["answer"]  # the schema's two words, or Refused
            except checks.Refused as error:
                line |= {"outcome": "refused", "reason": s.cut(error)}
            else:
                line |= {"outcome": "stored", "kind": kind}
        now = s.clock()
        fell = s.tables.weighed(address, source, item, digest, kind, line.get("reason"), now,
                                settings.number("max_tries"))
        s.trail.write({"at": stamp(now), "request": "passing", "incident": address, "source": source, "item": item,
                       "model": request.model, "seconds": round(now - asked, 3)} | line)
        if fell:
            s.trail.write({"at": stamp(now), "weighed": item, "source": source, "incident": address, "kind": "about",
                           "outcome": "fell back", "tries": fell, "reason": line["reason"]})
    return True
