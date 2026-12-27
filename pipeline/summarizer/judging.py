"""A vendor's notice item judged. Behind `judge_notices`, before an Incident's Summary, one request reads its Mentions
from `notice` Sources not judged yet (Source, title, text) and answers `advisory` or `discussion` for each: a row of
`mention_kind`, which the Processor reads in order as requests and the Summarizer keeps as its memory (an item is
never judged twice). An item the reply does not judge is a try; at `max_tries` it stays an advisory (today's), and the
log says so."""

import json
import re
from pathlib import Path

from pipeline.store import stamp
from pipeline.summarizer import checks
from pipeline.summarizer import model as models
from pipeline.summarizer.sheets import usage

TEXTS = Path(__file__).parent / "texts"
INSTRUCTIONS = (TEXTS / "judge.txt").read_text("utf-8")
SCHEMA = json.loads((TEXTS / "judge.schema.json").read_text("utf-8"))
# SonicWall's notices of others' issues ("Not Applicable:", "Under Investigation:"); never "not affected", which own
# advisories say of other products.
CASE_1 = re.compile(r"\b(not applicable|under investigation)\b", re.IGNORECASE)


def own_vendor(own, facts, title, text):
    """Whether a notice item is settled an advisory with no request: its Source names its own vendor (`own`), every CVE
    of its Incident has its record, each record names a vendor and product, every vendor they name is the Source's
    own, and the item is no Case 1. Anything else is asked, as before."""
    vendors = [facts.record_vendors.get(cve) for cve in facts.cves]
    return (bool(own) and bool(vendors) and all(vendors) and set().union(*vendors) <= own
            and not CASE_1.search(f"{title or ''}\n{text or ''}"))


def flat(text, chars=None):
    return " ".join((text or "").split())[:chars]


def products(named, cap):
    """The first `cap` vendor and product pairs the Incident's CVE records name (`Facts.recorded`), as "vendor: Product".
    A vendor's numbered advisory on another project may name that project only in its title; the records say whose
    product is flawed."""
    return [f"{key.split(':', 1)[0].replace('_', ' ')}: {name}" for key, name in list(named.items())[:cap]]


def request_text(items, chars, named=()):
    """A line per item, its id its place counted from 1; the text flattened, then cut at `chars`. Then the products
    the Incident's CVE records name (`products`), when there are any."""
    lines = [f"id: {n} | source: {source} | title: {flat(title)} | text: {flat(text, chars)}"
             for n, (source, _, title, text) in enumerate(items, 1)]
    if named:
        lines.append("Products the CVE records of these items' Incident name: " + "; ".join(named))
    return "Items to judge:\n" + "\n".join(lines)


def judge(summarizer, address, facts):
    """Judges the Incident's notice items not judged yet. False when the platform gave no reply (`failed`: no try
    counted; the budget out pauses); else True."""
    s, settings = summarizer, summarizer.settings
    items = s.tables.unjudged(address, s.notices)
    settled = {(source, item): "advisory" for source, item, title, text in items
               if own_vendor(settings.sources[source].get("vendor"), facts, title, text)}
    if settled:
        now = s.clock()
        s.tables.judged(settled, {}, now, settings.number("max_tries"))
        for source, item in settled:
            s.trail.write({"at": stamp(now), "judged": item, "source": source, "incident": address, "kind": "advisory",
                           "outcome": "own vendor"})
        items = [row for row in items if (row[0], row[1]) not in settled]
    if not items:
        return True
    named = products(facts.recorded, settings.number("judge_products"))
    request = models.Request("judge", address, settings.model, settings.effort, settings.number("max_tokens"),
                             settings.number("request_timeout_seconds"), ((INSTRUCTIONS, True),), SCHEMA,
                             request_text(items, settings.number("judge_text_chars"), named))
    asked = s.clock()
    keys = {str(n): (source, item) for n, (source, item, _, _) in enumerate(items, 1)}
    try:
        reply = s.ask(request)
    except models.Failed as error:
        if not error.too_long:
            return s.failed(request, error, asked)
        # shortcut: too long is a try of every item asked, never halved; halve as `titles` does if it is ever seen live.
        now, given = s.clock(), {}
        line = {"outcome": "too long", "reason": s.cut(error)}
        left = {key: s.cut(error) for key in keys.values()}
    else:
        s.answered()
        now = s.clock()
        line = usage(reply)
        try:
            found = checks.parse(reply, SCHEMA)["items"]
        except checks.Refused as error:
            given, left = {}, {key: s.cut(error) for key in keys.values()}
            line |= {"outcome": "refused", "reason": s.cut(error)}
        else:
            given = {}
            for one in found:  # an id not asked, or given twice, is not taken
                if one["id"] in keys and keys[one["id"]] not in given:
                    given[keys[one["id"]]] = one["kind"]
            left = {key: "the reply left it out" for key in keys.values() if key not in given}
            line |= {"outcome": "stored", "discussion": [item for (_, item), kind in given.items() if kind == "discussion"],
                     "left_out": [item for _, item in left]}
    fell = s.tables.judged(given, left, now, settings.number("max_tries"))
    s.trail.write({"at": stamp(now), "request": "judge", "incident": address, "model": request.model,
                   "items": len(items), "products": len(named), "seconds": round(now - asked, 3)} | line)
    for source, item, tries, reason in fell:
        s.trail.write({"at": stamp(now), "judged": item, "source": source, "incident": address, "kind": "advisory",
                       "outcome": "fell back", "tries": tries, "reason": reason})
    return True
