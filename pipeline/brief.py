"""The Brief's text of an Incident: one rule. The Processor makes it and writes it to its tables (`incident.brief`); the
Summarizer's reading takes it from there, and picks by this same function only where it is not written (a store the
Processor has not opened since). Mechanical: nothing is judged, and nothing but the Processor's own rows is read."""

import json

RECORD = "cve-record"  # what a CVE record's Mention is filed under (`processor.linking`): no Source, it speaks for none
# A Source's kind: the kind of the Mention its item makes (`pipeline.mentions`). Here: the kinds whose item, having
# an address, can speak for an Incident no record speaks for; a story speaks without one.
KINDS = {"notice": "advisory", "national-notice": "notice", "news": "writeup", "repositories": "repo",
         "mailing-list": "discussion", "round-up": "curator"}


def cna(record):
    return (record.get("containers") or {}).get("cna") or {}


def description(record):
    """The first English description on one line, else the record's title, else nothing."""
    given = cna(record).get("descriptions")
    for d in given if isinstance(given, list) else []:
        if isinstance(d, dict) and str(d.get("lang") or "").startswith("en") and isinstance(d.get("value"), str):
            return " ".join(d["value"].split())
    title = cna(record).get("title")
    return " ".join(title.split()) if isinstance(title, str) else ""


def order(own, date, published):
    """Where an item stands among its Incident's: its own items first, then by date. One dated before the Incident's
    Published time is of long ago and comes after the others, so that it neither speaks nor leads before an item that
    is news."""
    return not own, date is not None and date < published, date or 0


def text(db, incident, kinds):
    """The text for the Incident of this number. `kinds`: {a Source's name: its kind}, as the settings give them.
    The first CVE, in the order the Incident took them, whose record is kept: its description. No record: what the
    first item says, the Incident's own first, then by their own date: its title, a repository's own text first."""
    for cve, in db.execute("SELECT cve FROM incident_cve WHERE incident = ? ORDER BY rowid", (incident,)).fetchall():
        kept = db.execute("SELECT facts, whole FROM record WHERE cve = ?", (cve,)).fetchone()
        if kept is None:
            continue
        if kept[1] is not None:
            return description(json.loads(kept[1]))
        facts = json.loads(kept[0])  # a record kept before the whole record was
        return " ".join((facts.get("description") or facts.get("title") or "").split())
    items = db.execute("SELECT source, address, title, date, text, own FROM mention WHERE incident = ? AND source != ?"
                       " ORDER BY source, item", (incident, RECORD)).fetchall()
    # None: an Incident that went in this transaction, whose text is asked for all the same and is of no row.
    published = (db.execute("SELECT published FROM incident WHERE id = ?", (incident,)).fetchone() or (0,))[0]
    for source, url, title, date, said, own in sorted(items, key=lambda i: order(i[5], i[3], published)):
        kind = kinds.get(source)
        if kind == "stories" or (kind in KINDS and url):
            return (" ".join((said or "").split()) if kind == "repositories" else "") or " ".join((title or "").split())
    return ""
