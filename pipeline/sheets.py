"""The kept page sheets as an Incident's reading takes them: read from the store in the order of its Mentions (`kept`),
and the page's own score they report raising its CVE's (`page_scores`). The Publisher reads an Incident with no
document yet by the Summarizer's reading. What makes, merges and renders a sheet stays the Summarizer's: it asks the
model."""

import json
import re

from pipeline.store import has_table


def flat(text):
    return " ".join(text.split())


def kept(db, address, mentions):
    """The Incident's kept sheets, [{url, rank, kind, news, facts or unread}], in the order of its Mentions
    (`mentions`: the Incident's, as Reading gives them). Read only; none before the table is made."""
    if not has_table(db, "page_sheet"):
        return []
    rows = dict(db.execute("SELECT page, sheet FROM page_sheet WHERE address = ?", (address,)).fetchall())
    by_url = {m.url: m for m in mentions}
    return [{"url": url, "rank": rank(by_url[url]), "kind": by_url[url].kind, "news": by_url[url].news}
            | ({"unread": True} if rows[url] is None else {"facts": json.loads(rows[url])})
            for url in by_url if url in rows]


def rank(mention):
    """A vendor advisory, CVE record or national CERT notice; B write-up; C news; D discussion and the rest."""
    if mention.kind in ("advisory", "cve_record", "notice"):
        return "A"
    if mention.kind == "writeup":
        return "C" if mention.news else "B"
    return "D"


def facts_of(sheets):
    return [(s, s["facts"]) for s in sheets if not s.get("unread") and s.get("facts") and s["facts"].get("about_incident")]


def score_value(text):
    found = re.match(r"\s*(\d{1,2}(?:\.\d)?)", text)
    return float(found[1]) if found and float(found[1]) <= 10 else None


SCORE_ROLES = ("vendor_advisory", "cna_record", "finder_disclosure")
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
# Words that name the same party when they trail a name: "Calif", "Calif.io" and "Calif Research" are one publisher.
PARTY_TAIL = {"inc", "ltd", "llc", "corp", "corporation", "co", "company", "gmbh", "ag", "sa", "plc", "io", "com", "org",
              "net", "research", "labs", "lab", "security", "team"}


def party(name):
    words = re.sub(r"[^\w]+", " ", str(name).lower()).split()
    while len(words) > 1 and words[-1] in PARTY_TAIL:
        words.pop()
    return " ".join(words)


def same_party(given_by, publisher):
    """The score row's giver is the page's publisher, by name (the model's publisher_gives_it is not steady). Whole
    names after normalising, never a part of a longer different one."""
    return bool(party(publisher)) and party(given_by) == party(publisher)


def stated(row):
    """The score is the page's own, not worked out from a vector: its number stands in the row's words."""
    number = re.match(r"\s*(\d{1,2}(?:\.\d)?)", row["score"])
    return bool(number) and bool(re.search(rf"(?<![\d.]){re.escape(number[1])}(?!\d|\.\d)", flat(row["words"])))


def stated_version(row):
    """The CVSS version the row claims, when its words state it; else ""."""
    found = re.fullmatch(r"\s*([234])\.(\d)\s*", row["cvss_version"])
    if not found:
        return ""
    major, minor = found.groups()
    words = flat(row["words"])
    said = (re.search(rf"(?<![\d.]){major}\.{minor}(?!\d)", words)
            or minor == "0" and re.search(rf"(?:CVSS\s*:?\s*v?|\bv){major}(?![\d.])", words, re.I))
    return f"{major}.{minor}" if said else ""


def page_scores(cves, scores, sheets):
    """A sheet score counts only when it names one of the Incident's CVEs, the page's publisher gives it (by the sheet's
    word, or by name), the page is a vendor advisory, a CNA record or the finder's disclosure, no news Source holds it
    and it is no round-up, and its words are on the page and hold its number; its CVSS version is kept only when they
    state it too. Higher than the CVE's score, it becomes {"cvss", "vector": "", "by", "version", "record": the
    record's (or NVD's) own pair}. `scores`: {a CVE: {"cvss", "vector"}}, changed in place, returned."""
    for s, f in facts_of(sheets):
        if f["page_role"] not in SCORE_ROLES or s.get("news") or s.get("kind") == "curator":
            continue
        for row in f["scores"]:
            value, cve = score_value(row["score"]), row["cve"].strip().upper()
            own = row["publisher_gives_it"] or same_party(row["given_by"], f["publisher"])
            if (value is None or cve not in cves or not CVE_ID.fullmatch(cve) or not own or not row.get("on_page")
                    or not f["publisher"].strip() or not stated(row)):
                continue
            old = scores.get(cve)
            if old and value <= old["cvss"]:
                continue
            version = stated_version(row)
            record = old and old.get("record", {"cvss": old["cvss"], "vector": old["vector"]})
            scores[cve] = ({"cvss": value, "vector": "", "by": " ".join(f["publisher"].split())}
                           | ({"version": version} if version else {}) | ({"record": record} if record else {}))
    return scores
