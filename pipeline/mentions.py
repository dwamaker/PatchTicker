"""What an Incident's Mentions are made with: how a CVE record's references are classed, the hand-kept list of CNAs as
read, and whether an address is on a hand-kept list of hosts; and the Incident's list of Mentions (`listed`) and its
lead Mention (`lead`), and what the Processor stores of them (`stored`, `stamps`). One rule for the Processor and the
Summarizer."""

import hashlib
import json
import re
import sqlite3
from dataclasses import asdict, dataclass, replace
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

from pipeline.brief import KINDS, RECORD, cna, order
from pipeline.pacing import url_key  # one spelling of a page for the Processor and the Summarizer
from pipeline.settings import NUMBERS
from pipeline.store import columns, has_table


# CVE JSON 5 reference tags that mark the product's own advisory or release note.
OWN_TAGS = {"vendor-advisory", "release-notes"}
# GitHub's and older MITRE-format records' tag; it also marks other vendors' notes (Log4j's lists SonicWall's), so it
# ranks after.
ADVISORY_TAGS = OWN_TAGS | {"x_refsource_CONFIRM"}
# Tags that mark someone else's analysis or a working exploit: listed as write-ups (a repo when on GitHub).
WRITEUP_TAGS = {"third-party-advisory", "technical-description", "exploit", "x_research-advisory"}
# Words dropped before a CNA, vendor or site name is compared ("Six Apart Ltd." is sixapart.jp).
COMPANY_WORDS = {"inc", "corp", "corporation", "co", "ltd", "limited", "llc", "gmbh", "ag", "sa", "plc", "foundation"}
# The coordinators (CNAs that file for other vendors, with the site label of their own write-ups, jvn.jp) and the CNAs
# that file for themselves under a vendor name other than their own, as their records write it (11-22: Cisco files
# Splunk's records): the list `cnas` beside the settings (`read_cnas`).
NO_CNAS = {"coordinators": {}, "vendor_cnas": {}}
# Second-level labels under a country code that are not the site's own ("example.co.jp").
SECOND_LEVEL = {"co", "com", "ne", "or", "ac", "go", "gov", "net", "org", "edu", "gob", "gv"}
# A GitHub Security Advisory in a repository: its maintainers publish it, so it is the project's own notice whoever
# wrote the record; any repository's.
REPO_GHSA = re.compile(r"^https?://github\.com/[\w.-]+/[\w.-]+/security/advisories/GHSA(?:-[0-9a-z]{4}){3}(?:[/?#].*)?$", re.I)
# Outsiders write there. shortcut: Launchpad, Mantis and Jira's ?selectedIssue= on other hosts are missed; add them
# when seen.
TRACKER = re.compile(r"//(?:bugzilla|bugs?|jira|phabricator|gerrit|discuss|forums?|community)\.|show_bug|/browse/[a-z]+-\d"
                     r"|/(?:issues|work_items|pull|merge_requests|ticket)/\d", re.I)


def is_http(url):
    return isinstance(url, str) and url.lower().startswith(("http://", "https://"))


def is_repo(url):
    try:
        parts = urlsplit(url)
    except ValueError:  # a malformed reference ("http://[...") is not a repo
        return False
    return parts.netloc.lower() == "github.com" and len(parts.path.strip("/").split("/")) == 2


def words(name):
    return [w for w in re.findall(r"[^\W_]+", name.lower()) if w not in COMPANY_WORDS]


def site_label(url):
    """The registrable domain's own label as written: "sonicwall" for psirt.global.sonicwall.com."""
    try:
        labels = (urlsplit(url).hostname or "").split(".")
    except ValueError:
        return ""
    # shortcut: only a country code under SECOND_LEVEL is known; other multi-label suffixes give the suffix's label.
    i = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    return labels[-i] if len(labels) >= i else ""


def has_id(url):
    """A digit in the path or query: a list page ("www.asus.com/security-advisory") has none."""
    # shortcut: an id is taken to hold a digit, so a letter-only one (cisco-sa-cucs-rce-LzHSFRDQ) is missed.
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return bool(re.search(r"[0-9]", unquote(parts.path + parts.query)))  # "%20" is not an id


def assigner(record):
    return ((record.get("cveMetadata") or {}).get("assignerShortName") or "").lower()


def read_cnas(data):
    """The list `cnas` as read from its JSON: {"coordinators": {CNA: site label}, "vendor_cnas": {CNA: [vendor name,
    ...]}}, the names kept as sets. ValueError for any other form."""
    if (not isinstance(data, dict) or set(data) != {"coordinators", "vendor_cnas"}
            or not isinstance(data["coordinators"], dict) or not isinstance(data["vendor_cnas"], dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in data["coordinators"].items())
            or not all(isinstance(k, str) and isinstance(v, list) and all(isinstance(n, str) for n in v)
                       for k, v in data["vendor_cnas"].items())):
        raise ValueError('not {"coordinators": {CNA: label}, "vendor_cnas": {CNA: [name, ...]}}')
    # A CNA and a site label are read in lower case, as `assigner` and `site_label` give them; vendor names stay exact.
    coordinators = {k.lower(): v.lower() for k, v in data["coordinators"].items()}
    vendor_cnas = {k.lower(): set(v) for k, v in data["vendor_cnas"].items()}
    if len(coordinators) != len(data["coordinators"]) or len(vendor_cnas) != len(data["vendor_cnas"]):
        raise ValueError("a CNA named twice in cnas, in another case")
    return {"coordinators": coordinators, "vendor_cnas": vendor_cnas}


def own_names(record, cnas=NO_CNAS):
    """That or its first word when the vendor itself did (its CNA name being the vendor's in whole words, or paired with
    it in the list's `vendor_cnas`), and then the CNA name too; else none."""
    by = assigner(record)
    vendors = [a.get("vendor") or "" for a in cna(record).get("affected") or [] if isinstance(a, dict)]
    if by in cnas["coordinators"]:
        return {"".join(w) for w in map(words, vendors) if w}
    own = [w for v, w in zip(vendors, map(words, vendors)) if w and ("".join(w) == "".join(words(by))
                                                                    or v in cnas["vendor_cnas"].get(by, ()))]
    return {n for w in own for n in ("".join(w), w[0], "".join(words(by)))}


def tags(reference):
    return set(reference.get("tags") or [])


def references(record, cnas=NO_CNAS):
    """The record's references read as Mentions, [(kind, address)]: its vendor's notices ("advisory") first, then the
    write-ups ("writeup", or "repo" on GitHub). A reference tagged as an advisory, release note, analysis or exploit
    anywhere in the record keeps that kind; the rest are none."""
    containers = [cna(record), *((record.get("containers") or {}).get("adp") or [])]
    refs = [r for c in containers if isinstance(c, dict) for r in c.get("references") or []
            if isinstance(r, dict) and is_http(r.get("url"))]
    tagged = {r["url"] for r in refs if (ADVISORY_TAGS | WRITEUP_TAGS) & tags(r)}
    untagged = [r["url"] for r in cna(record).get("references") or [] if isinstance(r, dict) and is_http(r.get("url"))
                and not r.get("tags") and r["url"] not in tagged and has_id(r["url"])]
    names, coordinator = own_names(record, cnas), cnas["coordinators"].get(assigner(record))
    vendor_tagged = [r["url"] for r in refs if OWN_TAGS & tags(r)]
    ghsa = [r["url"] for r in refs if REPO_GHSA.match(r["url"])]
    candidates = (vendor_tagged + ghsa + [r["url"] for r in refs if ADVISORY_TAGS & tags(r)]
                  + [u for u in untagged if site_label(u) in names])
    # A tracker is a write-up unless the vendor itself tagged it vendor-advisory.
    advisories = [u for u in dict.fromkeys(candidates) if u in vendor_tagged or not TRACKER.search(u)]
    writeups = ([r["url"] for r in refs if WRITEUP_TAGS & tags(r)] + [u for u in candidates if u not in advisories]
                + [u for u in untagged if site_label(u) == coordinator])
    writeups = [u for u in writeups if u not in advisories]
    return ([("advisory", u) for u in dict.fromkeys(advisories)]
            + [("repo" if is_repo(u) else "writeup", u) for u in dict.fromkeys(writeups)])


def host(url):
    try:
        return urlsplit(url).netloc.lower().removeprefix("www.")
    except ValueError:  # "http://[..." from scraped text
        return url


def on(url, hosts):
    """Whether the address is on one of the hosts of a hand-kept list: the host itself (with or without www.) or a
    subdomain of it."""
    found = host(url)
    return any(found == one or found.endswith("." + one) for one in hosts)


CVE_PAGE = "https://www.cve.org/CVERecord?id="
HN_ITEM = "https://news.ycombinator.com/item?id="  # a story's own page at Hacker News
# The input's kind of a Mention of a Source of this kind; a story's are made apart; the attack listing, NVD and the
# Sources of facts give no Mention. The lead Mention: the first of the best kind (an official advisory or release
# note, a write-up, the CVE record, a discussion; a round-up's, a national notice and repositories last).
LEAD_ORDER = ["advisory", "writeup", "cve_record", "discussion", "curator", "notice", "repo"]


@dataclass(frozen=True)
class Mention:
    kind: str  # the input's: cve_record, advisory, writeup, repo, discussion, curator, notice
    url: str
    title: str | None = None
    points: int | None = None  # a story's
    date: float | None = None  # the item's own
    text: str | None = None    # the item's own text, as its Source gave it
    source: str | None = None  # the Pipeline's Source; None: a CVE's record or one of its references
    cve: str | None = None     # the CVE whose record it is, or whose record's reference
    news: bool = False         # a news Source holds its address, or its host is on the list of news hosts


class Told(NamedTuple):
    """What the Processor's tables make an Incident's Brief text, list of Mentions and lead, and the two terms of the
    Highlights score (`stamps`), with, told all together."""
    kinds: dict       # {a Source's name: its kind}, as the settings give them
    cnas: dict        # the hand-kept CNAs (`read_cnas`); NO_CNAS: none
    news_hosts: tuple  # the hand-kept hosts whose every page is news
    numbers: dict = {name: spec[0] for name, spec in NUMBERS.items()}  # the settings' numbers; left out, the defaults


def listed(db, incident, kinds, cves, kept, references, published, news_hosts, judged=True):
    """The Incident's Mentions, [Mention], in the input's kinds and order. `incident`: the Incident's row id. `kinds`:
    {a Source's name: its kind}. `cves`: its CVEs in the order it took them. `kept`: {a CVE: the facts the Processor
    kept of its record}. `references`: {a CVE: [(kind, address)]}, its whole record's, as classed. `published`: its
    Published time. `news_hosts`: the hand-kept hosts whose every page is news. `judged`: False, the Summarizer's
    judgments are left out (its table is not read): what the Processor stores."""
    # Each CVE's record with its references, in the order the Incident took the CVEs; then the items, the Incident's
    # own first, by their own date. An address comes once; a record's word that it is an advisory wins over the kind
    # another item gave it, and what the Mention that keeps the address lacks (a title, points, a date, a text, its
    # Source) a later one of the same address fills. An address a news Source holds is news, whichever Mention of it
    # comes first; so is a page of a listed news host, whoever brought it (one rule for the candidates, the page
    # order, the attack rules and the sheets).
    mentions, at = [], {}
    items = db.execute("SELECT source, item, address, title, date, text, own, points FROM mention WHERE incident = ?"
                       " AND source != ? ORDER BY source, item", (incident, RECORD)).fetchall()
    news = {url_key(url) for source, _, url, *_ in items if url and kinds.get(source) == "news"}
    # Where an item's page landed (a redirect) is the item's address too: a record citing it adds no second Mention
    # and no second page. Not an address two kept pages landed at (the Processor's rule).
    at_items = [url for _, _, url, *_ in items if url]
    landed = {key: url for url, key in db.execute(
        f"SELECT address, landed_key FROM page p WHERE landed_key IS NOT NULL AND address IN ({', '.join('?' * len(at_items))})"
        " AND (SELECT count(*) FROM page o WHERE o.landed_key = p.landed_key) = 1", at_items)} \
        if at_items and "landed_key" in columns(db, "page") else {}

    # The addresses of the vendor's items the Summarizer judged a discussion. The judgment wins over a record's word
    # that the address is the vendor's advisory, though the record's reference is added first: the Summarizer judged
    # the item itself and demotes it.
    demoted = {url_key(landed.get(url_key(url), url)) for source, item, url in judgments(db, incident)} if judged else set()

    def add(mention):
        if url_key(mention.url) in landed:
            mention = replace(mention, url=landed[url_key(mention.url)])
        key = url_key(mention.url)
        if key in demoted:
            mention = replace(mention, kind="discussion")
        if key not in at:
            at[key] = len(mentions)
            mentions.append(replace(mention, news=key in news or on(mention.url, news_hosts)))
        else:
            held = mentions[at[key]]
            lacks = {name: getattr(mention, name) for name in ("title", "points", "date", "text", "source")
                     if getattr(held, name) is None and getattr(mention, name) is not None}
            mentions[at[key]] = replace(held, **lacks, **({"kind": "advisory"} if mention.kind == "advisory" else {}))

    for cve in cves:
        if cve in kept:
            add(Mention("cve_record", CVE_PAGE + cve, cve=cve))
            for kind, url in references.get(cve, ()):
                add(Mention(kind, url, cve=cve))
    # Its own items first, then by date; an item dated before the Incident's Published time last (`brief.order`).
    for source, item, url, title, date, text, own, points in sorted(
            items, key=lambda i: order(i[6], i[4], published)):
        kind, title = kinds.get(source), " ".join((title or "").split()) or None
        if kind == "stories":
            add(Mention("discussion", HN_ITEM + item, title, points, date, text, source))
            if url and host(url) != "news.ycombinator.com":
                add(Mention("repo" if is_repo(url) else "writeup", url, date=date, source=source))
        elif kind in KINDS and url:
            add(Mention(KINDS[kind], url, title, points, date, text, source))
    return mentions


def judgments(db, incident):
    """The Incident's items the Summarizer judged a discussion, [(Source, item, address)]: its own table. None where it
    judged none, or in a store it has not opened."""
    if not has_table(db, "mention_kind"):
        return []
    return db.execute(
        "SELECT m.source, m.item, m.address FROM mention AS m JOIN mention_kind AS k ON k.source = m.source"
        " AND k.item = m.item WHERE m.incident = ? AND k.kind = 'discussion' AND m.address IS NOT NULL", (incident,)).fetchall()


def digest(title, text):
    """What a written item's judgment in passing is kept on: its title and its text, whole."""
    return hashlib.sha256(f"{title or ''}\n{text or ''}".encode()).hexdigest()


def lowered(db, incident, kinds, pages):
    """The addresses, as `url_key` spells them, of the Mentions of the Incident of this row id that the Summarizer judged
    in passing for it on the item's text as it is now (`pages`: {an address: its kept page as the reading gives it}):
    each such item's own, and a story's at Hacker News. None in a store it has not opened."""
    if not has_table(db, "mention_passing"):
        return set()
    rows = db.execute(
        "SELECT m.source, m.item, m.address, m.title, m.text, p.digest FROM mention AS m JOIN incident AS i"
        " ON i.id = m.incident JOIN mention_passing AS p ON p.address = i.address AND p.source = m.source"
        " AND p.item = m.item WHERE m.incident = ? AND p.kind = 'passing'", (incident,)).fetchall()
    return {url_key(url) for source, item, address, title, text, kept in rows
            if kept == digest(title, pages.get(address) or text)  # judged on another text: as today till judged again
            for url in (address, HN_ITEM + item if kinds.get(source) == "stories" else None) if url}


def lead(mentions):
    """The lead Mention's address: the first Mention of the best kind by `LEAD_ORDER`; "": none."""
    return min(mentions, key=lambda m: LEAD_ORDER.index(m.kind)).url if mentions else ""


def stored(db, incident, kinds, cnas, news_hosts):
    """What the Processor stores of the Incident of this row id (`incident.mentions`, `incident.lead`): its list of
    Mentions as JSON (every field of each, in the dataclass's order) and its lead, made of the rows the Summarizer's
    reading gives `listed` (`reading.incident`, the same reads), with the Summarizer's judgments left out.
    (None, None): no such Incident (one gone in this transaction), or one whose list cannot be made (below)."""
    row = db.execute("SELECT published FROM incident WHERE id = ?", (incident,)).fetchone()
    if row is None:
        return None, None
    cves = [cve for cve, in db.execute("SELECT cve FROM incident_cve WHERE incident = ? ORDER BY rowid", (incident,))]
    of = f"cve IN ({', '.join('?' * len(cves))})"
    kept, whole = {}, {}
    for cve, facts, received in db.execute(f"SELECT cve, facts, whole FROM record WHERE {of}", cves):
        kept[cve] = json.loads(facts)
        if received is not None:
            whole[cve] = json.loads(received)
    try:
        made = listed(db, incident, kinds, cves, kept, {cve: references(whole[cve], cnas) for cve in cves if cve in whole},
                      row[0], news_hosts, judged=False)
    except sqlite3.Error:  # the store itself: the caller's to see
        raise
    except Exception:
        # A record of a form the classing cannot read (a reference's tags written as a number, say). Nothing is
        # stored of this Incident, and the write goes on: the record is kept as before the list was stored, and the
        # Summarizer's reading, which then makes the list itself, fails on it and passes the Incident over, as before.
        return None, None
    return json.dumps([asdict(mention) for mention in made], ensure_ascii=False), lead(made)


def stamps(made, numbers):
    """Two terms of the Highlights score that a machine gives, made of an Incident's stored list (`stored`'s JSON): (the
    most points among its Mentions, a story's, 0 for none; its attention). `numbers`: the settings' numbers, whose
    `attention_*` are the weights and the cap. (None, None): no list. The document carries the attention since
    (`document.terms`)."""
    if made is None:
        return None, None
    return stamps_of(json.loads(made), numbers)


def stamps_of(listed, numbers):
    """`stamps` of a list of Mentions, each with its kind and a story's points: a document's too, whose Mentions leave
    out the points they do not have."""
    most = max([0] + [mention.get("points") or 0 for mention in listed])
    kinds = {mention["kind"] for mention in listed}
    repos = sum(mention["kind"] == "repo" for mention in listed)
    return most, min(numbers["attention_max"], (numbers["attention_notice"] if "notice" in kinds else 0)
                     + (numbers["attention_curator"] if "curator" in kinds else 0)
                     + min(most / numbers["attention_points_per"], numbers["attention_points"])
                     + (numbers["attention_repos"] if repos >= numbers["attention_repos_from"] else 0))
