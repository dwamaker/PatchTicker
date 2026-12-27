"""Reading: the Processor's rows of one Incident in, the facts a Summary works from out. Only reads.

The order of the CVEs, the score, the leading CVE and the products' names. The Mentions in the input's kinds and the
lead Mention are the Processor's, read from its columns (`incident.mentions`, `incident.lead`; made by
`pipeline.mentions`); the Summarizer makes them itself only to lay its own judgment over them (an item it judged a
discussion), and where none is stored.

The Publisher reads an Incident with no document yet by it, as the Summarizer reads it."""

import json
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from pipeline import advisory, github, inputs, records, sheets, sonicwall
from pipeline import brief as brief_rule  # the Brief's text: the Processor's, read from its column
from pipeline import scores as rule  # the Processor's CVSS pick: one rule; the Summarizer only raises on top
from pipeline.mentions import (CVE_PAGE, HN_ITEM, LEAD_ORDER, RECORD, Mention, judgments, lead,  # moved:
                               listed, lowered, on)  # imported back
from pipeline.pacing import url_key  # one spelling of a page for the Processor and the Summarizer
from pipeline.store import columns, has_table

# `RECORD`, `CVE_PAGE`, `HN_ITEM`, `LEAD_ORDER` and `Mention` are in `pipeline.mentions`.


@dataclass(frozen=True)
class Facts:
    address: str
    cves: list = field(default_factory=list)      # in the order the Incident took them
    order: list = field(default_factory=list)     # the CVEs attacked first, then by score high to low; the first leads
    score: float | None = None                    # the highest base score of its CVEs (scores); None: none
    scores: dict = field(default_factory=dict)    # {a CVE: {"cvss", "vector"}}: its highest 3.x or 4.0, else its 2
    top: str | None = None                        # the first CVE in `order` whose score is `score`
    attacked: dict = field(default_factory=dict)  # {a CVE: the day it was listed as attacked}
    products: list = field(default_factory=list)  # the products' names, as their records write them
    text: str = ""                                # the brief text: the first record's description, else the first item's
    mentions: list = field(default_factory=list)  # [Mention], in the input's kinds and order
    lead: str = ""                                # the lead Mention's address; "": none
    whole: dict = field(default_factory=dict)     # {a CVE: its record as received}, for those the Processor kept whole
    kept: dict = field(default_factory=dict)      # {a CVE: the facts the Processor kept of its record}
    pages: dict = field(default_factory=dict)     # {a Mention's address: the page text the Processor kept}
    references: dict = field(default_factory=dict)  # {a CVE: [(kind, address)]}, its whole record's, as classed
    published: float | None = None
    first_seen: float | None = None
    named: dict = field(default_factory=dict)     # {"vendor:product": its name}: the products its records name
    sheets: list = field(default_factory=list)    # its kept page sheets, in the order of its pages (`sheets.kept`)
    raised: dict = field(default_factory=dict)    # {a CVE: its score before an advisory page's raise; None: none}
    bounds: tuple = ()  # its whole records' bounds a fixed version is checked against (`records.fix_keys`), sorted
    fixes: tuple = ()  # its whole records' fixed versions (`records.record_fixes`), sorted
    recorded: dict = field(default_factory=dict)  # `named` of its records alone, never NVD's: the judge's products line
    record_vendors: dict = field(default_factory=dict)  # {a CVE with its record: the vendors it names}: `judging.own_vendor`
    machine: dict = field(default_factory=dict)   # the Processor's CVSS values (`incident.scores`), as it wrote them
    distro: dict = field(default_factory=dict)    # the Processor's distribution rows and credits (`incident.distro`)
    published_day: bool = False  # its Published time is a day alone: its source stated no time (`incident.published_day`)
    # {a CVE: [(the index's address, a template's path as the index writes it)]}: the Nuclei templates'
    templates: dict = field(default_factory=dict)
    attention: float | None = None  # the Processor's; None: it wrote none
    listings: dict = field(default_factory=dict)  # {a listed CVE: its catalog row as the Processor kept it}
    # The addresses of its Mentions the Summarizer judged in passing for it: lowered, still Mentions, never read for
    # its Summary or its sheets (`picking.pages`, `sheets.kept`) and making it no candidate (`due.candidate`).
    passing: frozenset = frozenset()


def incident(db, address, kinds, numbers=None, vendors=(), news_hosts=(), cnas=records.NO_CNAS, indexes=None,
             unreadable=()):
    """The facts of the Incident started as `address`, or None when the Processor holds none. `kinds`: {a Source's name:
    its kind}, as the settings give them. `numbers`: the settings' numbers; with them an advisory's own score in the
    Summary's input raises its CVE's. `vendors`: the known vendors' keys (`records.products`). `news_hosts`: the
    hand-kept hosts whose every page is news. `cnas`: the hand-kept CNAs (`mentions.read_cnas`). `indexes`: {a Source
    that reads the Nuclei templates' index: its address}, as the settings give them. `unreadable`: the hand-kept hosts
    whose pages are never read (`unreadable_hosts`, their subdomains too)."""
    # A store the Processor has not opened since it writes the scores, the distribution rows, the Brief's text, the
    # list of Mentions and the lead, or the attention, has no column for them yet.
    present = columns(db, "incident")
    written = ", ".join(name if name in present else "NULL" for name in (
        "scores", "distro", "brief", "published_day", "mentions", "lead", "attention"))
    row = db.execute(f"SELECT id, published, first_seen, {written} FROM incident WHERE address = ?", (address,)).fetchone()
    if row is None:
        return None
    held, published, first_seen, machine, distro, brief, published_day, stored, stored_lead, attention = row
    if brief is None:  # not written (such a store, or tables opened by hand): the Processor's rule, never left empty
        brief = brief_rule.text(db, held, kinds)
    cves = [cve for cve, in db.execute("SELECT cve FROM incident_cve WHERE incident = ? ORDER BY rowid", (held,))]
    of = f"cve IN ({', '.join('?' * len(cves))})"
    kept, whole = {}, {}
    for cve, facts, received in db.execute(f"SELECT cve, facts, whole FROM record WHERE {of}", cves):
        kept[cve] = json.loads(facts)
        if received is not None:
            whole[cve] = json.loads(received)
    attacked, listings, nvd, nvd_products = {}, {}, {}, {}
    for cve, source, facts in db.execute(f"SELECT cve, source, facts FROM fact WHERE source IN ('kev', 'nvd') AND {of}"
                                         " ORDER BY cve, source", cves):
        facts = json.loads(facts)
        if source == "kev":
            attacked[cve] = datetime.fromtimestamp(facts["added"], timezone.utc).strftime("%Y-%m-%d")
            listings[cve] = facts
        else:
            for vendor, product in facts.get("products") or []:  # the products NVD calls vulnerable
                nvd_products.setdefault(f"{vendor}:{product}".lower().replace(" ", "_"), product.replace("_", " "))
            nvd[cve] = facts["scores"]
    templates = {}  # each template's path the Processor kept, under its index's address
    for cve, source, facts in db.execute(f"SELECT cve, source, facts FROM fact WHERE source IN"
                                         f" ({', '.join('?' * len(indexes or ()))}) AND {of} ORDER BY cve, source",
                                         [*(indexes or ()), *cves]):
        templates.setdefault(cve, []).extend((indexes[source], one["file_path"]) for one in json.loads(facts))
    # The Processor's pick (`pipeline.scores`): the record's highest 3.x or 4.0, NVD's when higher, NVD's 2 last.
    scores = rule.per_cve(cves, {cve: facts.get("scores") or [] for cve, facts in kept.items()}, nvd)
    references = {cve: records.references(whole[cve], cnas) for cve in cves if cve in whole}

    # The Mentions and the lead: the Processor's, as it stored them. Made here by the same rule
    # (`pipeline.mentions.listed`) where the Summarizer judged an item of the Incident a discussion, since its
    # judgment lowers that item and the Processor's list leaves the judgments out; and where nothing is stored (tables
    # opened by hand, an older store).
    if stored is None or stored_lead is None or judgments(db, held):
        mentions = listed(db, held, kinds, cves, kept, references, published, news_hosts)
        stored_lead = lead(mentions)
    else:
        mentions = [Mention(**entry) for entry in json.loads(stored)]
    named, record_vendors = {}, {}
    for cve in cves:
        pairs = records.products(whole.get(cve) or {"containers": {"cna": {"affected": [
            {"vendor": p.get("vendor"), "product": p.get("product")} for p in kept.get(cve, {}).get("products") or []]}}},
            vendors)
        named |= {key: name for key, name in pairs.items() if key not in named}
        if cve in kept:
            record_vendors[cve] = {key.split(":", 1)[0] for key in pairs}
    recorded = dict(named)
    named = nvd_products | named  # NVD's, for those no record names (a CNA writing "n/a"): the record's name wins
    urls = [m.url for m in mentions]
    apis = {url: sonicwall.api(url) for url in urls if sonicwall.api(url)}  # a notice's page is kept at its API address
    raws = {url: github.raw(url) for url in urls if github.raw(url)}  # a code page's text is kept at its raw file
    asked = urls + list(apis.values()) + list(raws.values())
    pages = dict(db.execute(f"SELECT address, text FROM page WHERE address IN ({', '.join('?' * len(asked))})", asked).fetchall())
    # A page kept under another spelling of a Mention's address (www., a closing slash): among the pages the Incident
    # wants and those named for it.
    named_for = ("UNION SELECT address FROM named_for WHERE incident = :address" if has_table(db, "named_for") else "")
    spelled = {url_key(kept): text for kept, text in db.execute(
        f"SELECT address, text FROM page WHERE address IN (SELECT address FROM want WHERE incident = :held {named_for})",
        {"held": held, "address": address})}
    for url in asked:
        if url not in pages and url_key(url) in spelled:
            pages[url] = spelled[url_key(url)]
    from_raw = set()
    for url, file in raws.items():  # the raw file's text under the Mention's own address, unless that page is kept
        text = pages.pop(file, None)
        if text and url not in pages:
            pages[url] = text
            from_raw.add(url)
    for url, api in apis.items():  # the notice's text made of the kept JSON, under the Mention's own address
        text = sonicwall.notice(pages.pop(api, None), url)
        pages.pop(url, None)
        if text:
            pages[url] = text
    # Undone here for every kept page but the notices just made from their JSON. On a page converted since, a `\_` or
    # `\*` the page wrote itself (`find -name \*.conf`) loses its backslash too. Remove once no kept page's `changed`
    # predates the deploy: a page that keeps answering "not modified" is never converted again, so a date alone does
    # not tell.
    for url in pages:
        if url not in apis and url not in from_raw:  # a raw file was never converted: its `\_` is its own
            pages[url] = pages[url].replace("\\_", "_").replace("\\*", "*")
    # A page on an unreadable host is kept by the Processor, which tracks every item's page: never read here, before
    # anything below reads the pages.
    for url in [url for url in pages if on(url, unreadable)]:
        del pages[url]
    # After the pages: a pair in passing lowers only while its item's text is the one it was judged on.
    keys = lowered(db, held, kinds, pages)
    passing = frozenset(m.url for m in mentions if url_key(m.url) in keys)
    kept_sheets = sheets.kept(db, address, [m for m in mentions if m.url not in passing])
    scores = sheets.page_scores(cves, scores, kept_sheets)
    # Attacked first: the listing's, and those the stored Summary's source names.
    stored = (db.execute("SELECT document FROM summary_document WHERE address = ?", (address,)).fetchone()
              if has_table(db, "summary_document") else None)
    attacked_first = set(attacked) | set((json.loads(stored[0]).get("exploited_cves") or []) if stored else ())

    def ranked(scores):
        """The CVEs' order, the highest score and the first CVE in the order holding it."""
        return rule.ranked(cves, scores, attacked_first)

    order, score, top = ranked(scores)
    facts = Facts(address, cves, order, score, scores, top, attacked, [named[key] for key in sorted(named)], brief,
                  mentions, stored_lead,
                  whole, kept, pages, references, published, first_seen, named, kept_sheets,
                  bounds=tuple(sorted({key for record in whole.values() for key in records.fix_keys(record, vendors)})),
                  fixes=tuple(sorted({fix for record in whole.values() for fix in records.record_fixes(records.cna(record))})),
                  recorded=recorded, record_vendors=record_vendors, machine=json.loads(machine) if machine else {},
                  distro=json.loads(distro) if distro else {}, published_day=bool(published_day), templates=templates,
                  attention=attention, listings=listings, passing=passing)
    held = {cve: {"cvss": cvss, "version": version, "source": source} for cve, cvss, version, source in db.execute(
        "SELECT cve, cvss, version, source FROM advisory_score WHERE address = ?", (address,)) if cve in cves} \
        if has_table(db, "advisory_score") else {}
    found = advisory.advisory_scores(inputs.summary(facts, numbers, ""), cves, numbers) if numbers is not None else {}
    raised = advisory.raised(advisory.raised(scores, held), found)
    if raised == scores:
        return facts
    order, score, top = ranked(raised)
    return replace(facts, scores=raised, order=order, score=score, top=top,
                   raised={c: scores[c]["cvss"] if c in scores else None for c in raised if raised[c] != scores.get(c)})

