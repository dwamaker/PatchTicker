"""The check documents: `check/index.json` (a normalized name: the slugs of the Products it stands for) and
`check/p/<slug>.json` (a Product's Board Incidents as light entries, newest first), read by `/api/check`, the products
feed, `/p/<slug>` and a page's product links (`edge/check.mjs`, `edge/product.mjs`, `edge/page.mjs` `pageLinks`); and
the light entry `board/feed-all.json` and the day lists share. Mapped from the documents, nothing judged."""

import hashlib
import re
from urllib.parse import quote

from pipeline.publisher import pages
from pipeline.publisher.highlights import published_at
from pipeline.products import product_key, vendor_words
from pipeline.publisher.products import led_by, products_of, with_vendor
from pipeline.settings import ADDRESSES, NUMBERS

# The settings' defaults; the Publisher passes the settings' `site_address` and `data_address`, `cves_shown`
# (`cve_count` says how many there are).
SITE, DATA = ADDRESSES["site_address"], ADDRESSES["data_address"]
CVES_SHOWN = NUMBERS["cves_shown"][0]
# What two spellings of one Product's name may differ by (the `name:` fold): case, spaces, punctuation; "#", "+" and
# "*" tell products apart ("MongoDB C# Driver" and "MongoDB C Driver").
# A rule of what a name is, not a value to tune: not a setting.
SPELLING = re.compile(r"[^\w#+*]|_")

__all__ = ["led_by", "slug", "entry", "documents"]


def slug(product_id):
    """A Product's document name (`edge/shared.mjs` `checkSlug`): the first 16 hex of SHA-256 of its id."""
    return hashlib.sha256(product_id.encode("utf-8")).hexdigest()[:16]


def entry(made, site=SITE, data=DATA, cves_shown=CVES_SHOWN):
    """An Incident as an agent reads it: its page when offered to search engines, else its row on the Board (in Korean,
    every language), and `detail`, its page document, only when it has a Summary. `site`, `data`: the addresses the
    links begin with; `cves_shown`: how many of its CVE IDs, the first, it gives. Offered, the level, attacked and the
    titles are the document's own values (`document.STAMPS`, `document.REST`), read."""
    page = pages.slug(made["id"])
    url = f"{site}/i/{page}" if made["search_worthy"] else f"{site}/#i={quote(made['id'], safe='')}"
    return {"id": made["id"], "url": url, "first_seen": made["first_seen"], "published": published_at(made),
            "level": made["level"], "exploited": made["attacked"], "cvss": made.get("cvss"),
            "cve_count": len(made["cves"]), "cves": made["cves"][:cves_shown],
            "fixed": (made.get("summary") or {}).get("fixed") or "", "title_en": made["title_en"],
            "title_ko": made["title_ko"],
            **({"detail": f"{data}/pages/{page}.json"} if made.get("summary") else {}),
            # A day alone, as its source wrote it: `published` is then no time to show.
            **({"published_day": made["published_day"]} if made.get("published_day") else {}),
            # `fixed` then fixes only part of it, and a product page says so in its place.
            **({"patch_status": "partial"} if made.get("patch_status") == "partial" else {})}


def folded(held, vendors):
    """{a `name:` Product id: the record Product it is}: a Product a Summary named where the Incident's record has
    none of that name is the record Product another Incident lists under that very name, with or without its vendor,
    when exactly one record Product has it."""
    form = lambda name: SPELLING.sub("", name.lower())  # noqa: E731
    named, record = {}, {}
    for made in held:
        for p in products_of(made, "en"):
            if p["id"].startswith("name:"):
                named.setdefault(p["id"], set()).add(form(p["name"]))
            elif not p["id"].startswith("os:"):
                for name in (p["name"], with_vendor(p, vendors)):
                    record.setdefault(form(name), set()).add(p["id"])
    found = {pid: {r for f in forms for r in record.get(f, ())} for pid, forms in named.items()}
    return {pid: hit.pop() for pid, hit in found.items() if len(hit) == 1}


def names_of(product, ko_name, known, kinds, leading):
    """The names an agent may ask a Product by, normalized: its English and Korean names, its id's tail, its name
    without a leading vendor word, its well-known label and that label's other names."""
    pid, name = product["id"], product["name"]
    names = {name, ko_name, pid.partition(":")[2].replace("_", " ")}
    names |= {name[len(v):] for v in vendor_words(pid.lower(), leading) if name.lower().startswith(v)}
    label = known.label(pid, name)
    if label:
        names |= {label, *next(e.get("names", []) for kind in kinds.values() for k, e in kind.items() if k == label)}
    return {key for key in (product_key(n, leading) for n in names if n) if key}


def product_pages(docs, least, site=SITE):
    """The product pages offered to search engines: `least` Incidents or more, no other page standing for them, not
    all of them notices without a page of their own (an entry's `url` under `site`'s /i/)."""
    return sorted(s for s, doc in docs.items() if len(doc.get("incidents", ())) >= least and "canonical" not in doc
                  and any(e["level"] != "notice" or e["url"].startswith(f"{site}/i/") for e in doc["incidents"]))


def same_lists(docs, known, least, site=SITE):
    """{slug: the slug of the page that stands for it} among product pages with the very same Incidents: a labelled
    one first, then the shortest name, then the name, then the slug; a label no other page of the list shares keeps
    its own page."""
    lists = {}
    for s in product_pages(docs, least, site):
        lists.setdefault(tuple(e["id"] for e in docs[s]["incidents"]), []).append(s)
    found = {}
    for slugs in lists.values():
        label = {s: known.label(docs[s]["id"], docs[s]["product"]) for s in slugs}
        alone = {s for s in slugs if label[s] and sum(label[o] == label[s] for o in slugs) == 1}
        rest = [s for s in slugs if s not in alone]
        if len(rest) < 2 and not (rest and alone):
            continue
        kept = min(slugs, key=lambda s: (label[s] is None, len(docs[s]["product"]), docs[s]["product"], s))
        found |= {s: kept for s in rest if s != kept}
    return found


def documents(held, since, known, kinds, vendors, aliases, least, site=SITE, data=DATA, cves_shown=CVES_SHOWN):
    """({slug: document}, index) for every Product, operating systems aside, of the Board's Incidents first seen at
    or after `since`: {product: its English name, id, incidents: newest published first}, `canonical` where another
    page stands for the same list; an old id (`aliases`, the Summarizer's `product_alias`, and the folded `name:` ids)
    whose Product has a document gets `{moved: its slug}`. The index maps each normalized name to its slugs."""
    leading = led_by(vendors)
    shown = sorted((made for made in held if made["first_seen"] >= since and pages.on_board(made)), key=lambda made: (published_at(made), made["id"]),
                   reverse=True)
    fold = folded(shown, vendors)
    docs, index = {}, {}
    for made in shown:
        ko = {fold.get(p["id"], p["id"]): p["name"] for p in products_of(made, "ko")}
        mine = set()
        for product in products_of(made, "en"):
            if product["id"].startswith("os:"):
                continue
            pid = fold.get(product["id"], product["id"])
            doc = docs.setdefault(slug(pid), {"product": product["name"], "id": pid, "incidents": []})
            if slug(pid) not in mine:  # a record Product and its folded name in one Incident: one entry
                doc["incidents"].append(entry(made, site, data, cves_shown))
                mine.add(slug(pid))
            for key in names_of(product | {"id": pid}, ko.get(pid, ""), known, kinds, leading):
                index.setdefault(key, set()).add(slug(pid))
    for s, kept in same_lists(docs, known, least, site).items():
        docs[s]["canonical"] = kept
    docs |= {slug(old): {"moved": slug(new)} for old, new in sorted({**aliases, **fold}.items())
             if slug(new) in docs and slug(old) not in docs}
    return docs, {key: sorted(index[key]) for key in sorted(index)}
