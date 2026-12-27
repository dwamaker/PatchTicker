"""The feeds: `board/feed.json`, read by `/feed.xml` (the newest search-worthy Incidents, whole), and
`board/feed-all.json`, read by `/feed/all.xml` (the newest Board Incidents as light entries with their row tags).
Newest published first, ties in the order held; the first entry is the feed's `lastBuildDate`. The tags are the site's
`rowTags` (`web/board.mjs`)."""

from pipeline.document import OSES, PRODUCT_OS
from pipeline.products import shown_name
from pipeline.publisher import check, pages
from pipeline.publisher.highlights import published_at
from pipeline.publisher.products import with_vendor

# The site's (`web/board.mjs` `MANY_DEVICES`): more devices than this and the row names none. Not a setting: another
# would tag a row otherwise than the site draws it.
MANY_DEVICES = 4


def newest(held, keep, limit):
    return sorted((made for made in held if keep(made)), key=published_at, reverse=True)[:limit]


def feed(held, limit):
    """`board/feed.json`: the `limit` newest search-worthy Incidents (the document's own value), whole."""
    return {"incidents": newest(held, lambda made: made["search_worthy"], limit)}


def feed_all(held, limit, vendors, site=check.SITE, data=check.DATA, cves_shown=check.CVES_SHOWN):
    """`board/feed-all.json`: the `limit` newest Board Incidents, each its light entry and its row tags."""
    return {"incidents": [check.entry(made, site, data, cves_shown) | {"tags": {lang: row_tags(made, lang, vendors) for lang in ("ko", "en")}}
                          for made in newest(held, pages.on_board, limit)]}


def unique_names(names):
    """`uniqueNames`: the first of each name, any case."""
    seen = set()
    return [n for n in names if not (n.lower() in seen or seen.add(n.lower()))]


def exact_os(made, product):
    """`exactOs`: the operating system a record Product is, as the document says it; None when it says none."""
    return (made.get(PRODUCT_OS) or {}).get(product["id"])


def row_platforms(made):
    """`rowPlatforms`: the Summary's platforms once it names any product or platform, else the record's systems."""
    summary = made.get("summary") or {}
    if summary.get("platforms") or summary.get("products"):
        return summary.get("platforms") or []
    return unique_names([o for p in made.get("products") or [] if (o := exact_os(made, p))])


def row_tags(made, lang, vendors):
    """`rowTags`: the systems in the site's order, then the Products that are not one of them, then the devices
    (none past `MANY_DEVICES`), each name once."""
    summary = made.get("summary") or {}
    record = made.get("products") or []
    named = bool(summary.get("products"))
    names = ([shown_name(summary, lang, k) for k in range(len(summary["products"]))] if named
             else [with_vendor(p, vendors) for p in record])
    systems = row_platforms(made)
    os = {p.lower() for p in systems}
    own = [n for k, n in enumerate(names)
           if str((summary["products"][k] if named else exact_os(made, record[k])) or "").lower() not in os]
    devices = summary.get("devices") or []
    devices = [] if len(devices) > MANY_DEVICES else devices
    platforms = sorted(systems, key=lambda p: OSES.index(p) if p in OSES else len(OSES))  # the site's order
    return unique_names(platforms + own + devices)
