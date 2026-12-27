"""The keep record and the CVE map. A page the sitemaps list stays on the site `page_keep_days` after it is first seen,
frozen past `page_days` (`web/board.mjs` `PAGE_KEEP_DAYS`), long after the Processor lets its Incident go; the
Publisher keeps a row of each (slug, address, `first_seen`, `changed`, its other CVEs) for the sitemaps' months, and
for `cve_map/<year>/<n>.json`: {a CVE inside another Incident: that Incident's page slug}, read by `edge/page.mjs` for
`/i/<CVE>`."""

import re
from datetime import datetime, timedelta

from pipeline.document import SITE_TIME
from pipeline.pacing import url_key
from pipeline.publisher import check, pages
from pipeline.settings import NUMBERS

CVE_PAGE = re.compile(r"CVE-(\d{4})-(\d{4,7})", re.ASCII)  # as edge/page.mjs reads it: ASCII digits
DAY_HOURS = 9  # a list day is a day in Korea (UTC+9, no daylight saving), as edge/lists.mjs names it: not a setting


def sitemap_worthy(made, sites):
    """Listed in the sitemaps: search-worthy and about a well-known Product, attacked, a story without a CVE, or told by
    `sites` sites or more (`sitemap_sites`) besides its CVE records. Search-worthy and attacked: the document's own
    values, read."""
    if not made["search_worthy"]:
        return False
    told = {url_key(m["url"]).split("/", 1)[0] for m in made["mentions"] if m["kind"] != "cve_record"}
    return bool(made.get("known") or made["attacked"] or not made["cves"] or len(told) >= sites)


def row(made, changed, listed, site=check.SITE, cves_shown=check.CVES_SHOWN):
    """The keep record's row of a page: `changed`, its page's (a site time); `cves`, its other CVEs' slugs; `listed`,
    whether the sitemaps list it (then kept `page_keep_days`, else only while its page lives, `page_days`); `entry`,
    the light entry its day list shows, without `detail`, its `url` under `site`, `cves_shown` of its CVE IDs."""
    slug = pages.slug(made["id"])
    return {"slug": slug, "address": made["id"], "first_seen": made["first_seen"], "changed": changed,
            "cves": sorted({pages.slug(cve) for cve in made["cves"]} - {slug}), "listed": listed,
            "entry": {key: value for key, value in check.entry(made, site, cves_shown=cves_shown).items()
                      if key != "detail"}}


def months(rows, since):
    """{path: month map} of `sitemaps/<YYYY-MM>.json`, the bare map `edge/sitemap.mjs` and `edge/page.mjs` read: the
    kept rows first seen at or after `since`, by the calendar month (UTC) of `first_seen`, {slug: {first_seen,
    changed, cves}}."""
    found = {}
    for kept_row in sorted(rows, key=lambda r: r["slug"]):
        if kept_row["listed"] and kept_row["first_seen"] >= since:
            found.setdefault(f"sitemaps/{kept_row['first_seen'][:7]}.json", {})[kept_row["slug"]] = {
                key: kept_row[key] for key in ("first_seen", "changed", "cves")}
    return dict(sorted(found.items()))


def cve_map(rows, current, since, since_board):
    """{path: shard} of the CVE map: the other CVEs of the kept rows whose page lives (listed: first seen at or after
    `since`, the keep; never listed: at or after `since_board`), the newer first seen winning, then of the `current`
    Incidents with a page on the Board, which win; a CVE that is its own page is not mapped."""
    shards = {}

    def add(cves, slug):
        for own in cves:
            # 1,000 numbers a file: the file edge/page.mjs `groupedIn` asks for; not a setting: another size would put
            # a CVE where the site does not look.
            if (found := CVE_PAGE.fullmatch(own)) and own != slug:
                shards.setdefault(f"cve_map/{found[1]}/{int(found[2]) // 1000}.json", {})[own] = slug

    for kept_row in sorted(rows, key=lambda r: (r["first_seen"], r["slug"])):
        if kept_row["first_seen"] >= (since if kept_row["listed"] else since_board):
            add(kept_row["cves"], kept_row["slug"])
    for made in current:
        add((pages.slug(cve) for cve in made["cves"]), pages.slug(made["id"]))
    return {path: dict(sorted(shard.items())) for path, shard in sorted(shards.items())}


def lists(rows, since, docs, least, site=check.SITE):
    """({path: day document}, index) of the list pages: the kept rows first seen at or after `since`, by the Korean day
    of `first_seen`, `lists/d/<day>.json` = {day, incidents: their entries, newest first, a tie by address}; the index
    {days: {day: count}, products: [{slug, name, count}] of the product pages worth a search, by name}."""
    days = {}
    shown = (r for r in rows if r["listed"] and r["first_seen"] >= since)
    for kept_row in sorted(shown, key=lambda r: (r["first_seen"], r["address"]), reverse=True):
        day = (datetime.strptime(kept_row["first_seen"], SITE_TIME) + timedelta(hours=DAY_HOURS)).date().isoformat()
        days.setdefault(day, []).append(kept_row["entry"])
    products = sorted(({"slug": s, "name": docs[s]["product"], "count": len(docs[s]["incidents"])}
                       for s in check.product_pages(docs, least, site)), key=lambda p: (p["name"].casefold(), p["slug"]))
    return ({f"lists/d/{day}.json": {"day": day, "incidents": entries} for day, entries in sorted(days.items())},
            {"days": {day: len(entries) for day, entries in sorted(days.items())}, "products": products})


def page_gone(first_seen, moved, incident, why, since_board, moving):
    """Within `page_days` (`since_board`), neither moved (`moved`: its move written) nor moving, its Incident held off
    the Board, or dropped by the Processor as "ended", "placed again" or "merged" with no move left to write; one aged
    out keeps its page. `incident`: the held Incident of the page's address, (first_seen, board), or None; one under
    another first seen is another Incident."""
    if first_seen < since_board or moved or moving:
        return False
    if incident is not None and incident[0] == first_seen:
        return not incident[1]
    return why in ("ended", "placed again", "merged")


def withheld(size, gone, least, share=NUMBERS["delete_share"][0]):
    """The delete guard's other half: a pass that would delete `gone` of a kind holding `size` withholds that kind's
    deletes when it is more than `share` (`delete_share`, today's half) of a kind holding at least `least`
    (`delete_least`)."""
    return size >= least and gone > share * size
