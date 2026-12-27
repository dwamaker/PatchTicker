"""Where the next page of a paged answer is, and the window a "since a time" Source is asked for.

Finding the next page is the only reading of an answer the Fetcher does. Each kind reads the fewest fields that say it
and nothing else; what the answer means is the Processor's."""

import html
import json
import math
import re
import string
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from pipeline.pacing import host_of

PLACEHOLDERS = ("since_iso", "until_iso", "since_iso_whole", "until_iso_whole", "since_epoch", "until_epoch")
NEXT_LINK = re.compile(r'<([^>]+)>\s*;[^,]*\brel\s*=\s*"?next"?', re.I)
LAST_LINK = re.compile(r'<([^>]+)>\s*;[^,]*\brel\s*=\s*"?last"?', re.I)


class Unreadable(Exception):
    """The answer does not say where the next page is."""


class TooMuch(Exception):
    """The answer says the window holds more than its pages will ever give."""


def with_query(address, name, value):
    parts = urlsplit(address)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name] + [(name, str(value))]
    return urlunsplit(parts._replace(query=urlencode(query)))


def offset_total(address, outcome):
    """An offset with a total (NVD): startIndex + resultsPerPage, while under totalResults."""
    page = json.loads(outcome.body)
    start, count, total = (page[key] for key in ("startIndex", "resultsPerPage", "totalResults"))
    if not all(type(n) is int and n >= 0 for n in (start, count, total)) or (count == 0 and start < total):
        raise ValueError("the page's position is not three counts")
    return with_query(address, "startIndex", start + count) if start + count < total else None


def page_count(address, outcome):
    """A page number with a page count (HN Algolia): page + 1, while under nbPages."""
    page = json.loads(outcome.body)
    number, pages = page["page"], page["nbPages"]
    if not all(type(n) is int and n >= 0 for n in (number, pages)):
        raise ValueError("the page's position is not two counts")
    hits, each = page.get("nbHits"), page.get("hitsPerPage")
    if type(hits) is int and type(each) is int and hits > pages * each:  # the search is cut: the rest is never served
        raise TooMuch(f"the search holds more hits than its pages give ({hits} hits, {pages} pages of {each})")
    return with_query(address, "page", number + 1) if number + 1 < pages else None


def link_header(address, outcome):
    """A `link` header naming the next page (GitHub); no such link on the last one. A search that says it holds more
    than its last page reaches (`total_count`; GitHub's gives 1,000 results at most) is cut, and says so on its
    first page."""
    for name, value in outcome.headers:
        if name.lower() == "link" and (found := NEXT_LINK.search(value)):
            following = urljoin(address, found[1])
            if host_of(following) != host_of(address):  # a read stays on the host it was asked on
                raise ValueError("the next page is on another host")
            if last := LAST_LINK.search(value):
                asked = dict(parse_qsl(urlsplit(urljoin(address, last[1])).query))
                try:
                    reach, held = int(asked["page"]) * int(asked["per_page"]), json.loads(outcome.body)["total_count"]
                except (ValueError, KeyError, TypeError, RecursionError):  # it does not say: read as it comes
                    reach = held = None
                if type(held) is int and held > reach:
                    raise TooMuch(f"the search holds more results than its pages give ({held} results, {reach} given)")
            return following
    return None


# A page's own `<link rel="prev" href=…>`, its two marks in either order and either quotes, each met where its name
# begins (`data-rel`, `data-href` are others) and ended by the quote that began it.
PREV_LINK = re.compile(rb"""<link\b[^>]*(?<![\w-])rel\s*=\s*(["'])prev\1[^>]*>""", re.I)
HREF = re.compile(rb"""(?<![\w-])href\s*=\s*(["'])(.*?)\1""", re.I | re.S)
BEFORE_LAST = "before_last"


def before_last(address, outcome):
    """A forum thread asked at the address that lands on its last page (Proxmox's forum: `<thread>/latest`): the page
    before the one it landed on, which that page's head names (`<link rel="prev" href=…>`); a thread of one page
    names none. The read ends with that second page (`turn`): a post that was the old last page's last when a new
    page began is on it. More than a page of new posts between two reads are not all read. A page before named with
    no address, or with a place on the page itself, is none that can be asked: joined to the page's address it would
    be the last page again."""
    found = PREV_LINK.search(outcome.body or b"")
    if not found:
        return None
    href = HREF.search(found[0])
    named = html.unescape(href[2].decode("utf-8", "replace")).strip() if href else ""
    if not named or named.startswith("#"):
        raise ValueError("the page before is named with no address")
    following = urljoin(outcome.came_from or address, named)
    if host_of(following) != host_of(address):  # a read stays on the host it was asked on
        raise ValueError("the page before is on another host")
    return following


KINDS = {"offset_total": offset_total, "page_count": page_count, "link_header": link_header,
         BEFORE_LAST: before_last}


def next_page(kind, address, outcome):
    """The next page's address, or None on the last page."""
    try:
        return KINDS[kind](address, outcome)
    # Not JSON, not an object, a field missing or of another type, or JSON nested too deep to read.
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        raise Unreadable(f"{type(error).__name__}: {error}") from None


def turn(kind, address, outcome, page, most):
    """After a page of a paged read: (the next page's address or None, why the read fails or None, whether its
    window holds more than a read may take, so that a narrower one is asked next). `most`: pages_per_read."""
    if kind == BEFORE_LAST and page:  # the page before the last was this read's second: it ends there
        return None, None, False
    try:
        following = next_page(kind, address, outcome)
    except TooMuch as error:
        return None, f"too much in the window ({error})", True
    except Unreadable as error:
        return None, f"the answer does not say where the next page is ({error})", False
    if following and page + 1 >= most:
        return None, f"more pages than pages_per_read ({page + 1})", True
    return following, None, False


def placeholders(address):
    """The window placeholders an address template uses; raises ValueError on a template that cannot be filled."""
    names = {name for _, name, _, _ in string.Formatter().parse(address) if name is not None}
    if unknown := names - set(PLACEHOLDERS):
        raise ValueError(f"no such placeholder: {sorted(unknown)[0]}")
    return names


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(seconds * 1000) % 1000:03d}Z"


def whole(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fill(address, since, until):
    """The window in the address. `_whole`: in whole seconds (a list that refuses milliseconds: GitHub's advisories,
    422 on 12-06), the window widened to them, never narrowed: since rounded down, until up."""
    return address.format(since_iso=iso(since), until_iso=iso(until), since_iso_whole=whole(math.floor(since)),
                          until_iso_whole=whole(math.ceil(until)), since_epoch=int(since), until_epoch=int(until))
