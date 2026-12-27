"""An Incident's page on the site."""

import hashlib
import re
from urllib.parse import urlsplit

# The site's Board rule and its news hosts exist once in the code, in the module every part shares.
from pipeline.document import NEWS_HOSTS, on_board  # read as `pages.on_board` by the Publisher's modules

# The forms of a CVE id and of an HN story's address, as the site's page addresses are made (`edge/page.mjs`): forms,
# not values to tune; not settings.
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
HN_ITEM = re.compile(r"https://news\.ycombinator\.com/item\?id=(\d+)")


def slug(address):
    """The page's address part, the site's rule (`web/board.mjs` `slug`): a CVE ID as is, an HN story as
    hn-<item>, any other address as u-<12 hex of its SHA-256>."""
    if CVE_ID.fullmatch(address):
        return address.upper()
    if found := HN_ITEM.fullmatch(address):
        return f"hn-{found[1]}"
    return "u-" + hashlib.sha256(address.encode("utf-8")).hexdigest()[:12]


def is_news(address):
    try:
        host = urlsplit(address).netloc.lower()
    except ValueError:
        return False
    return host.removeprefix("www.") in NEWS_HOSTS

