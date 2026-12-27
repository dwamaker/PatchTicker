"""SonicWall's notice: its page draws its text with script and holds none, so the Summarizer names the vendor's API
address instead and makes the notice's text of the JSON the Processor kept whole there."""

import json
import re

ADVISORY = re.compile(r"^https://psirt\.global\.sonicwall\.com/vuln-detail/(SNWLID-\d{4}-\d{4})")
API = "https://psirtapi.global.sonicwall.com/api/v1/vulndetail/?advisory_id={}"
# The short tables first: a Summary keeps only `page_chars` of a page, and a summary or detail can fill that.
FIELDS = (("title", "Title"), ("affected_products", "Affected products"), ("fixed_software", "Fixed software"),
          ("workaround", "Workaround"), ("summary", "Summary"), ("detail", "Detail"))


def api(page):
    """The API address of a notice's page; None for any other address."""
    found = ADVISORY.match(page)
    return API.format(found.group(1)) if found else None


def notice(kept, page):
    """The notice's text (headings and the fields' HTML as Markdown) of the kept JSON; None when what was kept is not
    the notice's form (not an object, or an object with none of the fields) or the converter fails on it."""
    try:
        data = json.loads(kept)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or not any(data.get(key) for key, _ in FIELDS):
        return None
    from pipeline import conversion  # here: it needs the converter's packages, which a Summary otherwise does not
    html = "<html><body>" + "".join(f"<h2>{label}</h2><div>{data.get(key) or ''}</div>" for key, label in FIELDS) + "</body></html>"
    try:
        return conversion.convert(html.encode("utf-8"), "utf-8", page).strip()
    except Exception:  # a field too deep, a parser's own failure: no page, and the Incident is still read
        return None
