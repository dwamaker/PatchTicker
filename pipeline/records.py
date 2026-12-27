"""What a CVE's whole record gives a Summary: its references classed as a vendor's notice, a write-up or a repository,
its products, its score, its one-line description, and the fields the input takes with the fixed versions worked out.
Pure. Read from the record the Processor keeps whole, never fetched. And where the CVE list keeps a record (`cve_of`).
The Publisher reads an Incident with no document yet by the Summarizer's reading."""

import html
import html.parser
import json
import re
from urllib.parse import urlsplit

from pipeline.brief import cna, description  # moved with the Brief's text, which the Processor makes
from pipeline.mentions import (ADVISORY_TAGS, COMPANY_WORDS, NO_CNAS, OWN_TAGS, REPO_GHSA, SECOND_LEVEL, TRACKER,
                               WRITEUP_TAGS, assigner, has_id, is_http, is_repo, own_names, read_cnas, references,
                               site_label, tags, words)  # moved with the Mentions, which the Processor makes

# Where the CVE list keeps a CVE's record (the layout of its repository): the Processor asks it there, and the
# Summarizer's reading never takes such an address for a code page (`github.raw`).
RECORDS = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
RECORD = re.compile(re.escape(RECORDS) + r"\d{4}/\d+xxx/(CVE-\d{4}-\d{4,})\.json")


def cve_of(address):
    """The CVE whose record this address is, or None."""
    found = RECORD.fullmatch(address)
    return found and found[1]


def products(record, vendors=()):
    """{"vendor:product": the product as the CNA writes it} of the CNA's named vendor and product pairs. A CNA writing
    "n/a" for its own product is the vendor: a known vendor (`vendors`: their keys, the hand-kept list beside the
    settings), or one that leads the name ("Acme(R) Widget")."""
    found = {}
    for key, product, entry in named(record, vendors):
        if not unaffected_only(entry):
            found.setdefault(key, " ".join(html.unescape(product).split()))
    return found


def unaffected_only(entry):
    """An affected entry that says its product is not affected at all (a vendor's cloud service, "All": unaffected,
    beside its affected OS): defaultStatus "unaffected" and every version unaffected, in any case, none of them changing
    to another status at a later version ("changes") nor a fix open above it (`open_above`, which `fix_keys` reads as
    the first fixed version)."""
    versions = entry.get("versions")
    return (is_unaffected(entry.get("defaultStatus")) and isinstance(versions, list) and bool(versions)
            and all(isinstance(v, dict) and is_unaffected(v.get("status")) and only_unaffected_changes(v.get("changes"))
                    and not (v.get("version") and open_above(v)) for v in versions))


def is_unaffected(status):
    return str(status).lower() == "unaffected"


def only_unaffected_changes(changes):
    """A version's "changes" none of which is to a status other than unaffected (none given: true)."""
    if not changes:
        return True
    return isinstance(changes, list) and all(isinstance(c, dict) and is_unaffected(c.get("status")) for c in changes)


def named(record, vendors=()):
    """(vendor:product, the product as written, its affected entry) for each of the CNA's named pairs (`products`)."""
    by = assigner(record)
    for a in cna(record).get("affected") or []:
        if not isinstance(a, dict):
            continue
        # one line each: the names reach line-shaped inputs
        vendor, product = " ".join(str(a.get("vendor") or "").split()), " ".join(str(a.get("product") or "").split())
        if vendor.lower() in ("", "n/a", "unknown") and by and product and (
                by in vendors or re.sub(r"(\(r\)|®|™)$", "", product.split()[0].lower()) == by):
            vendor = by
        if not vendor or not product or vendor.lower() in ("n/a", "unknown") or product.lower() in ("n/a", "unknown"):
            continue
        yield f"{vendor}:{product}".lower().replace(" ", "_"), product, a


def description_texts(part):
    """The texts of a record part's descriptions (its CNA container, or the record block of an input), whatever else
    the field holds."""
    given = part.get("descriptions") if isinstance(part, dict) else None
    return [d["value"] for d in given if isinstance(d, dict) and isinstance(d.get("value"), str)] if isinstance(given, list) else []


def fields(record, score=None):
    """The record's fields the input takes, as one line of JSON: title, descriptions, affected, problem types, and
    the solutions, workarounds and configurations some CNAs write (Fortinet's fixed versions are only in solutions),
    with the fixed versions worked out (`fixed_per_record`); no supportingMedia and no affected entry's cpes. A group's
    record carries its CVE's score and vector."""
    part = cna(record)
    keep = {k: part[k] for k in ("title", "descriptions", "affected", "problemTypes") if k in part}
    # supportingMedia repeats value as HTML or base64: more tokens, stray digits for the number check, markup.
    keep |= {k: [readable(i) if isinstance(i, dict) else i for i in part[k]]
             for k in ("solutions", "workarounds", "configurations") if isinstance(part.get(k), list)}
    # A description's value stays as written, never its HTML copy's text: the copy may join a version's digits
    # differently ("1.2" against "11.2").
    if isinstance(part.get("descriptions"), list):
        keep["descriptions"] = [{f: v for f, v in i.items() if f != "supportingMedia"} if isinstance(i, dict) else i
                                for i in part["descriptions"]]
    # cpes repeat the versions one string each (a firewall OS's record: hundreds of them), with the same stray digits.
    if isinstance(part.get("affected"), list):
        keep["affected"] = [{f: v for f, v in a.items() if f != "cpes"} if isinstance(a, dict) else a
                            for a in part["affected"]]
    if score:
        keep |= score_fields(score)
    fixes = record_fixes(part)
    if fixes:
        keep["fixed_per_record"] = fixes
    return json.dumps(keep, ensure_ascii=False)


def score_fields(score):
    """A group's CVE's score in its record's line: the record's own pair, and a page's higher score beside it with
    who gave it (`sheets.page_scores`)."""
    own = score.get("record") or score
    page = {"page_cvss": score["cvss"], "page_cvss_by": score["by"]} if own is not score and "by" in score else {}
    return {"cvss": own["cvss"], "vector": own["vector"]} | page


ZERO = re.compile(r"0(?:[.:\-]0)*")


def record_fixes(part):
    """The versions a record's `affected` list gives as the fix (11-18: Imagination's Graphics DDK): an unaffected
    version after an affected one of the same product, or under defaultStatus "affected", an affected range's
    lessThan, and a change to unaffected. "product version" strings, in record order; never "*" or "6.1.*" (the
    whole line is affected, nothing fixes it), a version without a digit or unaffected from 0."""
    out = []
    for a in part.get("affected") or []:
        if not isinstance(a, dict):
            continue
        product = " ".join(str(a.get("product") or "").split())
        after_affected = a.get("defaultStatus") == "affected"
        for v in a.get("versions") or []:
            if not isinstance(v, dict):
                continue
            found = []
            if v.get("status") == "affected":
                after_affected = True
                found = [v.get("lessThan"), *(c.get("at") for c in v.get("changes") or []
                                              if isinstance(c, dict) and c.get("status") == "unaffected")]
            elif v.get("status") == "unaffected" and after_affected:
                found = [v.get("version")]
            out += [f"{product} {' '.join(f.split())}".strip() for f in found
                    if isinstance(f, str) and "*" not in f and re.search(r"\d", f) and not ZERO.fullmatch(f.strip())]
    return list(dict.fromkeys(out))


URL = re.compile(r"https?://\S+")


def readable(item):
    """A solutions, workarounds or configurations item without supportingMedia. Its HTML copy's text stands in for
    value when it holds all of value but the links (IBM's value glues table cells), not when the copy lost something."""
    out = {f: v for f, v in item.items() if f != "supportingMedia"}
    copies = [m["value"] for m in item.get("supportingMedia") or [] if isinstance(m, dict)
              and m.get("type") == "text/html" and not m.get("base64") and isinstance(m.get("value"), str)]
    text = " ".join(map(cell_text, copies))
    flat = lambda s: "".join(s.split()).lower()  # noqa: E731
    if text and isinstance(item.get("value"), str) and flat(URL.sub("", item["value"])) in flat(text):
        out["value"] = text
    return out


BLOCKS = {"br", "div", "h1", "h2", "h3", "h4", "h5", "h6", "li", "ol", "p", "pre", "table", "td", "th", "tr", "ul"}


class _Cells(html.parser.HTMLParser):
    """Text with a space only between blocks and table cells; inline tags join as written; no script or style."""

    def __init__(self):
        super().__init__()
        self.parts, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "template"):
            self.skip += 1
        self.parts.append(" " if tag in BLOCKS else "")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "template") and self.skip:
            self.skip -= 1
        self.parts.append(" " if tag in BLOCKS else "")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def cell_text(text):
    parser = _Cells()
    try:
        parser.feed(text)
    except Exception:  # html.parser asserts on junk ("<![" then binary, 11-16): no copy then
        return ""
    return " ".join("".join(parser.parts).split())


# The records' bounds a fixed version is checked against. A range written into "version": "< 1.4.5", ">= 8.0.0, <
# 8.10.2", "<= 7.0.0", "before version 2.4.0", "11.13.1 and earlier".
UPPER_BOUND = re.compile(r"(<=|<|(?<![<>])=|\bbefore|\bprior to|\bthrough)\s*(?:version\s+)?v?(\d\S*)$", re.I)
AND_EARLIER = re.compile(r"v?(\d[^\s,]*)\s+and (?:earlier|prior)", re.I)
PURL_TYPE = re.compile(r"pkg:([a-z0-9.+-]+)/", re.I)
PLACEHOLDER_PRODUCTS = {"n/a", "unknown", "all", "multiple", "multiple products", "unspecified", "various", "none"}


def stated_bound(version):
    """("<", "1.4.5") for a first fixed version, ("<=", "7.0.0") for a last affected one, or None."""
    found = UPPER_BOUND.search(version.strip())
    if found:
        return ("<" if found[1].lower() in ("<", "before", "prior to") else "<="), found[2]
    found = AND_EARLIER.search(version)
    return ("<=", found[1]) if found else None


def open_above(entry):
    """An unaffected entry open at the top ("*") or within its own line ("153.7" up to "153.*")."""
    top = str(entry.get("lessThan") or entry.get("lessThanOrEqual") or "")
    if re.fullmatch(r"0(?:[.:\-]0)*", str(entry["version"])):
        return False
    return top == "*" or top.endswith(".*") and str(entry["version"]).startswith(top[:-1])


def fix_key_entries(record, vendors=()):
    """(key, affected entry): the CNA's named products, then a package with no vendor or product (its purl's type or
    its collection's home before it), or a product a third party names under vendor "Unknown" (that CNA's name)."""
    found = list(named(record, vendors))
    out, taken = [(key, a) for key, _, a in found], {id(a) for _, _, a in found}
    by = ((record.get("cveMetadata") or {}).get("assignerShortName") or "").strip()
    for a in cna(record).get("affected") or []:
        if not isinstance(a, dict) or id(a) in taken:
            continue
        package, product = (a.get("packageName") or "").strip(), (a.get("product") or "").strip()
        purl = PURL_TYPE.match(a.get("packageURL") or "")
        try:
            where = urlsplit(a.get("collectionURL") or "")
        except ValueError:
            continue
        ecosystem = purl[1] if purl else f"{where.hostname}{where.path.rstrip('/')}" if where.hostname else None
        name = (f"{ecosystem}:{package}" if package and ecosystem and not (a.get("vendor") or "").strip() else
                f"{by}:{product}" if by and re.search(r"[a-z]{3}", product.lower())
                and product.lower() not in PLACEHOLDER_PRODUCTS else None)
        if name and "<" not in name:
            out.append((name.lower().replace(" ", "_"), a))
    return out


def fix_keys(record, vendors=()):
    """Product and first fixed version pairs ("openemr:openemr<8.3.0") from the CNA's affected ranges; with no range,
    the last affected version ("a:b<=1.0"); only when they give none, an unaffected version open above it."""
    keys = set()
    for key, a in fix_key_entries(record, vendors):
        versions = [v for v in a.get("versions") or [] if isinstance(v, dict)]
        affected = [v for v in versions if v.get("status") == "affected"]
        keys |= {f"{key}<{v['lessThan']}" for v in affected if v.get("lessThan")}
        stated = [(v, stated_bound(str(v["version"]))) for v in affected if v.get("version") and not v.get("lessThan")]
        keys |= {f"{key}<{bound[1]}" for _, bound in stated if bound and bound[0] == "<"}
        listed = [v.get("lessThanOrEqual") or (bound[1] if bound else v["version"]) for v, bound in stated
                  if not (bound and bound[0] == "<")]
        if listed and not any(k.startswith(f"{key}<") for k in keys):
            top = max(listed, key=lambda v: [int(p) if p.isascii() and p.isdigit() and len(p) < 20 else -1
                                             for p in re.split(r"[.\-]", v)])
            keys.add(f"{key}<={top}")
        if not any(k.startswith(f"{key}<") for k in keys):
            package = (a.get("packageName") or "").strip().lower().replace(" ", "_")
            package = "" if key.endswith(f":{package}") else package
            keys |= {f"{key}{':' + package if package else ''}<{v['version']}" for v in versions
                     if v.get("status") == "unaffected" and v.get("version") and open_above(v)}
    return sorted(k for k in keys if re.search(r"[0-9]", k.split("<", 1)[1]))
