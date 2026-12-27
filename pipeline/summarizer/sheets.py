"""Page sheets: one model request per page and Incident files what that page states (names, version rows with a status,
scores, the flawed component, attacks, PoC, stopgaps); code merges the sheets, guards the fixed rows and renders them
after the CVE records in the Summary's input. Its gate, its instructions and schema (files beside the code), its
merge, its render, its fixed rows and its page scores; what changes is around it: the page is the one the Processor
kept, the sheet is kept in the store, the request goes through the runner's `ask`.

On Incidents with many sources the Summary carried 64% of the sources' facts with the sheet, 59% without it and 39%
before the page work."""

import json
import re
from collections import defaultdict
from pathlib import Path

from pipeline.pacing import url_key
from pipeline.settings import NUMBERS
from pipeline.store import stamp
# Moved: what an Incident's reading takes of the kept sheets, which the Publisher reads an Incident with too.
from pipeline.sheets import facts_of, flat, score_value
from pipeline import inputs, picking, records
from pipeline.summarizer import model as models

TEXTS = Path(__file__).parent / "texts"
INSTRUCTIONS = (TEXTS / "sheet.txt").read_text("utf-8")
SCHEMA = json.loads((TEXTS / "sheet.schema.json").read_text("utf-8"))

TABLE = """
-- A page sheet, made once per Incident (its address) and page and kept: what the page states, as the model filed it,
-- with `on_page` added to each score row; NULL: the reply was no sheet (unread), and the page is asked no more.
CREATE TABLE IF NOT EXISTS page_sheet (
    address TEXT NOT NULL,
    page TEXT NOT NULL,
    sheet TEXT,
    at REAL NOT NULL,
    PRIMARY KEY (address, page)
) WITHOUT ROWID;
"""


def gated(facts, numbers):
    """Only an Incident with `sheet_gate_pages` or more pages to read among the first `sheet_pages` of the pick and at
    most `sheet_max_cves` CVEs gets sheets: a vendor's monthly roll-up must not (with a sheet the model dropped every
    Windows build line, 3 of 3)."""
    return (len(facts.cves) <= numbers["sheet_max_cves"]
            and len(picking.pages(facts)[:numbers["sheet_pages"]]) >= numbers["sheet_gate_pages"])


def request_text(facts, page, text):
    return (f"Incident CVE IDs: {', '.join(facts.cves) or 'none yet'}\nProducts: {', '.join(facts.products) or 'unknown'}"
            f"\nPage: {page}\nPage text:\n{text}")


def read(reply, text):
    """The sheet a reply files, or None when it is no sheet. The page-score rule wants a score's words found on the
    page letter for letter, or once Markdown's marks are taken out of both (a table's bars, a bold label's stars):
    checked here, once, as `on_page`. Words of marks only are never found."""
    try:
        found = json.loads(reply.text)
    except ValueError:
        return None
    from pipeline.summarizer import checks  # here: checks imports Reading, which reads the sheets
    if checks.shape(found, SCHEMA) is not None:  # of another shape: kept as unread, never read in again
        return None
    from pipeline import inputs  # here, as checks
    page, bare = flat(text), inputs.plain(text)
    for row in found["scores"] if isinstance(found["scores"], list) else ():
        if isinstance(row, dict):
            words = str(row.get("words", ""))
            plain = inputs.plain(words)
            row["on_page"] = bool(words.strip()) and (flat(words) in page or bool(plain) and plain in bare)
    return found


def usage(reply):
    """A reply's usage as its log line gives it, a new dict each call (here, a leaf no Summarizer module cycles with:
    every request's line, not only a sheet's, takes it)."""
    return {"input": reply.input, "output": reply.output, "cache_read": reply.cache_read,
            "cache_written": reply.cache_written}


def fill(summarizer, facts):
    """The sheets of a gated Incident's first `sheet_pages` pages that have none yet, each page with kept text read by
    one request, before its Summary. A reply that is no sheet is kept as unread. The platform's failure is no try: a
    budget error pauses and its Summary waits (False); any other ends the sheets for now and the Summary goes on with
    what is there, as it does while such an error is waited out."""
    settings, db = summarizer.settings, summarizer.store.db
    if not gated(facts, settings.numbers):
        return True
    had = {page for page, in db.execute("SELECT page FROM page_sheet WHERE address = ?", (facts.address,))}
    chars = settings.number("sheet_page_chars")
    for page in picking.pages(facts)[:settings.number("sheet_pages")]:
        text = (facts.pages.get(page) or "").strip()
        if page in had or len(text) < settings.number("sheet_min_chars") or summarizer.unused(page):
            continue
        if summarizer.clock() < summarizer.retry_at:
            return True
        text = text[:chars]
        request = models.Request("sheet", facts.address, settings.model, settings.effort,
                                 settings.number("max_tokens"), settings.number("request_timeout_seconds"),
                                 ((INSTRUCTIONS, True),), SCHEMA, request_text(facts, page, text))
        asked = summarizer.clock()
        try:
            reply = summarizer.ask(request)
        except models.Failed as error:
            if error.too_long:  # asking again cannot help, and it is no error to wait out: kept as unread
                now = keep(summarizer, facts.address, page, None)
                summarizer.trail.write({"at": stamp(now), "request": "sheet", "incident": facts.address, "page": page,
                                        "model": request.model, "seconds": round(now - asked, 3),
                                        "outcome": "unread", "reason": summarizer.cut(error)})
                continue
            summarizer.failed(request, error, asked)
            return not error.budget
        summarizer.answered()
        found = read(reply, text)
        now = keep(summarizer, facts.address, page, found)
        summarizer.trail.write({"at": stamp(now), "request": "sheet", "incident": facts.address, "page": page,
                                "model": request.model, **usage(reply),
                                "seconds": round(now - asked, 3), "outcome": "stored" if found else "unread"})
    return True


def keep(summarizer, address, page, found):
    now = summarizer.clock()
    with summarizer.tables.writing():
        summarizer.store.db.execute("INSERT OR IGNORE INTO page_sheet (address, page, sheet, at) VALUES (?, ?, ?, ?)",
                                    (address, page, None if found is None else json.dumps(found, ensure_ascii=False),
                                     now))
    return now


def norm(value):
    return " ".join(str(value).split()).strip().rstrip(".")


def version_key(value):
    return norm(value).lower()


def descriptions(facts, count):
    """The descriptions of the CVE records the input gives (its first `count` CVEs), for the fixed-row guard."""
    found = []
    for cve in facts.order[:count]:
        if cve in facts.whole:
            found += records.description_texts(records.cna(facts.whole[cve]))
        elif cve in facts.kept and facts.kept[cve].get("description"):
            found.append(facts.kept[cve]["description"])
    return found


def merge(sheets, bounds=(), records_text=(), about=None):
    """{field: [(value, [(rank, host), ...]), ...]}: every fact with its sources, best rank first, then most sources.
    A stopgap's value is (step, the CVEs it is for, the CVEs not checked for it): those `about` gives each of its pages,
    or () and () when one of its pages has none (`step_cves`).
    The fixed-row guard, before the model sees a row: a version any rank-A page calls affected or first affected, or
    the CVE records' text calls affected, is never fixed; nor one below the records' first fixed version of its own
    line (`checks.fixed_conflict` against `bounds`)."""
    from pipeline.summarizer import checks  # here: checks imports Reading, which reads the sheets
    rows = defaultdict(lambda: defaultdict(list))
    steps = {}  # a stopgap: (the CVEs, those not checked) each of its pages is for, None where it is for the whole group
    affected = {version_key(r["version"]) for s, f in facts_of(sheets) if s["rank"] == "A"
                for r in f["versions"] if r["status"] in ("affected", "first_affected")}
    affected |= {version_key(v) for v in checks.record_affected(records_text)}
    for s, f in facts_of(sheets):
        source = (s["rank"], picking.host(s["url"]))
        for name in f["names"]:
            rows["names"][norm(name)].append(source)
        for r in f["versions"]:
            if r["status"] == "fixed":
                if version_key(r["version"]) in affected or checks.fixed_conflict(list(bounds), {"fixed": r["version"],
                                                                                                 "fixes": []}):
                    continue
                rows["fixed"][(norm(r["vendor"]), norm(r["product_line"]), norm(r["version"]),
                               ", ".join(r["cves"]))].append(source)
            elif r["status"] in ("affected", "first_affected"):
                key = norm(f"{r['vendor']} {r['product_line']} {r['version']}".strip())
                rows["affected"][key + (" (first affected)" if r["status"] == "first_affected" else "")].append(source)
        for value in f["affected_ranges"]:
            rows["affected"][norm(value)].append(source)
        for x in f["scores"]:
            rows["scores"][(norm(x["score"]), norm(x["cvss_version"]), norm(x["given_by"]), x["cve"])].append(source)
        for key in ("flawed_component", "upstream_project", "exploitation", "public_poc"):
            if f[key]:
                rows[key][norm(f[key])].append(source)
        for value in f["mitigations"]:
            rows["mitigations"][norm(value)].append(source)
            steps.setdefault(norm(value), []).append((about or {}).get(s["url"]))
    for value, sources in list(rows["mitigations"].items()) if "mitigations" in rows else ():
        found = steps[value]
        del rows["mitigations"][value]
        cves = set() if None in found else set().union(*(c for c, _ in found))
        unchecked = set() if None in found else set().union(*(u for _, u in found)) - cves
        rows["mitigations"][(value, tuple(sorted(cves)), tuple(sorted(unchecked)))] = sources
    return {key: sorted(((v, sorted(set(sources))) for v, sources in d.items()), key=lambda vs: (vs[1][0][0], -len(vs[1])))
            for key, d in rows.items()}


def step_cves(facts, sheets):
    """{a sheet's page: (the CVEs of a group its stopgaps are for, the CVEs not checked)}, for the pages that are for
    only some of them: the CVEs whose records list the page among their references, with those the page's text names
    (10 of 15 group rows gave one CVE's stopgap for the whole group, the sheet line naming only a host), and the CVEs
    whose records give no references to read and that the page's text does not name: not checked, never named as the
    step's. A page every other CVE is on is for the whole group, as it was."""
    if len(facts.cves) < 2:
        return {}
    unknown = {cve for cve in facts.cves if cve not in facts.references}
    linked = defaultdict(set)
    for cve, refs in facts.references.items():
        for _, address in refs:
            linked[url_key(address)].add(cve)
    found = {}
    for sheet in sheets:
        named = {c.upper() for c in inputs.ANY_CVE_ID.findall(facts.pages.get(sheet["url"]) or "")}
        cves = linked[url_key(sheet["url"])] | (named & set(facts.cves))
        if cves and set(facts.cves) - cves - unknown:
            found[sheet["url"]] = (cves, unknown - cves)
    return found


SHEET_HEAD = ("Fact sheet (merged by code from the pages above and others; each fact names its sources, ranked A vendor"
              " advisory, CVE record or national CERT notice, B write-up, C news, D discussion; a lower rank never"
              " overrides a higher one; a version a rank-A page calls affected is never listed as fixed):")
LABELS = (("names", "Name given to the flaw"), ("flawed_component", "Flawed component"),
          ("upstream_project", "Upstream project"), ("affected", "Affected"), ("scores", "Score"),
          ("fixed", "Fixed version"), ("exploitation", "Exploitation"), ("public_poc", "Public exploit or PoC"),
          ("mitigations", "Step besides updating"))


def render(merged):
    """The merged sheet as the Summary input's text: one fact a line, each with its sources, and the highest score last.
    Each line is code's own, never a page's: a page's words are flattened to one line."""
    def who(sources):
        return "; ".join(f"{r} {h}" for r, h in sources)
    out = [SHEET_HEAD]
    for key, label in LABELS:
        for v, sources in merged.get(key, []):
            if key == "fixed":
                vendor, line, version, cves = v
                v = f"{vendor} {line}: {version}".replace("  ", " ") + (f" (fixes {cves})" if cves else "")
            elif key == "mitigations":
                v, cves, unchecked = v
                if cves:
                    # The CVEs not checked go before "from": the group's instructions read the sources' end as the
                    # CVEs the step is for.
                    unknown = f"; not checked for {', '.join(unchecked)} (no references)" if unchecked else ""
                    out.append(f"- {label}: {flat(v)} [{who(sources)}{unknown}; from {', '.join(cves)}]")
                    continue
            elif key == "scores":
                score, version, by, cve = v
                v = (score + (f" under CVSS {version}" if version else "") + (f", given by {by}" if by else "")
                     + (f", {cve}" if cve else ""))
            out.append(f"- {label}: {flat(v)} [{who(sources)}]")
    scored = [(score_value(v[0]), v, sources) for v, sources in merged.get("scores", []) if score_value(v[0]) is not None]
    if scored:
        _, (score, version, by, _), sources = max(scored, key=lambda r: r[0])
        out.append(f"- Merged score (the highest of the scores above): {score}" + (f" under CVSS {version}" if version else "")
                   + (f", given by {by}" if by else "") + f" [{who(sources)}]")
    return "\n".join(out) if len(out) > 1 else ""


def chosen(facts, numbers):
    """The kept sheets of a gated Incident's first `sheet_pages` pages, in the pick's order, each without the
    stopgaps its page gives only as the flaw's condition (`trigger_only`); none for another."""
    if not facts.sheets or not gated(facts, numbers):
        return []
    by_url = {s["url"]: s for s in facts.sheets}
    return [steps_only(by_url[url], facts.pages.get(url) or "")
            for url in picking.pages(facts)[:numbers["sheet_pages"]] if url in by_url]


# A condition of the flaw is no step (libEtPan CVE-2026-152981: VulnCheck's "skips certificate verification unless
# mailstream_ssl_set_server_certicate is called" was filed as the stopgap "mailstream_ssl_set_server_certicate", and
# the Summaries told readers to call it, though the hostname check is missing either way). A stopgap whose every call
# name its page gives only in such a clause goes before the merge.
CALL_NAME = re.compile(r"\b([A-Za-z_]\w*)\(\)")


def trigger_only(value, page):
    """True when the stopgap names a call and the page gives each such name only as the flaw's condition: "unless X()
    is called", "if X() is not called", "without calling X()"."""
    names = CALL_NAME.findall(value)
    if not names or not page:
        return False
    for name in names:
        n = re.escape(name)
        said = len(re.findall(rf"\b{n}\b", page))
        condition = len(re.findall(rf"\bunless (?:\w+ ){{0,3}}{n}\b|\b(?:if|when) {n}(?:\(\))? (?:is|was|are|has) not\b"
                                   rf"|\bwithout (?:first )?calling {n}\b", page, re.I))
        if condition < said:
            return False
    return True


def steps_only(sheet, page):
    """The sheet as kept, or a copy without the stopgaps that are only the flaw's condition on `page`."""
    found = sheet.get("facts") or {}
    steps = found.get("mitigations") or []
    kept = [m for m in steps if not trigger_only(m, page)]
    return sheet if len(kept) == len(steps) else sheet | {"facts": found | {"mitigations": kept}}


def text(facts, numbers, bounds):
    """The rendered sheet for the Summary's input of a gated Incident, or ""."""
    found = chosen(facts, numbers)
    return render(merge(found, bounds, descriptions(facts, numbers["cves_in_full"]), step_cves(facts, found))) if found else ""


A_VERSION = re.compile(r"\d+(?:\.\d+|u\d+)")  # a release number: not a commit ("f9416bea")
NOT_A_FIX = re.compile(r"\b(?:not affected|unaffected|not vulnerable|are not impacted|included in|bundled (?:in|with)"
                       r"|shipped with)\b", re.I)


def label_of(vendor, line):
    """"Amazon Corretto 17", not "Amazon Corretto Corretto 17": the product line's words the vendor already says go."""
    said = {w.lower() for w in vendor.split()}
    rest = line.split()
    while rest and rest[0].lower() in said:
        rest.pop(0)
    return " ".join([vendor, *rest]).strip()


def fix_rows(sheets, cves, bounds=(), records_text=(), hosts=NUMBERS["sheet_hosts"][0]):
    """The merged sheet's fixed rows a Summary may gain, as fixes lines {"for", "version"}: past merge()'s guards,
    with a release number, no range bound, no not-affected or bundled words, and, when the row names CVEs, one of the
    Incident's. Trusted: a rank-A or rank-B page gives it, or `hosts` hosts do (`sheet_hosts`)."""
    from pipeline.summarizer import checks  # here, as in merge
    affected = {version_key(r["version"]) for s, f in facts_of(sheets) if s["rank"] == "A"
                for r in f["versions"] if r["status"] in ("affected", "first_affected")}
    affected |= {version_key(v) for v in checks.record_affected(records_text)}
    rows = {}
    for s, f in facts_of(sheets):
        for r in f["versions"]:
            v, words = r["version"].strip(), r.get("words") or ""
            if (r["status"] != "fixed" or not v or version_key(v) in affected
                    or checks.fixed_conflict(list(bounds), {"fixed": v, "fixes": []})):
                continue
            named = {c.strip().upper() for c in r.get("cves") or [] if c.strip()}
            if (not A_VERSION.search(v) or v[:1] in "<>≤" or re.search(r"<=?\s*v?" + re.escape(v), words)
                    or NOT_A_FIX.search(words) or named and not named & set(cves)):
                continue
            row = rows.setdefault((norm(r["vendor"]), norm(r["product_line"]), norm(v)),
                                  {"for": label_of(r["vendor"].strip(), r["product_line"].strip()), "version": v,
                                   "sources": set()})
            row["sources"].add((s["rank"], picking.host(s["url"])))
    return [{"for": row["for"], "version": row["version"]} for row in rows.values()
            if {rank for rank, _ in row["sources"]} & {"A", "B"} or len({h for _, h in row["sources"]}) >= hosts]


def asked(facts, numbers, bounds, input_text):
    """What a gated Incident's sheets give the reply's checks, as `checks.Asked`'s fields: the trusted fixed rows,
    the must-carry list, the finders' pages and the sheet's names in the input."""
    found = chosen(facts, numbers)
    hosts = numbers["sheet_hosts"]
    rows = tuple(fix_rows(found, facts.cves, bounds, descriptions(facts, numbers["cves_in_full"]), hosts))
    return {"rows": rows,  # a trusted fixed row is a fix: no affected release is asked for (CVE-2026-142386)
            "must": tuple(must_carry(found, hosts) + input_carry(input_text, bounds)
                          + (input_affected(input_text, bounds) if not rows else [])),
            "finders": tuple(finders(found)),
            "names": tuple(sheet_names(input_text, hosts))}


# What else the sheets drive today, for the checks: the names `sheet_hosts` hosts give, the pages that are first-hand
# reports, and the must-carry list.
NAME_LINE = re.compile(r"^- Name given to the flaw: (.+) \[(.+)\]$", re.M)


def sheet_names(input_text, hosts=NUMBERS["sheet_hosts"][0]):
    """Names the input's fact sheet gives with `hosts` or more source hosts (`sheet_hosts`)."""
    head = input_text.find(SHEET_HEAD)
    if head < 0:
        return []
    return [name for name, sources in NAME_LINE.findall(input_text[head:])
            if len({s.split(" ", 1)[-1] for s in sources.split("; ")}) >= hosts]


def finders(sheets):
    """The pages a sheet reads as the finder's own disclosure of the flaw, or as the vendor's own security advisory: the
    recheck of reported attacks counts their plain report of attacks."""
    return [s["url"] for s, f in facts_of(sheets) if f.get("page_role") in ("finder_disclosure", "vendor_advisory")]


# A stopgap a reader can type: an option ("-XX:UseAVX=2", not the "-line" of "one-line"), a setting ("key = value") or
# a command in backticks; prose advice and a developer's code fix ("hash_equals()") are not carried.
OPTION = re.compile(r"(?:(?<![\w-])-{1,2}[A-Za-z][\w:.+=-]*|[\w.\[\]'$]+\s?=\s?[\w.:/'-]+|`[^`]+`)")
DEV_FIX = re.compile(r"(?:suggested fix|one-line fix|patch the|line \d+|commit)", re.I)
FILLER = {"the", "and", "for", "with", "via", "in", "of", "x86", "64", "flaw", "vulnerability", "component", "function",
          "module", "file", "endpoint", "handler", "api", "php", "java", "src", "lib"}


def words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def must_carry(sheets, hosts=NUMBERS["sheet_hosts"][0]):
    """[{kind, words, needles, source}]: each stopgap with an option, setting or command from a rank-A page or the
    finder's own; the upstream project `hosts` hosts give (`sheet_hosts`); the flawed component as the word pair
    `hosts` hosts share, from at least half the pages that name a component. The component's words are the shortest
    page wording that holds the pair."""
    host = picking.host
    out, seen = [], set()
    for s, f in facts_of(sheets):
        if s["rank"] != "A" and f.get("page_role") != "finder_disclosure":
            continue
        for m in f["mitigations"]:
            found = tuple(x.strip("`") for x in OPTION.findall(m))
            if found and not DEV_FIX.search(m) and found not in seen:
                seen.add(found)
                out.append({"kind": "stopgap", "words": " / ".join(found), "needles": list(found), "source": host(s["url"])})
    given = defaultdict(set)
    for s, f in facts_of(sheets):
        if norm(f.get("upstream_project") or ""):
            given[norm(f["upstream_project"])].add(host(s["url"]))
    out += [{"kind": "upstream_project", "words": v, "needles": [v], "source": ", ".join(sorted(hs))}
            for v, hs in given.items() if len(hs) >= hosts]
    pairs, at, pages = defaultdict(set), defaultdict(list), defaultdict(set)
    for s, f in facts_of(sheets):
        w = words(f.get("flawed_component") or "")
        for n, (a, b) in enumerate(zip(w, w[1:])):
            if a == b or a in FILLER or b in FILLER or min(len(a), len(b)) < 3:
                continue
            pairs[f"{a} {b}"].add(host(s["url"]))
            pages[f"{a} {b}"].add(s["url"])
            at[f"{a} {b}"].append(n)
    out += line_steps(sheets)
    named = [s for s, f in facts_of(sheets) if (f.get("flawed_component") or "").strip()]
    # The pair the most hosts share, then the one nearest the start (the head noun).
    best = sorted((-len(h), sum(at[p]) / len(at[p]), p) for p, h in pairs.items()
                  if len(h) >= hosts and 2 * len(pages[p]) >= len(named))
    if best:
        p = best[0][2]
        said = sorted((f["flawed_component"] for _, f in facts_of(sheets)
                       if p in " ".join(words(f.get("flawed_component") or ""))), key=len)
        out.append({"kind": "flawed_component", "words": said[0].split("(")[0].strip() if said else p, "needles": [p],
                    "source": ", ".join(sorted(pairs[p]))})
    return out


LINE = re.compile(r"\d+\.\d+")  # a release line as a page names it ("3.0"), not a version of it


def line_steps(sheets):
    """[{kind "line_step", words, needles, source}]: each release line a rank-A page calls affected that no page gives a
    fixed version of, for the mitigation to name."""
    fixed = [norm(r["version"]) for _, f in facts_of(sheets) for r in f["versions"] if r["status"] == "fixed"]
    lines = {norm(r["version"]) for s, f in facts_of(sheets) if s["rank"] == "A" for r in f["versions"]
             if r["status"] in ("affected", "first_affected") and LINE.fullmatch(norm(r["version"]))}
    # A page that speaks in lines: another line it calls affected has a fixed version of its own ("3.1" and 3.1.24);
    # else "7.22" may be a version (a firmware's), not a line.
    if not any(v.startswith(f"{line}.") for line in lines for v in fixed):
        return []
    out, seen = [], set()
    for s, f in facts_of(sheets):
        for r in f["versions"] if s["rank"] == "A" else ():
            line = norm(r["version"])
            if (r["status"] in ("affected", "first_affected") and LINE.fullmatch(line) and line not in seen
                    and not any(v == line or v.startswith(f"{line}.") for v in fixed)):
                seen.add(line)
                out.append({"kind": "line_step", "words": line, "needles": [line], "source": picking.host(s["url"])})
    return out


def input_carry(text, bounds):
    """[{kind "fixed_version", words, needles, source}]: each fixed version the CVE records give (a strict bound of
    theirs, "<3.3.13", that the input also gives after a fix word or a record lists as fixed), not one the records'
    text calls affected nor below a bound of its line. For `fixed` or `fixes` and the mitigation to name."""
    from pipeline.summarizer import checks, soft  # here, as in merge
    strict = [k for k in bounds if "<" in k and "<=" not in k]
    # One CVE and one bound only: a group's per-CVE fixes and a product's several lines are the fixes rules' (over the
    # 1,233 stored documents, any more flagged 40, most a later fix of all named instead).
    if len(checks.input_cves(text)) != 1 or len(strict) != 1:
        return []
    affected = checks.record_affected(checks.record_texts(text))
    listed = checks.record_fixed(text)
    found = []
    for key in bounds:
        if "<" not in key or "<=" in key or checks.DISTRO_PACKAGE.search(key):
            continue
        v = checks.EPOCH.sub("", key.split("<", 1)[1]).strip()
        given = re.search(rf"\b(?:fixed|patched|resolved|upgrade to|update to|updating to)\b(?:[^.\n]|\.(?=\d)){{0,60}}?(?<![\w.])v?"
                          rf"{re.escape(v)}(?!\w|\.\d|-\d)", text, re.I) or any(  # a sentence's full stop may follow
            re.search(rf"(?<![\w.]){re.escape(v)}(?!\w|\.\d|-\d)", fix) for fix in listed)
        if (given and v not in affected and v not in found and VERSION_ANY.fullmatch(v)
                and not checks.fixed_conflict(list(bounds), {"fixed": v, "fixes": []})):
            found.append(v)
    return [] if len(found) >= soft.MANY_VERSIONS_AT else [{"kind": "fixed_version", "words": v, "needles": [v], "source": "CVE record"}
                                         for v in found]


VERSION_ANY = re.compile(r"[vV]?\d+(?:\.\d+)+")  # a bound's value that is a version alone ("1.18.0 or later" is none)
RECORD = re.compile(r"^CVE record (\S+):\n(.*)$", re.M)
PLAIN = re.compile(r"\d+(?:\.\d+)*")  # a release as an affected list names it ("16"), not "16-qpr2" nor a word


def record_map(text):
    """{cve: record} of the input's "CVE record" blocks."""
    found = {}
    for m in RECORD.finditer(text):
        try:
            found[m[1]] = json.loads(m[2])
        except ValueError:
            continue
    return found


def input_affected(text, bounds):
    """[{kind "affected_version", words, needles, source}]: each release the member CVE records' affected lists name as
    affected, one at a time (no range), of a product they name two or more of, when nothing is fixed: no record gives
    a fixed version or a range, nor the input a strict bound. CVE-2026-104156: the records name Android 14, 15, 16 and
    17, a draw named 17 only. For the mitigation to name all of them or none."""
    from pipeline.summarizer import checks  # here, as in merge
    if any("<" in k and "<=" not in k for k in bounds) or checks.record_fixed(text):  # "android<=17" is no fix
        return []
    named = defaultdict(set)
    for record in record_map(text).values():
        for item in record.get("affected") or []:
            for v in item.get("versions") or [] if isinstance(item, dict) else ():
                if not isinstance(v, dict):
                    continue
                if v.get("lessThan") or v.get("lessThanOrEqual") or v.get("changes") or v.get("status") != "affected":
                    return []
                if PLAIN.fullmatch(str(v.get("version", ""))) and str(item.get("product") or "").strip():
                    named[item["product"].strip()].add(v["version"])
    key = lambda v: tuple(map(int, v.split(".")))  # noqa: E731
    said = " ".join(t for record in record_map(text).values()  # the records' own words, not any page's "up to 16 bytes"
                    for t in [str(record.get("title") or ""), *records.description_texts(record)])
    # A record's "up to 2.0.4": the range is the record's, and its bound is what is carried ("up to 3.1.1/4.0.1": each).
    bounded = {v.lstrip("vV") for m in UPPER_BOUND.finditer(said) for v in (m[1] or m[2]).split("/")}
    # The bound is carried as the record words it, "FusionPBX up to 5.6.5": carried as a release, the reply named it
    # alone.
    return [{"kind": "affected_bound", "words": f"{product} up to {v}", "needles": [product, v], "source": "CVE record"}
            if vs & bounded else
            {"kind": "affected_version", "words": f"{product} {v}", "needles": [product, v], "source": "CVE record"}
            for product, vs in named.items() if len(vs) >= 2 for v in sorted(vs & bounded or vs, key=key)]


# A record lists every release ("2.0.0" to "2.0.4") while its title or description says "0.0.2 till 2.0.4" (33 of 62
# Summaries named only the listed ones). A listed release given as such an upper bound is carried alone: dropping the
# list left no version at all (FusionPBX "up to 5.6.5" named none; pinpoint "up to 3.1.1/4.0.1" lost its 3.1 line).
# Dotted versions only: a bare "up to 16" is days or bytes as often as Android 16.
UPPER_BOUND = re.compile(r"(?:\bthrough|\btill|\buntil|\bup\s+to|<=|≤)\s*(?:and\s+including\s+)?(?:versions?\s+)?"
                         r"(v?\d+(?:\.\d+)+(?:/v?\d+(?:\.\d+)+)*)(?![\w.]*\d)"
                         r"|(?<![\w.])v?(\d+(?:\.\d+)+)\s+(?:and|or)\s+(?:earlier|older|below|prior)\b", re.I)


def versions_named(text, product):
    """The releases `text` names right after `product` ("Android 14, 15, 16, or 17", "Android versions: 14 and 15"),
    each range's ends ("Android 14–17", "14~17", "14 to 17") and a release "or earlier" (`(low, high)` pairs, an open
    end None)."""
    number = r"v?\d+(?:\.\d+)*(?:-[A-Za-z]\w*)?(?![A-Za-z0-9_]|\.\d|-[A-Za-z])"  # a Korean ending may follow ("17이며")  # "16-qpr2" stands in a list as 16
    found = []
    for m in re.finditer(rf"(?<![\w-]){re.escape(product)}(?![\w-])((?:\s+[A-Za-z가-힣]+:?){{0,3}}\s*)({number}"
                         rf"(?:(?:\s*(?:,|/|·|–|-|~|\bto\b|\bthrough\b|\band\b|\bor\b|및|와|과|또는))+\s*{number})*)"
                         rf"(\s*(?:and|or) (?:earlier|older|below|lower)|\s*이하)?", text, re.I):
        parts = re.findall(rf"({number})(\s*(?:–|-|~|\bto\b|\bthrough\b)\s*(?={number}))?", m[2])
        low = None
        for value, dash in parts:
            value = value.lstrip("v").split("-")[0]
            if low is not None:
                found.append((low, value))
                low = None
            elif dash:
                low = value
            else:
                found.append((value, value))
        if m[3] and found:
            found[-1] = (None, found[-1][1])
    return found


def has_version(text, v):
    return bool(re.search(rf"(?<![\w.]){re.escape(v)}(?![\w]|\.\d)", text))


def line_holds(text, v):
    """`text` names `v`, or a version of its release line at least as high (a later fix of the same line, as
    `checks.lost_fixes` reads one: "1.1.2 fixes all three" beside a record's 1.1.1)."""
    from pipeline.summarizer import checks  # here, as in merge
    if has_version(text, v):
        return True
    want = tuple(map(int, checks.VERSION_RE.search(v)[0].split(".")))
    return any(w[:2] == want[:2] and w >= want
               for w in (tuple(map(int, m.split("."))) for m in checks.VERSION_RE.findall(text)))


def carry_left(summary, items):
    """The items a reply leaves out: a stopgap's every option or setting, the project's name, the component's every
    word by its first five letters ("users profile" is in "users.profile.php"), in either language's text; a release
    line in either language's mitigation; a fixed version in `fixed` or `fixes` and in either language's mitigation."""
    from pipeline.summarizer import soft  # here, as in merge
    mitigation = "\n".join(str((summary.get(lang) or {}).get("mitigation", "")) for lang in ("en", "ko"))
    held = "\n".join([str(summary.get("fixed") or ""), *(str(f.get("version", "")) for f in summary.get("fixes") or []
                                                         if isinstance(f, dict))])
    text = "\n".join([*(str((summary.get(lang) or {}).get(k, "")) for lang in ("en", "ko")
                        for k in ("title", "summary", "mitigation", "stopgap_then")),
                      *(" ".join((summary.get(lang) or {}).get("conditions") or []) for lang in ("en", "ko")),
                      str(summary.get("stopgap", "")), str(summary.get("command", ""))]).lower()
    flat_text, have = " ".join(text.split()), {w[:5] for w in words(text)}
    key = lambda v: tuple(map(int, re.findall(r"\d+", v)))  # noqa: E731

    def covered(c, lang):
        product, v = c["needles"]
        said = versions_named(str((summary.get(lang) or {}).get("mitigation", "")), product)
        ours = [i["needles"][1] for i in items if i["kind"] == "affected_version" and i["needles"][0] == product]
        hit = lambda w: any((low is None or key(low) <= key(w)) and key(w) <= key(high) for low, high in said)  # noqa: E731
        return hit(v) or not any(hit(w) for w in ours)

    def ranged(c, lang):  # an upper bound named as one: "5.6.5 and earlier", "up to 5.6.5", "5.6.5 이하", or not named
        product, v = c["needles"]
        said_text = str((summary.get(lang) or {}).get("mitigation", ""))
        said = versions_named(said_text, product)
        hit = lambda w: any((low is None or key(low) <= key(w)) and key(w) <= key(high) for low, high in said)  # noqa: E731
        ours = [i["needles"][1] for i in items if i["kind"] == "affected_bound" and i["needles"][0] == product]
        bound = (any(low is None and key(high) == key(v) for low, high in said)
                 or any(v in [x.lstrip("vV") for x in (m[1] or m[2]).split("/")] for m in UPPER_BOUND.finditer(said_text))
                 or re.search(rf"(?<![\w.]){re.escape(v)}(?![\w.]*\d)\s*(?:버전\s*)?(?:이하|까지)", said_text))
        return bool(bound) or not any(hit(w) or re.search(rf"(?<![\w.]){re.escape(w)}(?![\w.]*\d)", said_text)
                                      for w in ours)

    def carried(c):
        if c["kind"] == "flawed_component":
            return all(w[:5] in have for w in c["needles"][0].split())
        if c["kind"] == "line_step":
            return all(has_version(mitigation, n) for n in c["needles"])
        if c["kind"] == "affected_version":  # all of a product's or none, in each language's mitigation
            return bool(held.strip()) or all(covered(c, lang) for lang in ("en", "ko"))
        if c["kind"] == "affected_bound":  # named as an upper bound or not at all, in each language's mitigation
            return bool(held.strip()) or all(ranged(c, lang) for lang in ("en", "ko"))
        if c["kind"] == "fixed_version":  # four versions or more held: the mitigation names none (`texts/summary.txt`)
            many = len(set(VERSION_ANY.findall(held))) >= soft.MANY_VERSIONS_AT
            return all(line_holds(held, n) and (many or line_holds(mitigation, n)) for n in c["needles"])
        return all(n.lower() in flat_text for n in c["needles"])
    return [c for c in items if not carried(c)]
