"""A Summary written in both languages by one reply ("v3"): what is sent, and what becomes of the reply. Pure: no
request, no store, no setting read here.

The way of one Incident, for the caller that asks the model: `gather` (the input cleaned, its digest) -> a request of
`SYSTEM` and `SCHEMA` (`LABELLED_SYSTEM` and `LABELLED_SCHEMA` to have the labels too) with `Given.text` -> `read` (the reply's JSON, or `checks.Refused`) -> `entry` (its texts put
together in both languages) -> `code_faults`. With faults `to_mend` keeps, one revision: the same request with the draft
(`draft_text`) as the assistant's turn and the list (`told`) as the user's -> `mended`, which takes the revision or keeps
the draft. The model judges none of its own work: it mends only what code found.

The writer gives each update, step and condition by itself, with its CVEs, its Korean beside it; code alone puts them
in the order a reader follows, writes the sentences that are always the same and puts the CVE IDs on, so that the two
languages cannot differ in them.

- The checks take their facts from the cleaned text before the caller's cut.
- A reply with no update is never told as "The available sources name no fixed version.", for any Incident. Without,
  the mitigation is the steps alone.
- An update that names no product counts as none, there and in what is published.
- A mend that fills such an empty list is taken with the faults that the list could not show (`unshown`).
- A mend whose published conditions, updates or steps become empty is refused, not only one whose reply's lists do.
- `read` takes only a finished reply of the schema's shape."""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from pipeline import inputs, records
from pipeline.inputs import CVE_ID
from pipeline.summarizer import bilingual_checks as found
from pipeline.summarizer import prepared
from pipeline.summarizer.bilingual_checks import (NUMBERED, TEXTS, WILDCARD, holds, is_prerelease, marks, nums,
                                                  same_product, vkey, zero)
from pipeline.summarizer.checks import Refused, shape

FOLDER = Path(__file__).parent / "texts"
# The writing rules, then the Korean of each text: one system prompt, for the draft and its mend
SYSTEM = "".join((FOLDER / f"bilingual_{part}.txt").read_text("utf-8") for part in ("write", "korean"))
REVISE = (FOLDER / "bilingual_revise.txt").read_text("utf-8")
SCHEMA = json.loads((FOLDER / "bilingual.schema.json").read_text("utf-8"))
# The labels a reply may hold last in "meta" (`labels`), by name with their forms, and what the prompt says of them
LABELS = json.loads((FOLDER / "bilingual_labels.schema.json").read_text("utf-8"))
LABELS_TEXT = (FOLDER / "bilingual_labels.txt").read_text("utf-8")


def with_labels(schema):
    """The reply's schema that asks for LABELS too, last in "meta". A list of strings goes by reference, as in the rest:
    the platform refuses a form that grows too large (`runner.sent`)."""
    meta, words = schema["properties"]["meta"], schema["$defs"]["words"]
    asked = {name: {"$ref": "#/$defs/words"} if form == words else form for name, form in LABELS.items()}
    meta = meta | {"properties": meta["properties"] | asked, "required": [*meta["required"], *LABELS]}
    return schema | {"properties": schema["properties"] | {"meta": meta}}


# What is sent to have the labels: SYSTEM and SCHEMA with them, for the draft and its mend alike
LABELLED_SYSTEM, LABELLED_SCHEMA = SYSTEM + LABELS_TEXT, with_labels(SCHEMA)


# ---- the input: cleaned, and what its sources say of versions

OTHER = re.compile(r"^(CVE-\d{4}-\d{4,})(?: \(CVSS [\d.]+[^)]*\))?: (.*)$")  # as `inputs.scored` writes its head
SHEET_FIX = re.compile(r"^- Fixed version: (?:(.+?): )?v?(\d[^\s,(\[]*)(?: \(fixes ([^)]*)\))?")
FIXED_LIST = re.compile(r"issue is fixed in ((?:[^.]|\.(?=\d))+)")  # "This issue is fixed in Acme 26.7.2 and Acme Lite 26.7.2, …"
AFFECTS = re.compile(r"This issue affects ([^:.]+): ((?:[^.]|\.(?=[\d*]))+)")  # "…: from 7.4.0 before 7.7.0.2, …"
# A version as a source writes it, its sentence's stop after it ("before 7.3.1.8."), never a line's wildcard ("6.1.*",
# "2.x") nor a part of a longer one
VERSION = r"v?(\d+(?:\.\d+)+(?:-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?)(?![\w*-]|\.[\dxX*])"
DOTTED = re.compile(r"(?<![\w.-])" + VERSION)
# "**Fixed in:** Eclipse Serializer 4.4.0": a label's colon and stars, and one to three capitalized words of a product's
# name (`FIX_NAME`) between "fixed in" and the version
FIXED_IN = r"fixed in:?\**:?\s+"
TEXT_FIX = re.compile(
    rf"\b(?:{FIXED_IN}(?-i:(?:[A-Z][\w.-]*\s+){{0,3}})|(?:fixed prior to|before|prior to|upgrade to|update to)\s+)"
    r"(?:the\s+)?(?:release\s+|version\s+)?" + VERSION, re.I)
FIX_NAME = re.compile(rf"{FIXED_IN}((?-i:(?:[A-Z][\w.-]*\s+){{1,3}}))", re.I)
FIX_LABEL = re.compile(r"fixed in\**:", re.I)  # the label form, the only one read on a page (its prose tells of others)
# A bold label of its own ("**Exploited:** No **Fixed in:** 4.4.0"): the "No" before it is another field's value, but
# "will be", "not", "never" and "yet" lead into it
OWN_LABEL = re.compile(r"(?<!\bbe)(?<!\bnot)(?<!\byet)(?<!\bnever)\s\*\*$", re.I)
THROUGH = re.compile(r"(?:\b(?:from\s+)?v?(\d+(?:\.\d+)+)\s+)?\b(?:through|up to(?:,? and including,?)?)\s+" + VERSION,
                     re.I)
NOT_FIX_BEFORE = re.compile(r"\b(?:not|no|never)\b(?:\W+\w+){0,2}\W*$", re.I)  # "not fixed in", "is not yet fixed in"
PLANNED_BEFORE = re.compile(r"\b(?:will\s+be|planned|scheduled|expected|yet\s+to\s+be|upcoming)\b(?:\W+\w+){0,3}\W*$",
                            re.I)
UNAFFECTED_AFTER = re.compile(r"^[\s,)]*(?:(?:and|or)\s+(?:[\w.]+\s+){0,2})?(?:are|is|were|remains?)\s+"
                              r"(?:not\s+(?:affected|vulnerable|impacted)|unaffected)\b", re.I)
# A sentence telling of a version to come ("will be corrected in the following upcoming versions", "is planned for")
PLANNED = re.compile(
    r"\b(?:will be (?:corrected|fixed|addressed|resolved|patched|released|available|included|shipped)"
    r"|(?:is|are) (?:planned|scheduled|expected)|planned (?:for|release)|scheduled (?:for|to)|upcoming"
    r"|yet to be (?:released|fixed|published)|not yet (?:released|available))\b", re.I)
# A fix with no version: a Microsoft KB, a patch's or a hotfix's ID, an IBM APAR
PATCH_REF = re.compile(
    r"\bKB\d{6,8}\b|\b(?:Patch|Hotfix|Fix) (?:ID|number|No\.?)[:#]?\s*[A-Za-z0-9][\w.-]*\d\b"
    r"|\b(?:Patch|Hotfix) (?!CVE-)[A-Z]{1,6}[-_]?\d{3,}[\w-]*\b|\bPatch \d{7,9}\b|\bAPAR (?:IJ|IT|PH|PI|PJ)\d{5}\b")
OPS = re.compile(r"(>=|>|<=|<|=)\s*v?([\w.\-*]+)")
# A GitHub advisory page's fields. No gap runs into the next package's or its next ranges, or a page of such heads alone
# would be read again from each of them
GHSA = re.compile(r"## (?:Package|Software) ((?:(?!## (?:Package|Software) ).)+?) ## Affected versions "
                  r"((?:(?!## (?:Package|Software|Affected versions) ).)+?) ## Patched versions (.+?)(?= ##|$)")
SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\"'(])")


@dataclass(frozen=True)
class Given:
    """One Incident's input. Every part of an entry and every check reads it, the draft's and the revision's alike."""
    text: str      # what is sent
    own: list      # the Incident's own CVEs, in the input's order
    line: list     # those the reply writes conditions for
    names: list    # the product and vendor names the Korean keeps as written
    digest: dict   # `digest` of the cleaned, uncut text: the checks' facts; its "clean_input" is `text`, for their words


def gather(text, numbers, prepare=None):
    """`text`: an input of `inputs.summary`, with none of the notes that follow it. `numbers`: the settings' numbers.
    `prepare`: the caller's cut of the cleaned text, its result sent in its place; none, the cleaned text is sent. All
    that the sources say is read before the cut. A malformed record raises whatever error it meets (`prepared.text`)."""
    d = digest(text, numbers)
    sent = prepare(d["clean_input"]) if prepare else d["clean_input"]
    return Given(sent, d["own_cves"], d["line_cves"], found.names(d), d | {"clean_input": sent})


def flat(text):
    """A text in lower case without quotes, marks and line ends: a CVE record stands in the input as raw JSON, with
    \\n and \\" where a quote has plain text."""
    return " ".join(re.sub(r"\\+[nrt]?|[`*_|\"'“”‘’]", " ", text).lower().split())


def quoted(quote, text):
    """A quote stands in the input when its parts (split at "…" or "...") do, in order; of several ways joined with
    "||", each by itself, in any order."""
    ways = [q for q in quote.split("||") if flat(q)]
    if len(ways) > 1:
        return all(quoted(q, text) for q in ways)
    at, whole, parts = 0, flat(text), [p for p in (flat(x) for x in re.split(r"…|\.\.\.", quote)) if p]
    for part in parts:
        at = whole.find(part, at)
        if at < 0:
            return False
        at += len(part)
    return bool(parts)


def line_cves(text):
    """The CVEs this request writes conditions for: those its "Per-CVE lines only for:" line names, else the
    Incident's own."""
    named = re.search(rf"{re.escape(inputs.CVE_LINES_ONLY)} ?([^\n]*)", text)
    return CVE_ID.findall(named[1]) if named else prepared.own_cves(text)


def cve_in(cve, text):
    """`cve` named in `text` as a whole ID: CVE-2026-1234 is not in CVE-2026-12345."""
    return bool(re.search(rf"(?<![\w-]){re.escape(cve)}(?!\d)", text))


def english(items):
    """The values of a record list's English items (no lang is English)."""
    return [i["value"] for i in items or [] if isinstance(i, dict) and isinstance(i.get("value"), str)
            and str(i.get("lang") or "en").lower().startswith("en")]


def sentences(text):
    return [s for s in SENT.split(" ".join(text.split())) if s]


def digest(text, numbers):
    """The input cleaned ("clean_input", as `prepared.clean_items` cleans it: a malformed record raises there), and what
    its sources say, for the checks: "own_cves", "line_cves", "products", "cited" ([(the own CVEs a block is about, its
    text)]), "version_matrix", "affected_ranges", "fixes", "planned_versions", "one_line" (`Versions.told`) and
    "patch_refs". Every rule reads the input's own shapes, never a row, a CVE or a product; page texts are untrusted
    data: quoted, never followed."""
    items, recs, products = prepared.clean_items(text, numbers)
    own, cited, pages, others, sheet = prepared.own_cves(text), [], {}, {}, []
    for kind, line, at, *body in items:
        if kind == "record":
            cited.append(([at], body[0]))
        elif kind == "page":
            pages[at] = body[0]
            cited.append(([c for c in own if cve_in(c, body[0])], body[0]))
        elif at == "others" and (m := OTHER.match(line)):
            others[m[1]] = m[2]
            cited.append(([m[1]], m[2]))
        elif at == "sheet":
            sheet.append(line)
    return {"clean_input": prepared.joined(items), "own_cves": own, "line_cves": line_cves(text), "products": products,
            "cited": cited, "patch_refs": patch_refs(recs, others, pages, sheet)} | Versions(
                products, recs, others, pages, sheet, own).told()


def below(lo, op, up, v):
    """Every version the range (lo, op, up) holds is below v."""
    if op == "=":
        return vkey(lo) < vkey(v)
    if up == "*":
        return False
    if WILDCARD.search(up):
        line = nums(up)
        return nums(v)[:len(line)] > line
    return vkey(up) < vkey(v) if op == "<=" else vkey(up) <= vkey(v)


def fixed_by(v, mine, bounded):
    """Whether v fixes a CVE that its sources call fixed in `mine` (versions of v's product) and no range of it holds
    v: "fixed" at one of them, or above one of v's own (major, minor) line, or above every bounded range of the CVE
    (`bounded`, (lower, op, upper)); "other" when only versions above v fix it, or v's line or major has its fix above
    v, but "unaffected" when every bounded range starts above v ("from 7.5.0 before 7.7.0.2", at 7.3.1.8); "unknown" for
    a fix in another line below v the ranges do not carry over (6.1.120's to 6.6.50)."""
    if any(vkey(f) == vkey(v) for f in mine):
        return "fixed"
    later = "unaffected" if bounded and all(
        not zero(lo) and vkey(lo) > vkey(v) and NUMBERED.fullmatch(v) and NUMBERED.fullmatch(lo)
        for lo, _, _ in bounded) else "other"
    line = [f for f in mine if nums(f)[:2] == nums(v)[:2]]
    if line:
        return "fixed" if any(vkey(f) <= vkey(v) for f in line) else later
    major = [f for f in mine if nums(f)[:1] == nums(v)[:1]]
    if not any(vkey(f) < vkey(v) for f in mine) or major and all(vkey(f) > vkey(v) for f in major):
        return later  # its fix in v's major comes later (macOS 27.3's, not 27.2)
    return "fixed" if bounded and all(below(*r, v) for r in bounded) else "unknown"


def same_name(p, q):
    return not p or not q or p.lower() == q.lower()


class Versions:
    """What an input's sources say of versions, gathered from its records, its Other CVEs lines, its pages and its fact
    sheet: `ranges` [(cve, product, lower, op, upper)], `fixes` {cve: {(product, version)}} in order, `extra` the fixes
    of no named CVE, `planned` the versions said to come."""

    def __init__(self, listed, recs, others, pages, sheet, own):
        self.known = list(dict.fromkeys([
            " ".join(str(a.get("product") or "").split()) for f in recs.values() for a in f.get("affected") or []
            if isinstance(a, dict) and a.get("product")] + listed))
        self.sole = ""  # read by `canon` while the only product is worked out
        self.sole = self.canon(self.known[0]) if len({self.canon(k).lower() for k in self.known}) == 1 else ""
        self.own, self.ranges, self.fixes, self.extra, self.planned = own, [], {}, {}, {}
        for cve, f in recs.items():
            self.of_record(cve, f)
        for cve, text in others.items():
            self.of_text(cve, text)
        titles = {c: t for c, f in recs.items() if len(t := flat(str(f.get("title") or ""))) >= 25}
        for body in pages.values():
            self.of_page(body, titles)
        for m in filter(None, map(SHEET_FIX.match, sheet)):
            for cve in CVE_ID.findall(m[3] or "") or [None]:
                self.fix(cve, self.canon(m[1]) if m[1] else self.sole, m[2])
        for text in [*others.values(), *(v for f in recs.values() for key in ("descriptions", "solutions", "workarounds")
                                         for v in english(f.get(key))), *pages.values(), *sheet]:
            self.plans_of(text)

    def canon(self, name):
        """A source's name for a product as the records name it ("macOS Tahoe", "Acme mac-os": "macOS")."""
        def spaced(x):
            return re.sub(r"[\s_-]+", " ", x.lower())
        name = " ".join(str(name or "").split())
        if re.fullmatch(r"(?:versions?|releases?)?", name, re.I):  # "fixed in version 2.2.0" names no product
            return self.sole
        return next((k for k in self.known if k.lower() == name.lower()), None) or next(
            (k for k in self.known if same_product(spaced(k), [spaced(name)])), name)

    def fix(self, cve, product, version):
        if re.search(r"\d", version) and not WILDCARD.search(version):
            (self.fixes.setdefault(cve, {}) if cve else self.extra)[(product, version)] = None

    def spec(self, cve, product, text):
        """The ranges of ">= 0.71, < 11.0.12", "= 12.0.0", ">= 12.0.0" (no fix above)."""
        def low(x):  # a lower bound with no digit ("unspecified", "All") is none
            return x if re.search(r"\d", str(x or "")) else "0"
        lo = None
        for op, x in OPS.findall(text):
            if op in (">=", ">"):
                self.ranges += [(cve, product, lo, "<", "*")] if lo is not None else []
                lo = low(x)
            else:
                self.ranges.append((cve, product, low(x), "=", x) if op == "=" else (cve, product, lo or "0", op, x))
                lo = None if op != "=" else lo
        self.ranges += [(cve, product, lo, "<", "*")] if lo is not None else []

    def fix_product(self, m, near):
        """The product a TEXT_FIX names between "fixed in" and the version, else `near`; None: another's."""
        words = re.sub(r"\b(?:the|versions?|releases?)\b", " ", (FIX_NAME.match(m[0]) or ["", ""])[1], flags=re.I).strip()
        return near if not words else self.canon(words) if self.canon(words) in self.known else None

    def of_text(self, cve, text):
        """A description's own words: a fixed-in list, "This issue affects …", "before 2.0"."""
        for m in FIXED_LIST.finditer(text):
            for x in re.split(r",\s*(?:and\s+)?|\s+and\s+", m[1]):
                if mm := re.match(r"(.+?)\s+v?(\d[\w.\-]*)$", x.strip()):
                    self.fix(cve, self.canon(mm[1]), mm[2])
        for m in AFFECTS.finditer(text):  # a product no record nor the header names ("undefined") is the only one
            product = self.canon(m[1]) if self.canon(m[1]) in self.known else self.sole
            for part in m[2].split(",") if product else ():
                lo, up = re.search(r"from\s+v?(\d\S*)", part), re.search(r"\b(before|through)\s+v?(\d\S*)", part)
                if up:
                    self.ranges.append((cve, product, lo[1] if lo else "0", "<" if up[1] == "before" else "<=", up[2]))
        for m in TEXT_FIX.finditer(text):
            clause = clause_before(text, m.start())
            # "versions before 1.2 are not affected": no fix
            if UNAFFECTED_AFTER.match(text[m.end():m.end() + 80]):
                continue
            if PLANNED_BEFORE.search(clause):
                self.planned[m[1]] = None
                continue
            if NOT_FIX_BEFORE.search(clause):
                continue
            if product := self.fix_product(m, self.named_before(text, m.start())):
                self.fix(cve, product, m[1])
                if re.match(r"(?:fixed\s+)?(?:before|prior)\b", m[0], re.I):  # "Manager 5.0 before 15.8.0": a range too
                    lo = re.search(r"(?:\bfrom\s+)?\bv?(\d+(?:\.\d+)+)\s+$", text[max(0, m.start() - 30):m.start()])
                    self.ranges.append((cve, product, lo[1] if lo else "0", "<", m[1]))
        for m in THROUGH.finditer(text):
            if UNAFFECTED_AFTER.match(text[m.end():m.end() + 80]) or re.search(
                    r"\b(?:unaffected|not affected)\b", clause_before(text, m.start()), re.I):
                continue
            if product := self.named_before(text, m.start()):
                self.ranges.append((cve, product, m[1] or "0", "<=", m[2]))

    def named_before(self, text, start):
        """The last known product named right before `start`, else the only one."""
        before = text[max(0, start - 150):start].lower()
        return max(((before.rfind(k.lower()), k) for k in self.known if k.lower() in before), default=(-1, self.sole))[1]

    def of_record(self, cve, f):
        entries = [a for a in f.get("affected") or [] if isinstance(a, dict)]
        for a in entries:
            product = self.canon(a.get("product") or a.get("packageName"))
            for v in (v for v in a.get("versions") or [] if isinstance(v, dict) and v.get("status") == "affected"):
                ver = str(v.get("version") or "").strip()
                at = [c.get("at") for c in v.get("changes") or [] if isinstance(c, dict) and c.get("status") == "unaffected"]
                upper = v.get("lessThan") or v.get("lessThanOrEqual") or (min(at, key=vkey) if at else None)
                if upper:
                    lower = ver if not OPS.search(ver) and ver != upper and re.search(r"\d", ver) else "0"
                    self.ranges.append((cve, product, lower, "<=" if upper == v.get("lessThanOrEqual") else "<",
                                        str(upper)))
                elif OPS.search(ver):
                    self.spec(cve, product, ver)
                elif bound := records.stated_bound(ver):
                    self.ranges.append((cve, product, "0", bound[0], bound[1]))
                elif re.search(r"\d", ver):
                    self.ranges.append((cve, product, ver, "=", ver))
        first = self.canon(next((a.get("product") or a.get("packageName") for a in entries), ""))
        for fixed in records.record_fixes(f):  # "product version"; a package's without its product
            product, _, version = fixed.rpartition(" ")
            self.fix(cve, self.canon(product) if product else first, version)
        self.of_text(cve, " ".join(english(f.get("descriptions"))))

    def of_page(self, body, titles):
        """A page's "Fixed in:" label, of its one CVE: the only one of the Incident's it names or, when it names none,
        whose record's title (`titles`) it holds; and the versions of a GitHub advisory page of one CVE."""
        named = [c for c in self.own if cve_in(c, body)]
        about = named if named else [c for c, t in titles.items() if t in flat(body)]
        for m in TEXT_FIX.finditer(body) if len(about) == 1 else ():
            if not FIX_LABEL.match(m[0]) or not (product := self.fix_product(m, self.sole)):
                continue
            clause = clause_before(body, m.start())
            if PLANNED_BEFORE.search(clause):  # "will be fixed in: 4.4.0"
                self.planned[m[1]] = None
            elif not NOT_FIX_BEFORE.search(clause) or m[0][0] == "F" and OWN_LABEL.search(clause):
                self.fix(about[0], product, m[1])
        for m in GHSA.finditer(body) if len(named) == 1 else ():
            self.spec(named[0], self.canon(m[1]), m[2])
            for v in re.findall(r"(?<!\S)v?(\d[^\s,]*)", m[3]):  # "11.0.12 12.0.1"; never "2.x" (`fix`)
                self.fix(named[0], self.canon(m[1]), v)

    def plans_of(self, text):
        """The versions a sentence says are to come ("will be corrected in the following upcoming versions: … 6.1.1-3
        and 7.0.0-1"): those after its cue, or before one it has for its subject ("7.0.0-1 is planned"), in the cue's
        own table cell (a timeline's next row is another)."""
        for s in sentences(text):
            if cue := PLANNED.search(s):
                subject = re.match(r"(?:is|are)\b", cue[0], re.I)
                near = s[max(0, cue.start() - 100) if subject else cue.start():cue.start() + 200]
                cell = next((x for x in near.split("|") if PLANNED.search(x)), near)
                self.planned |= dict.fromkeys(DOTTED.findall(cell))

    def fixed_in(self, product):
        """{cve: the versions of `product` that fix it}"""
        return {c: [f for p, f in given_as if same_name(p, product)] for c, given_as in self.fixes.items()}

    def single_line(self, product):
        """No CVE of it fixed in two lines, and its fixes all of one major version."""
        mine_of = self.fixed_in(product).values()
        return all(len({tuple(nums(f)[:2]) for f in mine}) < 2 for mine in mine_of) and len(
            {nums(f)[0] for mine in mine_of for f in mine if nums(f)}) < 2

    def told(self):
        """"version_matrix": each version a source gives as a fix, with the CVEs it fixes, those its sources still call
        affected at it, those fixed only in other versions and those it may or may not fix ("unknown"), less a version
        `superseded`; "affected_ranges"; "fixes": each with its CVE or None; "planned_versions", less those released;
        "one_line": {a product in lower case: it has one line alone (`holds`'s `single`)}."""
        dests = {}  # one spelling a version
        for d in sorted({d for given_as in self.fixes.values() for d in given_as} | set(self.extra)):
            dests.setdefault((d[0].lower(), d[1]), d)
        one_line = {p.lower(): self.single_line(p)
                    for p in dict.fromkeys([r[1] for r in self.ranges] + [p for p, _ in dests.values()])}
        matrix = [self.row(product, v, one_line[product.lower()])
                  for product, v in sorted(dests.values(), key=lambda d: (d[0].lower(), vkey(d[1])))]
        released = {vkey(v) for _, v in dests.values()}  # a version a source gives as a fix is no longer to come
        return {"version_matrix": [x for x in matrix if not self.superseded(x, matrix, one_line)],
                "affected_ranges": list(dict.fromkeys(self.ranges)),
                "fixes": [{"cve": c, "product": p, "version": v}
                          for c, given_as in [*self.fixes.items(), (None, self.extra)] for p, v in sorted(given_as)],
                "planned_versions": sorted((v for v in self.planned if vkey(v) not in released), key=vkey),
                "one_line": one_line}

    def row(self, product, v, single):
        mine_of = self.fixed_in(product)

        def fixed_here(cve):
            return any((not q or not product or same_product(q, [product])) and vkey(f) == vkey(v)
                       for q, f in self.fixes.get(cve, {}))
        # A range holding v leaves its CVE affected there, unless the CVE is said fixed at v itself (a change to
        # unaffected at a hotfix inside the range), or at a version of v's own line at or below v that the range
        # holds too: the range's source is wrong there (GHSA "< 12.0.0" patched "11.0.12": 11.0.15 is fixed).
        still = sorted({c for c, p, lo, op, up in self.ranges
                        if same_name(p, product) and c and holds(lo, op, up, v, single) and not fixed_here(c)
                        and not any(nums(f)[:2] == nums(v)[:2] and vkey(f) <= vkey(v) and holds(lo, op, up, f, single)
                                    for f in mine_of.get(c, []))})
        by = {"fixed": [], "other": [], "unaffected": [], "unknown": []}
        for c, mine in mine_of.items():
            if c not in still and mine:
                by[fixed_by(v, mine, [(lo, op, up) for cc, p, lo, op, up in self.ranges
                                      if cc == c and same_name(p, product) and op != "="])].append(c)
        return {"product": product, "version": v, "prerelease": is_prerelease(v), "fixed_cves": sorted(by["fixed"]),
                "still_affected_cves": still, "other_line_cves": sorted(by["other"]),
                "unknown_cves": sorted(by["unknown"])}

    def superseded(self, x, matrix, one_line):
        """A later release fixes all it fixes and more: of its own line, or, when it leaves more CVEs than it fixes, the
        one its unfixed ranges end at."""
        partial = len(x["still_affected_cves"]) > len(x["fixed_cves"])

        def ends_at(y):
            return {c for c, p, lo, op, up in self.ranges if same_name(p, y["product"]) and op == "<"
                    and up == y["version"] and holds(lo, op, up, x["version"], one_line[y["product"].lower()])}
        return any(not y["prerelease"] and x["product"].lower() == y["product"].lower()
                   and vkey(y["version"]) > vkey(x["version"]) and set(x["fixed_cves"]) < set(y["fixed_cves"])
                   and (nums(x["version"])[:2] == nums(y["version"])[:2]
                        or partial and set(x["still_affected_cves"]) <= ends_at(y)) for y in matrix)


def clause_before(text, start):
    return re.split(r"[.;:!?,\n](?:\s|$)", text[max(0, start - 120):start])[-1]


def patch_refs(recs, others, pages, sheet):
    """The fixes the sources name without a version (a KB, a patch's or a hotfix's ID, an APAR), in input order."""
    texts = [" ".join(v for key in ("descriptions", "solutions", "workarounds") for v in english(f.get(key)))
             for f in recs.values()] + [*others.values(), *pages.values(), "\n".join(sheet)]
    return list(dict.fromkeys(" ".join(m[0].split()) for text in texts for m in PATCH_REF.finditer(text)))


# ---- the reply read, and put together in both languages

LONE = re.compile(r"[\ud800-\udfff]")  # half a character ("\\ud83d" alone in a reply's JSON): no file can hold it
COMMIT = re.compile(r"commits?\s+[`#]?[0-9a-f]{7,40}\b", re.I)  # an action that is a commit alone, no instruction
PARTS = (("mitigation", "mitigation"), ("conditions", "cond"))  # an entry's parts and the prefix of their items' IDs
TIMINGS = ("before_update", "until_update", "with_or_after_update", "no_fix")  # a step's, as the schema has them
NO_FIX = "The available sources name no fixed version."
NO_FIX_KO = "확인된 자료에는 수정 버전이 나와 있지 않습니다."
# said by code before the stopgaps, in both languages, so that none reads as needed after the update
STOPGAP = {"en": "If you cannot update yet, do the following until you can.", "cves": None,
           "ko": "아직 업데이트할 수 없다면 업데이트할 때까지 다음 조치를 하세요."}
NO_UPDATES = "updates: none, though the Incident has its own CVEs"
UNTIED = {"ko": "(어느 CVE의 것인지 자료에 나와 있지 않음)", "en": "(the sources do not say which CVEs)"}


def whole(x):
    """A reply, or any part of one, with each half character replaced: as soon as it is read, or nothing stores it."""
    if isinstance(x, str):
        return LONE.sub("\ufffd", x)
    if isinstance(x, dict):
        return {whole(k): whole(v) for k, v in x.items()}
    return [whole(v) for v in x] if isinstance(x, list) else x


def misshapen(raw):
    """Why a reply's JSON is not of SCHEMA, or None. `shape` reads no "$ref", the "cves" of a condition or a step. Its
    labels are not looked at: a bad one refuses no reply (`labels.replied` drops it)."""
    if isinstance(raw, dict) and isinstance(raw.get("meta"), dict):
        raw = raw | {"meta": {k: v for k, v in raw["meta"].items() if k not in LABELS}}
    return shape(raw, SCHEMA) or next(filter(None, (
        shape(x["cves"], SCHEMA["$defs"]["words"], f"reply.{k}[{n}].cves")
        for k in ("conditions", "steps") for n, x in enumerate(raw[k]))), None)


def read(text, stop):
    """The JSON of a reply that stopped so; `checks.Refused` for one that is no finished answer of SCHEMA."""
    why = ""
    if stop == "pause_turn":
        why = "the turn paused unfinished"
    elif stop == "max_tokens":
        why = "reply limit"
    else:
        try:
            raw = whole(json.loads(text))
        except ValueError:
            why = "not JSON"
        except RecursionError:
            why = "nested too deep"
        else:
            if "<|endoftext|>" in text or "Human:" in text and "Assistant:" in text:
                why = "leaked turn"
            elif stop == "refusal":
                why = "refused"
            elif stop != "end_turn":  # "model_context_window_exceeded" or one not known yet
                why = "not finished"
            elif wrong := misshapen(raw):
                why = f"malformed reply: {wrong}"
    if why:
        raise Refused(f"{why} (stop {stop})", cut=stop == "max_tokens")
    return raw


def entry(raw, given):
    """The JSON `read` gave as an entry: "raw" (the reply, as code put it right), "parts" (each piece of the mitigation and
    the conditions, in both languages, with its CVEs and the reply's own field), "en" and "ko" (the finished texts),
    "ungrounded" (the quotes the input lacks) and "ko_faults" ({an item's ID: its faults}). "error" only when a text
    every entry must have is empty in a language, or an Incident with own CVEs has no update: such an entry is not to be
    published."""
    raw = with_commits_applied(same_titles(raw))
    parts = parts_of(raw, given.own, given.line)
    made = {"raw": raw, "parts": parts, "en": rendered(raw, given.own, parts),
            "ungrounded": [x["quote"] for x in raw["conditions"] + raw["steps"] if not quoted(x["quote"], given.text)]}
    items = ko_items(made)
    ko = repaired(items, {k: raw[f"{k}_ko"].strip() for k in TEXTS} | {
        f"{pre}.{i}": p["ko"] for f, pre in PARTS for i, p in enumerate(parts[f])})
    made["ko_faults"] = {i["id"]: said for i in items if (said := korean_said(given, made, i, ko.get(i["id"], "")))}
    put_korean(made, given.own, items, ko)
    if given.own and no_updates(raw):
        made.setdefault("error", NO_UPDATES)
    return made


def no_updates(raw):
    """The reply has no update, or none that names a product."""
    return not any(u["product"].strip() for u in raw["updates"])


def korean_said(given, made, item, ko):
    item = with_line(item, ko, made)
    return found.ko_faults(item, ko, given.text) + found.name_faults(given.names, item["en"], ko)


def with_commits_applied(raw):
    """The reply with "apply " before an action that starts with a commit, for "If you use X, commit …" tells nobody what
    to do."""
    return raw | {"updates": [u | {"action": f"apply c{a[1:]}"} if COMMIT.match(a := u["action"].strip()) else u
                              for u in raw["updates"]]}


def same_titles(raw):
    """The reply with the CVE IDs that close one language's title in parentheses taken off, when the other title lacks
    them: an entry's CVEs are shown beside it, and no request is paid for this."""
    out = dict(raw)
    for k in ("title", "easy_title"):
        en, ko = raw[k], raw[f"{k}_ko"]
        if set(CVE_ID.findall(en)) != set(CVE_ID.findall(ko)):
            out[k], out[f"{k}_ko"] = (re.sub(r"\s*\((?:CVE-\d{4}-\d+(?:\s*(?:,|and|및|·)\s*)?)+\)\s*$", "", x)
                                      for x in (en, ko))
    return out


def bare(text, own):
    """A text without the Incident's own CVE IDs the model wrote around it (code adds them from "cves"); another CVE's
    ID is content."""
    if not own:
        return text
    one = "(?:" + "|".join(map(re.escape, own)) + r")(?!\d)"
    ids = rf"{one}(?:(?:\s*[,;/]\s*(?:and |or )?|\s+(?:and|or|및|또는)\s+){one})*"
    text = re.sub(rf"\s*\((?:{ids})(?: only)?\)$", "", text)
    return re.sub(rf"^(?:[Ff]or )?{ids}(?:의 경우)?\s*:\s*(?!CVE-)", "", text).strip()


def bare_ko(ko, en, cves, own):
    """The Korean of a step or condition without the CVE IDs code puts on it: as `bare`, and where they stand elsewhere
    in it, unless its English names one of them too. IDs of only some of its CVEs are content and stay."""
    ko, mine = bare(ko.strip(), own), set(cves) & set(own)
    if not mine or mine & set(CVE_ID.findall(en)):
        return ko
    ids = rf"(?P<ids>{CVE_ID.pattern}(?:\s*(?:[,;/]|및|또는|과|와)\s*{CVE_ID.pattern})*)"

    def without(pattern, new, text):
        return re.sub(pattern, lambda m: new(m) if set(CVE_ID.findall(m["ids"])) == mine else m[0], text)
    ko = without(rf"\s*\({ids}\)", lambda m: "", ko)
    ko = without(rf"^{ids}(?:의 경우(?:에는|에)?|에 대해(?:서는)?)?[,:]?\s+", lambda m: "", ko)
    after = {"를": "을", "는": "은", "가": "이", "와": "과", "로": "으로"}  # the particle after 취약점
    return without(rf"{ids}(?: 취약점)?(?P<particle>[를는가와로])?",
                   lambda m: "이 취약점" + after.get(m["particle"], ""), ko).strip()


def full_ids(cves, own):
    """IDs as the model wrote them, each written short ("112592", "2026-112592", "cve-2026-112592") made the Incident's
    own ID it is; a number two of its IDs end in, or another CVE's ID, stays as written."""
    tails = [c.rsplit("-", 1)[1] for c in own]
    longer = {t: c for t, c in zip(tails, own) if tails.count(t) == 1} | {c[4:]: c for c in own} | {
        c.lower(): c for c in own}
    return [longer.get(c.strip().lower(), c) for c in cves]


def joined(product, affected):
    """The product and its range, the words the range repeats from the product's end said once ("Acme OS 12.2" and
    "12.2 before 12.2.4", "Acme 1.2" and "1.2.4 and earlier"). A range that starts outside the version the product ends
    with stands apart from it: "Acme 11.0, versions 0.71 before 11.0.15"."""
    p, r = product.split(), affected.split()

    def again(n):
        tail, start = [w.lower() for w in p[-n:]], [w.lower().rstrip(",") for w in r[:n]]
        return tail[:-1] == start[:-1] and (start[-1] == tail[-1] or start[-1].startswith(tail[-1] + "."))
    n = next((n for n in range(min(len(p), len(r)), 0, -1) if again(n)), 0)
    line = re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:\.[xX*])?", p[-1]) if p else None
    low = re.match(r"(?:versions?\s+)?((?:from\s+)?v?(\d+(?:\.\d+)*)(?!\w).*)", affected.strip(), re.S)
    if not n and line and low and nums(low[2])[:len(nums(line[1]))] != nums(line[1]):
        return f"{' '.join(p)}, version{'' if low[1] == low[2] else 's'} {' '.join(low[1].split())}"
    return re.sub(r"(?<!\S)(\S+)(?: \1)+(?!\S)", r"\1", " ".join(p[:len(p) - n] + r), flags=re.I)


def part(en, cves, ko, at):
    """One piece of an entry, `at` the reply's own field ("updates[0]")."""
    return {"en": en, "cves": cves, "ko": ko, "field": at}


def once(parts):
    """The parts with English, one for the same English and CVE IDs, with the first Korean that is not empty."""
    kept = {}
    for p in parts:
        if p["en"]:
            first = kept.setdefault((p["en"], p["cves"] if p["cves"] is None else tuple(p["cves"])), p)
            if not first["ko"] and p["ko"]:
                first |= {"ko": p["ko"], "field": p["field"]}
    return list(kept.values())


def step_part(s, n, own):
    text = " ".join(x.strip().rstrip(".") + "." for x in (bare(s["text"].strip(), own), s["limit"]) if x.strip())
    until = s["timing"] == "until_update"
    if until:  # STOPGAP says it
        text = re.sub(r"^Until you (?:can )?(?:update|upgrade), (\w)", lambda m: m[1].upper(), text)
    cves = full_ids(s["cves"], own)
    ko = bare_ko(s["ko"], text, cves, own)
    if until:
        ko = re.sub(r"^(?:업데이트|업그레이드)(?:할 수 있을 때|할 때|하기 전)까지(?:는)?,?\s+", "", ko)
    return part(text, cves, ko, f"steps[{n}]")


def update_part(u, n):
    what, told = joined(u["product"], u["affected_range"]), u["action"].strip().rstrip(".")
    action = re.sub(r"^(?:Install|Update|Upgrade|Apply|Move|Migrate)\b", lambda m: m[0].lower(), told)
    note, ko = u["note"].strip(), u["ko"].strip()
    unfixed = u["status"] == "no_fix" or not action
    # no_fix has no action; one it has all the same is a fault, but stands in the English as it does in the Korean: as
    # written, for it may open with a command ("npm uninstall x"), and after a note that ends
    ended = f"{note}." if action and note and note[-1] not in ".!?" else note
    said = [f"{what}: {ended or NO_FIX}", action and f"{told}."] if unfixed else [
        f"If you use {what}, {action}.", note]
    if ko and unfixed and not note and not re.search(r"수정(?:된)? ?버전", ko):  # NO_FIX is code's in the English
        ko = f"{ko.rstrip('.: ')}{'.' if re.search(r'[다요][.]?$', ko) else ':'} {NO_FIX_KO}"
    return part(" ".join(x for x in said if x), None, ko, f"updates[{n}]")


def parts_of(raw, own, line):
    """The mitigation in execution order and the conditions, as [{"en": the bare English, "cves", "ko", "field"}]
    ("cves" None: an update, never tagged). An update of no product that tells nothing to do is left out. Conditions:
    those of `line` (the CVEs this request writes them for), one for the same words."""
    steps = {timing: [step_part(s, n, own) for n, s in enumerate(raw["steps"]) if s["timing"] == timing]
             for timing in TIMINGS}
    updates = [update_part(u, n) for n, u in enumerate(raw["updates"])
               if u["product"].strip() or u["status"] != "no_fix" and u["action"].strip()]
    fix = any(u["status"] != "no_fix" and u["action"].strip() for u in raw["updates"])
    lead = [dict(STOPGAP)] if fix and steps["until_update"] else []
    # the stopgaps last: their lead sentence covers all that follows it
    order = steps["before_update"] + updates + steps["with_or_after_update"] + steps["no_fix"]
    conditions = {}
    for n, c in enumerate(raw["conditions"]):
        text, cves = bare(c["text"].strip(), own), full_ids(c["cves"], own)
        if text and (len(own) < 2 or not cves or set(cves) & set(line)):
            one = conditions.setdefault(text, part(text, set(), "", ""))
            one["cves"].update(cves)
            if not one["ko"]:
                one |= {"ko": bare_ko(c["ko"], text, cves, own).rstrip(" ."), "field": f"conditions[{n}]"}
    return {"mitigation": once(order) + lead + once(steps["until_update"]),
            "conditions": [p | {"cves": [c for c in line if c in p["cves"]]} for p in conditions.values()]}


def tagged(text, cves, own, lang):
    """A step with the IDs of its CVEs in front when it is for some of them only; one tied only to CVEs that are not the
    Incident's, with the UNTIED note."""
    mine = [c for c in own if c in cves]
    if not text or len(own) < 2 or set(mine) == set(own):
        return text
    return f"{', '.join(mine)}: {text}" if mine else f"{text.rstrip('.')} {UNTIED[lang]}."


def assembled(parts, own, lang):
    """The mitigation and conditions of one language, their CVE IDs put on by code alone: the same in both. A step the
    writer tied to no CVE gets no note: that the sources tie it to none is not known."""
    steps = [p[lang] if not p["cves"] else tagged(p[lang], p["cves"], own, lang) for p in parts["mitigation"]]
    return {"mitigation": " ".join(x for x in steps if x), "conditions": [
        p[lang] + (f" ({', '.join(p['cves'])})" if len(own) > 1 and p["cves"] and p[lang] else "")
        for p in parts["conditions"]]}


def rendered(raw, own, parts):
    """The reply's English as an entry's, with its "fixed", "fixes", "partly_fixed" and "incident"."""
    meta = raw["meta"]
    fix = meta["fixed"] or meta["fixes"] or any(
        u["status"] in ("released", "patch_advisory", "commit") for u in raw["updates"])
    return {k: raw[k].strip() for k in TEXTS} | assembled(parts, own, "en") | {
        k: v for k, v in meta.items() if k not in LABELS} | {
        "partly_fixed": bool(meta["partly_fixed"] and fix)}


def ko_items(made):
    """Each string whose Korean is checked by itself, {"id", "style", "en"}: the texts, each step and condition without
    the CVE IDs code puts on."""
    items = [{"id": k, "style": "noun_phrase" if "title" in k else "hapsyo", "en": made["en"][k]} for k in TEXTS]
    items += [{"id": f"mitigation.{i}", "style": "hapsyo", "en": p["en"]}
              for i, p in enumerate(made["parts"]["mitigation"]) if p["en"] != STOPGAP["en"]]
    items += [{"id": f"cond.{i}", "style": "condition_phrase", "en": p["en"]}
              for i, p in enumerate(made["parts"]["conditions"])]
    return [i for i in items if i["en"].strip()]


FINAL = {d: d in "013678" for d in "0123456789"}  # read digit by digit in Korean, the digit's name ends in a consonant
PARTICLES = {"은": "는", "이": "가", "을": "를", "과": "와"}
PAIR = {**{k: (k, v) for k, v in PARTICLES.items()}, **{v: (k, v) for k, v in PARTICLES.items()}}


def korean(text):
    """Only the repairs that cannot turn a right sentence wrong; every other slip is a fault the model mends."""
    text = re.sub(r"\b[Ff]law에 따라", "취약점에 따라", text)
    text = text.replace("하드패치", "핫패치")  # a hotpatch
    text = re.sub(r"악성으로 (조작된|만든|만들어진)", r"악의적으로 \1", text)
    # "A~B" takes B in, "미만" does not
    text = re.sub(r"(v?\d+\.[A-Za-z0-9.+-]*)~(v?\d+\.[A-Za-z0-9.+-]*) ?미만", r"\1 이상 \2 미만", text)
    text = re.sub(r"(CVE-\d{4}-\d*([0-9]))(은|는|이|가|을|를|과|와)(?![가-힣])",
                  lambda m: m[1] + PAIR[m[3]][0 if FINAL[m[2]] else 1], text)
    return re.sub(r"(?<=[1245789])으로", "로", text)  # after a digit whose name ends in a vowel or ㄹ ("1.22.7으로")


def repaired(items, ko):
    """The Korean of these items, by ID, with the safe repairs (`korean`)."""
    ids = {i["id"] for i in items}
    return {k: korean(v) for k, v in ko.items() if k in ids}


def with_line(item, ko, made):
    """An item whose English also has the numbers of its product's line that `joined` left out ("Acme 4.6", "4.6.0
    through 4.6.9") and its Korean says: those stand in both languages of the reply."""
    pre, _, n = item["id"].partition(".")
    m = re.fullmatch(r"updates\[(\d+)\]", made["parts"]["mitigation"][int(n)]["field"]) if pre == "mitigation" else None
    left_out = (marks(made["raw"]["updates"][int(m[1])]["product"]) - marks(item["en"])) & marks(ko) if m else ()
    return item | {"en": " ".join([item["en"], *sorted(left_out)])} if left_out else item


def without_text(en):
    """The fields every entry must have and this English leaves empty."""
    return [k for k in TEXTS if not en[k].strip()]


def put_korean(made, own, items, ko):
    """The entry's Korean from its strings by item ID; its "error" when one is missing or empty, or a needed English
    one is."""
    for f, pre in PARTS:
        for i, p in enumerate(made["parts"][f]):
            if p["en"] != STOPGAP["en"]:
                p["ko"] = ko.get(f"{pre}.{i}", "").strip()
    made["ko"] = {k: ko.get(k, "") for k in TEXTS} | assembled(made["parts"], own, "ko")
    if lost := [i["id"] for i in items if not ko.get(i["id"], "").strip()]:
        made["error"] = f"ko: nothing for {lost}"
    if empty := without_text(made["en"]):  # `ko_items` leaves these out, so nothing above misses them
        made["error"] = f"en: nothing for {empty}"


# ---- what code finds in an entry, and its one mend

HARMLESS = ("planned_but_released",)  # recorded, but the reader sees the same text: no mend is paid for it
NOT_REFUSING = HARMLESS + ("ko_form",)  # recorded, but a revision that brings one is no worse than its draft
OF_UPDATES = ("partly_fixed_false", "meta_fixed_empty")  # of "meta", but found by what the updates say
MARKED_ONLY = ("ko_text",)  # a slip of Korean form or wording: a revision with a new one is taken, and marked
MONTHS = ("January February March April May June July August September October November December").split()


def code_faults(made, given):
    """What code finds wrong in an entry, its fields named as the reply's own: [{"code", "field", "language",
    "draft_words", "message", "correction"}] ("about" too where the message shortens its CVEs): the texts left empty,
    the updates an Incident with own CVEs lacks, each update that says anything of no product (`parts_of` may leave it
    out), `bilingual_checks.reply_faults`, then the entry's own "ko_faults"."""
    empty = [{"code": "text_missing", "field": k, "language": "both", "draft_words": "", "message": f"{k} is empty",
              "correction": f"Write {k} and its Korean from the sources."} for k in without_text(made["en"])]
    if given.own and no_updates(made["raw"]):
        empty.append({"code": "updates_missing", "field": "updates", "language": "both", "draft_words": "",
                      "message": "updates is empty or names no product, though the Incident has its own CVEs",
                      "correction": "Write one update per product line these CVEs affect, with its Korean, from the "
                                    "sources; status no_fix where they name no fix."})
    empty += [{"code": "product_missing", "field": f"updates[{n}]", "language": "both", "draft_words": "",
               "message": "product is empty, so no reader can tell whom this update is for",
               "correction": "Name the product this update is for, as the sources name it, in product and in the Korean."}
              for n, u in enumerate(made["raw"]["updates"])
              if not u["product"].strip() and any(u[k].strip() for k in ("affected_range", "action", "note", "ko"))]
    of_reply = [{"code": f["code"], "field": re.sub(r"\.(\d+)", r"[\1]", f["field"]), "language": "both",
                 "draft_words": "", "message": f["message"], "correction":
                 "Check both sides against the sources and make the entry agree with them and with itself."}
                | ({"about": f["about"]} if "about" in f else {})
                for f in found.reply_faults(made["raw"], given.digest, given.own, given.names, given.text)]
    return empty + of_reply + korean_faults(made)


def korean_faults(made):
    """The entry's "ko_faults" as `code_faults` gives them: "mark_one_language" (a CVE ID, version, year or release
    name) for both languages, any other for the Korean: "ko_form" (a right phrase may lack that ending), "ko_lost"
    (none, or not in Korean) or "ko_text"."""
    raw, items, out = made["raw"], {i["id"]: i for i in ko_items(made)}, []
    for item_id, said in made["ko_faults"].items():
        pre, _, n = item_id.partition(".")
        p = made["parts"][{prefix: f for f, prefix in PARTS}[pre]][int(n)] if n else None
        ko, at = (p["ko"], p["field"]) if p else (made["ko"][item_id], item_id)
        if m := re.fullmatch(r"(\w+)\[(\d+)\]", at):
            ko_at, words = f"{at}.ko", raw[m[1]][int(m[2])]["ko"]
        else:
            ko_at, words = f"{at}_ko", raw[f"{at}_ko"]
        for fault in said:
            if found.ONE_LANGUAGE in fault:
                in_en, in_ko = marks(with_line(items[item_id], ko, made)["en"]), marks(ko)
                sides = [f"the {a} names {', '.join(sorted(only))}, which the {b} does not" for a, b, only in (
                    ("Korean", "English", in_ko - in_en), ("English", "Korean", in_en - in_ko)) if only]
                out.append({"code": "mark_one_language", "field": at, "language": "both", "draft_words": words,
                            "message": "; ".join(sides),
                            "correction": "Make both languages name the same ones, those the sources support."})
                continue
            problem, _, write = fault.partition(": write ")
            lost = fault == "missing" or "not written in Korean" in fault
            code = "ko_form" if fault == found.CONDITION_FORM else "ko_lost" if lost else "ko_text"
            out.append({"code": code, "field": ko_at, "language": "ko", "draft_words": words,
                        "message": f"Korean: {problem}", "correction": korean_form(problem, write)})
    return out


def korean_form(problem, write):
    """What to write for a fault of `ko_faults`. Its own words may hold an example's date or numbers ("2026년 7월" for
    any month), which must not be taken for the entry's."""
    if m := re.search(rf"\b({'|'.join(MONTHS)}) (20\d\d)\b", problem):
        return f"Write {m[2]}년 {MONTHS.index(m[1]) + 1}월."
    return (f"Write {write} (the form alone: any number or date in it is an example, the entry's own stay)." if write
            else "Correct the Korean so that it says what its English says.")


def to_mend(faults):
    """Those of `code_faults` a mend is asked for; none, and the entry is final."""
    return [f for f in faults if f["code"] not in HARMLESS]


def draft_text(made):
    return json.dumps(made["raw"], ensure_ascii=False)


def fault_list(faults):
    """The faults to mend as JSON; it has no source quote to give."""
    return json.dumps([{"field": f["field"], "language": f["language"], "draft_words": f["draft_words"], "source_words": "",
               "problem": f["message"], "correction": f["correction"]} for f in to_mend(faults)],
                      ensure_ascii=False)


def told(faults):
    """The user's turn after the draft: what to do, and the faults to mend."""
    return f"{REVISE.rstrip()}\n\nFAULTS (JSON):\n{fault_list(faults)}"


@dataclass(frozen=True)
class Mend:
    entry: dict       # the revision's, or the draft's when that is refused
    faults: list      # what code finds in it (`code_faults`)
    refused: str = ""  # why the draft is kept
    new: list = field(default_factory=list)  # the revision's faults the draft had not, taken or not


def mended(draft, before, text, stop, given, find=None):
    """What becomes of the one mend of an entry (`before`: its `code_faults`) from the revision's reply. The draft is
    kept when the reply is none, lacks a text, empties a list the draft had filled or has a fault the draft had not; a
    revision whose only new faults are MARKED_ONLY, or such that the draft could not show (`unshown`), is taken. `find`:
    what found `before`, when it is more than `code_faults`."""
    try:
        revision = entry(read(text, stop), given)
        after = (find or code_faults)(revision, given)
    except Refused as error:
        return Mend(draft, before, str(error))
    except Exception as error:  # one the code did not foresee: the paid draft is kept
        return Mend(draft, before, f"{type(error).__name__}: {error}")
    if "error" in revision:
        return Mend(draft, before, revision["error"])
    new = emptied(draft, revision) + new_faults(before, after)
    codes = dict.fromkeys(f["code"] for f in new if f["code"] not in MARKED_ONLY and not unshown(f, draft, revision, given.own))
    return Mend(draft, before, ", ".join(codes), new) if codes else Mend(revision, after, new=new)


def unshown(fault, draft, revision, own):
    """The draft of an Incident with own CVEs had no update (it cannot be published), and so could not show this fault of
    its revision: one of the updates, one OF_UPDATES, any of "meta" when the draft's held no version, or one of a text
    the revision left as it was (never a mark in one language only: that one is of the text's other language too)."""
    if not own or not no_updates(draft["raw"]):
        return False
    at, code, meta = fault["field"], fault["code"], draft["raw"]["meta"]
    if at.startswith("meta"):
        return code in OF_UPDATES or not (meta["fixed"].strip() or any(x["version"].strip() for x in meta["fixes"]))
    texts = [*TEXTS, *(f"{k}_ko" for k in TEXTS)]
    return at.startswith("updates") or (
        at in texts and code != "mark_one_language" and draft["raw"][at] == revision["raw"][at])


def emptied(draft, revision):
    """A fault for each list the draft had filled and the revision has not, in the reply or in what is published of it
    ("parts": a condition of another Incident's CVE is not): it says less than the draft, whatever code finds in it."""
    def in_reply(made, k):
        return any(x["product" if k == "updates" else "text"].strip() for x in made["raw"][k])

    def published(made, k):
        return any(p.get("field", "").startswith(k) for f, _ in PARTS for p in made["parts"][f])
    return [{"code": "list_emptied", "field": k,
             "message": f"the draft had {len(draft['raw'][k])} {k}, the revision has none"}
            for k in ("conditions", "updates", "steps")
            if any(filled(draft, k) and not filled(revision, k) for filled in (in_reply, published))]


def new_faults(before, after):
    """The faults of `after` outside NOT_REFUSING that `before` has not. Each of `before` answers for one that says the
    same (first of all in its own field, then wherever: an update's number may change), then for one of its code and
    field on none but its own CVEs and versions; never so for the Korean, whose messages name neither. A gap_unsaid on a
    part of an earlier one's CVEs and versions is that gap in another update."""
    left, new = list(before), list(after)

    def on(f):
        return set(f.get("about") or marks(f["message"]))
    for same in (lambda b, f: (b["message"], b["field"]) == (f["message"], f["field"]),
                 lambda b, f: b["message"] == f["message"],
                 lambda b, f: b["field"] == f["field"] and f["code"] not in ("ko_text", "ko_lost") and on(f) <= on(b)):
        for f in list(new):
            if b := next((b for b in left if b["code"] == f["code"] and same(b, f)), None):
                left.remove(b)
                new = [x for x in new if x is not f]
    return [f for f in new if f["code"] not in NOT_REFUSING and not (
        f["code"] == "gap_unsaid" and any(b["code"] == "gap_unsaid" and on(f) <= on(b) for b in before))]
