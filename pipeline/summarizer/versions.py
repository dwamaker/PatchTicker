"""The version table: which versions each CVE of an Incident affects and which end it, per product, by structured fields
alone: a CVE record's `affected` list, and the two cells of an advisory's "Affected versions / Patched versions" block
when they hold versions, signs and separators only. No version is taken from a sentence and no sentence changes a
state. The record's own sentences are quoted, unread, only where a row must not be taken alone: with a fixed version when
they name one that the fields lack, with a bare value when they hold the same string, and where the fields name no fix.
`table(cves, records, others, pages)` is the whole, `render` its text.

A value is always the source's own characters. Versions are compared only where their order is certain (`compare`)."""
import functools
import itertools
import json
import re

NO_VERSION = re.compile(r"(?:\*|n/?a|none|unspecified|unknown|all|any|-|0(?:\.0)*|tbd|)", re.I)
COMMIT = re.compile(r"(?=[0-9a-f]*\d)[0-9a-f]{7,40}")
# every part begins with its own separator and is bounded: a long unbroken line must cost no more than its length
VERSION = r"(?:[vV]?\d|[A-Za-z]{1,12}[._-]?\d)[A-Za-z0-9]{0,40}(?:[-+~._:][A-Za-z0-9]{1,40}){0,12}(?:\([A-Za-z0-9.]{1,12}\)[A-Za-z0-9]{0,8})?"
EVERY = ("*", "all", "any")  # a source's word for every version
ONE = re.compile(VERSION)
LINE = re.compile(r"[vV]?\d+(?:\.\d+)*\.?[*xX]")  # "6.1.*", "4.x": a whole line, no number
DASHED = re.compile(r"[vV]?(\d+(?:\.\d+)+)-[vV]?(\d+(?:\.\d+)+)")  # "2.9.90-2.9.99" may be a range or one version: never compared
SEPARATOR = r"(?:\s+and\s+|\s+or\s+|\s*[,;&/|]+\s*|\s+)"
SIGNED = re.compile(rf"(>=|<=|=<|>|<|≤|≥|=)?\s*({VERSION})(?![\w.*])")
CELL = re.compile(rf"(?:(?>{SIGNED.pattern}{SEPARATOR}?))+")  # atomic: the space between two versions matches in two places, and each would double the tries
# a version in a sentence: a whole token, with a dot or, after "version", a letter; a bare number is none, and none is cut out of "HTTP/1.1"
NAMED = re.compile(r"(?<![\w.])(?<![a-z]/)(?:[vV]?\d+(?:[._]\d+)+(?:[-+~._]?[A-Za-z0-9]+)*(?:\(\d[A-Za-z0-9.]{0,11}\)\w*)?|(?<=\bversion )(?!\d+\b(?![.+~-]\w))[vV]?\d[\w.+~-]*\w)", re.I)
ADDRESS = re.compile(r"(?:0\.0\.0\.0|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|2[2-5]\d\.)")  # no version starts so
IP_WORD = re.compile(r"\b(?:IPv?4?|address(?:es)?|subnets?|hosts?|networks?)\b[^.;]{0,25}$", re.I)  # four numbers behind it are an address
UPTO = re.compile(r"\bup to\b|\bthrough\b|\buntil\b|<|≤|\b(?:and|or) (?:all )?(?:earlier|prior|below|older|lower)\b|\bprior to\b|\bbefore\b", re.I)
UPTO_BEFORE = re.compile(r"(?:<=|=<|≤|\bthrough|\bup to,? and including,?)\s*(?:versions? )?$", re.I)  # "up to" alone may leave the version out
UPTO_AFTER = re.compile(r"\s*(?:(?:and|or) (?:earlier|prior|below|older|lower)\b|\(?inclusive\b)", re.I)
NO_TEXT_VERSION = re.compile(r"CVSS:\S+|https?://\S+|\bCVSS v?\d\.\d(?: Base)?(?: Score:? \d+\.\d)?")
CVE = re.compile(r"CVE-\d{4}-\d{4,}(?!\d)")
NO_CVE = "no CVE"  # stands for the Incident itself where it has none


# ---- order

def _numbers(text):
    return tuple(int(n) for n in re.findall(r"\d+", text))


PRE = re.compile(r"[-._]?(rc|cr|alpha|beta|pre|dev|snapshot|(?:milestone|m)(?=[-._]?\d))[-._]?(\d*)$")  # a lone "m" is a letter like any other


@functools.lru_cache(maxsize=20000)
def _order(text):
    """What `compare` needs of one version: (its one spelling, its shape, all its numbers, its leading numbers without
    closing zeros and with them, whether those are all, whether the rest marks a pre-release)."""
    text = re.sub(r"^[vV]", "", text.strip())
    spelled = PRE.sub(lambda m: "-" + m[1].replace("milestone", "m") + m[2], text.lower()) if re.match(r"\d", text) else text  # RC1 is rc-1
    if COMMIT.fullmatch(text) and re.search("[a-f]", text) or re.match(r"\d{4}-\d\d-\d\d", text) or DASHED.fullmatch(text):
        return spelled, None, None, None, None, False, False
    if ":" in text:  # an epoch decides before the number: only two of one shape compare
        return spelled, re.sub(r"\d+", "", text) if re.fullmatch(r"\d+:\d+(?:[.-]\d+)*", text) else None, _numbers(text), None, None, False, False
    head = re.match(r"\d+(?:\.\d+)*", text)
    full = lead = _numbers(head[0]) if head else None
    while lead and len(lead) > 1 and not lead[-1]:
        lead = lead[:-1]
    shape = re.sub(r"\d+", "", text) if re.fullmatch(r"\d+(?:[.-]\d+)*", text) else None
    return spelled, shape, _numbers(text), lead, full, bool(head) and head[0] == text, bool(PRE.search(spelled))


def compare(a, b):
    """-1, 0 or 1, or None where the order is not certain: a letter or a further part decides ("6.1.1" and "6.1.1-3",
    "4.4a" and "4.4.1", "4.x" and "4.2")."""
    a, b = _order(a), _order(b)
    if a[0] == b[0]:
        return 0
    if a[1] is not None and a[1] == b[1]:
        x, y = a[2], b[2]
    elif a[3] is None or b[3] is None:
        return None
    else:
        x, y = a[3], b[3]
        if x == y:  # only the rest differs: certain when there is none
            return 0 if a[5] and b[5] else None
        for p, q in ((a, b), (b, a)):
            if not p[5] and not p[6] and len(p[4]) < len(q[4]) and q[4][:len(p[4])] == p[4]:
                return None
    return (x > y) - (x < y)


def ordered(versions):
    """The versions in their order, or None where that of any two is not certain."""
    versions = list(dict.fromkeys(versions))
    if not all(_order(v)[5] for v in versions) and (len(versions) > 300 or any(compare(a, b) is None for a, b in itertools.combinations(versions, 2))):
        return None  # plain numbers always compare
    return sorted(versions, key=functools.cmp_to_key(compare))


def inside(version, r):
    """Whether a range holds the version: True, False, or None where that is not certain."""
    if r["exact"]:
        c = compare(version, r["exact"])
        return None if c is None else c == 0
    start = compare(version, r["low"]) if r["low"] else 1
    above = None if start is None else start > 0 or start == 0 and r["low_in"]
    if above is False:
        return False
    against = [compare(version, p) for p in r["points"]]  # fixes inside the range: at one it ended, beyond one the lines are not told apart
    if 0 in against:
        return False
    if any(c != -1 for c in against):
        return None
    if r["high"] == "*":
        return above
    if not r["high"]:
        return None
    if LINE.fullmatch(r["high"]):
        lead, end = _order(version)[4], _numbers(r["high"])
        if lead is None:
            return None
        lead = (lead + (0,) * len(end))[:len(end)]
        return False if lead > end else above if lead < end or r["high_in"] else None  # "before 2.x" does not say whether 2.1 is meant
    high = compare(version, r["high"])
    if high is None:
        return None
    return False if high > 0 or high == 0 and not r["high_in"] else above


# ---- the fields

def is_version(text):
    return bool(isinstance(text, str) and ONE.fullmatch(text) and not NO_VERSION.fullmatch(text) and not LINE.fullmatch(text))


def span(low=None, high=None, high_in=False, low_in=True, exact=None, points=(), text=None):
    """A range; `text` is a value of the fields that is no version or pair of versions: shown as it stands, never compared."""
    return {"low": low, "low_in": low_in, "high": high, "high_in": high_in, "exact": exact, "points": list(points), "text": text}


def cell(text):
    """[(sign or "", version)] of a cell that holds versions, signs and separators alone, or None for any other."""
    text = text.strip()
    if len(text) > 400 or not CELL.fullmatch(text):
        return None
    out = [(m[1] or "", m[2]) for m in SIGNED.finditer(text)]
    return out if all((is_version(v) or LINE.fullmatch(v)) and not DASHED.fullmatch(v) and (len(out) == 1 or re.match(r"[vV]?\d", v)) for _, v in out) else None  # "5.2 java17"


def signed(pairs):
    """The ranges of ">= 2.0.0, < 4.3.2 >= 4.4.0, < 4.5.0", or None where the bounds do not pair for certain: the first
    alone may lack its lower one and the last its upper one, and none may be reversed."""
    out, low = [], None
    if pairs is None:
        return None
    for k, (sign, v) in enumerate(pairs):
        lower, single = sign in (">", ">=", "≥"), sign in ("", "=")
        if low and (lower or single) or k and not low and not lower and not single:
            return None
        if single:
            out.append(span(exact=v))
        elif not lower:
            out.append(span(low[0] if low else None, v, sign != "<", low[1] if low else True))
        low = (v, sign != ">") if lower else None
    out += [span(low[0], low_in=low[1])] if low else []
    bounds = [(r["low"], r["high"], (-1, 0) if r["low_in"] and r["high_in"] else (-1,)) for r in out if r["low"] and r["high"]] + ([(out[0]["high"], out[-1]["low"], (-1, 0))] if out and not out[0]["low"] and out[0]["high"] and low else [])
    return out if all(compare(a, b) in order for a, b, order in bounds) else None


def full(name):
    """A product's or package's whole name, without an advisory's word for its ecosystem: "npm foo" is foo, "maven org.a:foo" is not."""
    return re.sub(r"[\s_-]+", "-", re.sub(r"^(?:composer|npm|pip|maven|go|nuget|rubygems|rust|erlang|pub|swift|actions) ", "", (name or "").strip().lower()))


def plain(name):
    """A name to compare by: no case, no punctuation but what tells names apart ("Foo" and "Foo++", "Agent 1.10" and "Agent 11.0")."""
    return re.sub(r"(?:[^\w+#.]|_|(?<!\d)\.|\.(?!\d))+", " ", (name or "").lower()).strip()


def from_record(cve, record):
    """[{product, vendor, platforms, package, default, bare, affected, unaffected, fixed, patches}] of a record's
    `affected` list; every claim has its source and the entry's words."""
    out = {}
    for a in (x for x in record.get("affected") or [] if isinstance(x, dict)):
        name = a.get("product") if (a.get("product") or "n/a").lower() != "n/a" else a.get("packageName")
        platforms = ", ".join(p for p in a.get("platforms") or [] if isinstance(p, str))
        if not isinstance(a.get("versions"), list | None):  # "1.0" would be read letter by letter, as no version at all
            raise TypeError(f"versions is a {type(a['versions']).__name__}, not a list")
        listed = [v for v in a.get("versions") or [] if isinstance(v, dict)]
        p = out.setdefault(tuple(map(plain, (a.get("vendor"), name, platforms, a.get("packageName")))), _product(name, a.get("vendor"), platforms, a.get("packageName")))
        commits = [v for v in listed if v.get("versionType") == "git" or any(COMMIT.fullmatch(str(v.get(k) or "")) and re.search("[a-f]", v[k]) for k in ("version", "lessThan"))]
        if len(commits) < len(listed) or not listed:
            p["defaults"].append(a.get("defaultStatus"))
        if not listed:
            p["bare"] = a.get("defaultStatus") or "unknown"
        for v in listed:
            _entry(p, v, a.get("defaultStatus"), v in commits, {"source": f"CVE record {cve}", "words": json.dumps(v, ensure_ascii=False)})
    whole = [p for p in out.values() if p["defaults"]]
    for key, p in list(out.items()):  # the same product listed again by its commits alone: its patches go to the one entry
        twins = [o for o in whole if not p["defaults"] and all(plain(o[k]) == plain(p[k]) for k in ("vendor", "product", "platforms"))]
        if len(twins) == 1:
            twins[0]["patches"] += p["patches"]
            for k in ("affected", "unaffected"):
                twins[0][k] += [] if p["patches"] else p[k]
            del out[key]
    for p in out.values():
        p["default"] = p["defaults"][0] if p["defaults"] and len(set(p["defaults"])) == 1 else None
    return list(out.values())


def _product(name="", vendor="", platforms="", package=""):
    return {"product": name or "", "vendor": vendor or "", "platforms": platforms, "package": package or "", "defaults": [], "default": None, "bare": None,
            "affected": [], "unaffected": [], "fixed": [], "patches": [], "loose": []}


def _entry(p, v, default, commits, base):
    """Adds one entry of a `versions` list to its product."""
    start, under, upto = (str(v.get(k) or "").strip() for k in ("version", "lessThan", "lessThanOrEqual"))
    end, status = under or upto, v.get("status")
    if status not in ("affected", "unaffected"):
        return
    if commits:  # an affected range ends at its patch; an unaffected one ends where the flaw came in
        patch = under if status == "affected" and default != "affected" else start if status == "unaffected" and not end else ""
        if COMMIT.fullmatch(patch):
            p["patches"].append({"version": patch, **base})
        else:
            first = "" if NO_VERSION.fullmatch(start) else f" from {start}" if end else f" {start}"
            p[status].append({**span(text="commit" + "s" * bool(end) + first + (" on, no upper end given" if end == "*" else f" {'before' if under else 'through'} {end}" if end else "")), **base})
        return
    low = start if is_version(start) else None
    points = [str(c["at"]) for c in v.get("changes") or [] if isinstance(c, dict) and c.get("status") == "unaffected" and is_version(str(c.get("at"))) and str(c["at"]) != end]
    if any(isinstance(c, dict) and c.get("status") != "unaffected" for c in v.get("changes") or []):
        points, end = [], "?"
    ends = end == "*" or is_version(end) or LINE.fullmatch(end)
    meets = bool(low) and compare(low, end) == 0 and (bool(upto) and not under or status == "affected")  # "157.0.1 before 157.0.1" is a way to write "before 157.0.1"
    backwards = bool(low) and not meets and compare(low, end) in (0, 1)  # shown as it stands
    if start.lower() in EVERY and end in ("", "*") and not v.get("changes"):
        r = span(text=f'all versions listed as "{start}"')
    elif meets and not under:
        r = span(exact=start)
    elif end and ends and not backwards and (low or NO_VERSION.fullmatch(start)):
        low = None if meets else low
        r = span(low, end, bool(upto) and not under, points=points)
    elif not end and low and not DASHED.fullmatch(start):
        r = span(exact=start)
    elif not end and LINE.fullmatch(start):
        r = span(text=start)
    elif status == "affected" and not end and (ranges := signed(cell(start))):
        r = None
        p["affected"] += [{**x, **base} for x in ranges]
        p["fixed"] += [{"version": x["high"], "low": x["low"], **base} for x in ranges if x["high"] and not x["high_in"] and is_version(x["high"]) and default != "affected"]
    else:
        said = {k: v[k] for k in ("version", "lessThan", "lessThanOrEqual", "changes") if v.get(k)}
        r = None if NO_VERSION.fullmatch(start) and not end else span(text=start if set(said) == {"version"} else json.dumps(said, ensure_ascii=False))
        if status == "affected" and default != "affected" and under and end != "?" and not backwards and (pairs := cell(under)) and all(not s and is_version(x) for s, x in pairs):  # one field that lists each line's end
            p["fixed"] += [{"version": x, "low": None, **base} for _, x in pairs]
    if r:
        own_end = [c.get("at") for c in v.get("changes") or [] if isinstance(c, dict)] == [under] and not points and end != "?"  # one that only says again where the range ends
        p[status].append({**r, "changes": bool(v.get("changes")) and not own_end, **base})
        if status == "affected" and end and not r["text"]:
            p["fixed"] += [{"version": under, "low": low, **base}] if is_version(under) and default != "affected" else []
            p["fixed"] += [{"version": x, "low": None, **base} for x in points]


def _unaffected_as_fix(p):
    """An unaffected version is a fix only where its own release line was affected below it, or where the record holds
    everything else for affected: "12.1.0 unaffected" beside "10.2.0 before 10.2.14" was never affected."""
    for c in p["unaffected"]:
        version, onward = c["exact"] or c["low"], bool(c["high"]) and (c["high"] == "*" or bool(LINE.fullmatch(c["high"])))
        if not version or c["high"] and not onward:
            continue
        numbers = _order(version)[4]
        line = numbers[:max(len(numbers) - 1, 1)] if numbers else None
        below = [r for r in p["affected"] if line and (top := r["exact"] or r["high"]) and (_order(top)[4] or ())[:len(line)] == line and (
            compare(version, top) == 1 or compare(version, top) == 0 and not r["exact"] and not r["high_in"])]
        if below or onward and p["default"] == "affected":
            p["fixed"].append({"version": version, "low": None, "within": "" if not c["high"] else "and later" if c["high"] == "*" else f"{'through' if c['high_in'] else 'before'} {c['high']}", "source": c["source"], "words": c["words"]})


BLOCK = re.compile(r"## (?:Package|Software)s? (?P<name>[^#]{1,300}?) ## Affected versions (?P<affected>[^#]{0,600}?) ?## Patched versions (?P<patched>[^#]{0,1500}?) ?(?=## |### |$)")
LINK = re.compile(r"\[([^\[\]]{0,300})\]\([^\s()]{0,2000}\)")


def from_page(url, text, cves):
    """(blocks as {cve, product}, cells not placed) of an advisory page. It is about the CVE of its own "CVE ID" field, about
    none where that field names none, and without such a field about the only one it names."""
    own, named = re.search(r"## CVE ID\b(?: \[?(CVE-\d{4}-\d{4,}))?", text), list(dict.fromkeys(CVE.findall(text)))
    cve = own[1] or NO_CVE if own else named[0] if len(named) == 1 else NO_CVE if not named else None
    blocks, loose, text = [], [], LINK.sub(r"\1", text)
    for m in BLOCK.finditer(text):
        name = re.sub(r"\([^()]*\)|…", " ", m["name"]).strip()
        base = {"source": url, "words": m[0]}
        p = _product("" if name == "No package listed" else name)
        if cve not in cves:  # "of": those of our CVEs it may still be about
            loose.append({"source": url, "words": m[0], "of": [] if own else [c for c in cves if c in named or not named], "why": "a block whose CVE is not among these or not certain"})
            continue
        affected, patched = m["affected"].strip(), m["patched"].strip()
        ranges = [span(text=f'all versions listed as "{affected}"')] if affected.lower() in EVERY else [] if NO_VERSION.fullmatch(affected) else signed(cell(affected))
        fixes = [] if NO_VERSION.fullmatch(patched) else cell(patched)
        if fixes and not all(sign in ("", "=", ">=", "≥") and is_version(v) for sign, v in fixes):
            fixes = None
        for k, words, read in (("affected", affected, ranges), ("patched", patched, fixes)):
            if read is None:
                loose.append({"source": url, "words": words, "of": [cve], "why": f"the cell \"{k.capitalize()} versions\"" + (f" for {name}" if name else "") + f" of {cve} cannot be read for certain"})
                p["loose"].append(k)
        p["affected"] += [{**r, **base} for r in ranges or []]
        for _, v in fixes or []:
            if COMMIT.fullmatch(v) and re.search("[a-f]", v):
                p["patches"].append({"version": v, **base})
                continue
            ends = [r for r in ranges or [] if r["high"] and not r["high_in"] and compare(r["high"], v) == 0] or (ranges if ranges and len(ranges) == len(fixes) == 1 else [])
            p["fixed"].append({"version": v, "low": ends[0]["low"] if len(ends) == 1 else None, **base})
        blocks.append((cve, p))
    return blocks, loose


# ---- the record's own words

def own_words(record, other):
    """[{"text": a sentence of the CVE's own text, "named": the versions in it, "closed": those of them that it names as an
    inclusive end, "solution": whether it stands under `solutions`}]."""
    texts = [(d, k == "solutions") for k in ("descriptions", "solutions", "workarounds") for d in record.get(k) or [] if isinstance(d, dict) and isinstance(d.get("value"), str)]
    texts = [x for x in texts if str(x[0].get("lang", "en")).lower().startswith("en")] or texts or [({"value": other.get("text") or ""}, False)]
    out = {}
    for d, solution in texts:
        for s in filter(None, map(str.strip, re.split(r"(?<=[.!?])\s+(?=[\"'(\[*]*[A-Z\d])|(?<=[。！？])|\n+", d["value"]))):
            named, closed = [], []
            for m in NAMED.finditer(NO_TEXT_VERSION.sub(lambda m: " " * len(m[0]), s)):
                pair = DASHED.fullmatch(m[0])
                if re.fullmatch(r"\d+(?:\.\d+){3}", m[0]) and (ADDRESS.match(m[0]) or re.match(r"/\d{1,2}(?![\w.]*\w)", s[m.end():m.end() + 9]) or IP_WORD.search(s[max(0, m.start() - 40):m.start()])):
                    continue
                named += pair.groups() if pair else [m[0]]
                closed += [m[0]] if UPTO_BEFORE.search(s[max(0, m.start() - 40):m.start()]) or UPTO_AFTER.match(s, m.end()) else []
            w = out.setdefault(s, {"text": s, "named": named, "closed": closed, "solution": False})
            w["solution"] |= solution
    return list(out.values())


def _clip(s, words):
    """A sentence, or of one longer than 500 characters the part around the first of these words, from a word's start to a word's end."""
    if len(s) <= 500:
        return s
    first = min((k for w in words if (k := s.find(w)) >= 0), default=0)
    at = s.find(" ", first - 150) + 1 if first > 150 else 0
    return "… " * bool(at) + (s[at:] if len(s) <= at + 500 else s[at:at + 500].rsplit(" ", 1)[0] + " …")


def _place(e, sentences, also):
    """Puts beside an entry's rows the sentences they must not be read without: with a bare value those that hold the same
    string (with a list of them, those that also say "up to"), with a fixed version those that name a version the fields lack."""
    bare = [r["exact"] or r["text"].removeprefix("commit ") for r in e["affected"] if r["exact"] or r["text"] and " " not in r["text"].removeprefix("commit ")]
    same = [re.compile(rf"(?<![\w.])[vV]?{re.escape(re.sub('^[vV](?=[0-9])', '', v))}(?!\w|\.\d)") for v in dict.fromkeys(bare)][:300]
    held = [s["text"] for s in sentences if (len(same) == 1 or UPTO.search(s["text"])) and any(p.search(s["text"]) for p in same)]
    e["beside"] = {"affected": [_clip(s, bare) for s in held], "fixed": [_clip(s["text"], also) for s in sentences if e["fixed"] and set(s["named"]) & set(also)]}


def _same(a, b):
    return a.lower().lstrip("v") == b.lower().lstrip("v") or compare(a, b) == 0


def _next(v):
    """1.7.4 for 1.7.3, "" for what is no plain number."""
    m = re.fullmatch(r"[vV]?((?:\d+\.)+)(\d+)", v)
    return f"{m[1]}{int(m[2]) + 1}" if m else ""


def _lacking(named, closed, products):
    """Those of the versions `named` that no field of these products holds, and those named as an inclusive end
    where a range ends before them ("through 2.4", "before 2.4"); "through 1.7.3" says again "before 1.7.4"."""
    held = {v for p in products for k in ("affected", "unaffected", "fixed", "patches") for c in p[k]
            for v in [*(c.get(x) for x in ("version", "low", "high", "exact")), *c.get("points", []), *(m[0] for x in ("text", "version", "low", "high", "exact") for m in NAMED.finditer(c.get(x) or ""))] if v}
    ends = {c["high"] for p in products for c in p["affected"] if c["high"] and not c["high_in"]}
    spelled = {v.lower().lstrip("v") for v in held}
    spelled |= {f"{h[:k]}.{x}" for h in spelled if len(h) < 60 for k in range(len(h) + 1) if k == len(h) or h[k] == "." for x in "x*"}  # "1.22.x" is the line of 1.22.4, no other version
    return [v for v in named if v in closed and any(compare(v, h) == 0 for h in ends) or v.lower().lstrip("v") not in spelled and not any(_same(v, h) for h in held)
            and not (closed.get(v) and _next(v) and any(compare(_next(v), h) == 0 for h in ends))]


# ---- all sources together

def table(cves, records, others, pages, not_shown=0):
    """{"entries": one per CVE and product, "words": {cve: {"quotes": what stands beside no row but must be said, "named": the versions of all its sentences,
    "closed": {one named as an inclusive end: whether never otherwise}, "also": those the fields lack}}, "lines": the lowest versions per product, "unread": cells not placed}."""
    cves, entries, words, unread, blocks, apart = list(cves) or [NO_CVE], [], {}, [], [], set()  # apart: an advisory's block stands under a name of its own
    for p in pages:
        found, loose = from_page(p["url"], p["text"], set(cves))
        blocks, unread = blocks + found, unread + loose
    for cve in cves:
        record = records.get(cve) if isinstance(records.get(cve), dict) else {}
        mine = from_record(cve, record)
        for b in (b for c, b in blocks if c == cve):
            twin = [p for p in mine if b["product"] and full(b["product"]) in (full(p["product"]), full(p["package"]))]
            twin = mine if not b["product"] and len(mine) == 1 else twin  # a block that names no package, of a CVE with one product
            if len(twin) == 1:
                for k in ("affected", "fixed", "patches", "loose"):
                    twin[0][k] += b[k]
            else:
                mine.append(b)
                apart.update([cve] if len(mine) > 1 else [])
        mine = mine or [_product()]
        for p in mine:
            _unaffected_as_fix(p)
        mine = [_judge(cve, p) for p in mine]
        entries += mine
        sentences = own_words(record, others.get(cve) or {})
        named = list(dict.fromkeys(v for s in sentences for v in s["named"]))
        closed = {v: all(s["named"].count(v) == s["closed"].count(v) for s in sentences) for s in sentences for v in s["closed"]}
        also = _lacking(named, closed, mine)
        for e in mine:
            _place(e, sentences, also)
        shown = {q for e in mine for k in e["beside"].values() for q in k}
        rest = [_clip(s["text"], s["named"]) for s in sentences if s["named"] or s["solution"] and re.search(r"\d", s["text"])]
        unfixed = any(not e["fixed"] and e["bare"] != "unaffected" for e in mine)
        words[cve] = {"quotes": [q for q in rest if unfixed and q not in shown], "named": named, "closed": closed, "also": also}
    return {"entries": entries, "words": words, "lines": _lines(cves, entries, words, apart | {c for u in unread for c in u["of"]}, not_shown), "unread": unread}


def _judge(cve, p):
    """An entry with its state: "conflict" where a version one place calls fixed is affected in another, or stands in a range
    of the same record whose line is told."""
    ends = {}
    for r in p["affected"]:
        ends.setdefault((r["source"], r["low"]), set()).add(r["high"])
    lines_told = all(len(x) == 1 for x in ends.values())  # ranges of one start but several ends: which line is whose is not said
    fixed = {}
    for c in p["fixed"]:
        fixed.setdefault(next((v for v in fixed if compare(v, c["version"]) == 0), c["version"]), []).append(c)
    fixed = [{"version": v, "low": by[0]["low"] if all(c["low"] == by[0]["low"] for c in by) else None, "within": next((c["within"] for c in by if c.get("within")), ""), "sources": by,
              "against": [r for r in p["affected"] if inside(v, r) and (len(ends[r["source"], r["low"]]) == 1 or all(r["source"] != c["source"] for c in by))]} for v, by in fixed.items()]
    sources = {c["source"] for f in fixed for c in f["sources"]}
    agree = len(sources) > 1 and all({c["source"] for c in f["sources"]} == sources for f in fixed)
    state = "conflict" if any(f["against"] for f in fixed) else "none in the fields" if not fixed else "fields agree" if agree else "fields"
    return {**p, "cve": cve, "state": state, "fixed": fixed, "lines_told": lines_told}


def _incomplete(e, words, unplaced):
    """Why an entry's fields cannot carry a "lowest version", or ""."""
    ranges = e["affected"] + e["unaffected"]
    if other := _lacking(words["named"], words["closed"], [e]):  # also one that stands in the fields of another product of the CVE
        return "its text also names " + ", ".join(other[:6])
    if e["loose"] or e["cve"] in unplaced:
        return "a version block of an advisory is not placed with it"
    if e["state"] == "conflict" or any(inside(v, r) is not False for c in e["unaffected"] if (v := c["exact"] or c["low"]) for r in e["affected"]):
        return "its fields disagree, or do not exclude it"
    if "affected" in e["defaults"]:
        return "every version not listed counts as affected"
    if any(r.get("changes") or r["text"] or r["high"] == "*" or any(v and (LINE.fullmatch(v) or DASHED.fullmatch(v)) for v in (r["low"], r["high"], r["exact"])) for r in ranges):
        return "its ranges hold a wildcard, a list of changes or a value the program cannot order"
    if not e["fixed"] or not e["affected"]:
        return "the fix is not in its fields" if e["affected"] else "its fields name no affected version"
    return "" if e["lines_told"] else "its fields do not say which release line each version is for"


def _lines(cves, entries, words, unplaced, not_shown):
    """Per product: {"versions": the lowest that end every CVE of it} or {"why_not"}. One doubt and none is given."""
    out, products, named = [], {}, {e["cve"] for e in entries if e["product"]}
    for e in entries:
        if e["product"]:
            products.setdefault(tuple(plain(e[k]) for k in ("vendor", "product", "platforms", "package")), []).append(e)
    for mine in products.values():
        whys = {e["cve"]: why for e in mine if (why := _incomplete(e, words[e["cve"]], unplaced))}
        whys.update({c: "its fields name no product" for c in cves if c not in named})
        if not_shown:
            whys[f"{not_shown} more CVEs"] = "not in this input"
        given, why = ([], "") if whys else _lowest(mine)
        why = why or _unproved(given, mine)
        out.append({"entry": mine[0], "cves": list(dict.fromkeys(e["cve"] for e in mine)), "any": any(e["fixed"] for e in mine), "versions": [] if why else given, "why_not": why, "whys": whys})
    return out


def _lowest(entries):
    """([{version, from}], "") or ([], why not): the affected ranges of all entries laid together, each up to its end or to
    the next fix its entry names; the end of every unbroken stretch is one version."""
    spans, given = [], []
    for e in entries:
        fixes = ordered(f["version"] for f in e["fixed"]) or []
        for r in e["affected"]:
            top = r["exact"] or r["high"]
            if not fixes or top and any(compare(v, top) is None for v in fixes):
                return [], "the order of its versions is not certain"
            end = top if top and not r["exact"] and not r["high_in"] else next((v for v in fixes if top and compare(v, top) == 1), None)
            if not end:
                return [], f"the fields do not say which version ends \"{said(r)}\" ({e['cve']})"
            spans.append((r["exact"] or r["low"] or "0", r["low_in"], end, r["exact"] or r["low"]))
    if ordered(v for x in spans for v in (x[0], x[2])) is None:
        return [], "the order of its versions is not certain"
    for start, start_in, end, low in sorted(spans, key=functools.cmp_to_key(lambda a, b: compare(a[0], b[0]))):
        if given and compare(start, given[-1]["version"]) in ((-1, 0) if start_in else (-1,)):
            given[-1]["version"] = max(given[-1]["version"], end, key=functools.cmp_to_key(compare))
        else:
            given.append({"version": end, "from": low})
    return given, ""


def _unproved(given, entries):
    """The proof of a "lowest version" line, apart from how the versions were found: which affected range is not ended by
    them, or "". A range is ended when none of the versions lies in it and the next one above is of its own line, stands at
    or above its exclusive end or, where its end is affected too, above a fix that its entry names for it."""
    for e in entries:
        lines = [x for x in e["affected"] if x["low"] and x["high"] and not x["high_in"]]
        for r in e["affected"] if given else []:
            start, top, closed = r["exact"] or r["low"], r["exact"] or r["high"], bool(r["exact"] or r["high_in"])
            own = next((g for g in given if top and compare(g["version"], top) in ((1,) if closed else (0, 1))), None)
            fix = own and (not closed or any(compare(f["version"], top) == 1 and compare(f["version"], own["version"]) in (-1, 0)
                                             and not any(compare(x["low"], top) == 1 and compare(x["high"], f["version"]) == 0 for x in lines) for f in e["fixed"]))
            if not fix or own["from"] and (not start or compare(own["from"], start) not in (-1, 0)) or any(inside(g["version"], r) is not False for g in given):
                return f"the fields do not say which version ends \"{said(r)}\" ({e['cve']})"
    return ""


# ---- as text

def _name(e, twins=()):
    more = [m for m in (e["vendor"] if plain(e["product"]) in twins else "", e["platforms"], e["package"] if plain(e["package"]) not in ("", plain(e["product"])) else "") if m]
    return (e["product"] or "no product in the fields") + (f" ({'; '.join(more)})" if more else "")


def said(r):
    if r["exact"] or r["text"]:
        return r["exact"] or r["text"]
    low = ("from " if r["low_in"] else "after ") + r["low"] if r["low"] else ""
    if r["high"] in (None, "*"):
        return f"{low} (no upper end given)" if low else "all versions"
    return f"{low} {'through' if r['high_in'] else 'before'} {r['high']}".strip() + (f", but for the fixes in it at {', '.join(r['points'])}" if r["points"] else "")


def _by(claims):
    return ", ".join(dict.fromkeys(c["source"] for c in claims))


def _quoted(sentences):
    return " ".join(f'"{s}"' for s in sentences)


def _rows(e):
    """The lines of one entry."""
    lines, texts = [], {}
    for r in e["affected"]:
        texts.setdefault(said(r), []).append(r)
    if texts:
        by_source = {}
        for k, v in texts.items():
            by_source.setdefault(_by(v), []).append((k, v[0]))
        lines.append("affected: " + "; ".join(f"{_run(k)} [{by}]" for by, k in by_source.items()) + ("; the record's text says: " + _quoted(e["beside"]["affected"]) if e["beside"]["affected"] else ""))
    if e["bare"]:
        lines.append({"affected": "listed as affected", "unaffected": "listed as not affected"}.get(e["bare"], "listed") + f", without versions [CVE record {e['cve']}]")
    if "affected" in e["defaults"] and not e["bare"]:
        lines.append(f"every version not listed is affected, by the record [CVE record {e['cve']}]")
    fixes = {c["words"] for f in e["fixed"] for c in f["sources"]}
    free = [c for c in e["unaffected"] if c["words"] not in fixes]
    if free:
        lines.append("not affected: " + "; ".join(dict.fromkeys(map(said, free))) + f" [{_by(free)}]")
    note = f"; the record's text also says: {_quoted(e['beside']['fixed'])}" if e["beside"]["fixed"] else ""
    for k, f in enumerate(e["fixed"]):
        spelled = [v for v in dict.fromkeys(c["version"] for c in f["sources"]) if v != f["version"]]
        lines.append(f"fixed: {f['version']}" + (f" (also written {', '.join(spelled)})" if spelled else "") + (f" (for versions from {f['low']})" if f["low"] else "") + (f" ({f['within']})" if f["within"] else "") + f" [{_by(f['sources'])}]" + (note if not k or not note else "; the record's text also says what is quoted above")
                     + "".join(f"; but affected by [{c['source']}]: {said(c)}" for c in f["against"]))
    lines += [f"patch without a version: {c['version']} [{c['source']}]" for c in e["patches"]]
    state = {"fields": "", "fields agree": "the fields agree", "conflict": "conflict: the fields disagree on the fixed version", "none in the fields": "fixed: none in the fields" if e["bare"] != "unaffected" else ""}[e["state"]]
    lines += [f"its advisory's \"{k.capitalize()} versions\" cell is not placed: see below" for k in e["loose"]]
    return list(dict.fromkeys(lines + [state] * bool(state)))


def _run(items):
    """Ranges as text; a long list of single versions as its count and its two ends."""
    single = [r["exact"] for _, r in items if r["exact"]]
    if len(single) > 6 and (single := ordered(single) or []):
        return "; ".join([f"{len(single)} versions listed one by one, the lowest {single[0]}, the highest {single[-1]}"] + [k for k, r in items if not r["exact"]])
    return "; ".join(k for k, _ in items)


def render(t):
    """The table as plain lines; CVEs that say the same of a product share one, and each CVE's own words follow its last row."""
    groups, out, vendors = {}, [], {}
    for e in t["entries"]:
        vendors.setdefault(plain(e["product"]), set()).add(plain(e["vendor"]))
    twins = {k for k, v in vendors.items() if len(v) > 1}  # one name, several vendors
    for e in t["entries"]:
        body = "\n".join("  " + x.replace(f"CVE record {e['cve']}", "its CVE record") for x in _rows(e))
        groups.setdefault((_name(e, twins), body), []).append(e["cve"])
    last = {cve: k for k, who in enumerate(groups.values()) for cve in who}
    for k, ((name, body), who) in enumerate(groups.items()):
        out.append(f"- {name}: {', '.join(dict.fromkeys(who))}\n{body}")
        told = {}
        for cve in dict.fromkeys(who):
            w = t["words"][cve]
            if last[cve] == k and w["quotes"]:
                told.setdefault(_quoted(w["quotes"]), []).append(cve)
        out += [f"  the record's own words for {', '.join(these)}: {quotes}" for quotes, these in told.items()]
    out += dict.fromkeys(f"- not placed, {u['why']} [{u['source']}]: \"{u['words']}\"" for u in t["unread"])
    for x in t["lines"]:
        if len(x["cves"]) < 2 or not x["any"]:
            continue
        name = _name(x["entry"], twins)
        if x["versions"]:
            versions = ", ".join(v["version"] + (f" (for versions from {v['from']})" if v["from"] else "") for v in x["versions"])
            out.append(f"- {name}: by the fields, lowest fixed version that ends every CVE listed for it ({', '.join(x['cves'])}): {versions}" + (", each for its own release line" if len(x["versions"]) > 1 else ""))
        else:
            whys = {}
            for c, w in x["whys"].items():
                whys.setdefault(w, []).append(c)
            out.append(f"- {name}: one version for all its CVEs was not worked out (" + (x["why_not"] or "; ".join(f"{w}: {', '.join(c)}" for w, c in whys.items())) + "); see the fixed lines above")
    return "\n".join(out)
