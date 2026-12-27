"""Checks: a reply and what it was asked from in; the Summary to store, or the reason it is refused, out. Pure.

How the reply stopped, its JSON shape, numbers not in the input, Korean and English whole numbers that differ, per-CVE
lines for CVEs not in the input, a lead that is no Mention's address, then a fixed version the records call affected,
a lost fix and a word in a stray script. A refused reply costs a try; what the next request is told of it is `retry`.
Three of `parse`'s repairs come before the checks they change: lines past "Per-CVE lines only for:" are dropped, a
distribution's package as the bare fixed version is emptied, a lead written another way is the Mention it stands for.
The other repairs (`repairs`) come after the lead; the soft checks (`soft`, and a title in another script beside a
Latin product name: `title_script`, 12-03) last."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from pipeline.inputs import CVE_LINES_ONLY, LEAD_MARK, OTHERS_HEAD
from pipeline.summarizer.numbers import (NUMBER_RE, SENTENCE_END, en_numbers, en_words, ko_numbers, number_words,
                                         numbers, untailed, without_line_names, word_numbers)
from pipeline import records
from pipeline.pacing import url_key
from pipeline.products import product_key  # moved: the Publisher spells a name by it too
from pipeline.inputs import CVE_ID, SOURCE_RE  # moved: the Publisher's reading of an Incident reads by them
from pipeline.settings import NUMBERS, WORDS

DEFAULTS = {**{name: spec[0] for name, spec in NUMBERS.items()}, **WORDS}  # the settings' numbers left out: their defaults

RETRY = json.loads((Path(__file__).parent / "texts" / "retry.json").read_text("utf-8"))


class Refused(ValueError):
    """The reply failed a hard check: nothing of it is stored as a Summary (its failure keeps it as it came, to find
    why: `Tables.fail`). `where`: the reply's words around what failed, for the log only. `cut`: it stopped at its
    limit. `edit`: a number refusal's reply, to be sent back for an edit of the flagged sentences (in memory only).
    `conflict`: refused after it was read (a fixed version the records call affected, a lost fix, a stray script), the
    only refusals a sound stored Summary is held against."""

    def __init__(self, reason, where=(), cut=False, edit=None, conflict=False):
        super().__init__(reason)
        self.where, self.cut, self.edit, self.conflict = list(where), cut, edit, conflict


def unforeseen(error):
    """The reason of a reply the code did not foresee (an error of its own reading, not the store's nor the disk's):
    a refused try, never the end of the process (whose restart would pay for the same reply again, with no limit)."""
    return f"check failed: {type(error).__name__}: {error}"


@dataclass(frozen=True)
class Asked:
    text: str             # the request's input as built by `inputs.summary`, never the note that follows it
    urls: tuple = ()      # every Mention's address of the Incident
    bounds: tuple = ()    # the records' bounds ("vendor:product<1.2.3", `records.fix_keys`)
    own: str = ""         # the Incident's own text a run of other letters may come from (`own_text`)
    stored: dict = None   # the stored Summary of a re-summary
    carry: bool = False   # carry a lost fix back from the stored Summary (the last try, or the try after its note)
    rows: tuple = ()      # the page sheets' trusted fix rows
    mentions: tuple = ()  # the Incident's Mentions (`mentions.Mention`): kinds, titles, news
    # The page sheets' other uses:
    must: tuple = ()      # the must-carry list (`sheets.must_carry`): {kind, words, needles, source} each
    finders: tuple = ()   # the pages a sheet reads as the finder's or the vendor's own (`sheets.finders`)
    names: tuple = ()     # the names the input's fact sheet gives from `sheet_hosts` hosts or more (`sheet_names`)
    first: bool = True    # the Summary's first try
    told: str = ""        # the last refused try's reason: an empty stopgap it named is not asked about again
    products: tuple = ()  # the product names the Incident's records give (`Facts.recorded`), for `title_script`
    # The hand-kept list of libraries (`products.library_by`), read before the request:
    library_by: str = "model"  # who decides `library`: "list", "model" (a product off the list), "conflict"
    listed: str = ""      # the list's group when it decides ("library", "os", "not")
    ids: tuple = ()       # the product ids the list was read with (`Facts.recorded`), for the log
    unseen: bool = False  # "not an Incident" takes it off the Board (`incident.shown` 0): such a reply's text is never shown


@dataclass
class Checked:
    summary: dict                              # the reply's data, as it is to be stored
    soft: list = field(default_factory=list)   # the soft problems: each costs a try with the draft kept
    words: list = field(default_factory=list)  # runs of other letters only the input had, kept with the Summary
    basis: dict = None                         # the basis to store it with, when that is not its request's as asked (v3)


def own_text(facts, words=()):
    """The Incident's own text: its brief text, its CVEs' descriptions, its products' names, its Mentions' titles, and
    the words a stored Summary took from its request's input."""
    descriptions = [records.description(facts.whole[c]) if c in facts.whole
                    else (facts.kept.get(c) or {}).get("description") or "" for c in facts.cves]
    return "\n".join([facts.text or "", *descriptions, *facts.products, *(m.title or "" for m in facts.mentions), *words])


def shape(value, schema, where="reply"):
    """Why `value` is not of the JSON schema's shape (the parts the reply schemas use), or None."""
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(value, dict):
            return f"{where} is not an object"
        missing = [key for key in schema.get("required", ()) if key not in value]
        if missing:
            return f"{where} lacks {', '.join(missing)}"
        if schema.get("additionalProperties") is False:
            extra = sorted(set(value) - set(schema.get("properties", {})))
            if extra:
                return f"{where} has {', '.join(extra)}"
        return next(filter(None, (shape(value[key], part, f"{where}.{key}")
                                  for key, part in schema.get("properties", {}).items() if key in value)), None)
    if kind == "array":
        if not isinstance(value, list):
            return f"{where} is not a list"
        return next(filter(None, (shape(one, schema["items"], f"{where}[{n}]") for n, one in enumerate(value))), None)
    if kind == "string" and not isinstance(value, str) or kind == "boolean" and not isinstance(value, bool):
        return f"{where} is not a {kind}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{where} is not one of {', '.join(schema['enum'])}"
    return None


def parse(reply, schema):
    """The reply's data, refused unless it is JSON of the schema's shape."""
    try:
        data = json.loads(reply.text)
    except ValueError as error:
        raise Refused(f"malformed reply: {error}") from None
    if isinstance(data, dict) and "same_as" in data and (not isinstance(data["same_as"], str)
                                                         or data["same_as"].strip() == "-"):
        # Read for the Processor, never stored: one that is not text never fails the Summary.
        data["same_as"] = ""
    wrong = shape(data, schema)
    if wrong:
        raise Refused(f"malformed reply: {wrong}")
    return data


CUT_OFF = "stop_reason max_tokens"
NUMBER_REASONS = ("numbers not in the input", "Korean and English numbers differ")  # sent back to be edited
# A distribution's package version.
DISTRO_PACKAGE = re.compile(r"-\d+(?:\.\d+)*\.(?:el|fc|amzn|oe|hum)\d|[+~-]\d*(?:deb|ubuntu)\d|\d-r\d+\b")
# `CVE_ID` and `SOURCE_RE`, a page's or a record's block of the input: `pipeline/inputs.py`, imported above.


def lang_text(fields):
    return "\n".join([fields["title"], fields["summary"], *fields["conditions"], *fields.get("easy_conditions", []),
                      fields["mitigation"], fields["easy"], fields["easy_title"], fields["easy_action"],
                      fields["command_for"], fields["stopgap_then"], *(line["text"] for line in fields["cve_lines"])])


def around(text, token, room=50):
    """The words around token's first standing as a number in text, on one line, for a refusal's log line; "(token)"
    alone when it stands nowhere so (a number word, a Korean count)."""
    m = re.search(rf"(?<![\d.]){re.escape(token)}(?!\d)", text)
    if not m:
        return f"({token})"
    return " ".join(text[max(0, m.start() - room):m.end() + room].split())


def input_cves(text):
    """The CVE ids of the input's "Incident:" line in its order ("no CVE yet" names none)."""
    found = re.search(r"^Incident: (.*)$", text, re.M)
    return list(dict.fromkeys(c for c in found[1].split(", ") if CVE_ID.fullmatch(c))) if found else []


def summary(reply, schema, asked, rules=DEFAULTS):
    """The checked Summary of a reply (`Checked`), or `Refused`. `rules`: the settings' numbers (the rule numbers of the
    repairs and the soft checks)."""
    if reply.stop != "end_turn":
        raise Refused(f"stop_reason {reply.stop}", cut=reply.stop == "max_tokens")
    data = parse(reply, schema)
    # A story the reply calls no Incident leaves the Board, so its text is stored unchecked; refusing it gave it up
    # and put it on the Board instead.
    if asked.unseen and data["incident"] is False:
        return Checked(data, [], [])
    raw, text = json.loads(reply.text), asked.text  # raw: a number refusal sends the reply back as it came
    # Lines past the first CVEs come from their own requests, never from the Summary.
    only = re.search(rf"^{re.escape(CVE_LINES_ONLY)} (.*)$", text, re.M)
    for lang in ("ko", "en") if only else ():
        allowed = set(only[1].split(", "))
        data[lang]["cve_lines"] = [line for line in data[lang]["cve_lines"] if line["cve"] in allowed]
    # A distribution's package version is not the product's fixed version: a bare one is emptied, never moved.
    # Kept apart (`fixed_package`, dropped by `repairs.settle`): the Easy action naming it is partly fixed, not blanked.
    if DISTRO_PACKAGE.search(data["fixed"]):
        data["fixed_package"], data["fixed"] = data["fixed"], ""
    refuse_numbers(data, text, raw)
    for lang in ("ko", "en"):
        for line in data[lang]["cve_lines"]:
            if not CVE_ID.fullmatch(line["cve"]) or line["cve"] not in text:
                raise Refused(f"cve_lines names a CVE not in the input: {line['cve']}")
    # A Mention's address written another way is that Mention, kept as the input writes it.
    by_key = {url_key(u): u for u in reversed(asked.urls)}
    for key in ("lead", "exploited_source"):
        data[key] = data[key] and by_key.get(url_key(data[key]), data[key])
    if data["lead"] and data["lead"] not in asked.urls:
        raise Refused(f"lead is not an input URL: {data['lead']}")
    from pipeline.summarizer import repairs, soft
    not_found = repairs.apply(data, raw, asked, rules)
    # A fixed version the stored Summary had and the input still gives is never lost: asked once with a note naming
    # it; missed again, or on the last try, the stored line is carried into the reply, which goes on.
    bounds = list(asked.bounds)
    if asked.carry:
        carry_lost(asked.stored, bounds, data, text, asked.rows)
    conflict = (fixed_conflict(bounds, data) or lost_fix(asked.stored, bounds, data, text, asked.rows)
                or stray_script(asked.own, data, text))
    if conflict:
        raise Refused(conflict, conflict=True)
    words = sorted({r for r in script_runs(data) if r not in asked.own})  # stray_script passed: from the input
    script = title_script(raw, asked.products)
    # An empty stopgap is asked about when the reply itself left it empty, one a repair emptied as not in the sources
    # has its own reason; the two are one family: neither is asked when the last try was refused for either.
    told = asked.told.split(soft.SEPARATOR)
    stopgap_asked = soft.EMPTY_STOPGAP in told or soft.STOPGAP_NOT_FOUND in told
    gap = not raw.get("stopgap") and not stopgap_asked
    not_found = not_found and not stopgap_asked
    # A reply against the list is asked again once, with whatever else that reply got wrong: still against it after
    # that, it goes on and is stored with the list's value (`Summarizer.keep`). The union of fixed versions, each
    # trusted sheet row the reply lacks: read by the must-carry list's fixed version and added after every check, so
    # that it costs no try.
    held = sheet_lines(bounds, data, asked.rows, text)
    # The must-carry list is read on every try, bounded by max_tries as every soft problem.
    problems = [script] * bool(script) + soft.problems(data, text, asked.must, rules, gap,
                                                       asked.listed, soft.AGAINST_LIST not in told, not_found,
                                                       soft.WONT_FIX_BLEND not in told,
                                                       not any(t.startswith(soft.EASY_MISMATCH) for t in told), held)
    data["fixes"] = [*data["fixes"], *held]
    return Checked(data, problems, words)


HEX_WORD = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{7,64}(?![0-9A-Za-z])", re.I)


def unhashed(said, text):
    """`said` without the commit hashes it shortens from the input's, whose digits are no numbers; a hash the input has
    no longer form of keeps its digits, so they are checked. "numbers not in the input: ['542']" lost the fixing
    commit."""
    def hexy(word):
        return re.search(r"[a-f]", word, re.I) and re.search(r"\d", word)
    hashes = {m[0].lower() for m in HEX_WORD.finditer(text) if hexy(m[0])}
    return HEX_WORD.sub(lambda m: " " if hexy(m[0]) and any(h.startswith(m[0].lower()) for h in hashes) else m[0], said)


def refuse_numbers(data, text, raw):
    """Every number and version the reply writes is one the input has; Korean and English whole numbers are the same."""
    # A line's name ("Vault Enterprise 1.19") beside its own fix; a distribution's package names no line.
    fixed = numbers("\n".join(v for v in [data["fixed"], *(f["version"] for f in data["fixes"])]
                              if not DISTRO_PACKAGE.search(v)))
    known = numbers(text)
    en_text, ko_text = (without_line_names(unhashed(lang_text(data[lang]), text), fixed, known) for lang in ("en", "ko"))
    ko, en = ko_numbers(ko_text), en_words(en_text)

    def moved_up(version, token):
        line = [int(x) for x in token.split(".")]
        return [int(x) for x in re.findall(r"\d+", version)][:len(line)] > line
    lines = {t for f in data["fixes"] for m in NUMBER_RE.finditer(f["for"]) for t in numbers(m[0])
             if not any(v.startswith(f"{t}.") or v == t for v in numbers(f["version"]))
             and not (t.replace(".", "").isdigit() and any(k.startswith(f"{t}.") for k in known) and moved_up(f["version"], t))
             and not f["version"].lower().startswith(m[0].lower())}
    unknown = (ko | en | lines | numbers("\n".join([data["fixed"], *data["devices"],
                                                    *(x for f in data["fixes"] for x in (f["version"], *f["devices"]))]))) \
        - known - number_words(text)
    if unknown:
        said = "\n".join([lang_text(data["ko"]), lang_text(data["en"]), data["fixed"], *data["devices"],
                          *(x for f in data["fixes"] for x in (f["for"], f["version"], *f["devices"]))])
        raise Refused(f"numbers not in the input: {sorted(unknown)}", [around(said, t) for t in sorted(unknown)],
                      edit=raw)
    # Dotted versions may sit in one language only; whole numbers must match. A Korean digit the English spells as a
    # word is the same number; so is a number one language writes beside a word of `word_numbers` in the other.
    en_said, ko_said = lang_text(data["en"]), lang_text(data["ko"])

    def differing(ko, en_cmp):
        return ({t for t in ko ^ en_cmp if "." not in t} - (ko & (number_words(en_said) | word_numbers(en_said)))
                - (en_cmp & word_numbers(ko_said)))
    # A version's build tail ("12.1.10-h2") is no whole number of its own: a number differs only when it also differs
    # with the tails taken off, so no pair passed before is refused. The version with its tail in one language only is
    # the soft checks' (`soft.language_gaps`), as a dotted version is.
    differ = differing(ko, en_numbers(en_text)) & differing(ko_numbers(untailed(ko_text)), en_numbers(untailed(en_text)))
    if differ:
        raise Refused(f"Korean and English numbers differ: {sorted(differ)}", edit=raw)


# The fixed version against the CVE records' bounds.
VERSION_RE = re.compile(r"(?<!\d)\d{1,20}(?:\.\d{1,20})+(?!\d)")  # bounded: int() rejects over 4300 digits
FIXED_CONFLICT = "fixed version "
# Where the records bound a build of a release ("<32.1.3-2p1"), a build of another release is not below it.
BUILD_SUFFIX = re.compile(r"[-_+][0-9A-Za-z]|[A-Za-z]+\d")


def version_order(a, b):
    """-1, 0 or 1 for two version tuples, a missing part counting as 0: 1.7 is 1.7.0."""
    width = max(len(a), len(b))
    a, b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def fixed_conflict(bounds, data):
    """A fixed version below every record bound ("product<VALUE" of one product) of its own major.minor line and
    equal to none; a distribution's package under "fixes" is not checked. The reason, or ""."""
    strict = [k.split("<", 1) for k in bounds if "<" in k and "<=" not in k and not DISTRO_PACKAGE.search(k)]
    if len({product for product, _ in strict}) != 1:
        return ""
    found_bounds = {tuple(map(int, v.split("."))) for _, value in strict for v in VERSION_RE.findall(value)}
    builds = any(BUILD_SUFFIX.match(value, m.end()) for _, value in strict for m in VERSION_RE.finditer(value))
    for text in [data.get("fixed"), *(f.get("version") for f in data.get("fixes") or []
                                      if isinstance(f, dict) and not DISTRO_PACKAGE.search(str(f.get("version"))))]:
        found = isinstance(text, str) and VERSION_RE.search(text)
        if found and builds and BUILD_SUFFIX.match(text, found.end()):
            continue
        version = found and tuple(map(int, found[0].split(".")))
        same = [b for b in found_bounds if version and b[:2] == version[:2]]
        if same and all(version_order(version, b) for b in found_bounds) and all(version_order(version, b) < 0 for b in same):
            return (f"{FIXED_CONFLICT}{found[0]} is below {'.'.join(map(str, min(same)))}, the first fixed version in the CVE"
                    " records; a version below it is still affected")
    return ""


# What the CVE records' own text calls affected. The whole version token, a vendor's bracketed build included; never a
# build as its release.
VERSION = re.compile(r"(?<![\w.])v?(\d+(?:\.\d+){1,3}(?:\([\w.]+\)(?:[\w.]*\w)?(?!\w)|(?![\w.(]|-\d)))")
_TOKEN = r"(?>v?\d+(?:\.\d+)+(?:\([\w.]+\))?(?:[\w+~-]|\.(?=\w))*)"
_LIST = rf"{_TOKEN}(?:\s*,\s*(?:(?:and|or)\s+)?{_TOKEN}|\s+(?:and|or)\s+{_TOKEN})*"
FIX = re.compile(r"(?:\b(?:fixed|patched|resolved|addressed|remediated)(?:\s+in)?|\b(?:upgrad|updat)(?:e|ing)\s+to|\buntil"
                 r"|\bup\s+to\s+but\s+not\s+including|\bup\s+to\s+\(?excluding\)?|\bbefore|\bprior\s+to|\bearlier\s+than|<(?!=))"
                 rf"\s*(?:[A-Za-z][\w+-]*\s+){{0,4}}?({_LIST})"
                 rf"|\bfrom\s+{_TOKEN}\s+to\s+({_TOKEN})\s*\(?(?:excluded|exclusive|not\s+included)", re.I)
AFFECTED = re.compile(rf"({_LIST})\s+(?:(?:is|are|was|were|remains?)\s+(?:still\s+)?|as\s+)(?:affected|vulnerable)\b"
                      rf"|({_TOKEN})\s+(?:and|or)\s+(?:earlier|below|lower|older|prior(?!\s+to))\b"
                      rf"|(?:\bthrough|\bup\s+to\s+and\s+including|<=|≤)\s*(?:versions?\s+)?({_TOKEN})", re.I)
NOT_AFFECTED = re.compile(r"\bnot\s+(?:be(?:en)?\s+)?(?:affected|vulnerable)\b|\bunaffected\b", re.I)


def record_affected(descriptions):
    """Versions a CVE record's description names as vulnerable in one of the plain forms (AFFECTED), minus every
    version the same description gives as a fix or a range's bound (FIX). A sentence that calls anything not affected
    names nothing."""
    got = set()
    for text in descriptions:
        fixes = {v for m in FIX.finditer(text) for group in m.groups() if group for v in VERSION.findall(group)}
        for sentence in re.split(r"(?<=[.;])\s+", text):
            if NOT_AFFECTED.search(sentence):
                continue
            stated, bounds = set(), defaultdict(set)
            for m in AFFECTED.finditer(sentence):
                for i, group in enumerate(m.groups()):
                    for v in VERSION.findall(group or ""):
                        if v in fixes:
                            continue
                        if i == 0:
                            stated.add(v)
                        else:
                            bounds[tuple(re.findall(r"\d+", v)[:2])].add(v)
            # Several products' ranges in one sentence: only the lowest bound of a line is affected.
            key = lambda v: tuple(int(n) for n in re.match(r"v?([\d.]+)", v)[1].strip(".").split("."))  # noqa: E731
            got |= stated | {v for vs in bounds.values() for v in vs if key(v) == min(map(key, vs))}
    return got


def record_blocks(text):
    """The descriptions of the input's CVE records, one list per "CVE record" block."""
    blocks = []
    for block in SOURCE_RE.finditer(text):
        if not block[1]:
            try:
                blocks.append(records.description_texts(json.loads(block[3])))
            except ValueError:
                continue
    return blocks


def record_fixed(text):
    """The "product version" fixes the input's CVE records give in their affected lists (`fixed_per_record`)."""
    found = []
    for block in SOURCE_RE.finditer(text):
        if not block[1]:
            try:
                found += [f for f in json.loads(block[3]).get("fixed_per_record", []) if isinstance(f, str)]
            except (ValueError, AttributeError, TypeError):
                continue
    return found


def record_texts(text):
    return [d for block in record_blocks(text) for d in block]


PATCH_ON = re.compile(r"(?<![\w.])v?\d+(?:\.\d+)+\s+(?:[A-Za-z]{1,4}\d|(?:interim\s+fix|fix\s*pack|patch|hotfix|update|build)\b)",
                      re.I)


def flagged_fixes(data, text):
    """The fixed versions the input's CVE records call affected in their own words, when every record that speaks of the
    version's release line says so; a distribution's package under "fixes" is not checked. Here a guard of
    `lost_fixes`."""
    line = lambda v: re.findall(r"\d+", v)[:2]  # noqa: E731
    # The Other CVEs' one-line descriptions speak too (FFmpeg's CVE-2026-141533, "before release 9.1", is listed
    # there; the records in full all say "through 9.1", so its sourced fix was refused).
    others = text[text.rfind(OTHERS_HEAD):].splitlines()[1:] if OTHERS_HEAD in text else []
    blocks = [(set(VERSION.findall(" ".join(b))), record_affected(b)) for b in record_blocks(text)] + [
        (set(VERSION.findall(d)), record_affected([d])) for o in others if CVE_ID.match(o) and ": " in o
        for d in [o.split(": ", 1)[1]]]
    flagged = set()
    for value in [data.get("fixed"), *(f.get("version") for f in data.get("fixes") or []
                                       if isinstance(f, dict) and not DISTRO_PACKAGE.search(str(f.get("version"))))]:
        for v in set(VERSION.findall(PATCH_ON.sub("", value))) if isinstance(value, str) else ():
            if re.search(rf"(?<![\w.]){re.escape(v)}-[A-Za-z]", value):
                continue  # a pre-release
            speaking = [affected for named, affected in blocks if any(line(n) == line(v) for n in named)]
            if speaking and all(v in affected for affected in speaking):
                flagged.add(v)
    return sorted(flagged)


# The union of fixed versions with the page sheets' rows.
NOISE = {"lts", "elts", "or", "above", "later", "newer", "higher", "and", "version", "build", "이상", "esr"}
LABEL_STOP = {"the", "for", "and", "edition", "version", "versions", "release", "series", "update", "server", "product",
              "software"}


def vcore(v):
    """A version as a line compares it: no bracket, no "or above", no package name before it."""
    v = re.sub(r"\s*\(.*?\)", "", str(v)).strip().lower().lstrip("v")
    v = re.sub(r"\s*(?:or (?:above|later|newer|higher)|and later|\+)$", "", v)
    return re.sub(r"^[a-z][\w.+]*?-(?=\d)", "", v).strip()


def signature(v):
    return tuple(w for w in re.findall(r"\d+|[a-z]+|[가-힣]+", v.lower()) if w not in NOISE)


def distro_build(v):
    """A distribution's package build: its release line is the whole package."""
    return bool(DISTRO_PACKAGE.search(str(v)) or "+esm" in str(v).lower())


def release_line(v):
    found = not distro_build(v) and re.match(r"\D{0,2}(\d+)\.(\d+)\.\d", v)
    return found and found.groups()


def label_words(label):
    return {w for w in re.findall(r"[a-z][a-z0-9+]{2,}", label.lower()) if w not in LABEL_STOP}


def union(data, rows):
    """The rows the reply lacks, as new fixes lines; the model's lines and its fixed are never touched."""
    model = [(vcore(f.get("version", "")), f.get("for") or "") for f in data.get("fixes") or [] if isinstance(f, dict)]
    have = model + ([(vcore(data["fixed"]), "")] if data.get("fixed") else [])
    added = []
    for row in rows:
        v, label = vcore(row["version"]), row["for"]
        line = release_line(v)
        if (any(signature(h) == signature(v) for h, _ in have)
                or line and any(release_line(h) == line and l and label_words(label) & label_words(l) for h, l in have)
                or re.search(r"\d", label) and any(l and l.lower().split() == label.lower().split() for _, l in model)):
            continue
        added.append({"for": label, "version": row["version"], "devices": []})
        have.append((v, label))
    return added


LOST_FIX = "a fixed version the stored Summary had is missing: "
EPOCH = re.compile(r"(?<![\w.:])\d+:(?=\d)")  # "0:" of "0:1.21.1-10.el9_8.3": the same package without it
FIX_WORDS = r"(?:fixed|patched|resolved|upgrade to|update to|updating to|before|prior to|<\s?)"
# A maintainer's list of released versions ("I've released publicly shadow-utils versions: 4.20.5, 4.19.5, 4.18.1, >
# 4.17.5, ... and 4.13.1.", CVE-2026-145195): every version in it, the last one before a period too.
RELEASED_LIST = r"\breleased\b[^.\n]{0,60}?(?:(?<![\w.])v?\d+(?:\.\d+)+[\s,>]*(?:and\s+)?)*?"


def sheet_lines(bounds, data, rows, text):
    """The union's lines for a reply, marked from_sheet: each trusted row it lacks that no guard rejects."""
    return [line | {"from_sheet": True} for line in union(data, [
        r for r in rows if not fixed_conflict(bounds, {"fixed": "", "fixes": [r]})
        and not flagged_fixes({"fixed": "", "fixes": [r]}, text)])]


def lost_fix(stored, bounds, data, text, rows=()):
    """A re-summary that drops a fixed version the stored Summary had while the input still gives it as a fix. Not a
    loss: the same version without its epoch, a version of the same release line at least as high (but a
    distribution's package, kept only by its whole string), a renaming of a version with no dotted number while any
    fix is left, a line the sheets' union adds back, or a version the guards reject. The input gives a version as a
    fix when the records' bounds bound at it, a fix word stands just before it, or a record's affected list gives it,
    and the records' own text does not call it affected. The reason, or ""."""
    lost = lost_fixes(stored, bounds, data, text, rows)
    return f"{LOST_FIX}{lost[0]}" if lost else ""


def lost_fixes(stored, bounds, data, text, rows=(), every=False):
    """The stored Summary's fixed versions `lost_fix` finds missing from the reply, in their stored order; `every`:
    those the input gives as a fix no more too."""
    if not stored:
        return []

    def versions(s):
        return [v for v in [s.get("fixed"), *(f.get("version") for f in s.get("fixes") or []
                                              if isinstance(f, dict) and not f.get("from_sheet"))]
                if isinstance(v, str) and v.strip()]
    kept = versions(data) + [line["version"] for line in sheet_lines(bounds, data, rows, text)]
    compact = lambda t: re.sub(r"\s+", "", EPOCH.sub("", t)).lower()  # noqa: E731
    new_text = compact(" ".join(kept))
    new_lines = [tuple(map(int, m.split("."))) for v in kept for m in VERSION_RE.findall(v)]
    affected = record_affected(record_texts(text))
    bound_at = {b for k in bounds if "<" in k and "<=" not in k for b in [EPOCH.sub("", k.split("<", 1)[1])]}
    fixed_by_record = record_fixed(text)
    lost = []
    for v in dict.fromkeys(versions(stored)):
        dotted = VERSION_RE.search(v)
        if compact(v) in new_text:
            continue
        if not dotted and new_text:
            continue
        line = dotted and tuple(map(int, dotted[0].split(".")))
        if (line and not distro_build(v) and any(n[:2] == line[:2] and n >= line for n in new_lines)
                or EPOCH.sub("", v.strip()) in affected):
            continue
        as_line = {"fixed": "", "fixes": [{"version": v}]}
        if fixed_conflict(bounds, as_line) or flagged_fixes(as_line, text):
            continue
        bare = EPOCH.sub("", v.strip())
        given = bare in bound_at or any(re.search(rf"{FIX_WORDS}[^.\n]{{0,60}}?(?<![\w.]){re.escape(form)}(?![\w.]|-\d)",
                                                  text, re.I) for form in {v.strip(), bare}) or any(
            re.search(rf"(?<![\w.]){re.escape(form)}(?![\w.]|-\d)", fix) for fix in fixed_by_record for form in {v.strip(), bare}) or any(
            re.search(rf"{RELEASED_LIST}(?<![\w.]){re.escape(form)}(?!\w|\.\d|-\d)", text, re.I) for form in {v.strip(), bare})
        if given or every:
            lost.append(v.strip())
    return lost


def carry_lost(stored, bounds, data, text, rows=()):
    """Each version `lost_fixes` finds still missing comes back from the stored Summary: its stored fixes lines marked
    from_stored, and the headline fixed when the stored fixed was that version and the reply has none. A version the
    stored Summary had as its fixed only, beside a reply's own fixed or as a distribution's package (never a bare
    fixed), comes as a line under the stored first product. A line the union would not add stays out."""
    stored = stored or {}
    for v in lost_fixes(stored, bounds, data, text, rows):
        lines = [f for f in stored.get("fixes") or [] if isinstance(f, dict) and not f.get("from_sheet")
                 and str(f.get("version", "")).strip() == v]
        headline = str(stored.get("fixed") or "").strip() == v
        bare = not DISTRO_PACKAGE.search(v)
        if headline and not lines and (data.get("fixed") or not bare):
            lines = [{"for": (stored.get("products") or [""])[0], "version": stored["fixed"]}]
        for f in lines:
            line = {"for": str(f.get("for", "")), "version": f["version"], "devices": list(f.get("devices") or [])}
            if union(data, [line]):
                data.setdefault("fixes", []).append(line | {"from_stored": True})
        if headline and bare and not data.get("fixed"):
            data["fixed"] = stored["fixed"]
    # From two lines on the site draws `fixes` only (`web/board.mjs` `todoBlocks`): a headline on none of them is on
    # no page, so its stored line comes back first (CVE-2026-145195: fixed 4.20.5 beside the eight carried lines
    # 4.19.5 ... rsyslog; union never adds a line for the reply's own fixed).
    head = str(data.get("fixed") or "").strip()
    drawn = [f for f in data.get("fixes") or [] if isinstance(f, dict) and f.get("for") and f.get("version")]
    if head and len(drawn) > 1 and all(str(f["version"]).strip() != head for f in drawn):
        line = next((f for f in stored.get("fixes") or [] if isinstance(f, dict) and not f.get("from_sheet")
                     and f.get("for") and str(f.get("version", "")).strip() == head), None)
        if line:
            data["fixes"].insert(0, {"for": str(line["for"]), "version": line["version"],
                                     "devices": list(line.get("devices") or []), "from_stored": True})


# A run of letters outside ASCII, Latin-1 and Latin Extended-A/B and Hangul. Not letters end a run.
STRAY_RUN = re.compile(r"(?:(?![\x00-\x7fª-ɏᄀ-ᇿ㄰-㆏ꥠ-꥿가-퟿])[^\W\d_])+")
STRAY_REASON = "text in another script"


def script_runs(data):
    """The runs of letters outside Latin and Hangul in a Summary's text, both languages."""
    runs = []
    for lang in ("ko", "en"):
        fields = data.get(lang) or {}
        texts = [*(fields.get(k) for k in ("title", "summary", "mitigation", "easy", "easy_title", "easy_action",
                                           "command_for", "stopgap_then")),
                 *(t for k in ("conditions", "easy_conditions", "names") for t in fields.get(k) or []),
                 *(line.get("text") for line in fields.get("cve_lines") or [] if isinstance(line, dict))]
        runs += STRAY_RUN.findall("\n".join(t for t in texts if isinstance(t, str)))
    return runs


def stray_script(own, data, text=""):
    """A word in a script the Incident's own text (`own`) and the request's input (`text`) never write. The reason,
    or ""."""
    known = f"{own}\n{text}"
    run = next((r for r in script_runs(data) if r not in known), None)
    return f"{STRAY_REASON}: {run}" if run else ""


# 12-03: a title free of a third language's script when a Latin product name is known. A soft problem, asked again and
# stored as written at the last try; with no such name the title passes as before, and a name only the source writes
# passes everywhere but the titles.
LATIN_NAME = re.compile(r"[A-Za-z]{2,}")  # a product name in Latin letters: one holding two ASCII letters in a row
TITLE_SCRIPT = "a title writes another script where the records name the product in Latin letters"


def title_script(raw, products):
    """The first run of STRAY_RUN's letters (outside Latin and Hangul: Han, kana, Cyrillic and every other script) in
    the Korean or English title or Easy title of the reply as it came (`raw`: a trusted name the repairs add in code is
    not asked of the model), when one of `products` (the product names the Incident's records give) holds LATIN_NAME.
    The soft problem, or ""."""
    if not any(LATIN_NAME.search(name) for name in products):
        return ""
    run = next((r for lang in ("ko", "en") for key in ("title", "easy_title") for r in STRAY_RUN.findall(raw[lang][key])),
               None)
    return f"{TITLE_SCRIPT}: {run}" if run else ""


def sound(stored, bounds, own, told=""):
    """A stored Summary no check finds fault with: no fixed version the records call affected (but for `told`, the
    conflict it was stored and logged with), no word in another script, no attacks without their source. `own` holds
    the words it took from its input."""
    return bool(stored) and not (fixed_conflict(bounds, stored) not in ("", told) or stray_script(own, stored)
                                 or stored.get("exploited") and not stored.get("exploited_source"))


# The fields a soft refusal names, by its reason's start: a retry takes only these from the new reply, both languages
# (24 of 72 replies were retried, and every one rewrote a mitigation no refusal named). A reason not listed names the
# whole reply. "(ko summary)"-style endings name their own field.
LANG_FIELDS = ("title", "summary", "conditions", "mitigation", "easy", "easy_title", "easy_action", "easy_conditions",
               "names", "command_for", "stopgap_then", "cve_lines")
FIX_FIELDS = ("mitigation", "fixed", "fixes", "partly_fixed", "easy_action")
NAMED = (("jargon in the Easy view", ("easy", "easy_title", "easy_action", "easy_conditions")),
         ("Easy action disagrees with the mitigation", ("easy_action",)),
         ("the Easy action is no action", ("easy_action",)),
         ("library is true but easy_action", ("easy_action",)), ("library is false but easy_action", ("easy_action",)),
         ('In easy_action, never combine', ("easy_action",)),
         ("a Korean per-CVE line in 해요 style", ("cve_lines",)),
         ("a condition gives a CVE's affected versions", ("conditions", "easy_conditions")),
         ("the Summary says no login is needed", ("title", "summary", "easy", "easy_title", "easy_action", "conditions",
                                                  "easy_conditions", "cve_lines")),
         ("the Summary names an administrator", ("title", "summary", "easy", "easy_title", "easy_action", "conditions",
                                                "easy_conditions", "cve_lines")),
         ("the Summary names a logged-in attacker", ("title", "summary", "easy", "easy_title", "easy_action", "conditions",
                                                   "easy_conditions", "cve_lines")),
         ("the Summary names a remote or outside route", ("title", "summary", "easy", "easy_title", "cve_lines")),
         ("the Summary names a kind of cross-site scripting", ("title", "summary", "easy", "easy_title", "cve_lines")),
         ("the Summary reads the attack's name", ("summary", "easy", "conditions", "easy_conditions", "cve_lines")),
         ("the Summary says the site's settings get changed", ("title", "summary", "easy", "easy_title", "cve_lines")),
         ("the mitigation tells readers to call a function", ("mitigation", "easy_action", "stopgap")),
         ("the mitigation tells readers to keep away from untrusted input", ("mitigation", "easy_action", "stopgap")),
         ("a condition repeats what a source says a fix needs", ("conditions", "easy_conditions")),
         ("the summary gives a lower version that only another CVE", ("summary",)),
         ("fixed holds the version of a runtime", FIX_FIELDS), ("fixes leaves out a product", ("fixes",)),
         ("a group with no fixed version says a release fixes", ("summary",)),
         ("a group's mitigation calls the update the only fix", ("mitigation",)),
         # Their sentences ask for a fixed version in fixed or fixes, or the Easy action written from the mitigation:
         # those come from the retry too (CVE-2026-145195: kept from the refused reply, fixed 8.2612.10 and an empty
         # fixes stood under "Find your product's fixed version in the list below").
         *((start, FIX_FIELDS) for start in ("the mitigation says no source names a fixed version",
                                             "the mitigation opens with none of the no-fix sentences",
                                             "the mitigation lists four or more fixed versions",
                                             "the mitigation says a CVE or product has no confirmed fix",
                                             "the mitigation says a version and later leave a CVE unfixed",
                                             "a CVE's record gives a fixed version the Summary leaves out",
                                             "a CVE record names the patch to apply")),
         # Read in the Easy action too (NooBaa: "Apply the published fix.").
         *((start, ("mitigation", "easy_action")) for start in ("the mitigation tells readers to apply a pull request",
                                                                "the mitigation tells readers to keep the product off")),
         ("the mitigation ", ("mitigation",)), ("mitigation ", ("mitigation", "stopgap")),
         ("stopgap ", ("mitigation", "stopgap", "stopgap_then")))


def named_fields(reason):
    """The fields every part of a soft refusal's `reason` names, or None when a part names the whole reply."""
    fields = set()
    for part in reason.split("; "):
        own = re.search(rf"\((?:ko|en) ({'|'.join(LANG_FIELDS)})\)$", part)
        review = re.match(r"the review found: ([\w /]+?) \((?:both|ko|en)\):", part)
        found = (own[1],) if own else tuple(review[1].split(" / ")) if review else next(
            (named for start, named in NAMED if part.startswith(start)), None)
        if found is None:
            return None
        fields |= set(found)
    return fields


def keep_fields(draft, new, fields):
    """`new` (the retry's reply) with every field but `fields` put back from `draft` (the refused reply), both languages.
    Built on `new`, so a key the checks add to a checked draft (`fixed_package`, CVE-2026-146728) never reaches the
    schema."""
    merged = json.loads(json.dumps(new))
    for key, value in new.items():
        if key in ("ko", "en") and isinstance(value, dict) and isinstance(draft.get(key), dict):
            for field in value:
                if field not in fields and field in draft[key]:
                    merged[key][field] = draft[key][field]
        elif key not in fields and key in draft:
            merged[key] = draft[key]
    return merged


# A refusal of the mitigation's own content: the mitigation is written afresh, the refused reply is not sent back to
# be edited (CVE-2026-81502: told of the fixed version it left out, the edited reply kept the "newer than 3.3.12"
# check beside the fix and never wrote the stopgap).
AFRESH = ("the mitigation ", "mitigation ", "a group's mitigation", "the reply leaves out what the pages give")


def afresh(reason):
    return any(part.startswith(AFRESH) for part in reason.split("; "))


def retry(reason, text, rejected=None, kept=None, listed="", kept_raw=None):
    """What the last refused try got wrong, for the next request, or "" with no reason. Sent after the input, never in
    it: a number named here does not become allowed. A refused number is answered with the input's own versions it may
    stand for. `rejected`: the reply the number check just refused, sent back after the note to be edited. `kept_raw`:
    a soft refusal's reply as it came, sent back after the note under `keep_head` to be kept but where the note names.
    `kept`: the last draft with only soft problems (`summary_failure.draft`). `listed`: the group of the list that
    decided `library` ("": the model decides): a reply refused as against the list gets the group's sentence, and a
    kept draft against it is not told to keep its opening."""
    if not reason:
        return ""
    parts = reason.split("; ")
    sentences = dict.fromkeys(s["sentence"] for s in RETRY["sentences"] for part in parts
                              if (part.endswith(s["key"]) if s["end"] else part.startswith(s["key"])))
    note = RETRY["head"].format(reason=reason) + "".join(sentences)
    from pipeline.summarizer import soft  # soft reads checks at import
    words = soft.refused_words(parts, kept_raw, text)
    if words:
        note += " The refused words: " + ", ".join(f'"{w}"' for w in words) + "."
    if listed and soft.AGAINST_LIST in parts:
        note += " " + RETRY["library_list"][listed]
    # Not beside the blend's "alone, with nothing before or after it" either.
    if (kept and kept.get("library") is True and soft.opening(kept) is not None
            and soft.NO_OPENING not in parts and soft.WONT_FIX_BLEND not in parts
            and not (listed and soft.against_list(kept, listed))):
        note += " " + RETRY["library_kept"]
    bad = re.match(r"numbers not in the input: \[(.*)\]$", reason)
    if bad:
        known = sorted(numbers(text), key=lambda v: [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", v)])
        lines = []
        for token in re.findall(r"'([^']*)'", bad[1]):
            behind = [k for k in known if k.startswith(f"{token}.")][:6]
            lines.append(f"- {token}: the input has {', '.join(behind)} only as part of a version; if you mean that version,"
                         " write it exactly as the input does, or the range as the input writes it; if the number comes"
                         " from a name or a count, write the name as the input writes it or leave the number out"
                         if behind else f"- {token}: not in the input, leave it out")
        note += " For each rejected number:\n" + "\n".join(lines)
    if rejected:
        note += edit_note(rejected, reason, text)
    elif kept_raw is not None and RETRY.get("keep_head") and not afresh(reason):  # a soft refusal: the reply sent back
        note += f"\n\n{RETRY['keep_head']}\n\n{json.dumps(kept_raw, ensure_ascii=False)}"
    return note


def flagged_sentences(data, tokens, known=frozenset(), keys=("ko", "en", "fixed", "devices", "fixes")):
    """(field path, sentence, its words that give a token) for each sentence of the reply's checked text holding one
    of tokens, read as the number check reads it."""
    found = []
    fixed = numbers("\n".join(v for v in [data.get("fixed") or "", *(f.get("version") or "" for f in data.get("fixes") or []
                                                                       if isinstance(f, dict))] if not DISTRO_PACKAGE.search(v)))

    def walk(value, path):
        if isinstance(value, str):
            words = ko_numbers if path.startswith("ko.") else en_words if path.startswith("en.") else numbers
            read = (lambda s: words(without_line_names(s, fixed, known))) if path[:3] in ("ko.", "en.") else words
            found.extend((path, s.strip(), [w for w in s.split() if words(w) & tokens])
                         for s in SENTENCE_END.split(value) if s.strip() and read(s) & tokens)
        elif isinstance(value, dict):
            for key, item in value.items():
                if key not in ("names", "cve"):
                    walk(item, f"{path}.{key}" if path else key)
        elif isinstance(value, list):
            for n, item in enumerate(value):
                walk(item, f"{path}[{n}]")
    for key in keys:
        walk(data.get(key), key)
    return found


def edit_note(data, reason, text):
    tokens = set(re.findall(r"'([^']*)'", reason))
    found = (flagged_sentences(data, tokens, numbers(text), keys=("ko", "en")) if reason.startswith(NUMBER_REASONS[1])
             else flagged_sentences(data, tokens, numbers(text)))
    unplaced = sorted(tokens - {t for _, s, _ in found for t in numbers(s) | ko_numbers(s)})
    lines = [f"- {path}: {sentence}" + (f" (refused: {', '.join(words)})" if words else "") for path, sentence, words in found] + [
        f"- {t}: in no single sentence (a number written as a word, or across a line break); change only the words that"
        " give it" for t in unplaced]
    return f"\n\n{RETRY['edit_head']}\n\n{json.dumps(data, ensure_ascii=False)}\n\nSentences to change:\n" + "\n".join(lines)


TITLE_FIELDS = ("ko_title", "en_title", "ko_easy_title", "en_easy_title")


def titles(reply, schema, asked):
    """The quick titles a reply gives: ({an asked address: its document}, {an address it left out: why}). `asked`: {an
    address: (its line in the request, its products' names)}. A title is left out when its item is not there, is not
    one asked, is given twice, has an empty field, or holds a CVE id or a number its own line lacks; a banned word in
    the easy titles empties only those, unless it is part of a product's name. Refused unless the reply is JSON of the
    schema's shape."""
    from pipeline.summarizer.soft import EASY_BANNED, easy_said
    items = parse(reply, schema)["items"]
    given, dropped = {}, {}
    for item in items:
        if item["id"] in asked and item["id"] not in given:
            if not all(item[key].strip() for key in TITLE_FIELDS):
                dropped.setdefault(item["id"], "an empty field")
                continue
            own, names = asked[item["id"]]
            unknown = ((ko_numbers(f"{item['ko_title']} {item['ko_easy_title']}")
                        | en_words(f"{item['en_title']} {item['en_easy_title']}")) - numbers(own) - number_words(own))
            if CVE_ID.search(" ".join(item[key] for key in TITLE_FIELDS)) or unknown:
                dropped.setdefault(item["id"], "a CVE ID inside" if CVE_ID.search(" ".join(item[key] for key in TITLE_FIELDS))
                                   else f"numbers not in its line {sorted(unknown)}")
                continue
            easy = f"{item['ko_easy_title']} {item['en_easy_title']}"
            banned = any(easy_said(w, easy) and not easy_said(w, " / ".join(names)) for w in EASY_BANNED)
            given[item["id"]] = {lang: {"title": item[f"{lang}_title"], "easy_title": "" if banned else item[f"{lang}_easy_title"]}
                                 for lang in ("ko", "en")}
    missing = "the reply left its title out" if given else "the reply gave no title"
    return given, {address: dropped.get(address, missing) for address in asked if address not in given}


# A Product's name spelled one way: `pipeline/products.py`, imported above.


def products(summary, led_by=()):
    """The Products a Summary names, each spelled one way; one that is one of its platforms is the platform, not a
    Product."""
    platforms = {str(name).lower() for name in summary.get("platforms") or []}
    return {key for key in (product_key(name, led_by) for name in summary.get("products") or [] if isinstance(name, str))
            if key not in platforms}


# A connector goes with the one after it. S3, EC2, Db2, WebView2, Auth0, libxml2, R7000 and AX50 are names. What a
# name is, not a value to tune.
VERSION_WORD = re.compile(r"(?!(?:365|360)$)\d.*|v\d+\.\S*|r[1-9]|(?:sp|cu|su|hf|rc)\d+|lts|ltsc|esr|x64|x86|x86_64|amd64|arm64",
                          re.IGNORECASE)
CONNECTORS = {"and", "or", "to", "through", "version"}


def strip(name, led_by=()):
    """A Product's name as the same event compares it with an Incident that holds a CVE (`offered`, `same_why`): a
    leading known vendor word dropped when a word left is neither a version nor only digits ("Microsoft 365" stays),
    then the trailing versions and the connectors before them while a word is left. Its case is kept: it is compared
    lower-cased, and a one-word name with a capital letter stands in a text by its case."""
    words, low = name.split(), " ".join(name.split()).lower()
    vendor = next((v for v in led_by if low.startswith(v) and len(low) > len(v)), None)
    if vendor and any(not VERSION_WORD.fullmatch(w) and not w.isdigit() for w in low[len(vendor):].split()):
        words = words[len(vendor.split()):]
    cut = False
    while len(words) > 1 and (VERSION_WORD.fullmatch(words[-1]) or cut and words[-1].lower() in CONNECTORS):
        words, cut = words[:-1], True
    return " ".join(words)


def stripped(summary, led_by=()):
    """{the lower-cased `strip` of each Product a Summary names: as written}; one that is one of its platforms is
    none (`products`)."""
    platforms = {str(name).lower() for name in summary.get("platforms") or []}
    found = {}
    for name in summary.get("products") or []:
        if isinstance(name, str) and product_key(name, led_by) not in platforms:
            found.setdefault(strip(name, led_by).lower(), strip(name, led_by))
    return found


def offered(text, recent, chars, count, led_by=()):
    """The same event's candidates that hold a CVE for a CVE-less Incident's input `text`: `recent`, [(an address, its
    stored Summary's products, its platforms, whether it was started as a CVE)] of every Incident with a CVE on the
    Board with a stored Summary published in the window, the newest first. A stripped name is eligible when exactly
    one of them holds it (each Incident once, whatever its versions). One is offered when an eligible name of it
    stands in the text as whole words (by its case when it is one word with a capital letter: "Go", "Edge"), was
    started as a CVE (it joins less), and whose address is at most `chars` long: those by a name of two words or more
    first, then the newest; at most `count`. [(its address, the eligible names it holds, lower-cased)]. The holders
    are counted over every stored product; a platform of its own is only no name to offer or accept it by, and a name
    with no letter or digit none at all."""
    owners = defaultdict(int)
    for _, products, *_ in recent:
        for low in {strip(name, led_by).lower() for name in products or [] if isinstance(name, str)}:
            owners[low] += 1
    found = []
    for n, (address, products, platforms, started) in enumerate(recent):
        names = stripped({"products": products, "platforms": platforms}, led_by)
        eligible = {low: name for low, name in names.items() if owners[low] == 1 and re.search(r"\w", low)}
        hits = [name for name in eligible.values() if re.search(
            r"(?<!\w)" + r"\s+".join(map(re.escape, name.split())) + r"(?!\w)", text,
            0 if " " not in name and name != name.lower() else re.IGNORECASE)]
        if hits and started and len(address) <= chars:
            found.append((all(" " not in name for name in hits), n, address, sorted(eligible)))
    return [(address, names) for *_, address, names in sorted(found)[:count]]


def listed(candidates):
    """What `same_event` reads of the listed candidates ({an address: its stored Summary}), kept with a request or a
    draft as it was when listed: one that goes into another meanwhile loses its stored Summary, not its place in the
    list its reply answered."""
    return {address: {"products": summary.get("products") or [], "platforms": summary.get("platforms") or []}
            | ({"eligible": summary["eligible"]} if "eligible" in summary else {}) for address, summary in candidates.items()}


def same_event(data, listed, led_by=()):
    """The address a reply names as the same event, when today's rule takes it (`same_why`), else None."""
    return data["same_as"] if same_why(data, listed, led_by) == "accepted" else None


def same_why(data, listed, led_by=()):
    """Whether today's rule takes the address a reply names as the same event, in its words: "none named"; "not listed"
    (`listed`: {an address: its stored Summary}); "not an Incident" (the reply says this is none); "no shared Product"
    (the same, or one the other's plus further words); else "accepted". One that holds a CVE (listed with its
    `eligible` names, `offered`) only when the two Summaries share an eligible stripped name, equal: one the other's
    plus further words is not. Whether the asker still holds no CVE and the other is held is the Processor's to tell
    when it reads the row (the other may hold a CVE: the asker then goes into it)."""
    named = data["same_as"]
    if not named:
        return "none named"
    if named not in listed:
        return "not listed"
    if not data["incident"]:
        return "not an Incident"
    if "eligible" in listed[named]:
        return "accepted" if set(stripped(data, led_by)) & set(listed[named]["eligible"]) else "no shared Product"
    mine, theirs = products(data, led_by), products(listed[named], led_by)
    shared = any(x == y or x.startswith(f"{y} ") or y.startswith(f"{x} ") for x in mine for y in theirs)
    return "accepted" if shared else "no shared Product"
