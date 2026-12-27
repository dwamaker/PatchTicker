"""An entry of the writer "v3" (`bilingual.entry`) in the stored form of a Summary, `texts/summary.schema.json`: what
`runner.keep` stores and `pipeline/document.py` and the site read. Pure: no request, no store.

The products and their names, the platforms, the attacks, `same_as`, `event_date`, `poc_public` and `library` are the
labels (`labels`): the structured fields' where they say it, else the reply's. The entry has no word on the other fields
of the form (the plain action, the devices, `widely_used` …): each has the form's own empty value, "", [] or false, and
none is made up here. But for `poc_public` and `library`, whose false is an answer: each is left out until something
knows. No exploit known to be public is not "none is" (`due.new_repos` then asks for no new Summary when a repository
joins), and an unknown `library` is not "this is no library", on which the site tells who does not use the product to
ignore the entry."""

import json
import re
from dataclasses import dataclass

from pipeline import document
from pipeline.summarizer import labels
from pipeline.summarizer.bilingual import FOLDER
from pipeline.summarizer.bilingual_checks import TEXTS, order
from pipeline.summarizer.checks import Refused
from pipeline.summarizer.repairs import strip_title_ids

FORM = json.loads((FOLDER / "summary.schema.json").read_text("utf-8"))
EMPTY = {"string": str, "array": list, "boolean": bool}  # a JSON type: what makes its empty value

# One whole version range in English words at a label's end, as it follows a product's name (`in_symbols`). No "2016
# through 2022" without a "from", which may begin in the name. One of 100 digits in a row is none, as Python may
# refuse to read it.
_VERSION = (r"v?\d{1,99}(?:\.\w{1,99})*(?:\(\w{1,99}(?:\.\w{1,99})*\)\w{0,99})?(?:[-+~]\w{1,99}(?:\.\w{1,99})*)*"
            r"(?: (?:SP|CU|HF|MP|PP|RC|[PRU]|Update|Patch|Hotfix|Build) ?\d{1,99}[a-z]?)*")
RANGE = re.compile(
    r",? (?P<open>\()?(?:versions? )?(?:"
    rf"(?:from (?P<low>{_VERSION}) )?(?:before|prior to)(?: versions?)? (?P<below>{_VERSION})"
    rf"|from (?P<first>{_VERSION}) (?:through|up to(?:,? and including)?)(?: versions?)? (?P<last>{_VERSION})"
    rf"|(?P<top>{_VERSION}) (?:or|and) (?:earlier|older|below|lower|prior))(?(open)\))\Z")
SIGNS = {"low": "≥", "first": "≥", "below": "<", "last": "≤", "top": "≤"}


@dataclass(frozen=True)
class Stored:
    summary: dict  # of FORM's shape but for `poc_public` and `library` while unknown, and `event_date`; with
    #                `exploited_disputed` until `repairs.settle` reads it
    faults: list   # what code still finds in the entry (`bilingual.code_faults`), as given
    dropped: list  # the reply's labels that were not taken, for the log (`labels.replied`)


def stored(made, faults, given, before, facts, vendors, candidates=(), numbers=document.DEFAULTS):
    """`made`: an entry, or a mend's; `faults`: its `code_faults`; `given`: the `bilingual.Given` it was written from;
    `facts`: the `reading.Facts` its request was made of; `vendors`: the known vendors, key: name; `candidates`: the
    addresses that request listed for `same_as`; `numbers`: the settings' numbers. `Refused`, with the entry's "error", for one that has it: it is not to be published.

    `before`: the Incident's stored Summary (`Tables.stored(address)[0]`), None for a first one. An attack it shows with
    its source stands. While no source is known to tell of one now, as when today's reply says "not exploited"
    (`repairs.apply`), it is marked here (`exploited_disputed`, `labels.attack`), put back by `repairs.settle`. The runner must
    give `settle` the same stored Summary, as `Summarizer.keep` does (`Asked.stored`): settled without it, the attack
    fields go."""
    if "error" in made:
        raise Refused(made["error"])
    summary, en = blank(FORM), made["en"]
    del summary["poc_public"], summary["library"]
    for lang in ("ko", "en"):
        summary[lang] |= {key: made[lang][key] for key in (*TEXTS, "mitigation")} | {"conditions": [
            ids_first(text, part["cves"], given.own)
            for text, part in zip(made[lang]["conditions"], made["parts"]["conditions"], strict=True)]}
        summary[lang] |= {key: without_ids(made[lang][key]) for key in ("title", "easy_title")}
    summary |= {key: en[key] for key in ("fixed", "incident")}
    summary["partly_fixed"] = en["partly_fixed"] and len(given.own) > 1  # a group's alone, as in `repairs.apply`
    products = [update["product"].strip() for update in made["raw"]["updates"]]
    summary["fixes"] = [{"for": in_symbols(fix["for"], products, given.names), "version": fix["version"], "devices": []}
                        for fix in en["fixes"]]
    by_model, dropped = labels.replied(made, given, facts, candidates, numbers)
    known = labels.joined(labels.stated(facts, vendors), by_model, before)
    for lang in ("ko", "en"):
        summary[lang] |= known.pop(lang)
    return Stored(summary | known, faults, dropped)


def in_symbols(label, products, names):
    """A fix's product with the range after it in symbols, "Acme from 2.0 before 2.4" as "Acme (≥ 2.0, < 2.4)": the site
    shows this one string in every language. The product is the longest known name, of the updates (`products`) or the
    input (`names`), that a whole RANGE follows; without one the label stays as it came, as does a name of the input and
    a range not certain to end after it starts ("Import from 365 before 2.0" of an Import) or whose start may be in
    the name ("Acme 2.0 before 2.4")."""
    for name in sorted({*products, *names} - {""}, key=len, reverse=True):
        if label not in names and label.startswith(name) and (m := RANGE.match(label, len(name))):
            ends = {part: version for part, version in m.groupdict().items() if version and part in SIGNS}
            if (order(*ends.values()) != -1 if len(ends) == 2 else "below" in ends and re.search(r"\d", name)):
                return label
            return f"{name} ({', '.join(f'{SIGNS[part]} {version}' for part, version in ends.items())})"
    return label


def without_ids(title):
    """A title without its CVE IDs, by today's rule; one of nothing else stays as it is."""
    bare = strip_title_ids(title)
    return bare if re.search(r"\w", bare) else title


def blank(form):
    """The empty value of a JSON schema's type; of an object, each of its fields empty."""
    if form["type"] == "object":
        return {key: blank(part) for key, part in form["properties"].items()}
    return EMPTY[form["type"]]()


def ids_first(text, cves, own):
    """A condition as the site reads it (`web/board.mjs` `conditionIds`): "text (CVE-…, CVE-…)", as `bilingual.assembled`
    writes it, is "CVE-…, CVE-…: text". One of every CVE of the Incident (`own`) has no IDs, as in `repairs.per_cve`: the
    site says of a condition with IDs that it holds for some of them only."""
    tail = f" ({', '.join(cves)})"
    if len(own) < 2 or not cves or not text.endswith(tail):
        return text
    text = text.removesuffix(tail)
    return text if set(cves) >= set(own) else f"{', '.join(cves)}: {text}"
