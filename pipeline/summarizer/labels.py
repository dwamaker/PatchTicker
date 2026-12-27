"""The labels of a Summary of the writer "v3": what the site shows beside its texts. Pure: no request, no store.

Two sources, joined by `joined`: `stated`, what the Incident's structured fields say (CISA's catalog, the CVE records'
products, CISA's SSVC decision), which wins, and `replied`, the keys the reply holds last in its "meta"
(`bilingual.LABELS`), each checked by its form and against the input, an attack by today's guard (`told_attack`). A bad
or missing key is dropped with its reason: it is no fault of the entry, asks for no mend and refuses nothing."""

import html
from datetime import datetime

from pipeline import document
from pipeline.inputs import SOURCE_RE, mention_kinds
from pipeline.products import with_vendor
from pipeline.summarizer import attacks, sheets
from pipeline.summarizer.bilingual import LABELS

# Where CISA's catalog is read by people: the source of an attack it lists (the site's own, `web/board.mjs`)
KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
BAD = object()  # a value of no label's form


def stated(facts, vendors):
    """What the structured fields of `facts` (`reading.Facts`) say, a key only where one says it: "attacked" (the CVEs
    CISA lists), "products" (as the CVE records name them, NVD's when they name none: the input's Products line has
    those, so the reply is not asked; each with its vendor, by `vendors`, as the site shows a record's Product, but for
    an operating system, which its badge stands for), "platforms" (those of its Products that are an operating system,
    by the site's rule), "poc_public" (true: CISA's SSVC decision is "poc"; its "none" and "active" say nothing of
    public code)."""
    systems = document.product_os([{"id": key, "name": name} for key, name in facts.named.items()])
    systems = systems.get(document.PRODUCT_OS, {})
    products = [name if key in systems else with_vendor({"id": key, "name": name}, vendors)
                for key, name in (facts.recorded or facts.named).items()]
    said = {"attacked": [cve for cve in facts.cves if cve in facts.attacked],
            "products": list(dict.fromkeys(products)),
            "platforms": in_order(systems.values()),
            "poc_public": any("poc" in exploitation(facts.kept.get(cve) or {}) for cve in facts.cves)}
    return {key: value for key, value in said.items() if value}


def exploitation(kept):
    """The values of "Exploitation" in the SSVC decisions kept of a CVE's record (`readers.added`)."""
    return {str(option.get("Exploitation")).lower() for decision in kept.get("cisa_ssvc") or []
            for option in decision.get("options") or [] if isinstance(option, dict)}


def in_order(systems):
    return [one for one in document.OSES if one in systems]


NO_REPORT = "neither it nor a first-hand page of the input reports attacks"


def replied(made, given, facts, candidates, numbers):
    """({a label: its value}, [{"label", "why", "value"} of each one dropped]) of an entry's reply. `given`: the
    `bilingual.Given` it was written from; `candidates`: the addresses its request listed for `same_as`. A reply with
    no label at all was asked for none: nothing is dropped. "" and [] are values: the sources say none."""
    meta = made["raw"]["meta"]
    if not any(key in meta for key in LABELS):
        return {}, []
    fits = {"same_as": (lambda one: one in candidates, "no candidate of the request"),
            "event_date": (is_day, "no day")}
    good, dropped = {}, []

    def drop(key, why, value):
        dropped.append({"label": key, "why": why} | ({} if value is None else {"value": str(value)[:200]}))
    for key, form in LABELS.items():
        value = of_form(meta.get(key), form)
        if key not in meta:
            drop(key, "missing", None)
        elif value is BAD:
            drop(key, f"no {form['type']}", meta[key])
        elif value and key in fits and not fits[key][0](value):
            drop(key, fits[key][1], value)
        elif form["type"] == "array":
            known = form["items"].get("enum")
            for one in value:
                if not isinstance(one, str) or not one.strip() or known and one not in known:
                    drop(key, "not one of its values" if known else "no name", one)
            good[key] = list(dict.fromkeys(html.unescape(one).strip() for one in value if isinstance(one, str)
                                           and one.strip() and (not known or one in known)))
        elif value and key == "attack_source":
            if source := told_attack(value, made["en"], given.text, facts, numbers):
                good[key] = source
            else:
                drop(key, NO_REPORT, value)
        else:
            good[key] = value
    if good.get("event_date") and any(d["why"] == NO_REPORT for d in dropped):
        drop("event_date", "the day of an attack no page reports", good.pop("event_date"))
    return good, dropped


def told_attack(source, en, text, facts, numbers):
    """The page of the input (`text`) that reports the attack a reply names `source` for, or "". Today's guard
    (`repairs.apply`): `source` itself, when it is a Mention whose report counts (`attacks.trusted`) and the entry's
    English or, since v3's need not tell of the attack, its own text in the input says that attacks were seen; else a
    first-hand page that says so."""
    words = {"denial": numbers["attack_denial_words"], "hedge": numbers["attack_hedge_words"]}
    news = tuple(m.url for m in facts.mentions if m.news)
    reporters = attacks.trusted(text, news)[1] & {m.url for m in facts.mentions}
    if source in reporters and any(attacks.attacks_evidenced({"en": said}, None, **words)
                                   for said in (en, {"summary": text_of(source, text)})):
        return source
    return attacks.input_reports_attacks(text, source, reporters, sheets.finders(sheets.chosen(facts, numbers)),
                                         tuple(facts.named.values()), news, **words)


def text_of(source, text):
    """What the input holds of a Mention: its page's text, or a CVE record's fields; "" when it was not read."""
    record = source.rsplit("=", 1)[-1].rsplit("/", 1)[-1] if mention_kinds(text).get(source) == "cve_record" else None
    return "\n".join(m[3] for m in SOURCE_RE.finditer(text)
                     if (m[1] == source if m[1] else m[0].startswith(f"CVE record {record}:")))


def of_form(value, form):
    """`value`, a text without the spaces around it, or BAD when it is not of the JSON schema type `form` has."""
    kind = {"string": str, "boolean": bool, "array": list}[form["type"]]
    return BAD if not isinstance(value, kind) else value.strip() if kind is str else value


def is_day(text):
    try:
        return datetime.strptime(text, "%Y-%m-%d").strftime("%Y-%m-%d") == text
    except ValueError:
        return False


def joined(said, by_model, before):
    """The stored form's fields of `stated`'s and `replied`'s labels, `before` the Incident's stored Summary or None.
    Each of "library", "poc_public" and "event_date" is left out while nobody knows it: a false there is an answer.
    "library" is then the stored Summary's, when that has one."""
    products = said.get("products") or by_model.get("products") or []
    out = {"products": products, "ko": {"names": list(products)}, "en": {"names": list(products)},
           "platforms": in_order({*said.get("platforms", ()), *by_model.get("platforms", ())}),
           "same_as": by_model.get("same_as", "")}
    if said.get("poc_public") or "poc_public" in by_model:
        out["poc_public"] = said.get("poc_public") or by_model["poc_public"]
    library = by_model.get("library", (before or {}).get("library"))
    if isinstance(library, bool):
        out["library"] = library
    if by_model.get("event_date"):
        out["event_date"] = by_model["event_date"]
    return out | attack(said.get("attacked"), by_model.get("attack_source"), before or {})


def attack(listed, source, before):
    """The attack fields: the stored Summary's attack with its source and CVEs, else CISA's listing, else the page that
    reports the one the reply tells of (`told_attack`), else none.

    The stored one stands before the other two, which would take its CVEs' marks away: a document carries the listing by
    itself (`kev`, `kev_cves`), and a reply is not asked which CVEs are attacked. When the reply tells of none it is
    disputed: `repairs.settle` puts it back, for no review is there to answer no. A stored one whose source was the
    catalog is no such: it falls once the catalog lists none. `exploited_input`, `exploited_kept`: the start's recheck,
    which looks for attack wording in the Summary's own texts, leaves the flag; v3's need not tell of the attack."""
    if before.get("exploited") is True and before.get("exploited_source") not in (None, "", KEV_CATALOG):
        return {"exploited_cves": []} | {key: before[key] for key in attacks.ATTACK_FIELDS if key in before} | {
            "exploited_kept": True} if source else {"exploited_disputed": True}
    if listed:
        return {"exploited": True, "exploited_source": KEV_CATALOG, "exploited_cves": listed}
    if source:
        return {"exploited": True, "exploited_source": source, "exploited_cves": [], "exploited_input": True}
    return {}
