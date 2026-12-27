"""One id and one name per Product. `table` reads every held Incident's document as made before naming; `view` gives one
document as the site shows it: its record Products under their kept ids, the Summary's `products` and both languages'
`names` rewritten by position, so `web/board.mjs` `productsOf` reads the chosen names with no change of its own. The
hand-kept lists are the Summarizer's (`well_known` patterns, `vendors` keys, `led_by`), not module files."""

import re
from collections import Counter
from dataclasses import dataclass, field

from pipeline import document, settings
from pipeline.products import HANGUL, product_key, product_slots, vendor_words
from pipeline.products import shown_products  # noqa: F401 (moved: imported back, read here by `runner`)

# What two spellings of one record Product id may differ by: letter case, spaces, punctuation. "#", "+" and "*" are
# kept: they tell products apart ("MongoDB C# Driver" and "MongoDB C Driver").
SPELLING = re.compile(r"[^\w#+*]|_")
# The key of a served document's Products, each with the name shown in each language: the common module's, which the
# Publisher reads it by.
SHOWN = document.SHOWN


@dataclass(frozen=True)
class Rules:
    known_ids: re.Pattern = re.compile("(?!)")  # the well-known products' id patterns (`products.Known.ids`)
    vendors: frozenset = frozenset()            # the vendor list's keys (`vendors.json`)
    led_by: list = field(default_factory=list)  # the vendor words that may lead a name, each with its space
    # The setting `co_listed_max`: a record that lists more Products lists a library with its ports and users
    # ("google:brotli" beside "andybalholm:brotli" among 61 Products on 11-27): listed together there is no sign of
    # one product.
    co_listed_max: int = settings.NUMBERS["co_listed_max"][0]


@dataclass(frozen=True)
class Table:
    aliases: dict = field(default_factory=dict)  # {a record Product id: the id of the Product it is}
    chosen: dict = field(default_factory=dict)   # {(a Product id, lang): the one name every view shows for it}


def products_of(doc, lang, rules):
    return list(product_slots(doc, lang, rules.led_by)[0].values())


def name_form(pid, name, rules):
    """Names of one Product that differ only by case or a leading vendor word ("JetBrains YouTrack", "youtrack")."""
    low = " ".join(name.lower().split())
    vendor = next((v for v in vendor_words(pid, rules.led_by) if low.startswith(v) and len(low) > len(v)), "")
    return low[len(vendor):]


def id_form(pid):
    vendor, _, product = pid.partition(":")
    return f"{SPELLING.sub('', vendor.lower())}:{SPELLING.sub('', product.lower())}"


def product_aliases(docs, rules):
    """{record Product id: the id of the Product it is}: ids spelled alike (`id_form`), and ids of one product name
    under two vendors that one record lists together, in a record of at most `co_listed_max` Products. The id kept is
    the one on the well-known list, then with a listed vendor, then without a doubled space, then the first in order:
    never by counts, so a product page's address does not move from day to day."""
    parent = {}

    def root(pid):
        while parent.setdefault(pid, pid) != pid:
            pid = parent[pid]
        return pid

    def join(a, b):
        parent[root(a)] = root(b)

    by_form = {}
    for doc in docs:
        ids = [p["id"] for p in doc.get("products") or []]
        for pid in ids:
            join(pid, by_form.setdefault(id_form(pid), pid))
        tails = {}
        for pid in ids if len(ids) <= rules.co_listed_max else []:
            join(pid, tails.setdefault(id_form(pid).split(":", 1)[1], pid))
    groups = {}
    for pid in parent:
        groups.setdefault(root(pid), []).append(pid)
    kept = lambda pid: (not rules.known_ids.match(pid.lower()), pid.split(":")[0] not in rules.vendors,  # noqa: E731
                        "__" in pid, pid)
    return {pid: best for group in groups.values() if len(group) > 1 for best in [min(group, key=kept)] for pid in group
            if pid != best}


def one_id(doc, aliases):
    """The document with each record Product under its kept id, one entry per id, in the record's order. Of two entries
    that become one, the one whose name a Summary product contains stays, else the first."""
    records = doc.get("products") or []
    if not any(p["id"] in aliases for p in records):
        return doc
    written = [n.lower() for n in (doc.get("summary") or {}).get("products") or []]
    fits = lambda p: any(p["name"].lower() in n for n in written)  # noqa: E731
    seen = {}
    for p in records:
        key = aliases.get(p["id"], p["id"])
        if key not in seen or (fits(p) and not fits(seen[key])):
            seen[key] = {**p, "id": key}
    return doc | {"products": list(seen.values())}


def chosen_names(docs, aliases, rules, board):
    """{(Product id, lang): the one name every view shows for it}, over the Board's Incidents (`board`, the addresses on
    the Processor's Board: the ones uploaded; the site's own `onBoard` lets through a CVE-less item it never gets):
    the name_form group most rows use (a tie: the group of the earliest first seen, then the longer name), and in it a
    spelling a Summary wrote before one taken from the record, then not all lower case, then the most used, then the
    longer. The record Product's own name beats that name plus further words ("Grav" over "Grav Lightbox Gallery").
    Operating systems are left out."""
    seen, record, members = {}, {}, {}
    for old, kept in aliases.items():
        members.setdefault(kept, [kept]).append(old)
    for doc in docs:
        if doc["id"] in board:
            for lang in ("ko", "en"):
                found, written = product_slots(doc, lang, rules.led_by)
                for pid, p in found.items():
                    if not pid.startswith("os:"):
                        seen.setdefault((pid, lang), []).append((p["name"], doc["first_seen"], pid in written))
            for p in doc.get("products") or []:
                record.setdefault(p["id"], Counter())[p["name"]] += 1
    chosen = {}
    for (pid, lang), rows in seen.items():
        groups = {}
        for row in rows:
            groups.setdefault(name_form(pid, row[0], rules), []).append(row)
        own = record[pid].most_common(1)[0][0] if pid in record else None
        base, mine = own and name_form(pid, own, rules), own and " ".join(own.lower().split())
        # Whole names, not forms: name_form strips the id's vendor word, which can be the product ("nocobase:nocobase").
        plain = lambda g: " ".join(g[0][0].lower().split())  # noqa: E731
        longer = [f for f, g in groups.items() if own and f != base and plain(g) != mine
                  and re.search(rf"(?:^|\s){re.escape(mine)}(?:\s|$)", plain(g))]
        if longer:
            groups.setdefault(base, [(own, "~", False)])  # "~" sorts after every stamp: no row is this early
            for f in longer:
                # Words only in front are a vendor the vendor lists lack ("Thales SafeNet ..."): its spelling, same
                # group. Words after (or both) are a sub-product: dropped.
                rows_of = groups.pop(f)
                if plain(rows_of).endswith(f" {mine}"):
                    groups[base] += rows_of
        # NVD's name of the id, and of each id it stands for, counts as derived: a group of machine names only gives
        # way to a spelled one ("WS_FTP Server", not "ws ftp server"); a single id keeps the rule above.
        machine = {m.split(":", 1)[1].replace("_", " ") for m in members.get(pid, [pid])
                   if ":" in m and not m.startswith("name:")}
        derived = lambda g: pid in members and all(r[0] in machine for r in g)  # noqa: E731
        group = min(groups.values(), key=lambda g: (derived(g), -len(g), min(r[1] for r in g), -max(len(r[0]) for r in g)))
        count, wrote = Counter(r[0] for r in group), {r[0] for r in group if r[2] and r[0] not in machine}
        chosen[(pid, lang)] = min(count, key=lambda n: (n not in wrote, n == n.lower(), -count[n], -len(n), n))
    return chosen


def table(docs, rules, board):
    """The Table over the held Incidents' documents as made before naming, in a fixed order (first seen, address), so
    a tie falls the same way at every pass; the names over those on the Processor's Board (`board`, addresses)."""
    docs = sorted(docs, key=lambda d: (d["first_seen"], d["id"]))
    aliases = product_aliases(docs, rules)
    return Table(aliases, chosen_names([one_id(d, aliases) for d in docs], aliases, rules, board))


def first_match_ids(records, products, rules=Rules()):
    """web/board.mjs productsOf's id for each Summary product: the first listed Product whose name, as shown so far,
    the Summary's name contains."""
    found, ids = {p["id"]: p["name"] for p in records}, []
    for name in products:
        key = next((pid for pid, n in found.items() if n.lower() in name.lower()), None) or f"name:{product_key(name, rules.led_by)}"
        found[key] = name
        ids.append(key)
    return ids


def slim(made):
    """What the table and `view` read of a document as made: its Products, and of its Summary the names."""
    out = {key: made[key] for key in ("id", "first_seen", "products") if key in made}
    summary = made.get("summary")
    if summary is not None:
        out["summary"] = {key: summary[key] for key in ("products", "platforms") if key in summary} | {
            lang: {"names": (summary.get(lang) or {}).get("names") or []} for lang in ("ko", "en")}
    return out


def view(doc, table, rules):
    """The document as the site shows it. The Summary's products and both languages' names are rewritten by position;
    a record Product no Summary name stands for takes its chosen English name. The record Products keep the record's
    order unless productsOf's first match would then give a Summary name to another Product than product_slots picks:
    then the rest, or failing that all, go longest name first."""
    doc = one_id(doc, table.aliases)
    chosen, summary = table.chosen, doc.get("summary") or {}
    products, records = summary.get("products") or [], doc.get("products") or []
    if not products and not records:
        return doc
    ids = product_slots(doc, "en", rules.led_by)[1]
    order = [{**p, "name": chosen.get((p["id"], "en"), p["name"])} if p["id"] not in ids else p for p in records]
    view = dict(doc)
    if products:
        en = [chosen.get((ids[k], "en"), name) for k, name in enumerate(products)]
        # A Korean name shows as such; a Latin one would show the product name anyway (shown_name).
        ko = [n if HANGUL.search(n := chosen.get((ids[k], "ko")) or "") else en[k] for k in range(len(products))]
        view["summary"] = summary | {"products": en} | {lang: (summary.get(lang) or {}) | {"names": names}
                                                          for lang, names in (("ko", ko), ("en", en))}
        # A record Product a Summary name stands for keeps its own name, unless the chosen name no longer contains it
        # ("pardus-boot-repair" for "Pardus Boot Repair"): then it takes that name, so productsOf matches it again.
        shown = {pid: en[k] for k, pid in reversed(list(enumerate(ids)))}
        order = [{**p, "name": shown[p["id"]]} if p["id"] in shown and p["name"].lower() not in shown[p["id"]].lower()
                 else p for p in order]
        longest = lambda ps: sorted(ps, key=lambda p: -len(p["name"]))  # noqa: E731
        for candidate in (order, order[:1] + longest(order[1:]), longest(order)):
            if first_match_ids(candidate, en, rules) == ids:
                order = candidate
                break
        else:
            order = longest(order)
    view["products"] = order
    return view
