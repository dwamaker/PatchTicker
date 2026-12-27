"""What the Summarizer and the Publisher share of a Product: its name spelled one way (`product_key`), the name shown of it
in a language (`shown_name`), the hand-kept list of well-known products (`Known`), the vendor words that may lead a name
(`led_by`, `vendor_words`) and a document's Products (`product_slots`, `shown_products`)."""

import fnmatch
import json
import re

# A Product's name spelled one way: no letter case, brackets or company words, no generic suffix and no known vendor's
# name in front (`led_by`: those names, each with its space).
SUFFIX = re.compile(r"\s+(?:(?:for\s+)?wordpress\s+)?(?:plugin|theme|플러그인|테마)(?:\s+for\s+wordpress)?$")
COMPANY = re.compile(r"(^|\s)(?:technology|technologies|inc|corp|corporation|co|ltd|limited|gmbh|llc)\.?(?=\s|$)")


def product_key(name, led_by=()):
    plain = " ".join(COMPANY.sub(r"\1", re.sub(r"[(),]", " ", name.lower())).split())
    key = SUFFIX.sub("", plain).strip() or plain
    vendor = next((v for v in led_by if key.startswith(v) and len(key) > len(v)), None)
    return key[len(vendor):] if vendor else key


def led_by(vendors):
    """The site's `LED_BY`: each known vendor's name, lower case, with its space, in the list's own order (the site
    takes the first that leads a name)."""
    return [f"{name.lower()} " for name in vendors.values()]


def vendor_words(pid, leading):
    """The vendor words that may lead a Product's name, each with its space: the vendor list's, and its id's vendor."""
    return leading + ([] if pid.startswith("name:") else [pid.split(":")[0].replace("_", " ") + " "])


# A Korean syllable (the site's `HANGUL`, `web/board.mjs`): what a name is, not a value to tune; not a setting.
HANGUL = re.compile(r"[가-힣]")


def with_vendor(product, vendors):
    """`withVendor` in web/board.mjs: a record Product named with its vendor when the name lacks it."""
    vendor = vendors.get(product["id"].split(":")[0])
    return f"{vendor} {product['name']}" if vendor and vendor.lower() not in product["name"].lower() else product["name"]


def shown_name(summary, lang, k):
    """The k-th Summary product's name in this language, read by position only when the names are as many as the products
    (a misaligned list showed one Product's name for another); a Latin one that differs from the product's name is the
    model shortening it."""
    products = summary.get("products") or []
    names = (summary.get(lang) or {}).get("names") or []
    local = names[k] if len(names) == len(products) and isinstance(names[k], str) else ""
    product = products[k]
    return product if local and product and not HANGUL.search(local) and local != product else local or product


def product_slots(doc, lang, leading):
    """`productsOf`'s work: ({id: Product}, the id of each Summary product by position). `leading`: the vendor words
    that may lead a name (`led_by`)."""
    found = {p["id"]: p for p in doc.get("products") or []}
    own = {pid: p["name"].lower() for pid, p in found.items()}  # matched by their own names, not the ones shown
    summary = doc.get("summary") or {}
    ids = []
    for k, name in enumerate(summary.get("products") or []):
        # The longest name it contains ("TELLUS Lite" is tellus_lite, not tellus).
        key = max((pid for pid, n in own.items() if n in name.lower()), key=lambda pid: len(own[pid]), default=None)
        key = key or f"name:{product_key(name, leading)}"
        own.setdefault(key, name.lower())
        found[key] = {**found.get(key, {"id": key}), "name": shown_name(summary, lang, k)}
        ids.append(key)
    for os_name in summary.get("platforms") or []:
        found.pop(f"name:{os_name.lower()}", None)  # "Android" as a product and as a platform is one entry
        found[f"os:{os_name.lower()}"] = {"id": f"os:{os_name.lower()}", "name": os_name}
    return found, ids


def shown_products(view, vendors):
    """[{id, ko, en}]: the Products the site's `productsOf` gives a document as served, in its order, each with the
    name shown in each language (`document.SHOWN`, which the Publisher reads). Its vendor words are the vendor list's
    names in the list's own order, as the site's `LED_BY` (the first that leads a name is dropped; the Summarizer's
    `naming.Rules.led_by` is sorted). The ids and their order do not depend on the language."""
    ko, en = (product_slots(view, lang, led_by(vendors))[0] for lang in ("ko", "en"))
    return [{"id": pid, "ko": ko[pid]["name"], "en": product["name"]} for pid, product in en.items()]


class Known:
    """The hand-kept list of well-known products (`well_known.json` beside the settings): kind -> label -> {"ids":
    patterns of a product's `vendor:product` id, "names": other names}. None given: no product is well known.
    `led_by`: the vendor words that may lead a product's name ("Google Chrome" is "Chrome"), each with its space."""

    def __init__(self, kinds=None, led_by=()):
        self.led_by = list(led_by)
        entries = {label: entry for kind in (kinds or {}).values() for label, entry in kind.items()}
        self.labels = list(entries)
        self.tiers = {label: entry.get("tier") for label, entry in entries.items()}  # 1 to 3: its reach
        self.kinds = {label: kind for kind, labels in (kinds or {}).items() for label in labels}  # its category
        # One pattern, one group per label in file order, so an id is matched once, not once per pattern.
        self.ids = re.compile("|".join(f"({'|'.join(fnmatch.translate(p.lower()) for p in e.get('ids', [])) or '(?!)'})"
                                       for e in entries.values()) or "(?!)")
        # A name listed twice belongs to the earlier label, as an id does.
        self.names = {n.lower(): label for label, e in reversed(entries.items()) for n in (label, *e.get("names", []))}

    @classmethod
    def read(cls, path, led_by=()):
        """The list in the file at `path` (None: no list). A file that is not such a list raises ValueError."""
        if path is None:
            return cls(None, led_by)
        kinds = json.loads(path.read_text("utf-8"))
        if not isinstance(kinds, dict) or not all(isinstance(k, dict) and all(
                isinstance(e, dict) and isinstance(e.get("ids", []), list) and isinstance(e.get("names", []), list)
                for e in k.values()) for k in kinds.values()):
            raise ValueError("not kind -> label -> {ids, names}")
        return cls(kinds, led_by)

    def label(self, pid, name):
        """One product's label, or None: its id matches a pattern, or its name is a label or another name, as it is
        or without a leading vendor word (equal only, so "PHP" is not "phpMyAdmin")."""
        pid, name = pid.lower(), " ".join(name.lower().split())
        found = self.ids.match(pid)
        if found:
            return self.labels[found.lastindex - 1]
        vendors = self.led_by + ([] if pid.startswith("name:") else [pid.split(":")[0].replace("_", " ") + " "])
        for form in (name, *(name[len(v):] for v in vendors if name.startswith(v))):
            if form in self.names:
                return self.names[form]
        return None

    def field(self, facts, summary):
        """`known`, `known_tier` and `known_kind` as the site reads them (`board.mjs` `tierOf`, `sameKeys`): the label
        of the first product on the list (its records' in their order, then NVD's, then a stored Summary's names but
        its platforms), with its tier of reach and its category; on no list, a Summary that calls the product widely
        used names its first product, with neither. {} otherwise."""
        platforms = {name.lower() for name in summary.get("platforms") or [] if isinstance(name, str)}
        products = (list(facts.recorded.items()) + [(pid, name) for pid, name in facts.named.items()
                                                    if pid not in facts.recorded]
                    + [("name:", name) for name in summary.get("products") or []
                       if isinstance(name, str) and name.lower() not in platforms])
        return self.of(products, summary.get("widely_used"))

    def of(self, products, widely_used):
        """`field` over (id, name) pairs in their order: the first on the list, else the first when widely used."""
        for pid, name in products:
            label = self.label(pid, name)
            if label:
                return ({"known": label} | ({"known_tier": self.tiers[label]} if self.tiers.get(label) is not None else {})
                        | {"known_kind": self.kinds[label]})
        return {"known": products[0][1]} if products and widely_used is True else {}


# The hand-kept list that decides a Summary's `library` before the model does (`libraries.json` beside the settings).
# Its groups: a general library; one that reaches readers only through OS updates; what looks like a library and is
# none.
GROUPS = ("library", "os", "not")


def libraries(path, led_by=()):
    """The list in the file at `path` as a `Known` (group -> label -> {"ids", "names"}, read and matched as the
    well-known products are; a label's group is its `kinds`). None: no list, the model decides every Summary. Refused
    (ValueError): another shape, groups other than GROUPS, a label, name or id pattern that stands in two groups, and
    an exact id (no `*`, `?`, `[`) of one group that a pattern of another matches."""
    known = Known.read(path, led_by)
    if path is not None:
        groups = json.loads(path.read_text("utf-8"))
        if set(groups) != set(GROUPS):
            raise ValueError(f"groups {', '.join(sorted(groups))}: not {', '.join(GROUPS)}")
        seen = {}
        for group, labels in groups.items():
            for label, entry in labels.items():  # a label is a name; an id pattern is no name
                for word in [("name", n.lower()) for n in (label, *entry.get("names", []))] + [
                        ("id", p.lower()) for p in entry.get("ids", [])]:
                    if seen.setdefault(word, group) != group:
                        raise ValueError(f"the {word[0]} {word[1]!r} stands in {seen[word]} and in {group}")
        # shortcut: no pattern is checked against another group's pattern and a product keeps its one (first) label, upgrade to reading every group when two groups' patterns can meet
        ids = [(pattern, group) for (kind, pattern), group in seen.items() if kind == "id"]  # lower case, as matched
        for exact, group in ids:
            for pattern, other in ids:
                if other != group and not set("*?[") & set(exact) and fnmatch.fnmatchcase(exact, pattern):
                    raise ValueError(f"the id {exact!r} of {group} matches the pattern {pattern!r} of {other}")
    return known


def distribution(pid, name, distributions):
    """A Linux distribution's product: its id's vendor or its name starts with a distribution's name (the keys of
    `distributions.json`), letters and digits only, any case ("redhat:enterprise_linux", "Red Hat OpenShift")."""
    starts = [plain for d in distributions if (plain := re.sub(r"[^a-z0-9]", "", d.lower()))]
    return any(re.sub(r"[^a-z0-9]", "", text.lower()).startswith(starts_with) for text in (pid.split(":")[0], name)
               for starts_with in starts)


def library_by(listed, products, distributions=()):
    """How an Incident's `library` is decided, by the list (`libraries`) and its products ((id, name) pairs), a Linux
    distribution's product (`distribution`) that is not on the list left out: ("list", the group, the names of its
    products on the list) when at least one product remains and every one stands on the list in one group;
    ("conflict", "",) when those on the list stand in more than one group; ("model", "",) otherwise (a product off the
    list, or none left): the model decides. The rule's one place."""
    left = [(name, label) for pid, name in products
            if (label := listed.label(pid, name)) or not distribution(pid, name, distributions)]
    groups = {listed.kinds[label] for _, label in left if label}
    if len(groups) > 1:
        return "conflict", "", ()
    if not groups or any(not label for _, label in left):
        return "model", "", ()
    return "list", groups.pop(), tuple(dict.fromkeys(name for name, _ in left))
