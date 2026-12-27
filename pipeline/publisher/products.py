"""`board/products.json` and `board/others.json`, mapped from the documents the way the site reads them: the Product
picker (`web/board.mjs` `productList`, `ownId`) and the count under a row's Mitigation (`productOthers`). A Product is
what the site's `productsOf` gives a document, so the ids here are the site's filter picks; the Summarizer writes them
into the document and the Publisher reads them. The picker holds every Product, operating systems too; the count is by
published, operating systems aside, 2 or more only."""

from collections import Counter

from pipeline.document import SHOWN
from pipeline.products import led_by, with_vendor  # moved: imported back, read here by `check`, `feeds`, `runner`
from pipeline.publisher.highlights import published_at
from pipeline.publisher.pages import on_board


def products_of(made, lang):
    """The Products the site's `productsOf` gives a document, each {id, name} with its name shown in this language, in
    its order, as the Summarizer wrote them (`SHOWN`), or the seed into an Incident it carried, by the same rule
    (`products.shown_products` of the common package). The Publisher's one match of names is mechanical, by spelling:
    for the product documents, `check.folded` takes a Product a Summary named (`name:`) to the one record Product
    another Incident lists under the same name (case and punctuation aside, with or without its vendor); comparing
    Products beyond their spelling is the Summarizer's. A document with none written (one the Publisher made itself
    with nothing judged, `runner.judged_nothing`) gives its record Products as listed, what `productsOf` gives a
    document with no Summary."""
    if SHOWN in made:
        return [{"id": p["id"], "name": p[lang]} for p in made[SHOWN]]
    return list({p["id"]: p for p in made.get("products") or []}.values())


def picker(held, since):
    """The picker's Products: of the Board's Incidents first seen at or after `since`, {id, ko, en}, by id."""
    found = {}
    for made in held:
        if made["first_seen"] >= since and on_board(made):
            for lang in ("ko", "en"):
                for product in products_of(made, lang):
                    found.setdefault(product["id"], {"id": product["id"]})[lang] = product["name"]
    return sorted(found.values(), key=lambda product: product["id"])


def others(held, since, least):
    """{Product id: the Board's Incidents published at or after `since`}, operating systems aside, counts of `least`
    or more, by id."""
    count = Counter(pid for made in held if published_at(made) >= since and on_board(made)
                    for pid in {p["id"] for p in products_of(made, "en") if not p["id"].startswith("os:")})
    return {pid: n for pid, n in sorted(count.items()) if n >= least}
