"""The seed: what a site of version 1 published (branch `vuln-radar-old`) is carried into the Publisher's tables once:

    python -m pipeline.publisher.seed settings.toml <folder>

<folder>: a copy of the old site's files as its bucket holds them, read and nothing else: its Board's month files
(`board/<YYYY-MM>.json`), its page index (`page_hashes.json`) and its moves (`moves.json`, each with the page file it
wrote when the folder holds it). The seed opens no target and asks no host; the Board's next pass shows what it carried.
A row is added only where none is, so a seed run again changes nothing. A new site needs none of it."""

import calendar
import json
import re
import sys
import time
from pathlib import Path

from pipeline.document import DEFAULTS, SHOWN, SITE_TIME
from pipeline.handkept import lists
from pipeline.products import shown_products
from pipeline.publisher import check, kept, rows
from pipeline.publisher.tables import Tables, served
from pipeline.settings import Settings
from pipeline.store import PUBLISHER, Store, stamp
from pipeline.trail import Trail

MONTH = re.compile(r"\d{4}-\d{2}\.json")  # the Board's month files, as the site asks for them (`board/${m}.json`)


class Refused(ValueError):
    """The folder holds a file that is not what version 1 writes: nothing is carried."""


def read(path):
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as error:
        raise Refused(f"{path}: {error}") from None


def seconds(site_time, where):
    try:
        return calendar.timegm(time.strptime(site_time, SITE_TIME))
    except (TypeError, ValueError):
        raise Refused(f"{where}: no time as the site writes it: {site_time!r}") from None


def documents(folder, vendors):
    """The Incidents of every month file, each with its `id` and `first_seen` as text (the page's address and the
    Board's day: a document without them is no Incident of the Board), and each one the Board's pass can read: read
    as it reads a served document and given to what maps every entry (one it cannot read would end every pass). One
    without its Products as shown is given them (`vendors`: the known vendors, key: name)."""
    found = []
    for path in sorted((folder / "board").glob("*.json")):
        if MONTH.fullmatch(path.name):
            incidents = read(path).get("incidents")
            if not isinstance(incidents, list):
                raise Refused(f"{path}: no list of incidents")
            for made in incidents:
                if not (isinstance(made, dict) and isinstance(made.get("id"), str) and made["id"]):
                    raise Refused(f"{path}: an incident with no id")
                seconds(made.get("first_seen"), f"{path} {made['id']}")
                try:
                    if SHOWN not in made:
                        made[SHOWN] = shown_products(made, vendors)
                    shown = served(made, DEFAULTS)
                    check.entry(shown), rows.light(shown), kept.sitemap_worthy(shown, 1)
                except (AttributeError, KeyError, TypeError, ValueError) as error:
                    raise Refused(f"{path} {made['id']}: not read as the Board reads one: "
                                  f"{type(error).__name__}: {error}") from None
                found.append(made)
    return found


def pages(folder):
    """{slug: changed, seconds} of the old page index; none when the folder holds no index."""
    path = folder / "page_hashes.json"
    if not path.exists():
        return {}
    index = read(path)
    if not isinstance(index, dict):
        raise Refused(f"{path}: not a map of pages")
    return {slug: seconds(row.get("changed") if isinstance(row, dict) else None, f"{path} {slug}")
            for slug, row in index.items()}


def moves(folder):
    """None when the folder holds no moves."""
    path = folder / "moves.json"
    if not path.exists():
        return {}
    rows = read(path)
    if not isinstance(rows, dict):
        raise Refused(f"{path}: not a map of moves")
    found = {}
    for slug, move in rows.items():
        if not (isinstance(move, dict) and isinstance(move.get("moved_to"), str) and move["moved_to"]):
            raise Refused(f"{path} {slug}: a move that leads nowhere")
        page = folder / "pages" / f"{slug}.json"
        written = read(page) if page.exists() else None
        found[slug] = written if isinstance(written, dict) and written.get("moved_to") == move["moved_to"] else move
    return found


def run(settings_path, folder, clock):
    """Carries the folder's files into the Publisher's tables; {table: rows added}, also written to its log."""
    folder = Path(folder)
    if not (folder / "board").is_dir():
        raise Refused(f"{folder}: no board folder, so not the old collector's files")
    settings = Settings(settings_path)
    carried = documents(folder, lists(settings)[0]), pages(folder), moves(folder)  # all read before anything is written
    store = Store(settings.store, settings.number("store_wait_seconds"))
    try:
        added = Tables(store, settings.numbers).carry(*carried)
        counts = dict(zip(("incidents", "pages", "moves"), map(len, carried)))
        Trail(settings.log_dir / PUBLISHER, settings.number("log_days")).write(
            {"at": stamp(clock()), "seeded": str(folder), "read": counts, "added": added})
        return added
    finally:
        store.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    try:
        print(json.dumps(run(sys.argv[1], sys.argv[2], time.time)))
    except Refused as error:
        sys.exit(f"nothing carried: {error}")
