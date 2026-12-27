"""What the Publisher keeps in the shared store: the hash of each path it wrote, and how far it has read the
Summarizer's documents (`incident_document.n`) and the Processor's marks for it (`mark.n`); and what it reads of the
others' tables."""

import hashlib
import json

from pipeline import document
from pipeline.document import site_time
from pipeline.publisher import kept
from pipeline.publisher.pages import slug as page_slug
from pipeline.store import DOCUMENTS, FOR_PUBLISHER  # moved with `MARKS`: the Summarizer reads the marks
from pipeline.store import has_table, writing

# The keys every served document carries (`document.STAMPS`, `document.REST`); a provisional level is left out where
# there is none, so its absence says nothing. Then the score's terms.
STAMPED = tuple(key for key in document.STAMPS + document.REST if key != "provisional_level")
CARRIED = STAMPED + document.TERMS


def served(made, numbers):
    """A served document as the Publisher reads it: as it is when it carries every key of `CARRIED`; else stamped with
    the group it lacks by the settings' numbers, as `document.document` ends, so that a document served before the
    Summarizer wrote them neither ends the pass nor takes its Incident off the Board, and a value it carries is never
    worked out again."""
    if not all(key in made for key in STAMPED):
        made = made | document.rest(made, numbers) | document.stamps(made, numbers)
    if not all(key in made for key in document.TERMS):
        made = made | document.terms(made, numbers)  # attention by the Processor's rule over its Mentions
    return made

SCHEMA = """
-- Each path written to the target: the hash of its bytes as written, and when they last changed (a page's `changed`,
-- the sitemaps' `lastmod`). A path is written again only when its bytes hash differently.
CREATE TABLE IF NOT EXISTS published (
    path TEXT PRIMARY KEY,
    hash TEXT NOT NULL,
    changed REAL NOT NULL
) WITHOUT ROWID;
-- The keep record: a row of each page the sitemaps listed, kept after the Processor lets its Incident go, for the
-- sitemaps' months, the CVE map and the day lists; `cves` (JSON) its other CVEs' slugs, `listed` whether the sitemaps
-- list it, `entry` (JSON) what its day list shows. Read while its page lives: `page_keep_days` when listed, else
-- `page_days`.
CREATE TABLE IF NOT EXISTS kept_page (
    slug TEXT PRIMARY KEY,
    address TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    changed TEXT NOT NULL,
    cves TEXT NOT NULL,
    listed INTEGER NOT NULL,
    entry TEXT NOT NULL
) WITHOUT ROWID;
-- The page index: a row of each page file written, which the page deletes are decided from. A slug is inserted before
-- its file is written (no file without a row), its row changed only once the target took the file. `moved`: its move
-- is written (never deleted here).
CREATE TABLE IF NOT EXISTS page_index (
    slug TEXT PRIMARY KEY,
    address TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    moved INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
-- The time of the last whole pass (the Board's files), which the delete guard checks the clock against.
CREATE TABLE IF NOT EXISTS publish_time (
    name TEXT PRIMARY KEY,
    at REAL NOT NULL
) WITHOUT ROWID;
-- The pages IndexNow is told of at the next post: each slug whose page file changed since.
CREATE TABLE IF NOT EXISTS indexnow_waiting (
    slug TEXT PRIMARY KEY
) WITHOUT ROWID;
-- The deletes the target refused: tried again at each whole pass, not counted by the delete guard (a token without
-- delete rights must not hold an index), one alert while any is here. Each whole pass makes them its own refusals and
-- those it did not try (its kind withheld) still to delete (`keep_refused`); a path written again leaves at once.
CREATE TABLE IF NOT EXISTS refused_delete (
    path TEXT PRIMARY KEY
) WITHOUT ROWID;
-- How far the Publisher has read: "documents", the highest `incident_document.n` taken; "marks", the highest `mark.n`.
CREATE TABLE IF NOT EXISTS publish_place (
    part TEXT PRIMARY KEY,
    n INTEGER NOT NULL
) WITHOUT ROWID;
-- The seed, carried once by `python -m pipeline.publisher.seed`: each Incident of a version 1 Board as it was written,
-- its Products as shown added (`seed.documents`), by its page's address, shown beside the Pipeline's own until it ages
-- out or retires for good; off the Board in a pass where each CVE it holds is on a page the Pipeline shows, back when
-- one is not (no mark).
CREATE TABLE IF NOT EXISTS carried (
    slug TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    document TEXT NOT NULL,
    retired REAL  -- when it left the Board for good: the Pipeline's file written at its address
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS carried_move (
    slug TEXT PRIMARY KEY,
    move TEXT NOT NULL
) WITHOUT ROWID;
-- The files the target holds only by the seed's Incidents, at their last write's hash: a page the seed carried until
-- the Publisher writes it; a file of the other kinds that the Pipeline's own Incidents alone would not make, as each
-- whole pass finds it. The delete guard counts every kind without them, as with no seed (`CARRIED_ONLY`).
CREATE TABLE IF NOT EXISTS carried_fed (
    path TEXT PRIMARY KEY,
    hash TEXT NOT NULL
) WITHOUT ROWID;
"""
# What a page the seed carried is held as in `published` until the Pipeline writes it: no hash of any bytes, so a
# document of the Pipeline at that address is always a change.
SEEDED = "seeded"
# The paths whose file the target holds only by the seed's Incidents: a `carried_fed` row at the hash `published`
# holds (a write since counts the file as the Pipeline's own until a pass records it again).
CARRIED_ONLY = "SELECT c.path FROM carried_fed AS c JOIN published AS q ON q.path = c.path AND q.hash = c.hash"


def encode(value):
    """A document's bytes: JSON, keys sorted, so the same values give the same bytes and the same hash."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


# The addresses with a move to write: the Processor's `moved` rows leading to another Incident it holds.
MOVING = ("SELECT m.address FROM moved AS m JOIN incident AS i ON i.id = m.incident"
          " WHERE i.address != m.address")

class Tables:
    def __init__(self, store, numbers=None):
        """`numbers`: the settings' numbers a served document is read with (`served`); left out, their defaults."""
        self.db = store.db
        self.numbers = numbers or document.DEFAULTS
        self.db.executescript(SCHEMA)

    def put(self, target, path, value, now=0.0, stamp=None, tell=None, fed=None, draw=None):
        """Writes the value at the path when its bytes changed; the hash is kept only once the target took them, so a
        failed write is tried again at the next pass. `stamp`: a key the written value gets with `now` (a site time),
        outside the hash: the time its fields last changed. `tell`: a slug IndexNow is told of once a change is
        written, noted with its hash, in one transaction. Bytes are written as they are. `fed`: whether the file is
        there only by the seed's Incidents, set or cleared with its hash, also when its bytes did not change; None
        leaves the record. `draw`: makes the bytes written of the value (a card's picture of its inputs, `card.draw`),
        called only when it is written; the hash is the value's. True when written."""
        data = value if isinstance(value, bytes) else encode(value)
        # The bytes' hash, then how the target stores them (the bucket's encoding and cache; a folder's is empty): a
        # changed setting writes the path again, its time as it was and nothing told, for its bytes did not change.
        digest = hashlib.sha256(data).hexdigest()
        held = f"{digest} {target.form(path)}".strip()
        row = self.db.execute("SELECT hash, changed FROM published WHERE path = ?", (path,)).fetchone()
        if row and row[0] == held:
            if path in self.refused():  # back as it was: live, so counted again by the guard
                self.db.execute("DELETE FROM refused_delete WHERE path = ?", (path,))
            self.feed(path, held, fed)
            return False
        same = row is not None and row[0].split(" ")[0] == digest
        if same:
            now = row[1]
        target.write(path, encode(value | {stamp: site_time(now)}) if stamp else draw(value) if draw else data)
        with self.writing():
            if tell and not same:
                self.db.execute("INSERT OR IGNORE INTO indexnow_waiting (slug) VALUES (?)", (tell,))
            self.db.execute("INSERT INTO published (path, hash, changed) VALUES (?, ?, ?) ON CONFLICT (path) DO UPDATE"
                            " SET hash = excluded.hash, changed = excluded.changed", (path, held, now))
            # A path written again is live: no refused delete any more, counted again by the guard.
            self.db.execute("DELETE FROM refused_delete WHERE path = ?", (path,))
            self.feed(path, held, fed)
        return True

    def feed(self, path, held, fed):
        """The record of a file there only by the seed's Incidents: at the hash `held` when `fed`, cleared when not, left
        when None; a statement only where it changes."""
        if fed is None:
            return
        row = self.db.execute("SELECT hash FROM carried_fed WHERE path = ?", (path,)).fetchone()
        if fed and (row is None or row[0] != held):
            self.db.execute("INSERT OR REPLACE INTO carried_fed (path, hash) VALUES (?, ?)", (path, held))
        elif not fed and row is not None:
            self.db.execute("DELETE FROM carried_fed WHERE path = ?", (path,))

    def changed(self, path):
        """When the path's bytes last changed, or None for one not written."""
        row = self.db.execute("SELECT changed FROM published WHERE path = ?", (path,)).fetchone()
        return row[0] if row else None

    def remove(self, target, path):
        """Deletes the path; a refusal raises with the hash kept, so the next whole pass tries again."""
        target.delete(path)
        with self.writing():  # the record goes with the file
            self.db.execute("DELETE FROM published WHERE path = ?", (path,))
            self.db.execute("DELETE FROM carried_fed WHERE path = ?", (path,))

    def refused(self):
        return {path for (path,) in self.db.execute("SELECT path FROM refused_delete")}

    def keep_refused(self, paths):
        """The refused deletes are these now (a path no pass tries any more leaves)."""
        self.db.execute("DELETE FROM refused_delete")
        self.db.executemany("INSERT INTO refused_delete (path) VALUES (?)", [(path,) for path in sorted(paths)])

    def writing(self):
        """One transaction (the store's connection commits each statement by itself): the store's `writing`."""
        return writing(self.db)

    def keep(self, rows):
        """The keep record's rows of the pages served now, as they are now."""
        self.db.executemany("INSERT INTO kept_page (slug, address, first_seen, changed, cves, listed, entry)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (slug) DO UPDATE SET address = excluded.address,"
                            " first_seen = excluded.first_seen, changed = excluded.changed, cves = excluded.cves,"
                            " listed = excluded.listed, entry = excluded.entry",
                            [(r["slug"], r["address"], r["first_seen"], r["changed"], json.dumps(r["cves"]),
                              int(r["listed"]), json.dumps(r["entry"])) for r in rows])

    def unkept(self, since, shown):
        """The slugs of the rows first seen at or after `since` (within `page_days`) whose Incident the Processor still
        holds, the same one (first seen alike: an address dropped and started again is another), with no page served
        now (`shown`: addresses); a row whose Incident is gone stays."""
        if not has_table(self.db, "incident"):
            return []
        return [slug for slug, address, kept, held in self.db.execute(
            "SELECT k.slug, k.address, k.first_seen, i.first_seen FROM kept_page AS k JOIN incident AS i"
            " ON i.address = k.address WHERE k.first_seen >= ? ORDER BY k.slug", (since,))
                if address not in shown and site_time(held) == kept]

    def drop_kept(self, slugs):
        self.db.executemany("DELETE FROM kept_page WHERE slug = ?", [(slug,) for slug in slugs])

    def kept_count(self):
        """The keep record's guard size: its rows but those of a page the seed's Incident alone fed (`CARRIED_ONLY`)."""
        return self.db.execute(
            f"SELECT COUNT(*) FROM kept_page WHERE 'pages/' || slug || '.json' NOT IN ({CARRIED_ONLY})").fetchone()[0]

    def carried_only(self):
        """The paths whose file the target holds only by the seed's Incidents (`CARRIED_ONLY`)."""
        return {path for (path,) in self.db.execute(CARRIED_ONLY)}

    def kept_rows(self):
        return [{"slug": slug, "address": address, "first_seen": first_seen, "changed": changed, "cves": json.loads(cves),
                 "listed": bool(listed), "entry": json.loads(entry)}
                for slug, address, first_seen, changed, cves, listed, entry in self.db.execute(
                    "SELECT slug, address, first_seen, changed, cves, listed, entry FROM kept_page ORDER BY slug")]

    def epss(self, source):
        """(what FIRST's file states of itself, {a CVE: its values}) as the Processor kept them under the Source, or None
        before it kept a file's statement. One statement: the rows and the statement of one commit."""
        rows = self.db.execute("SELECT s.stated, f.cve, f.facts FROM fact_file AS s LEFT JOIN fact AS f"
                               " ON f.source = s.source WHERE s.source = ?", (source,)).fetchall() \
            if has_table(self.db, "fact_file") else []
        if not rows:
            return None
        return json.loads(rows[0][0]), {cve: json.loads(facts)[0] for _, cve, facts in rows
                                        if cve is not None}  # one row a CVE, as the reader keeps it

    def risers(self, since, until):
        """[(score_date, cve, was, now, was_date)] of the Processor's EPSS risers (`epss_riser`) whose day (its
        `score_date`'s first ten characters) is from `since` to `until`, both days; none before it made the table."""
        if not has_table(self.db, "epss_riser"):
            return []
        return self.db.execute("SELECT score_date, cve, was, now, was_date FROM epss_riser"
                               " WHERE substr(score_date, 1, 10) BETWEEN ? AND ? ORDER BY score_date, cve",
                               (since, until)).fetchall()

    def aliases(self):
        """The Summarizer's `product_alias`: {an old Product id: the id it is kept as}; none before it made the table."""
        if not has_table(self.db, "product_alias"):
            return {}
        return dict(self.db.execute("SELECT id, kept FROM product_alias"))

    def index_page(self, slug, address, first_seen):
        """A page about to be written: its row, unless it has one."""
        self.db.execute("INSERT OR IGNORE INTO page_index (slug, address, first_seen) VALUES (?, ?, ?)",
                        (slug, address, first_seen))

    def indexed(self, slug, address, first_seen):
        """A page the target holds as written now: a move the seed carried there is no more."""
        self.db.execute("UPDATE page_index SET address = ?, first_seen = ?, moved = 0 WHERE slug = ?",
                        (address, first_seen, slug))
        self.db.execute("DELETE FROM carried_move WHERE slug = ?", (slug,))

    def page_index(self):
        return [{"slug": slug, "address": address, "first_seen": first_seen, "moved": bool(moved)}
                for slug, address, first_seen, moved in self.db.execute(
                    "SELECT slug, address, first_seen, moved FROM page_index ORDER BY slug")]

    def doomed(self, since):
        """Read in one transaction from the page index, the Processor's held Incidents, its `dropped` reasons and its
        `moved` addresses (a move to write). None without the Processor's tables: nothing is known gone. Never a page
        the seed's Incident alone fed (an Incident of the Processor under the same first sight is not that)."""
        if not (has_table(self.db, "incident") and has_table(self.db, "dropped") and has_table(self.db, "moved")):
            return []
        with self.writing():
            rows = self.db.execute(
                "SELECT p.slug, p.address, p.first_seen, p.moved, i.first_seen, i.board,"
                f" p.address IN ({MOVING}) FROM page_index AS p"
                " LEFT JOIN incident AS i ON i.address = p.address WHERE p.first_seen >= ?"
                f" AND 'pages/' || p.slug || '.json' NOT IN ({CARRIED_ONLY}) ORDER BY p.slug", (since,)).fetchall()
            why = {(address, site_time(first_seen)): why for address, first_seen, why in self.db.execute(
                "SELECT address, first_seen, why FROM dropped WHERE address IN"
                " (SELECT address FROM page_index WHERE first_seen >= ?)", (since,))}
        return [slug for slug, address, first_seen, moved, held, board, moving in rows
                if kept.page_gone(first_seen, moved, None if held is None else (site_time(held), bool(board)),
                                  why.get((address, first_seen)), since, moving)]

    def moves(self):
        """[(slug, address, survivor's address, at)] of the pages with a file (a page, or a move written before) whose
        address the Processor's `moved` says went into another Incident: the moves to write."""
        if not (has_table(self.db, "moved") and has_table(self.db, "incident")):
            return []
        return self.db.execute(
            "SELECT p.slug, p.address, i.address, m.at FROM page_index AS p JOIN published AS f"
            " ON f.path = 'pages/' || p.slug || '.json' JOIN moved AS m ON m.address = p.address"
            f" JOIN incident AS i ON i.id = m.incident WHERE p.address IN ({MOVING}) ORDER BY p.slug").fetchall()

    def mark_moved(self, slug):
        self.db.execute("UPDATE page_index SET moved = 1 WHERE slug = ?", (slug,))

    def pages_held(self, since):
        """The page delete guard's size: the index's rows with a file written, first seen at or after `since` (within
        `page_days`), neither moved nor with a move to write, nor refused its delete, nor fed by the seed's Incident
        alone."""
        moving = (f" AND p.address NOT IN ({MOVING})" if has_table(self.db, "moved") and has_table(self.db, "incident")
                  else "")
        return self.db.execute("SELECT COUNT(*) FROM page_index AS p JOIN published AS f ON f.path = 'pages/' || p.slug"
                               f" || '.json' WHERE p.first_seen >= ? AND NOT p.moved{moving}"
                               f" AND f.path NOT IN ({CARRIED_ONLY})"
                               " AND f.path NOT IN (SELECT path FROM refused_delete)", (since,)).fetchone()[0]

    def unindex(self, slug):
        self.db.execute("DELETE FROM page_index WHERE slug = ?", (slug,))

    def swept(self):
        """The time of the last whole pass, or None before the first."""
        row = self.db.execute("SELECT at FROM publish_time WHERE name = 'swept'").fetchone()
        return row[0] if row else None

    def keep_swept(self, at):
        self.db.execute("INSERT INTO publish_time (name, at) VALUES ('swept', ?) ON CONFLICT (name) DO UPDATE"
                        " SET at = excluded.at", (at,))

    def jumped(self):
        row = self.db.execute("SELECT at FROM publish_time WHERE name = 'jump'").fetchone()
        return row[0] if row else None

    def keep_jump(self, at):
        self.db.execute("INSERT OR IGNORE INTO publish_time (name, at) VALUES ('jump', ?)", (at,))

    def accept_clock(self, at):
        """The clock now is right."""
        with self.writing():
            self.keep_swept(at)
            self.db.execute("DELETE FROM publish_time WHERE name = 'jump'")
            # A last post's time ahead of the clock accepted would hold IndexNow until then.
            self.db.execute("UPDATE publish_time SET at = ? WHERE name = 'indexnow' AND at > ?", (at, at))

    def indexnow_waiting(self):
        return [slug for slug, in self.db.execute("SELECT slug FROM indexnow_waiting ORDER BY slug")]

    def indexnow_told(self):
        """When IndexNow was last told (a whole pass's time), or None: never, the record empty."""
        row = self.db.execute("SELECT at FROM publish_time WHERE name = 'indexnow'").fetchone()
        return row[0] if row else None

    def keep_told(self, slugs, at):
        """The slugs told (or not to be told) go, and the time with them."""
        self.db.executemany("DELETE FROM indexnow_waiting WHERE slug = ?", [(slug,) for slug in slugs])
        self.db.execute("INSERT INTO publish_time (name, at) VALUES ('indexnow', ?) ON CONFLICT (name) DO UPDATE"
                        " SET at = excluded.at", (at,))

    def leave(self):
        row = self.db.execute("SELECT at FROM publish_time WHERE name = 'deletes'").fetchone()
        return row[0] if row else None

    def keep_leave(self, at):
        self.db.execute("INSERT INTO publish_time (name, at) VALUES ('deletes', ?) ON CONFLICT (name) DO UPDATE"
                        " SET at = excluded.at", (at,))

    def end_leave(self):
        self.db.execute("DELETE FROM publish_time WHERE name = 'deletes'")

    def paths(self, prefix):
        """The paths written under a prefix, in order."""
        return [path for path, in self.db.execute(
            "SELECT path FROM published WHERE substr(path, 1, ?) = ? ORDER BY path", (len(prefix), prefix))]

    def place(self, part=DOCUMENTS):
        row = self.db.execute("SELECT n FROM publish_place WHERE part = ?", (part,)).fetchone()
        return row[0] if row else 0

    def move_place(self, n, part=DOCUMENTS):
        self.db.execute("INSERT INTO publish_place (part, n) VALUES (?, ?) ON CONFLICT (part) DO UPDATE SET n = excluded.n",
                        (part, n))

    def marks_after(self, n):
        """[(n, address)] of the Processor's marks after `n`, in order, of Incidents still held: every kind, so that no
        change is missed whatever it is called (a gathering marks `cves`) and the place never waits on a kind it does
        not read; one with nothing new for the site costs a hash."""
        if not has_table(self.db, "mark") or not has_table(self.db, "incident"):
            return []
        return self.db.execute("SELECT m.n, i.address FROM mark AS m JOIN incident AS i ON i.id = m.incident WHERE m.n > ?"
                               " ORDER BY m.n", (n,)).fetchall()

    def document(self, address):
        if not has_table(self.db, "incident_document"):
            return None
        row = self.db.execute("SELECT document FROM incident_document WHERE address = ?", (address,)).fetchone()
        return served(json.loads(row[0]), self.numbers) if row else None

    def on_board(self, address, first_seen):
        """Whether the Processor has the Incident on the Board (`incident.board`), the gate of every upload, under this
        first sight (a document of an earlier Incident of the address is not its)."""
        if not has_table(self.db, "incident"):
            return False
        row = self.db.execute("SELECT board, first_seen FROM incident WHERE address = ?", (address,)).fetchone()
        return bool(row and row[0] and site_time(row[1]) == first_seen)

    def board_rows(self):
        """[(address, document or None)] of the Incidents on the Processor's Board: its document when the Summarizer
        has served one of this Incident (first sight alike)."""
        if not has_table(self.db, "incident"):
            return []
        documents = has_table(self.db, "incident_document")
        rows = self.db.execute(
            "SELECT i.address, i.first_seen, d.document, json_extract(d.document, '$.first_seen') FROM incident AS i"
            " LEFT JOIN incident_document AS d ON d.address = i.address WHERE i.board" if documents
            else "SELECT address, first_seen, NULL, NULL FROM incident WHERE board")
        return [(address, served(json.loads(text), self.numbers) if text is not None and seen == site_time(held) else None)
                for address, held, text, seen in rows]

    def paused(self):
        """Whether the Summarizer's budget is out (`summary_pause` holds its row while it waits for the probe)."""
        return has_table(self.db, "summary_pause") and bool(self.db.execute("SELECT 1 FROM summary_pause").fetchone())

    def asks_nothing(self):
        """Whether the Summarizer says in the store that it can ask the model nothing now: its budget is out
        (`paused`), the alert of the platform's errors in a row is out and no reply has come since
        (`summary_errors_told`), or it started with no API key (`summary_no_key`)."""
        return self.paused() or any(has_table(self.db, table) and self.db.execute(f"SELECT 1 FROM {table}").fetchone()
                                    for table in ("summary_errors_told", "summary_no_key"))

    def documents_after(self, n):
        """[(n, address, document)] of the Incidents whose document changed after `n`, in order."""
        if not has_table(self.db, "incident_document"):
            return []
        return [(number, address, served(json.loads(text), self.numbers)) for number, address, text in self.db.execute(
            "SELECT n, address, document FROM incident_document WHERE n > ? ORDER BY n", (n,))]

    def carry(self, documents, pages, moves):
        """The seed in one transaction, each row added only where none is: a seed run again changes nothing, and never
        touches a row the Publisher wrote since. `documents`: the old Board's Incidents as the seed gives them
        (`seed.documents`), the first of a page's address kept. `pages`: {slug: changed, seconds} of the old page
        index; a page with a carried Incident gets a `published` row (the file the target holds, `SEEDED`) and a page
        index row under that Incident, so the Board's pass keeps it as its own; one with none is left out. `moves`:
        {slug: the move's page file as written}. {table: rows added}."""
        added = dict.fromkeys(("carried", "published", "page_index", "carried_move"), 0)
        with self.writing():
            for made in documents:
                added["carried"] += self.db.execute(
                    "INSERT OR IGNORE INTO carried (slug, first_seen, document) VALUES (?, ?, ?)",
                    (page_slug(made["id"]), made["first_seen"], json.dumps(made, ensure_ascii=False))).rowcount
            # A retired one's page is the Pipeline's now, or stays as carried: a seed run again adds nothing for it
            held = {slug: (address, first_seen) for slug, address, first_seen in self.db.execute(
                "SELECT slug, json_extract(document, '$.id'), first_seen FROM carried WHERE retired IS NULL")}
            for slug, changed in sorted(pages.items()):
                if slug in held:
                    page = self.db.execute("INSERT OR IGNORE INTO published (path, hash, changed) VALUES (?, ?, ?)",
                                           (f"pages/{slug}.json", SEEDED, changed)).rowcount
                    if page:  # the page the seed's Incident alone fed, until the Publisher writes it
                        self.db.execute("INSERT OR IGNORE INTO carried_fed (path, hash) VALUES (?, ?)",
                                        (f"pages/{slug}.json", SEEDED))
                    added["published"] += page
                    added["page_index"] += self.db.execute(
                        "INSERT OR IGNORE INTO page_index (slug, address, first_seen) VALUES (?, ?, ?)",
                        (slug, *held[slug])).rowcount
            for slug, move in sorted(moves.items()):  # none where a page is on record: a seed run again adds none
                added["carried_move"] += self.db.execute(
                    "INSERT OR IGNORE INTO carried_move (slug, move) SELECT ?, ? WHERE NOT EXISTS"
                    " (SELECT 1 FROM published WHERE path = ?)",
                    (slug, json.dumps(move, ensure_ascii=False), f"pages/{slug}.json")).rowcount
        return added

    def carried(self, since):
        """The seed's Incidents first seen at or after `since` (within `page_days`), each read as a served document
        (`served`)."""
        return [served(json.loads(text), self.numbers) for text, in self.db.execute(
            "SELECT document FROM carried WHERE first_seen >= ? AND retired IS NULL ORDER BY slug", (since,))]

    def retire(self, slugs, at):
        """The seed's Incidents `slugs` off the Board for good."""
        self.db.executemany("UPDATE carried SET retired = ? WHERE slug = ? AND retired IS NULL",
                            [(at, slug) for slug in sorted(slugs)])

    def seeded_pages(self):
        """The slugs whose page file is the seed's still (`published` at `SEEDED`): no write of the Pipeline's there."""
        return {path[6:-5] for (path,) in self.db.execute(
            "SELECT path FROM published WHERE hash = ? AND path LIKE 'pages/%'", (SEEDED,))}

    def settled(self, address):
        """Whether the Summarizer has taken every mark of the Incident and has nothing of it left to do: no mark of its
        kinds past its place, not woken, not due a Summary again (one given up is not), no document due to serve.
        False before the Summarizer made its tables: no mark is taken then; and for an Incident gone or off the Board,
        as the Processor may leave it after the pass read its moves; nor for one whose stored document holds no
        Summary or is off the site's Board (`on_board`), as the Summarizer may serve it after the pass read the Board."""
        if not all(has_table(self.db, table) for table in ("summary_place", "mark", "incident_document")):
            return False
        row = self.db.execute(
            "SELECT CASE WHEN json_extract(d.document, '$.summary.incident') = 0 THEN d.document END FROM incident AS i"
            " JOIN incident_document AS d ON d.address = i.address AND json_extract(d.document, '$.summary') IS NOT NULL"
            " WHERE i.address = ? AND i.board AND NOT (EXISTS"
            " (SELECT 1 FROM mark AS m WHERE m.incident = i.id"
            " AND m.what NOT IN (" + ", ".join("?" * len(FOR_PUBLISHER)) + ") AND m.n > coalesce((SELECT n FROM"
            " summary_place), 0)) OR i.address IN (SELECT address FROM summary_woken) OR i.address IN (SELECT address"
            " FROM summary_due WHERE address NOT IN (SELECT address FROM summary_failure WHERE final))"
            " OR i.address IN (SELECT address FROM document_due))", (address, *FOR_PUBLISHER)).fetchone()
        return row is not None and (row[0] is None or document.on_board(json.loads(row[0])))

    def is_seeded(self, path):
        row = self.db.execute("SELECT 1 FROM published WHERE path = ? AND hash = ?", (path, SEEDED)).fetchone()
        return row is not None

    def is_carried(self, slug):
        """Whether the seed's Incident at `slug` is not retired, of any age, with a page or none."""
        return self.db.execute("SELECT 1 FROM carried WHERE slug = ? AND retired IS NULL", (slug,)).fetchone() is not None

    def carried_slugs(self):
        """The slugs of the seed's Incidents not retired, of any age (`carried` reads those within `page_days`)."""
        return {slug for (slug,) in self.db.execute("SELECT slug FROM carried WHERE retired IS NULL")}

    def current(self, path, value):
        """Whether the file on record at `path` holds `value`: the hash `put` keeps (a stamp is outside it)."""
        row = self.db.execute("SELECT hash FROM published WHERE path = ?", (path,)).fetchone()
        return bool(row) and row[0].split(" ")[0] == hashlib.sha256(encode(value)).hexdigest()

    def carried_move_slugs(self):
        return {slug for (slug,) in self.db.execute("SELECT slug FROM carried_move")}

    def carried_moves_to(self, slug):
        """[(slug, move)] of the seed's moves leading to the page `slug`."""
        return [(old, move) for old, text in self.db.execute("SELECT slug, move FROM carried_move ORDER BY slug")
                if (move := json.loads(text)).get("moved_to") == slug]

    def carry_move(self, slug, move):
        self.db.execute("UPDATE carried_move SET move = ? WHERE slug = ?", (json.dumps(move, ensure_ascii=False), slug))
